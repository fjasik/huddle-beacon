"""huddle-node: everything a field node runs, started at power-up and watched.

    sudo python -m beacon supervise --config /etc/huddle-beacon/beacon.toml     # what huddle-node.service runs

Parts (beacon/control/parts.py), in order: Bluetooth on, the field network, the clock (chrony), the beacon, the UWB
anchor, the certificate. Every minute each is checked and, where it can be, fixed. On top:

- the node API (beacon/control/node_api.py), port 8450 + ID, mutual TLS: telemetry, logs, actions;
- on the main node, the collector (beacon/control/collector.py): every node's telemetry and pings every 10 s;
- the panel (beacon/control/panel.py), port 8500: the page a phone opens.

Runs as root: it changes the network, the radio and services, and starts the parts as their own users.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import logging
import signal
import subprocess
import tarfile
import time
from pathlib import Path
from typing import Any

from aiohttp import web

from beacon.config import Config
from beacon.control import system
from beacon.control.collector import Collector
from beacon.control.models import (
    Action,
    ActionRequest,
    Clock,
    LogPart,
    Logs,
    NodeView,
    Overview,
    PanelAction,
    PartHealth,
    Result,
    Telemetry,
)
from beacon.control.node_api import build_node_api
from beacon.control.panel import build_panel
from beacon.control.parts import (
    Anchor,
    Beacon,
    Bluetooth,
    Certificate,
    Health,
    Network,
    Part,
    TimeSync,
)
from beacon.trust.certs import PeerIdentity, tls_context
from beacon.wifi import SUBNET, field_address

log = logging.getLogger("huddle-node")

JOURNAL_UNIT = "huddle-node"
BEACON_PREFIX = "beacon | "


def build_parts(config: Config, config_path: Path) -> list[Part]:
    parts: list[Part] = []
    if config.ble:
        parts.append(Bluetooth())
    if config.wifi:
        parts.append(Network(config.wifi))
        parts.append(TimeSync(config.is_main, field_address(config.control.main_id), f"{SUBNET}.0/24"))
    parts.append(Beacon(config, config_path))
    if config.uwb:
        parts.append(Anchor(config.uwb))
    parts.append(Certificate(config.compact_cert_file))
    return parts


def _later(command: str, seconds: int = 3) -> list[str]:
    """Run a command a few seconds from now, so the answer gets back before the node goes down."""
    return ["systemd-run", f"--on-active={seconds}", "/bin/sh", "-c", command]


class Supervisor:
    def __init__(self, config: Config, parts: list[Part], client_ssl: Any = None) -> None:
        self.config = config
        self.parts = parts
        self.name = config.name
        self.main_id = config.control.main_id
        self.pin_hash = config.control.pin_hash
        self.started = time.time()
        self.health: dict[str, Health] = {}
        self.checked_at = 0.0
        self._telemetry: Telemetry | None = None
        self.collector: Collector | None = None
        if config.is_main and client_ssl is not None:
            self.collector = Collector(
                config.beacon_id, self.telemetry, self.roster, client_ssl, config.control.collect_interval_s
            )

    def part(self, name: str) -> Part | None:
        return next((p for p in self.parts if p.name == name), None)

    # --- running ---

    async def start(self) -> None:
        for part in self.parts:
            try:
                await part.start()
                log.info("%s: started", part.name)
            except Exception as err:  # one part failing to start must not keep the others down
                log.error("%s: failed to start (%s); the checks will retry", part.name, err)

    async def check_all(self) -> None:
        for part in self.parts:
            try:
                health = await part.check()
            except Exception as err:
                health = Health(False, f"check failed: {err}")
            before = self.health.get(part.name)
            if not health.ok and (before is None or before.ok):
                log.warning("%s: %s", part.name, health.detail)
            elif health.ok and before is not None and not before.ok:
                log.info("%s: fine again (%s)", part.name, health.detail)
            self.health[part.name] = health
        self.checked_at = time.time()
        await self.refresh_telemetry()

    async def refresh_telemetry(self) -> None:
        sys_info = await asyncio.to_thread(system.read_system)
        wifi_link = None
        if self.config.wifi:
            with contextlib.suppress(subprocess.CalledProcessError, FileNotFoundError, OSError):
                wifi_link = await asyncio.to_thread(system.read_wifi, self.config.wifi)
        clock_health = self.health.get("clock")
        clock = None
        if clock_health and clock_health.data.get("stratum") is not None:
            clock = Clock.model_validate(clock_health.data)
        self._telemetry = Telemetry(
            node=self.name,
            beacon_id=self.config.beacon_id,
            main=self.config.is_main,
            ok=all(h.ok for h in self.health.values()),
            parts={n: PartHealth(ok=h.ok, detail=h.detail, data=h.data) for n, h in self.health.items()},
            system=sys_info,
            wifi=wifi_link,
            clock=clock,
        )

    async def run(self, stopping: asyncio.Event, first_check_s: float = 15.0) -> None:
        await self.start()
        await self.refresh_telemetry()
        collecting = asyncio.create_task(self.collector.run(stopping)) if self.collector else None
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stopping.wait(), min(first_check_s, self.config.control.check_interval_s))
        while not stopping.is_set():
            await self.check_all()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stopping.wait(), self.config.control.check_interval_s)
        if collecting:
            await collecting
        for part in reversed(self.parts):
            await part.stop()

    # --- the node API (NodeControl) ---

    def telemetry(self) -> Telemetry:
        """The last check's telemetry, with the clock read now: the main node measures clock offsets from it."""
        assert self._telemetry is not None, "refresh_telemetry runs before the servers start"
        now = {"clock_unix_ms": int(time.time() * 1000)}
        return self._telemetry.model_copy(update={"system": self._telemetry.system.model_copy(update=now)})

    def roster(self) -> list[dict[str, Any]]:
        beacon = self.part("beacon")
        status = beacon.last_status if isinstance(beacon, Beacon) else {}
        roster: list[dict[str, Any]] = status.get("roster", [])
        return roster

    def is_revoked(self, peer: PeerIdentity) -> bool:
        beacon = self.part("beacon")
        return isinstance(beacon, Beacon) and peer.name in beacon.last_status.get("revoked", [])

    async def logs(self, part: LogPart, lines: int) -> list[str]:
        if part is LogPart.UWB:
            anchor = self.part("uwb")
            path = anchor.log_file() if isinstance(anchor, Anchor) else None
            if path is None:
                return ["(no UWB log: the anchor has not run on this node)"]
            return (await asyncio.to_thread(path.read_text, errors="replace")).splitlines()[-lines:]
        journal = await asyncio.to_thread(
            system._run,
            ["journalctl", "-u", JOURNAL_UNIT, "-n", str(lines * 5), "-o", "short-iso", "--no-pager"],
        )
        wanted = [line for line in journal.splitlines() if (BEACON_PREFIX in line) == (part is LogPart.BEACON)]
        return wanted[-lines:]

    async def act(self, request: ActionRequest, by: str) -> Result:
        log.warning("ACTION %s%s by %s", request.action.value, f" {request.part}" if request.part else "", by)
        match request.action:
            case Action.RESTART_PART:
                target = self.part(request.part or "")
                if target is None:
                    return Result(ok=False, detail=f"no part {request.part!r} here")
                return Result(ok=True, detail=await target.restart())
            case Action.UWB_ON | Action.UWB_OFF:
                anchor = self.part("uwb")
                if not isinstance(anchor, Anchor):
                    return Result(ok=False, detail="no [uwb] in this node's config")
                return Result(ok=True, detail=await anchor.switch(request.action is Action.UWB_ON))
            case Action.RESTART_NODE:
                await asyncio.to_thread(system._run, _later("systemctl restart huddle-node"))
                return Result(ok=True, detail="huddle-node restarting in 3 s")
            case Action.REBOOT:
                await asyncio.to_thread(system._run, _later("systemctl reboot"))
                return Result(ok=True, detail="rebooting in 3 s")
            case Action.SHUTDOWN:
                await asyncio.to_thread(system._run, _later("systemctl poweroff"))
                return Result(ok=True, detail="shutting down in 3 s: unplug once the green light stops")

    # --- the panel (PanelBackend) ---

    def overview(self) -> Overview:
        if self.collector:
            return self.collector.overview(self.name)
        mine = self.telemetry()
        view = NodeView(
            node=self.name,
            beacon_id=self.config.beacon_id,
            address="this node",
            reachable=True,
            seen_s_ago=0.0,
            request_ms=None,
            clock_offset_ms=None,
            ping=None,
            telemetry=mine,
        )
        return Overview(
            main=f"beacon-{self.main_id}", generated_unix_ms=int(time.time() * 1000), nodes=[view], history={}
        )

    async def node_logs(self, beacon_id: int, part: LogPart, lines: int) -> Logs:
        if beacon_id == self.config.beacon_id:
            return Logs(node=self.name, part=part, lines=await self.logs(part, lines))
        if not self.collector:
            raise RuntimeError("only the main node reaches the others")
        return await self.collector.logs(beacon_id, part, lines)

    async def node_act(self, request: PanelAction) -> Result:
        action = ActionRequest(action=request.action, part=request.part)
        if request.node == self.config.beacon_id:
            return await self.act(action, by="panel")
        if not self.collector:
            raise RuntimeError("only the main node reaches the others")
        return await self.collector.act(request.node, action)

    async def set_clock(self, unix_ms: int) -> Result:
        seconds = unix_ms / 1000
        before = time.time()
        await asyncio.to_thread(system._run, ["date", "-u", "-s", f"@{seconds:.3f}"])
        log.warning("ACTION clock set from the panel (moved %+.1f s)", seconds - before)
        return Result(ok=True, detail=f"clock moved {seconds - before:+.1f} s; chrony passes it on")

    async def bundle(self) -> bytes:
        """Telemetry, history and the last 2000 log lines of every part of every node, as .tar.gz."""
        overview = self.overview()
        files: dict[str, str] = {"overview.json": overview.model_dump_json(indent=1)}
        for node in overview.nodes:
            for part in LogPart:
                try:
                    found = await self.node_logs(node.beacon_id, part, 2000)
                    files[f"{node.node}/{part.value}.log"] = "\n".join(found.lines) + "\n"
                except Exception as err:
                    files[f"{node.node}/{part.value}.log"] = f"(not available: {err})\n"
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as tar:
            for name, text in files.items():
                data = text.encode()
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mtime = int(time.time())
                tar.addfile(info, io.BytesIO(data))
        return out.getvalue()


async def _serve(app: web.Application, port: int, ssl_context: Any = None) -> web.AppRunner:
    runner = web.AppRunner(app, access_log=None)  # a phone reloads the panel every few seconds
    await runner.setup()
    await web.TCPSite(runner, "0.0.0.0", port, ssl_context=ssl_context).start()
    return runner


async def supervise(config_path: Path) -> None:
    config = Config.load(config_path)
    server_ssl = tls_context(True, config.cert_file, config.key_file, config.ca_file)
    client_ssl = tls_context(False, config.cert_file, config.key_file, config.ca_file)
    supervisor = Supervisor(config, build_parts(config, config_path), client_ssl)
    await supervisor.refresh_telemetry()
    runners = [
        await _serve(build_node_api(supervisor, config.beacon_id), config.api_port, server_ssl),
        await _serve(build_panel(supervisor), config.control.panel_port),
    ]
    log.info(
        "%s: node API on %d (mutual TLS), panel on %d%s",
        config.name,
        config.api_port,
        config.control.panel_port,
        ", collecting from the other nodes" if supervisor.collector else "",
    )
    if not config.control.pin_hash:
        log.warning("no PIN set ([control] pin_hash): the panel refuses every action")
    stopping = asyncio.Event()
    with contextlib.suppress(NotImplementedError):
        asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stopping.set)
    try:
        await supervisor.run(stopping)
    finally:
        for runner in runners:
            await runner.cleanup()
