"""huddle-node: everything a field beacon runs, started at power-up and watched.

    sudo python -m beacon supervise --config /etc/huddle-beacon/beacon.toml     # what huddle-node.service runs

In order: Bluetooth on (it can boot powered off), the field network ([wifi]), the beacon (`beacon run`, as the
huddle-beacon user), the UWB anchor ([uwb], enabled = true). A part that stops is restarted after a growing pause.
Every minute each part is checked and, where it can be, fixed: Bluetooth powered off, a client stuck on another
network, a beacon whose status page stopped answering. The result is a status page on every address, port 8500, for
a phone on the field network: http://10.42.0.N:8500/ (JSON at /status).

Runs as root: it changes the network, the radio and services, and starts the parts as their own users.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import aiohttp
import cbor2
from aiohttp import web

from beacon import wifi
from beacon.config import Config
from beacon.uwb import UCI_BRIDGE, ReplyStats, UwbConfig

log = logging.getLogger("huddle-node")

BEACON_USER = "huddle-beacon"
CERT_WARN_DAYS = 14
UWB_LOG_DIR = Path("/var/log/huddle-node")
FAILED_PCT_WARN = 20.0


@dataclass
class Health:
    ok: bool
    detail: str
    data: dict[str, Any] = field(default_factory=dict)


class Part:
    """One thing the node keeps running. `start` brings it up; `check` says how it is and fixes what it can."""

    name = "part"

    async def start(self) -> None:
        return None

    async def check(self) -> Health:
        return Health(True, "")

    async def stop(self) -> None:
        return None


def _sh(command: list[str]) -> str:
    return subprocess.run(command, check=True, text=True, capture_output=True, timeout=60).stdout.strip()


async def _shell(command: list[str]) -> str:
    return await asyncio.to_thread(_sh, command)


class Bluetooth(Part):
    """Phones reach the beacon over Bluetooth LE. The adapter has come up blocked or powered off after a boot."""

    name = "bluetooth"

    def __init__(self, rfkill: Path = Path("/sys/class/rfkill")) -> None:
        self.rfkill = rfkill

    def _unblock(self) -> None:
        for radio in self.rfkill.glob("rfkill*"):
            with contextlib.suppress(OSError):
                if (radio / "type").read_text().strip() == "bluetooth" and (radio / "soft").read_text().strip() != "0":
                    (radio / "soft").write_text("0")

    async def _powered(self) -> bool:
        return "Powered: yes" in await _shell(["bluetoothctl", "show"])

    async def start(self) -> None:
        self._unblock()
        await _shell(["bluetoothctl", "power", "on"])

    async def check(self) -> Health:
        if await self._powered():
            return Health(True, "powered")
        await self.start()
        return Health(await self._powered(), "was off; powered on again")


class Network(Part):
    """The field network: hosted by the initiator, joined by the rest (beacon/wifi.py)."""

    name = "wifi"

    def __init__(self, config: wifi.WifiConfig) -> None:
        self.config = config

    async def start(self) -> None:
        try:
            for line in await asyncio.to_thread(wifi.apply, self.config):
                log.info("wifi: %s", line)
        except subprocess.CalledProcessError:  # a client with the host out of range (yet): the checks join later
            log.info("wifi: field network not up here yet; checking every minute")

    async def check(self) -> Health:
        found = await asyncio.to_thread(wifi.ensure, self.config)
        on = await asyncio.to_thread(wifi.on_field, self.config)
        return Health(on, found, {"role": self.config.role.value, "address": self.config.address})


class Process(Part):
    """A child process, restarted when it exits: after 2 s, then twice as long each time (at most 5 min), back to 2 s
    once it has run for 10 min. Its output goes to the node's log (or to `on_line`)."""

    def __init__(
        self,
        name: str,
        command: list[str],
        user: str | None = None,
        groups: list[str] | None = None,
        on_line: Callable[[str], None] | None = None,
        start_delay_s: float = 0.0,
    ) -> None:
        self.name = name
        self.command = command
        self.user = user
        self.groups = groups or []
        self.on_line = on_line
        self.start_delay_s = start_delay_s
        self.process: asyncio.subprocess.Process | None = None
        self.first_pause_s = 2.0
        self.restarts = 0
        self.started_at = 0.0
        self._task: asyncio.Task[None] | None = None
        self._stopping = False

    async def start(self) -> None:
        self._task = asyncio.create_task(self._keep_running())

    async def _spawn(self) -> asyncio.subprocess.Process:
        extra: dict[str, Any] = {}
        if self.user and hasattr(os, "geteuid") and os.geteuid() == 0:
            import pwd  # Linux only (the tests run anywhere)

            home = pwd.getpwnam(self.user).pw_dir  # type: ignore[attr-defined,unused-ignore]
            env = {**os.environ, "HOME": home, "USER": self.user, "LOGNAME": self.user}
            extra = {"user": self.user, "group": self.user, "extra_groups": self.groups, "env": env, "cwd": home}
        return await asyncio.create_subprocess_exec(
            *self.command,
            stdin=asyncio.subprocess.PIPE,  # kept open: run_fira_dt quits when its input ends
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            start_new_session=True,
            **extra,
        )

    async def _keep_running(self) -> None:
        await asyncio.sleep(self.start_delay_s)
        pause = self.first_pause_s
        while not self._stopping:
            self.started_at = time.monotonic()
            try:
                self.process = await self._spawn()
            except OSError as err:
                log.error("%s: could not start (%s)", self.name, err)
            else:
                log.info("%s: started (pid %d)", self.name, self.process.pid)
                await self._read(self.process)
                code = await self.process.wait()
                if self._stopping:
                    return
                log.warning("%s: exited with %s", self.name, code)
            if time.monotonic() - self.started_at > 600:
                pause = self.first_pause_s
            self.restarts += 1
            log.info("%s: restarting in %.0f s", self.name, pause)
            await asyncio.sleep(pause)
            pause = min(pause * 2, 300.0)

    async def _read(self, process: asyncio.subprocess.Process) -> None:
        assert process.stdout
        async for raw in process.stdout:
            line = raw.decode(errors="replace").rstrip()
            if self.on_line:
                self.on_line(line)
            else:
                log.info("%s | %s", self.name, line)

    @property
    def running(self) -> bool:
        return self.process is not None and self.process.returncode is None

    def restart(self) -> None:
        """Stop the process; the keeper starts it again."""
        if self.running and self.process:
            self.process.terminate()

    async def check(self) -> Health:
        up_s = round(time.monotonic() - self.started_at) if self.running else 0
        detail = f"running {up_s} s" if self.running else "not running"
        return Health(self.running, detail, {"restarts": self.restarts, "up_s": up_s})

    async def stop(self) -> None:
        self._stopping = True
        if self.running and self.process:
            self.process.terminate()
            try:
                await asyncio.wait_for(self.process.wait(), 10)
            except TimeoutError:
                self.process.kill()
        if self._task:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task


class Beacon(Process):
    """The beacon: group records, gossip with the other beacons, phones. Healthy when its status page answers;
    restarted after 3 checks in a row without an answer."""

    def __init__(self, config: Config, config_path: Path) -> None:
        command = [sys.executable, "-m", "beacon", "run", "--config", str(config_path)]
        super().__init__("beacon", command, user=BEACON_USER, groups=["bluetooth"])
        self.config = config
        self.silent_checks = 0

    async def status(self) -> dict[str, Any] | None:
        url = f"http://127.0.0.1:{self.config.dev_port}/status"
        try:
            timeout = aiohttp.ClientTimeout(total=5)
            async with aiohttp.ClientSession(timeout=timeout) as session, session.get(url) as response:
                body: dict[str, Any] = await response.json()
                return body
        except (aiohttp.ClientError, TimeoutError, ValueError):
            return None

    async def check(self) -> Health:
        health = await super().check()
        if not health.ok:
            return health
        status = await self.status()
        if status is None:
            self.silent_checks += 1
            if self.silent_checks >= 3:
                log.warning("beacon: status page silent for 3 checks, restarting it")
                self.silent_checks = 0
                self.restart()
            return Health(False, f"status page not answering ({self.silent_checks})", health.data)
        self.silent_checks = 0
        peers = status.get("peers", [])
        up = sorted(p.get("name") or p["url"] for p in peers if p.get("up"))
        roster = len(status.get("roster", []))
        data = {
            **health.data,
            "records": status.get("records"),
            "digest": status.get("digest"),
            "peers_up": up,
            "phones": len(status.get("phones", [])),
        }
        # Every other beacon in the roster should be reachable; fewer is worth a look but not a restart.
        ok = roster <= 1 or len(up) >= roster - 1
        return Health(ok, f"{len(up)} of {max(roster - 1, 0)} other beacons up", data)


class Anchor(Process):
    """The UWB anchor. The initiator's output is counted per responder; its log goes to /var/log/huddle-node."""

    def __init__(self, config: UwbConfig, log_dir: Path = UWB_LOG_DIR) -> None:
        self.stats = ReplyStats()
        self.log_dir = log_dir
        self._log: Any = None
        super().__init__(
            "uwb", config.command(), user=config.user, on_line=self._line, start_delay_s=config.start_delay_s
        )
        self.config = config

    async def start(self) -> None:
        with contextlib.suppress(subprocess.CalledProcessError, FileNotFoundError):
            await _shell(["systemctl", "stop", UCI_BRIDGE])  # it holds /dev/uci0
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self._log = (self.log_dir / f"uwb-{time.strftime('%Y%m%d-%H%M%S')}.log").open("a", encoding="utf-8")
        await super().start()

    def _line(self, line: str) -> None:
        if self._log:
            self._log.write(line + "\n")
        self.stats.feed(line)

    async def check(self) -> Health:
        health = await super().check()
        if self._log:
            self._log.flush()
        if not (health.ok and self.config.initiator):
            return health
        replies = self.stats.take()
        bad = sorted(mac for mac, r in replies.items() if r["failed_pct"] > FAILED_PCT_WARN)
        missing = sorted(set(self.config.responders) - {m.lower().removeprefix("0x")[-2:] for m in replies})
        detail = "replies fine" if not (bad or missing) else f"bad: {bad or '-'}, silent: {missing or '-'}"
        return Health(not (bad or missing), detail, {**health.data, "replies": replies})

    async def stop(self) -> None:
        await super().stop()
        if self._log:
            self._log.close()


class Certificate(Part):
    """Phones refuse a beacon whose certificate has expired: warn two weeks ahead."""

    name = "certificate"

    def __init__(self, compact_cert_file: Path, now: Callable[[], float] = time.time) -> None:
        self.path = compact_cert_file
        self.now = now

    async def check(self) -> Health:
        try:
            body, _sig = cbor2.loads(self.path.read_bytes())
            expires = int(cbor2.loads(body)["expires"])
        except (OSError, ValueError, KeyError, TypeError) as err:
            return Health(False, f"unreadable ({err})")
        days = (expires - self.now()) / 86400
        when = time.strftime("%d %b %Y", time.gmtime(expires))
        if days <= 0:
            return Health(False, f"EXPIRED on {when}: phones refuse this beacon")
        return Health(days > CERT_WARN_DAYS, f"expires {when} ({days:.0f} days)", {"days_left": round(days)})


class Supervisor:
    def __init__(self, parts: list[Part], name: str, interval_s: float = 60.0, first_check_s: float = 15.0) -> None:
        self.parts = parts
        self.first_check_s = first_check_s
        """the first check waits this long, so a part that has just started is not reported down"""
        self.name = name
        self.interval_s = interval_s
        self.started = time.time()
        self.health: dict[str, Health] = {}
        self.checked_at = 0.0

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
            if not health.ok and self.health.get(part.name, health).ok:
                log.warning("%s: %s", part.name, health.detail)
            elif health.ok and not self.health.get(part.name, health).ok:
                log.info("%s: fine again (%s)", part.name, health.detail)
            self.health[part.name] = health
        self.checked_at = time.time()

    async def run(self, stopping: asyncio.Event) -> None:
        await self.start()
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stopping.wait(), min(self.first_check_s, self.interval_s))
        while not stopping.is_set():
            await self.check_all()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stopping.wait(), self.interval_s)
        for part in reversed(self.parts):
            await part.stop()

    def status(self) -> dict[str, Any]:
        return {
            "node": self.name,
            "ok": all(h.ok for h in self.health.values()),
            "up_s": round(time.time() - self.started),
            "checked_s_ago": round(time.time() - self.checked_at) if self.checked_at else None,
            "parts": {name: {"ok": h.ok, "detail": h.detail, **h.data} for name, h in self.health.items()},
        }


def build_parts(config: Config, config_path: Path) -> list[Part]:
    parts: list[Part] = []
    if config.ble:
        parts.append(Bluetooth())
    if config.wifi:
        parts.append(Network(config.wifi))
    parts.append(Beacon(config, config_path))
    if config.uwb and config.uwb.enabled:
        parts.append(Anchor(config.uwb))
    parts.append(Certificate(config.compact_cert_file))
    return parts


def status_page(supervisor: Supervisor) -> str:
    """A page a phone can read: one line per part, green or red. Reloads every 15 s."""
    status = supervisor.status()
    rows = "".join(
        f"<tr><td>{'🟢' if p['ok'] else '🔴'}</td><td><b>{name}</b></td><td>{p['detail']}</td></tr>"
        for name, p in status["parts"].items()
    )
    raw = json.dumps(status, indent=1)
    return (
        "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
        f"<meta http-equiv=refresh content=15><title>{status['node']}</title>"
        "<style>body{font:15px system-ui;margin:16px}td{padding:4px 8px;vertical-align:top}"
        "pre{font-size:11px;white-space:pre-wrap}</style>"
        f"<h2>{status['node']} {'🟢' if status['ok'] else '🔴'}</h2><table>{rows}</table>"
        f"<p>up {status['up_s']} s, checked {status['checked_s_ago']} s ago</p><pre>{raw}</pre>"
    )


def build_status_app(supervisor: Supervisor) -> web.Application:
    async def page(_: web.Request) -> web.Response:
        return web.Response(text=status_page(supervisor), content_type="text/html")

    async def status(_: web.Request) -> web.Response:
        return web.json_response(supervisor.status())

    app = web.Application()
    app.add_routes([web.get("/", page), web.get("/status", status)])
    return app


async def supervise(config_path: Path) -> None:
    config = Config.load(config_path)
    supervisor = Supervisor(build_parts(config, config_path), config.name, config.check_interval_s)
    runner = web.AppRunner(build_status_app(supervisor), access_log=None)  # a phone reloads it every 15 s
    await runner.setup()
    await web.TCPSite(runner, "0.0.0.0", config.status_port).start()
    log.info("status page on port %d", config.status_port)
    stopping = asyncio.Event()
    with contextlib.suppress(NotImplementedError):
        asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stopping.set)
    try:
        await supervisor.run(stopping)
    finally:
        await runner.cleanup()
