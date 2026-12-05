"""The parts huddle-node keeps running on a node: Bluetooth, the field network, the beacon, the UWB anchor, the clock
and the certificate. Each starts, says how it is when checked (once a minute) and fixes what it can; a process that
stops is started again. Run by beacon/control/supervisor.py, as root.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import aiohttp
import cbor2

from beacon import wifi
from beacon.config import Config
from beacon.control import system
from beacon.uwb import UCI_BRIDGE, ReplyStats, UwbConfig

log = logging.getLogger("huddle-node")

BEACON_USER = "huddle-beacon"
CERT_WARN_DAYS = 14
UWB_LOG_DIR = Path("/var/log/huddle-node")
STATE_FILE = Path("/var/lib/huddle-node/state.json")
"""choices made from the panel that outlive a reboot (UWB on or off)"""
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

    async def restart(self) -> str:
        """The panel's "restart" for this part. Returns what it did."""
        await self.stop()
        await self.start()
        return f"{self.name} restarted"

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

    async def restart(self) -> str:
        await _shell(["bluetoothctl", "power", "off"])
        await self.start()
        return "bluetooth powered off and on"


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

    async def restart(self) -> str:
        await _shell(["nmcli", "connection", "up", wifi.PROFILE])
        return "field network brought up again"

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

    def kick(self) -> None:
        """Stop the process; the keeper starts it again."""
        if self.running and self.process:
            self.process.terminate()

    async def restart(self) -> str:
        if not self.running:
            return f"{self.name} is not running"
        self.kick()
        return f"{self.name} stopped; starting again in {self.first_pause_s:.0f} s"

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
        self.last_status: dict[str, Any] = {}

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
                self.kick()
            return Health(False, f"status page not answering ({self.silent_checks})", health.data)
        self.silent_checks = 0
        self.last_status = status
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

    def __init__(self, config: UwbConfig, log_dir: Path = UWB_LOG_DIR, state_file: Path = STATE_FILE) -> None:
        self.stats = ReplyStats()
        self.log_dir = log_dir
        self.state_file = state_file
        self._log: Any = None
        super().__init__(
            "uwb", config.command(), user=config.user, on_line=self._line, start_delay_s=config.start_delay_s
        )
        self.config = config
        self.enabled = load_state(state_file).get("uwb_enabled", config.enabled)

    async def switch(self, on: bool) -> str:
        """On or off from the panel; remembered across reboots (config's `enabled` is the default)."""
        state = load_state(self.state_file)
        state["uwb_enabled"] = on
        save_state(self.state_file, state)
        if on == self.enabled:
            return f"uwb already {'on' if on else 'off'}"
        self.enabled = on
        if on:
            self._stopping = False
            self.start_delay_s = 0.0  # switched on by hand: the responders are up already
            await self.start()
            return "uwb on"
        await self.stop()
        return "uwb off"

    async def start(self) -> None:
        if not self.enabled:
            return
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
        if not self.enabled:
            return Health(True, "off (switch on from the panel)", {"enabled": False})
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
            self._log = None

    def log_file(self) -> Path | None:
        files = sorted(self.log_dir.glob("uwb-*.log"))
        return files[-1] if files else None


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


class TimeSync(Part):
    """chrony on the field network: the main node serves time (from the internet when it has it, else its own
    clock), the others follow it. So every node's clock agrees with the main's, and the panel can set the main's from
    a phone. Config in /etc/chrony/conf.d/huddle.conf; chrony restarts when it changes."""

    name = "clock"
    CONF = Path("/etc/chrony/conf.d/huddle.conf")
    WARN_MS = 100.0

    def __init__(self, main: bool, main_address: str, subnet: str, conf: Path = CONF) -> None:
        self.main = main
        self.conf = conf
        if main:
            lines = [  # chrony takes no comment after a directive: they go on their own lines
                f"allow {subnet}",
                "# serve time even with no internet (its own clock)",
                "local stratum 8",
                "# a clock set from the panel jumps at once",
                "makestep 1 -1",
            ]
        else:
            lines = [f"server {main_address} iburst prefer minpoll 4 maxpoll 6", "makestep 1 -1"]
        self.text = "# written by huddle-node (beacon/control/parts.py)\n" + "\n".join(lines) + "\n"

    async def start(self) -> None:
        if not shutil.which("chronyc"):
            log.warning("clock: chrony is not installed; the clocks are not kept in line")
            return
        current = self.conf.read_text() if self.conf.exists() else ""
        if current != self.text:
            self.conf.parent.mkdir(parents=True, exist_ok=True)
            self.conf.write_text(self.text)
            await _shell(["systemctl", "restart", "chrony"])
            log.info("clock: chrony configured (%s)", "serving time" if self.main else "following the main node")

    async def check(self) -> Health:
        clock = await asyncio.to_thread(system.read_clock)
        if clock is None:
            if not shutil.which("chronyc"):
                return Health(False, "chrony is not installed")
            with contextlib.suppress(subprocess.CalledProcessError):
                await self.start()  # rewrites the config if it changed
                await _shell(["systemctl", "restart", "chrony"])
            return Health(False, "chrony was not answering: restarted")
        data = clock.model_dump()
        if self.main:
            return Health(True, f"serving time; source: {clock.source}", data)
        ok = clock.synced and abs(clock.offset_ms) < self.WARN_MS and clock.source != "this node's own clock"
        return Health(ok, f"{clock.offset_ms:+.1f} ms from {clock.source}", data)

    async def restart(self) -> str:
        await _shell(["systemctl", "restart", "chrony"])
        return "chrony restarted"


def load_state(path: Path) -> dict[str, Any]:
    try:
        loaded: dict[str, Any] = json.loads(path.read_text())
        return loaded
    except (OSError, ValueError):
        return {}


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state))
