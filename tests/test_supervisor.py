import asyncio
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import cbor2
import pytest

from beacon.config import Config, render
from beacon.supervisor import (
    Anchor,
    Beacon,
    Bluetooth,
    Certificate,
    Health,
    Part,
    Process,
    Supervisor,
    status_page,
)
from beacon.uwb import ReplyStats, UwbConfig

# --- the UWB anchor ---


def test_the_initiator_polls_its_responders_and_waits_for_them_at_power_up() -> None:
    uwb = UwbConfig.from_toml({"mac": "00:a1", "initiator": True, "responders": ["a3", "a4"]})
    command = uwb.command()
    assert "--mac=00:a1" in command and "--role-per-round=[(0, init)]" in command
    assert "--dest-per-round=[ (0, [(0xa3,), (0xa4,)]) ]" in command and command[-1] == "--is-time-ref"
    assert uwb.start_delay_s == 30.0


def test_a_responder_only_answers() -> None:
    uwb = UwbConfig.from_toml({"mac": "00:a3"})
    assert uwb.command()[-1] == "--role-per-round=[(0, resp)]" and uwb.start_delay_s == 0


def test_reply_stats_count_failed_slots_per_responder_and_start_again() -> None:
    stats = ReplyStats()
    lines = ["  mac address: 0xa3", "  slot in error: 0", "  mac address: 0xa4", "  slot in error: 1"]
    for line in lines * 2 + ["  mac address: 0xa3", "  slot in error: 2"]:
        stats.feed(line)
    assert stats.take() == {
        "0xa3": {"replies": 3, "failed_pct": 33.3},
        "0xa4": {"replies": 2, "failed_pct": 100.0},
    }
    assert stats.take() == {}


# --- processes ---


async def _until(condition: Any, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        await asyncio.sleep(0.02)


@pytest.mark.asyncio
async def test_a_process_that_exits_is_started_again_and_its_output_is_read() -> None:
    lines: list[str] = []
    part = Process("echo", [sys.executable, "-c", "print('hello')"], on_line=lines.append)
    part.first_pause_s = 0.01
    await part.start()
    await _until(lambda: part.restarts >= 2)
    await part.stop()
    assert lines.count("hello") >= 2


@pytest.mark.asyncio
async def test_stopping_ends_a_running_process() -> None:
    part = Process("sleeper", [sys.executable, "-c", "import time; time.sleep(60)"])
    await part.start()
    await _until(lambda: part.running)
    assert (await part.check()).ok
    await part.stop()
    assert not part.running and part.restarts == 0


# --- the beacon ---


def _config(tmp_path: Path, **extra: object) -> Config:
    values: dict[str, object] = {
        "beacon_id": 1,
        "venue_id": 5,
        "port": 8441,
        "dev_port": 8541,
        "data_dir": "d",
        "key_file": "k",
        "cert_file": "c",
        "compact_cert_file": "cc",
        "ca_file": "ca",
        "venue_pub_file": "v",
        **extra,
    }
    path = tmp_path / "beacon.toml"
    path.write_text(render(values), encoding="utf-8")
    return Config.load(path)


class QuietBeacon(Beacon):
    """A beacon whose process looks alive and whose status page answers with `answer`."""

    def __init__(self, config: Config, answer: dict[str, Any] | None) -> None:
        super().__init__(config, Path("beacon.toml"))
        self.answer = answer
        self.process = SimpleNamespace(returncode=None, pid=1, terminate=self._terminate)  # type: ignore[assignment]
        self.terminated = 0

    def _terminate(self) -> None:
        self.terminated += 1

    async def status(self) -> dict[str, Any] | None:
        return self.answer


def _peers(*up: str) -> dict[str, Any]:
    names = ["beacon-2", "beacon-3"]
    return {
        "records": 10,
        "digest": "ab",
        "roster": [{"beacon": n} for n in ["beacon-1", *names]],
        "peers": [{"url": f"https://{n}", "name": n, "up": n in up} for n in names],
        "phones": [],
    }


@pytest.mark.asyncio
async def test_the_beacon_is_healthy_when_it_reaches_every_other_beacon(tmp_path: Path) -> None:
    health = await QuietBeacon(_config(tmp_path), _peers("beacon-2", "beacon-3")).check()
    assert health.ok and health.detail == "2 of 2 other beacons up" and health.data["records"] == 10
    lonely = await QuietBeacon(_config(tmp_path), _peers("beacon-2")).check()
    assert not lonely.ok and lonely.data["peers_up"] == ["beacon-2"]


@pytest.mark.asyncio
async def test_a_beacon_whose_status_page_stays_silent_is_restarted(tmp_path: Path) -> None:
    beacon = QuietBeacon(_config(tmp_path), None)
    for _ in range(3):
        assert not (await beacon.check()).ok
    assert beacon.terminated == 1


# --- the anchor ---


@pytest.mark.asyncio
async def test_the_initiator_reports_a_responder_that_mostly_fails_and_one_that_is_silent(tmp_path: Path) -> None:
    uwb = UwbConfig.from_toml({"mac": "00:a1", "initiator": True, "responders": ["a3", "a4"]})
    anchor = Anchor(uwb, log_dir=tmp_path)
    anchor.process = SimpleNamespace(returncode=None, pid=1)  # type: ignore[assignment]
    for line in ["mac address: 0xa3", "slot in error: 1"] * 3:
        anchor.stats.feed(line)
    health = await anchor.check()
    assert not health.ok and health.detail == "bad: ['0xa3'], silent: ['a4']"
    assert health.data["replies"]["0xa3"]["failed_pct"] == 100.0


def test_the_uwb_table_loads(tmp_path: Path) -> None:
    config = _config(tmp_path, uwb={"enabled": False, "mac": "00:a3"})
    assert config.uwb is not None and not config.uwb.enabled and config.uwb.mac == "00:a3"
    assert (config.status_port, config.check_interval_s) == (8500, 60.0)


# --- Bluetooth and the certificate ---


def test_a_blocked_bluetooth_radio_is_unblocked_and_others_left_alone(tmp_path: Path) -> None:
    for name, kind in (("rfkill0", "bluetooth"), ("rfkill1", "wlan")):
        (tmp_path / name).mkdir()
        (tmp_path / name / "type").write_text(kind)
        (tmp_path / name / "soft").write_text("1")
    Bluetooth(rfkill=tmp_path)._unblock()
    assert (tmp_path / "rfkill0" / "soft").read_text() == "0"
    assert (tmp_path / "rfkill1" / "soft").read_text() == "1"


def _cert(tmp_path: Path, expires: int) -> Path:
    path = tmp_path / "beacon.cert"
    path.write_bytes(cbor2.dumps([cbor2.dumps({"expires": expires}), b"sig"]))
    return path


@pytest.mark.asyncio
async def test_the_certificate_warns_two_weeks_ahead_and_says_when_it_has_expired(tmp_path: Path) -> None:
    now = 1_800_000_000

    async def days(n: float) -> Health:
        return await Certificate(_cert(tmp_path, int(now + n * 86400)), now=lambda: now).check()

    assert (await days(100)).ok
    soon = await days(10)
    assert not soon.ok and soon.data["days_left"] == 10
    assert "EXPIRED" in (await days(-1)).detail


# --- the supervisor ---


class Fake(Part):
    def __init__(self, name: str, ok: bool = True, broken_start: bool = False, broken_check: bool = False) -> None:
        self.name = name
        self.ok = ok
        self.broken_start = broken_start
        self.broken_check = broken_check
        self.started = False

    async def start(self) -> None:
        if self.broken_start:
            raise RuntimeError("no radio")
        self.started = True

    async def check(self) -> Health:
        if self.broken_check:
            raise RuntimeError("boom")
        return Health(self.ok, "fine" if self.ok else "down")


@pytest.mark.asyncio
async def test_one_part_failing_does_not_keep_the_others_down() -> None:
    parts = [Fake("bluetooth", broken_start=True), Fake("beacon"), Fake("uwb", broken_check=True)]
    supervisor = Supervisor(parts, "beacon-1")  # type: ignore[arg-type]
    await supervisor.start()
    await supervisor.check_all()
    status = supervisor.status()
    assert parts[1].started and status["parts"]["beacon"]["ok"]
    assert not status["ok"] and status["parts"]["uwb"]["detail"] == "check failed: boom"


@pytest.mark.asyncio
async def test_the_status_page_shows_each_part_green_or_red() -> None:
    supervisor = Supervisor([Fake("wifi"), Fake("beacon", ok=False)], "beacon-2")  # type: ignore[list-item]
    await supervisor.check_all()
    page = status_page(supervisor)
    assert "<title>beacon-2</title>" in page and "🟢</td><td><b>wifi" in page and "🔴</td><td><b>beacon" in page


@pytest.mark.asyncio
async def test_the_supervisor_checks_until_stopped_then_stops_its_parts() -> None:
    stopped: list[str] = []

    class Stoppable(Fake):
        async def stop(self) -> None:
            stopped.append(self.name)

    supervisor = Supervisor([Stoppable("a"), Stoppable("b")], "beacon-1", interval_s=0.01)  # type: ignore[list-item]
    stopping = asyncio.Event()
    task = asyncio.create_task(supervisor.run(stopping))
    await _until(lambda: supervisor.checked_at > 0)
    stopping.set()
    await task
    assert stopped == ["b", "a"]
