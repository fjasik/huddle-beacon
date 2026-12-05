import asyncio
import io
import json
import socket
import sys
import tarfile
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import cbor2
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from openapi_spec_validator import validate

from beacon.config import Config, ControlConfig, check_pin, hash_pin, render
from beacon.control import system
from beacon.control.collector import Collector, targets_from
from beacon.control.models import ActionRequest, LogPart, PanelAction, Ping, Result, Telemetry
from beacon.control.node_api import build_node_api
from beacon.control.panel import PinGuard, build_panel
from beacon.control.parts import Anchor, Beacon, Bluetooth, Certificate, Health, Part, Process, TimeSync
from beacon.control.supervisor import Supervisor
from beacon.trust.certs import PeerIdentity, Role, tls_context
from beacon.trust.provision import provision
from beacon.uwb import ReplyStats, UwbConfig
from tests.helpers import make_venue, node_config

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


def _anchor(tmp_path: Path, **raw: Any) -> Anchor:
    uwb = UwbConfig.from_toml({"mac": "00:a1", "initiator": True, "responders": ["a3", "a4"], **raw})
    anchor = Anchor(uwb, log_dir=tmp_path / "logs", state_file=tmp_path / "state.json")
    anchor.process = SimpleNamespace(returncode=None, pid=1)  # type: ignore[assignment]
    return anchor


async def test_the_initiator_reports_a_responder_that_mostly_fails_and_one_that_is_silent(tmp_path: Path) -> None:
    anchor = _anchor(tmp_path)
    for line in ["mac address: 0xa3", "slot in error: 1"] * 3:
        anchor.stats.feed(line)
    health = await anchor.check()
    assert not health.ok and health.detail == "bad: ['0xa3'], silent: ['a4']"
    assert health.data["replies"]["0xa3"]["failed_pct"] == 100.0


async def test_uwb_switched_off_from_the_panel_stays_off_after_a_restart(tmp_path: Path) -> None:
    anchor = _anchor(tmp_path)
    anchor.process = None
    assert await anchor.switch(False) == "uwb off"
    assert (await anchor.check()).detail.startswith("off")
    again = _anchor(tmp_path)  # huddle-node restarted: the choice is remembered
    assert not again.enabled
    assert _anchor(tmp_path / "other").enabled  # a node with no choice saved follows its config


# --- processes ---


async def _until(condition: Any, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        await asyncio.sleep(0.02)


async def test_a_process_that_exits_is_started_again_and_its_output_is_read() -> None:
    lines: list[str] = []
    part = Process("echo", [sys.executable, "-c", "print('hello')"], on_line=lines.append)
    part.first_pause_s = 0.01
    await part.start()
    await _until(lambda: part.restarts >= 2)
    await part.stop()
    assert lines.count("hello") >= 2


async def test_stopping_ends_a_running_process() -> None:
    part = Process("sleeper", [sys.executable, "-c", "import time; time.sleep(60)"])
    await part.start()
    await _until(lambda: part.running)
    assert (await part.check()).ok
    await part.stop()
    assert not part.running and part.restarts == 0


# --- config and PIN ---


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


def test_the_uwb_and_control_tables_load(tmp_path: Path) -> None:
    config = _config(tmp_path, beacon_id=2, uwb={"enabled": False, "mac": "00:a3"}, control={"main_id": 1})
    assert config.uwb is not None and not config.uwb.enabled and config.uwb.mac == "00:a3"
    assert not config.is_main and config.api_port == 8452 and config.control.panel_port == 8500
    assert _config(tmp_path).is_main


def test_a_pin_is_stored_hashed_and_checked() -> None:
    stored = hash_pin("482913")
    assert "482913" not in stored and check_pin("482913", stored)
    assert not check_pin("482914", stored) and not check_pin("482913", "") and not check_pin("1", "junk")


def test_five_wrong_pins_lock_actions_for_a_minute() -> None:
    now = [0.0]
    guard = PinGuard(hash_pin("1234"), now=lambda: now[0])
    for _ in range(5):
        assert not guard.check("0000")
    assert guard.locked() and not guard.check("1234")  # even the right PIN, while locked
    now[0] = 61.0
    assert guard.check("1234")


def test_no_pin_set_refuses_every_action() -> None:
    assert not PinGuard("").check("")


# --- the beacon, Bluetooth, the certificate ---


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


def _status(*up: str, revoked: tuple[str, ...] = ()) -> dict[str, Any]:
    names = ["beacon-2", "beacon-3"]
    return {
        "records": 10,
        "digest": "ab",
        "roster": [{"beacon": n, "url": f"https://10.42.0.{n[-1]}:844{n[-1]}"} for n in ["beacon-1", *names]],
        "peers": [{"url": f"https://{n}", "name": n, "up": n in up} for n in names],
        "phones": [],
        "revoked": list(revoked),
    }


async def test_the_beacon_is_healthy_when_it_reaches_every_other_beacon(tmp_path: Path) -> None:
    health = await QuietBeacon(_config(tmp_path), _status("beacon-2", "beacon-3")).check()
    assert health.ok and health.detail == "2 of 2 other beacons up" and health.data["records"] == 10
    lonely = await QuietBeacon(_config(tmp_path), _status("beacon-2")).check()
    assert not lonely.ok and lonely.data["peers_up"] == ["beacon-2"]


async def test_a_beacon_whose_status_page_stays_silent_is_restarted(tmp_path: Path) -> None:
    beacon = QuietBeacon(_config(tmp_path), None)
    for _ in range(3):
        assert not (await beacon.check()).ok
    assert beacon.terminated == 1


def test_a_blocked_bluetooth_radio_is_unblocked_and_others_left_alone(tmp_path: Path) -> None:
    for name, kind in (("rfkill0", "bluetooth"), ("rfkill1", "wlan")):
        (tmp_path / name).mkdir()
        (tmp_path / name / "type").write_text(kind)
        (tmp_path / name / "soft").write_text("1")
    Bluetooth(rfkill=tmp_path)._unblock()
    assert (tmp_path / "rfkill0" / "soft").read_text() == "0"
    assert (tmp_path / "rfkill1" / "soft").read_text() == "1"


async def test_the_certificate_warns_two_weeks_ahead_and_says_when_it_has_expired(tmp_path: Path) -> None:
    now = 1_800_000_000
    path = tmp_path / "beacon.cert"

    async def days(n: float) -> Health:
        path.write_bytes(cbor2.dumps([cbor2.dumps({"expires": int(now + n * 86400)}), b"sig"]))
        return await Certificate(path, now=lambda: now).check()

    assert (await days(100)).ok
    soon = await days(10)
    assert not soon.ok and soon.data["days_left"] == 10
    assert "EXPIRED" in (await days(-1)).detail


# --- what a node measures (real output from the Pis, 5 Dec) ---

HOST_STATIONS = """Station d8:3a:dd:b7:7e:94 (on wlan0)
\tinactive time:\t0 ms
\ttx failed:\t10
\ttx bitrate:\t43.3 MBit/s
\trx bitrate:\t28.8 MBit/s
\tconnected time:\t1855 seconds
Station d8:3a:dd:b7:7f:44 (on wlan0)
\tinactive time:\t0 ms
\ttx failed:\t0
\ttx bitrate:\t86.6 MBit/s
\trx bitrate:\t78.0 MBit/s
\tconnected time:\t1880 seconds
"""

CLIENT_STATION = """Station d8:3a:dd:b7:7c:c5 (on wlan0)
\ttx failed:\t33
\tsignal:  \t-76 dBm
\ttx bitrate:\t28.8 MBit/s
\trx bitrate:\t39.0 MBit/s
"""


def test_the_host_lists_its_clients() -> None:
    stations = system.parse_stations(HOST_STATIONS)
    assert [s.mac for s in stations] == ["d8:3a:dd:b7:7e:94", "d8:3a:dd:b7:7f:44"]
    assert (stations[0].tx_failed, stations[0].tx_bitrate_mbit, stations[0].connected_s) == (10, 43.3, 1855)


def test_a_client_reports_the_hosts_signal() -> None:
    assert system.parse_client(CLIENT_STATION) == {
        "signal_dbm": -76,
        "tx_bitrate_mbit": 28.8,
        "rx_bitrate_mbit": 39.0,
        "tx_failed": 33,
    }


def test_power_flags_say_whether_the_supply_sagged_now_or_since_boot() -> None:
    fine = system.parse_throttled("throttled=0x0\n")
    assert not (fine.under_voltage_now or fine.under_voltage_since_boot)
    sagged = system.parse_throttled("throttled=0x50005")
    assert sagged.under_voltage_now and sagged.throttled_now and sagged.under_voltage_since_boot


def test_chrony_tracking_gives_the_source_and_offset() -> None:
    following = system.parse_tracking(
        "0A2A0001,10.42.0.1,9,1796490973.1,-0.000123456,0.0001,0.0002,-1.2,0.01,0.1,0.001,0.002,64.4,Normal\n"
    )
    assert (following.source, following.stratum, following.offset_ms, following.synced) == (
        "10.42.0.1",
        9,
        -0.123,
        True,
    )
    alone = system.parse_tracking("7F7F0101,,8,0.0,0.0,0,0,0,0,0,0,0,0,Not synchronised\n")
    assert alone.source == "this node's own clock" and not alone.synced


def test_ping_summary_gives_loss_and_round_trips() -> None:
    out = (
        "5 packets transmitted, 4 received, 20% packet loss, time 806ms\n"
        "rtt min/avg/max/mdev = 4.990/9.930/17.380/5.360 ms\n"
    )
    ping = system.parse_ping(out)
    assert (ping.loss_pct, ping.rtt_avg_ms, ping.jitter_ms) == (20.0, 9.93, 5.36)
    assert system.parse_ping("3 packets transmitted, 0 received, 100% packet loss\n").rtt_avg_ms is None


def test_the_collector_finds_the_other_nodes_in_the_roster() -> None:
    roster = _status()["roster"]
    roster.insert(1, {"beacon": "beacon-2", "url": "https://192.168.0.68:8442"})  # also on the home network
    roster.append({"beacon": "beacon-3", "url": "https://192.168.0.69:8443"})
    targets = targets_from(roster, self_id=1)
    assert [(t.name, t.url) for t in targets] == [
        ("beacon-2", "https://10.42.0.2:8452"),
        ("beacon-3", "https://10.42.0.3:8453"),
    ]


# --- the supervisor ---


class Fake(Part):
    def __init__(self, name: str, ok: bool = True, broken_start: bool = False, broken_check: bool = False) -> None:
        self.name = name
        self.ok = ok
        self.broken_start = broken_start
        self.broken_check = broken_check
        self.started = False
        self.restarted = 0

    async def start(self) -> None:
        if self.broken_start:
            raise RuntimeError("no radio")
        self.started = True

    async def check(self) -> Health:
        if self.broken_check:
            raise RuntimeError("boom")
        return Health(self.ok, "fine" if self.ok else "down")

    async def restart(self) -> str:
        self.restarted += 1
        return f"{self.name} restarted"


async def test_one_part_failing_does_not_keep_the_others_down(tmp_path: Path) -> None:
    parts = [Fake("bluetooth", broken_start=True), Fake("beacon"), Fake("uwb", broken_check=True)]
    supervisor = Supervisor(_config(tmp_path), parts)  # type: ignore[arg-type]
    await supervisor.start()
    await supervisor.check_all()
    telemetry = supervisor.telemetry()
    assert parts[1].started and telemetry.parts["beacon"].ok
    assert not telemetry.ok and telemetry.parts["uwb"].detail == "check failed: boom"


async def test_an_action_restarts_one_part_and_says_so(tmp_path: Path) -> None:
    beacon = Fake("beacon")
    supervisor = Supervisor(_config(tmp_path), [beacon])
    result = await supervisor.act(ActionRequest(action="restart_part", part="beacon"), by="test")
    assert result == Result(ok=True, detail="beacon restarted") and beacon.restarted == 1
    assert not (await supervisor.act(ActionRequest(action="restart_part", part="radio"), by="test")).ok
    assert not (await supervisor.act(ActionRequest(action="uwb_on"), by="test")).ok  # no [uwb] here


async def test_the_supervisor_checks_until_stopped_then_stops_its_parts(tmp_path: Path) -> None:
    stopped: list[str] = []

    class Stoppable(Fake):
        async def stop(self) -> None:
            stopped.append(self.name)

    config = _config(tmp_path, control={"check_interval_s": 0.01})
    supervisor = Supervisor(config, [Stoppable("a"), Stoppable("b")])
    stopping = asyncio.Event()
    task = asyncio.create_task(supervisor.run(stopping, first_check_s=0))
    await _until(lambda: supervisor.checked_at > 0)
    stopping.set()
    await task
    assert stopped == ["b", "a"]


# --- the node API over mutual TLS, end to end ---


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


class FakeNode:
    """A node's NodeControl: telemetry from a Supervisor with fake parts, actions recorded."""

    def __init__(self, config: Config, revoked: tuple[str, ...] = ()) -> None:
        self.supervisor = Supervisor(config, [Fake("beacon")])
        self.main_id = config.control.main_id
        self.revoked = revoked
        self.acted: list[tuple[str, str]] = []

    def telemetry(self) -> Telemetry:
        return self.supervisor.telemetry()

    async def logs(self, part: LogPart, lines: int) -> list[str]:
        return [f"{part.value} line {i}" for i in range(lines)]

    async def act(self, request: ActionRequest, by: str) -> Result:
        self.acted.append((request.action.value, by))
        return Result(ok=True, detail="done")

    def is_revoked(self, peer: PeerIdentity) -> bool:
        return peer.name in self.revoked


async def _serve_node(config: Config, node: FakeNode, port: int) -> web.AppRunner:
    await node.supervisor.check_all()
    runner = web.AppRunner(build_node_api(node, config.beacon_id))
    await runner.setup()
    ssl = tls_context(True, config.cert_file, config.key_file, config.ca_file)
    await web.TCPSite(runner, "127.0.0.1", port, ssl_context=ssl).start()
    return runner


def _collector(config: Config, port: int, local: Telemetry) -> Collector:
    roster = [{"beacon": "beacon-2", "url": "https://127.0.0.1:8442"}]
    client = tls_context(False, config.cert_file, config.key_file, config.ca_file)
    no_ping = Ping(sent=1, loss_pct=0, rtt_min_ms=1, rtt_avg_ms=1, rtt_max_ms=1, jitter_ms=0)
    return Collector(config.beacon_id, lambda: local, lambda: roster, client, 10, lambda _: no_ping, lambda _: port)


async def test_the_main_node_collects_reads_logs_and_acts_over_mutual_tls(tmp_path: Path) -> None:
    venue = make_venue(tmp_path)
    main = node_config(venue, tmp_path, 1)
    other = node_config(venue, tmp_path, 2)
    node, port = FakeNode(other), _free_port()
    runner = await _serve_node(other, node, port)
    me = FakeNode(main)
    await me.supervisor.check_all()
    collector = _collector(main, port, me.telemetry())
    try:
        await collector.collect_once()
        overview = collector.overview("beacon-1")
        view = next(v for v in overview.nodes if v.node == "beacon-2")
        assert view.reachable and view.telemetry is not None and view.telemetry.node == "beacon-2"
        assert view.clock_offset_ms is not None and abs(view.clock_offset_ms) < 1000
        node.supervisor._telemetry.system.clock_unix_ms -= 60_000  # type: ignore[union-attr]  # a minute-old check
        await collector.collect_once()
        assert abs(collector.views[2].clock_offset_ms or 1e9) < 1000  # the clock is read when it answers
        assert len(overview.history["beacon-2"]) == 1
        logs = await collector.logs(2, LogPart.BEACON, 3)
        assert logs.lines == ["beacon line 0", "beacon line 1", "beacon line 2"]
        assert (await collector.act(2, ActionRequest(action="reboot"))).ok
        assert node.acted == [("reboot", "beacon-1")]
    finally:
        if collector._session:
            await collector._session.close()
        await runner.cleanup()


async def test_only_the_main_node_may_act_and_a_revoked_one_may_not_even_read(tmp_path: Path) -> None:
    venue = make_venue(tmp_path)
    target = node_config(venue, tmp_path, 2)
    stranger = node_config(venue, tmp_path, 3)  # a valid beacon, but not the main node
    node, port = FakeNode(target, revoked=("beacon-4",)), _free_port()
    runner = await _serve_node(target, node, port)
    collector = _collector(stranger, port, node.telemetry())
    revoked = node_config(venue, tmp_path, 4)
    try:
        await collector.collect_once()  # reading is fine
        assert collector.views[2].reachable
        with pytest.raises(Exception, match="may not act"):
            await collector.act(2, ActionRequest(action="shutdown"))
        assert node.acted == []
        blocked = _collector(revoked, port, node.telemetry())
        await blocked.collect_once()
        assert not blocked.views[2].reachable and "revoked" in (blocked.views[2].error or "")
        if blocked._session:
            await blocked._session.close()
    finally:
        if collector._session:
            await collector._session.close()
        await runner.cleanup()


async def test_an_operator_certificate_may_act(tmp_path: Path) -> None:
    venue = make_venue(tmp_path)
    target = node_config(venue, tmp_path, 2)
    node, port = FakeNode(target), _free_port()
    runner = await _serve_node(target, node, port)
    ops = tmp_path / "ops"
    provision(venue, Role.OPERATOR, 1, ops, [])
    operator = SimpleNamespace(
        beacon_id=99, cert_file=ops / "operator.crt", key_file=ops / "operator.key", ca_file=venue.ca_file
    )
    collector = _collector(operator, port, node.telemetry())  # type: ignore[arg-type]
    try:
        assert (await collector.act(2, ActionRequest(action="uwb_off"))).ok
        assert node.acted == [("uwb_off", "operator-1")]
    finally:
        if collector._session:
            await collector._session.close()
        await runner.cleanup()


# --- the panel ---


class FakeBackend:
    def __init__(self, supervisor: Supervisor) -> None:
        self.supervisor = supervisor
        self.pin_hash = hash_pin("2468")
        self.acted: list[PanelAction] = []

    def overview(self) -> Any:
        return self.supervisor.overview()

    async def node_logs(self, beacon_id: int, part: LogPart, lines: int) -> Any:
        raise RuntimeError("not reachable")

    async def node_act(self, request: PanelAction) -> Result:
        self.acted.append(request)
        return Result(ok=True, detail="done")

    async def set_clock(self, unix_ms: int) -> Result:
        return Result(ok=True, detail="set")

    async def bundle(self) -> bytes:
        return await self.supervisor.bundle()


async def test_the_panel_shows_the_page_and_acts_only_with_the_pin(tmp_path: Path) -> None:
    supervisor = Supervisor(_config(tmp_path), [Fake("beacon")])
    await supervisor.check_all()
    backend = FakeBackend(supervisor)
    async with TestClient(TestServer(build_panel(backend))) as client:
        await _panel_checks(client, backend)


async def _panel_checks(client: TestClient, backend: FakeBackend) -> None:  # type: ignore[type-arg]
    page = await client.get("/")
    assert page.status == 200 and "<title>Huddle field</title>" in await page.text()
    overview = await (await client.get("/api/overview")).json()
    assert overview["nodes"][0]["node"] == "beacon-1"
    wrong = await client.post("/api/action", json={"node": 2, "action": "reboot", "pin": "0000"})
    assert wrong.status == 403 and backend.acted == []
    right = await client.post("/api/action", json={"node": 2, "action": "reboot", "pin": "2468"})
    assert right.status == 200 and backend.acted[0].node == 2
    logs = await client.get("/api/logs", params={"node": 3, "part": "beacon"})
    assert logs.status == 502
    spec = await (await client.get("/oas/spec")).json()
    assert {"/api/overview", "/api/action", "/api/clock", "/api/logs"} <= set(spec["paths"])


async def test_the_debug_bundle_holds_the_overview_and_every_log(tmp_path: Path, monkeypatch: Any) -> None:
    supervisor = Supervisor(_config(tmp_path), [Fake("beacon")])
    await supervisor.check_all()

    async def logs(part: LogPart, lines: int) -> list[str]:
        return [f"{part.value} says hi"]

    monkeypatch.setattr(supervisor, "logs", logs)
    with tarfile.open(fileobj=io.BytesIO(await supervisor.bundle()), mode="r:gz") as tar:
        names = tar.getnames()
        assert "overview.json" in names and "beacon-1/uwb.log" in names
        assert tar.extractfile("beacon-1/beacon.log").read() == b"beacon says hi\n"  # type: ignore[union-attr]


def test_control_defaults() -> None:
    assert ControlConfig().collect_interval_s == 10.0


def test_the_committed_openapi_specs_match_the_code() -> None:
    from tests.test_deploy import load_tool

    openapi = load_tool("openapi")
    for name, text in openapi.rendered().items():
        path = openapi.OUT / name
        assert path.exists() and path.read_text(encoding="utf-8") == text, f"run python tools/openapi.py ({name})"
        validate(json.loads(text))  # valid OpenAPI 3.0, not just JSON


def test_the_chrony_config_has_no_comment_after_a_directive(tmp_path: Path) -> None:
    for main in (True, False):
        text = TimeSync(main, "10.42.0.1", "10.42.0.0/24", conf=tmp_path / "huddle.conf").text
        assert all("#" not in line for line in text.splitlines() if not line.startswith("#"))
