"""What a node measures about itself: the Pi, its power, the field network and its clock. The parsers take the tools'
text (iw, vcgencmd, chronyc, ping) so they are tested against real output; `read_*` runs the tools."""

from __future__ import annotations

import re
import shutil
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

from beacon import wifi
from beacon.config import WifiSection
from beacon.control.models import Clock, Ping, Power, Station, System, WifiLink

IW = "/usr/sbin/iw"
Run = Callable[[list[str]], str]


def _run(command: list[str]) -> str:
    return subprocess.run(command, check=True, text=True, capture_output=True, timeout=20).stdout


def _number(text: str) -> float | None:
    match = re.search(r"-?\d+(\.\d+)?", text)
    return float(match.group()) if match else None


# --- power ---


def parse_throttled(text: str) -> Power:
    """`throttled=0x50005` -> bits 0 under-voltage now, 2 throttled now, 16 under-voltage since boot, 18 throttled."""
    raw = text.strip().split("=")[-1]
    bits = int(raw, 16)
    return Power(
        under_voltage_now=bool(bits & 1 << 0),
        throttled_now=bool(bits & 1 << 2),
        under_voltage_since_boot=bool(bits & 1 << 16),
        throttled_since_boot=bool(bits & 1 << 18),
        raw=raw,
    )


# --- Wi-Fi ---


def _fields(block: str) -> dict[str, str]:
    """`key: value` lines (tabs and all) into a dict."""
    out: dict[str, str] = {}
    for line in block.splitlines():
        key, sep, value = line.strip().partition(":")
        if sep:
            out[key.strip()] = value.strip()
    return out


def _int(value: str | None) -> int | None:
    number = _number(value) if value else None
    return int(number) if number is not None else None


def parse_stations(text: str) -> list[Station]:
    """`iw dev wlan0 station dump` on the host: one block per client."""
    stations = []
    for block in re.split(r"^Station ", text, flags=re.MULTILINE)[1:]:
        mac = block.split()[0]
        f = _fields(block)
        stations.append(
            Station(
                mac=mac,
                tx_bitrate_mbit=_number(f.get("tx bitrate", "")),
                rx_bitrate_mbit=_number(f.get("rx bitrate", "")),
                tx_failed=_int(f.get("tx failed")),
                inactive_ms=_int(f.get("inactive time")),
                connected_s=_int(f.get("connected time")),
            )
        )
    return stations


def parse_client(text: str) -> dict[str, float | int | None]:
    """`iw dev wlan0 station dump` on a client: its one block is the host."""
    f = _fields(text)
    return {
        "signal_dbm": _int(f.get("signal")),
        "tx_bitrate_mbit": _number(f.get("tx bitrate", "")),
        "rx_bitrate_mbit": _number(f.get("rx bitrate", "")),
        "tx_failed": _int(f.get("tx failed")),
    }


def read_wifi(settings: WifiSection, hosting: bool, address: str, run: Run = _run) -> WifiLink:
    on = wifi.on_field(settings, run)
    link = WifiLink(role="ap" if hosting else "client", on_field=on, address=address)
    if not on:
        return link
    dump = run([IW, "dev", settings.interface, "station", "dump"])  # huddle-node runs as root
    if hosting:
        link.stations = parse_stations(dump)
    else:
        for key, value in parse_client(dump).items():
            setattr(link, key, value)
    return link


# --- clock ---


def parse_tracking(text: str) -> Clock:
    """`chronyc -c tracking`: ref ID, ref name, stratum, ref time, system time offset (s), ... leap status."""
    f = text.strip().split(",")
    name, stratum, offset_s, leap = f[1], int(f[2]), float(f[4]), f[-1]
    local = name in ("", "127.127.1.1") or f[0] in ("7F7F0101", "4C4F434C")  # chrony's own clock ("LOCL")
    return Clock(
        source="this node's own clock" if local else name,
        stratum=stratum,
        offset_ms=round(offset_s * 1000, 3),
        synced=leap.strip().lower() != "not synchronised",
    )


def read_clock(run: Run = _run) -> Clock | None:
    if not shutil.which("chronyc"):
        return None
    try:
        return parse_tracking(run(["chronyc", "-c", "tracking"]))
    except (subprocess.CalledProcessError, ValueError, IndexError):
        return None


# --- ping ---


_PING_SUMMARY = re.compile(r"(\d+) packets transmitted, (\d+) received")
_PING_RTT = re.compile(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms")


def parse_ping(text: str) -> Ping:
    """`ping -q` summary: `5 packets transmitted, 5 received, ...` and `rtt min/avg/max/mdev = a/b/c/d ms`."""
    summary = _PING_SUMMARY.search(text)
    sent, got = (int(summary.group(1)), int(summary.group(2))) if summary else (0, 0)
    rtt = _PING_RTT.search(text)
    values = [float(v) for v in rtt.groups()] if rtt else [None] * 4
    return Ping(
        sent=sent,
        loss_pct=round(100 * (sent - got) / sent, 1) if sent else 100.0,
        rtt_min_ms=values[0],
        rtt_avg_ms=values[1],
        rtt_max_ms=values[2],
        jitter_ms=values[3],
    )


def ping(host: str, count: int = 5) -> Ping:
    """Five pings 0.2 s apart, 1 s wait each: about 1-2 s."""
    result = subprocess.run(
        ["ping", "-q", "-n", "-c", str(count), "-i", "0.2", "-W", "1", host], text=True, capture_output=True, timeout=15
    )
    return parse_ping(result.stdout)


# --- the Pi ---


def read_system(run: Run = _run, root: Path = Path("/")) -> System:
    def text(path: str) -> str:
        try:
            return (root / path).read_text(errors="replace")
        except OSError:
            return ""

    temp = _number(text("sys/class/thermal/thermal_zone0/temp"))
    meminfo = {k: _number(v) or 0 for k, _, v in (line.partition(":") for line in text("proc/meminfo").splitlines())}
    total = meminfo.get("MemTotal") or 1
    disk = shutil.disk_usage(root)
    power = None
    if shutil.which("vcgencmd"):
        try:
            power = parse_throttled(run(["vcgencmd", "get_throttled"]))
        except (subprocess.CalledProcessError, ValueError):
            power = None
    load = text("proc/loadavg").split()
    return System(
        model=text("proc/device-tree/model").strip("\0\n ") or "unknown",
        uptime_s=int(_number(text("proc/uptime")) or 0),
        clock_unix_ms=int(time.time() * 1000),
        cpu_temp_c=round(temp / 1000, 1) if temp is not None else None,
        load_1m=float(load[0]) if load else 0.0,
        memory_used_pct=round(100 * (1 - (meminfo.get("MemAvailable") or 0) / total), 1),
        disk_used_pct=round(100 * disk.used / disk.total, 1),
        power=power,
    )


def board_model(path: Path = Path("/proc/device-tree/model")) -> str:
    try:
        return path.read_text().rstrip("\x00")
    except OSError:
        return ""


# --- USB ---

USB_DEVICES = Path("/sys/bus/usb/devices")
FT4222 = ("0403", "601c")


def usb_device_present(ids: tuple[str, str], devices: Path = USB_DEVICES) -> bool:
    vendor, product = ids
    for device in devices.glob("*"):
        try:
            if (device / "idVendor").read_text().strip() == vendor and (
                device / "idProduct"
            ).read_text().strip() == product:
                return True
        except OSError:
            continue
    return False
