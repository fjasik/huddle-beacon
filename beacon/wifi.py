"""The field network at run time. Ansible writes its NetworkManager profile; this keeps the node on it."""

from __future__ import annotations

import contextlib
import subprocess
import time
from collections.abc import Callable

from beacon.config import WifiSection

PROFILE = "huddle-field"
SCAN_WAITS = 5

Run = Callable[[list[str]], str]


def _run(command: list[str]) -> str:
    return subprocess.run(command, check=True, text=True, capture_output=True).stdout.strip()


def on_field(wifi: WifiSection, run: Run = _run) -> bool:
    devices = run(["nmcli", "-t", "-f", "DEVICE,CONNECTION", "device"]).splitlines()
    return f"{wifi.interface}:{PROFILE}" in devices


def ensure(wifi: WifiSection, hosting: bool, run: Run = _run, sleep: Callable[[float], None] = time.sleep) -> str:
    """Move onto the field network when it can be heard; meant to run every minute."""
    if on_field(wifi, run):
        return "on the field network"
    if hosting:
        run(["nmcli", "connection", "up", PROFILE])
        return "field network restarted"
    # NetworkManager never leaves a working home network for a better one, and a client that boots before the host
    # joins home. A directed scan finds the hidden network without dropping the current connection.
    # A rescan is refused while another runs; the last scan's results are good enough.
    with contextlib.suppress(subprocess.CalledProcessError):
        run(["nmcli", "device", "wifi", "rescan", "ssid", wifi.ssid])
    for _ in range(SCAN_WAITS):
        sleep(2.0)
        heard = run(["nmcli", "-t", "-f", "SSID", "device", "wifi", "list", "--rescan", "no"]).splitlines()
        if wifi.ssid in heard:
            run(["nmcli", "connection", "up", PROFILE])
            return "joined the field network"
    return "field network not in range"
