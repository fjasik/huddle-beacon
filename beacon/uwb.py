"""The UWB DL-TDoA anchor: Qorvo's `run_fira_dt` command line, and the initiator's reply counts."""

from __future__ import annotations

import re
from collections import Counter

from beacon.config import UwbRole, UwbSection

UCI_BRIDGE = "uci-bridge"


def short_address(mac: str) -> str:
    return f"0x{int(mac.replace(':', ''), 16):x}"


def command(uwb: UwbSection) -> list[str]:
    session = uwb.session
    args = [
        uwb.tool,
        "-p",
        uwb.port,
        "-t",
        "-1",
        "--role=dt-anchor",
        f"--mac={uwb.mac}",
        f"--session={session.id}",
        f"--channel={session.channel}",
        f"--preamble-idx={session.preamble_index}",
        f"--slot-span={session.slot_rstu}",
        f"--ranging-span={session.ranging_interval_ms}",
        f"--slots-per-rr={session.slots_per_round}",
    ]
    if uwb.role is UwbRole.RESPONDER:
        return [*args, "--role-per-round=[(0, resp)]"]
    # No shell: each round list is one argument.
    destinations = ", ".join(f"({short_address(mac)},)" for mac in uwb.responders)
    args += ["--role-per-round=[(0, init)]", f"--dest-per-round=[ (0, [{destinations}]) ]"]
    return [*args, "--is-time-ref"] if uwb.time_reference else args


_MAC = re.compile(r"mac address:\s*(\S+)")
_SLOT = re.compile(r"slot in error:\s*(\S+)")


class ReplyStats:
    """Per responder, how many reply slots the initiator saw and how many failed."""

    def __init__(self) -> None:
        self.total: Counter[str] = Counter()
        self.failed: Counter[str] = Counter()
        self._mac = ""

    def feed(self, line: str) -> None:
        if match := _MAC.search(line):
            self._mac = match.group(1)
        elif (match := _SLOT.search(line)) and self._mac:
            self.total[self._mac] += 1
            if match.group(1) != "0":
                self.failed[self._mac] += 1

    def take(self) -> dict[str, dict[str, float]]:
        report = {
            mac: {"replies": n, "failed_pct": round(100 * self.failed[mac] / n, 1)} for mac, n in self.total.items()
        }
        self.total.clear()
        self.failed.clear()
        return report
