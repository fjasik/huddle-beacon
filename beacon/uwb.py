"""The UWB DL-TDoA anchor on this Pi: Qorvo's `run_fira_dt` (UQT), started and watched by the supervisor.

One anchor per venue is the initiator and time reference (pi-1, A1); it polls the responders each round. Its output
says, per responder, whether each reply slot arrived, which is the health check: a responder whose replies mostly fail
is out of range, badly placed or needs a power cycle (see docs/BEACON_COMMANDS.md).

    [uwb]
    enabled = true
    mac = "00:a1"                       # this anchor's short address (the phone shows it reversed: A1:00)
    initiator = true                    # pi-1 only
    responders = ["a3", "a4"]           # the initiator's responders
    user = "qorvo"                      # who runs the tool (owns its venv)
    tool = "/home/qorvo/UWB-Qorvo-Tools/.venv/bin/run_fira_dt"
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field

UCI_DEVICE = "/dev/uci0"
UCI_BRIDGE = "uci-bridge"
"""a Qorvo service that holds /dev/uci0; stopped before the anchor starts"""


@dataclass(frozen=True)
class UwbConfig:
    mac: str
    enabled: bool = True
    initiator: bool = False
    responders: list[str] = field(default_factory=list)
    user: str = "qorvo"
    tool: str = "/home/qorvo/UWB-Qorvo-Tools/.venv/bin/run_fira_dt"
    start_delay_s: float = 0.0
    """the initiator waits for the responders (at power-up they all boot together); default 30 s for the initiator"""

    @classmethod
    def from_toml(cls, raw: Mapping[str, object]) -> UwbConfig:
        values = dict(raw)
        if values.get("initiator") and "start_delay_s" not in values:
            values["start_delay_s"] = 30.0
        return cls(**values)  # type: ignore[arg-type]

    def command(self) -> list[str]:
        """The run_fira_dt command line (no shell: the round lists are single arguments)."""
        args = [self.tool, "-p", UCI_DEVICE, "-t", "-1", "--role=dt-anchor", f"--mac={self.mac}"]
        if not self.initiator:
            return [*args, "--role-per-round=[(0, resp)]"]
        dests = ", ".join(f"(0x{r},)" for r in self.responders)
        return [*args, "--role-per-round=[(0, init)]", f"--dest-per-round=[ (0, [{dests}]) ]", "--is-time-ref"]


_MAC = re.compile(r"mac address:\s*(\S+)")
_SLOT = re.compile(r"slot in error:\s*(\S+)")


class ReplyStats:
    """Reads the initiator's output line by line: per responder, how many reply slots came and how many failed."""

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
        """Since the last take: per responder, replies seen and the share that failed. Then start counting again."""
        report = {
            mac: {"replies": n, "failed_pct": round(100 * self.failed[mac] / n, 1)} for mac, n in self.total.items()
        }
        self.total.clear()
        self.failed.clear()
        return report
