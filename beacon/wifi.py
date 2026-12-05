"""The field network: a hidden Wi-Fi the beacons share where there is no venue network.

One beacon hosts it (role "ap", the UWB initiator: pi-1), the others join it (role "client"). Each has a fixed address
on it (10.42.0.N for beacon N), so peers are known in advance and no DHCP is needed. It is a NetworkManager profile,
written as a keyfile (so the password never appears on a command line) with a higher priority than any home network:

- the host brings it up at boot whatever else is around;
- a client joins it when it is in range, and falls back to a known home network when it is not.

`python -m beacon wifi --config beacon.toml` (as root) writes the profile and brings it up. With `--trial S` the
change undoes itself after S seconds unless `wifi --confirm` runs first, so a wrong setting cannot strand a Pi.
"""

from __future__ import annotations

import subprocess
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath

PROFILE = "huddle-field"
KEYFILE = PurePosixPath("/etc/NetworkManager/system-connections") / f"{PROFILE}.nmconnection"
REVERT_UNIT = "huddle-wifi-revert"
SUBNET = "10.42.0"
PRIORITY = 100
"""above a home network's (Pi OS gives the first Wi-Fi 10)"""
SCAN_WAITS = 5


class Role(Enum):
    AP = "ap"
    CLIENT = "client"


@dataclass(frozen=True)
class WifiConfig:
    role: Role
    ssid: str
    psk_file: Path
    country: str = "ES"
    band: str = "a"
    """a = 5 GHz (away from Bluetooth, which shares the Pi's radio chip), bg = 2.4 GHz"""
    channel: int = 36
    """the host's channel; 36-48 need no radar detection anywhere in the EU"""
    address: str = ""
    """this beacon's address on the field network, e.g. 10.42.0.2/24 (default: from the beacon ID)"""
    interface: str = "wlan0"

    @classmethod
    def from_toml(cls, raw: Mapping[str, object], base: Path, beacon_id: int) -> WifiConfig:
        values = dict(raw)
        psk_file = Path(str(values.pop("psk_file")))
        values["psk_file"] = psk_file if psk_file.is_absolute() else base / psk_file
        values["role"] = Role(values["role"])
        values.setdefault("address", f"{field_address(beacon_id)}/24")
        return cls(**values)  # type: ignore[arg-type]


def field_address(beacon_id: int) -> str:
    """Beacon N's address on the field network (the host is beacon 1: 10.42.0.1)."""
    if not 1 <= beacon_id <= 254:
        raise ValueError(f"beacon {beacon_id} has no field address (1-254)")
    return f"{SUBNET}.{beacon_id}"


def check_psk(psk: str) -> str:
    if not 8 <= len(psk) <= 63 or not psk.isascii() or not psk.isprintable():
        raise ValueError("a Wi-Fi password is 8-63 printable ASCII characters")
    return psk


def keyfile(wifi: WifiConfig, psk: str) -> str:
    """The NetworkManager profile. PMF is off: the Pi's Wi-Fi driver (brcmfmac) does not support it."""
    ap = wifi.role is Role.AP
    radio = [f"mode={'ap' if ap else 'infrastructure'}", f"ssid={wifi.ssid}", "hidden=true"]
    if ap:
        radio += [f"band={wifi.band}", f"channel={wifi.channel}"]
    sections = {
        "connection": [
            f"id={PROFILE}",
            f"uuid={uuid.uuid5(uuid.NAMESPACE_DNS, f'{PROFILE}.huddle')}",
            "type=wifi",
            f"interface-name={wifi.interface}",
            "autoconnect=true",
            f"autoconnect-priority={PRIORITY}",
        ],
        "wifi": radio,
        "wifi-security": [
            "key-mgmt=wpa-psk",
            "proto=rsn",
            "pairwise=ccmp",
            "group=ccmp",
            "pmf=1",
            f"psk={check_psk(psk)}",
        ],
        # shared: the host also hands out addresses (DHCP) to a phone or laptop that joins to look at the beacons
        "ipv4": [f"method={'shared' if ap else 'manual'}", f"address1={wifi.address}", "never-default=true"],
        "ipv6": ["method=disabled"],
    }
    return "\n".join(f"[{name}]\n" + "\n".join(lines) + "\n" for name, lines in sections.items())


Run = Callable[[list[str]], str]


def _run(command: list[str]) -> str:
    return subprocess.run(command, check=True, text=True, capture_output=True).stdout.strip()


def apply(wifi: WifiConfig, trial_s: int | None = None, run: Run = _run, root: Path = Path("/")) -> list[str]:
    """Set the Wi-Fi country, write the profile and bring it up. Returns what it did, for the log. Needs root."""
    done: list[str] = []
    changed = False
    if run(["raspi-config", "nonint", "get_wifi_country"]) != wifi.country:
        run(["raspi-config", "nonint", "do_wifi_country", wifi.country])
        done.append(f"Wi-Fi country set to {wifi.country}")
    path = root / KEYFILE.relative_to("/")
    text = keyfile(wifi, wifi.psk_file.read_text(encoding="utf-8").strip())
    if not path.exists() or path.read_text(encoding="utf-8") != text:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(mode=0o600)
        path.chmod(0o600)
        path.write_text(text, encoding="utf-8")
        run(["nmcli", "connection", "reload"])
        changed = True
        done.append(f"profile {PROFILE} written ({wifi.role.value}, {wifi.address})")
    if trial_s:
        confirm(run)  # an earlier trial's undo, if any, makes way for this one
        _quiet(run, ["systemctl", "reset-failed", f"{REVERT_UNIT}.service"])
        run(
            ["systemd-run", f"--unit={REVERT_UNIT}", f"--on-active={trial_s}", "nmcli", "connection", "delete", PROFILE]
        )
        done.append(f"undone in {trial_s} s unless confirmed (beacon wifi --confirm)")
    if not changed and on_field(wifi, run):
        done.append(f"already on {PROFILE}")  # bringing it up again would drop the others for a moment
        return done
    # A client already on another network stays there until told: NetworkManager does not roam to a better profile.
    run(["nmcli", "connection", "up", PROFILE])
    done.append(f"{PROFILE} up")
    return done


def on_field(wifi: WifiConfig, run: Run = _run) -> bool:
    """Whether the Wi-Fi is on the field network now."""
    devices = run(["nmcli", "-t", "-f", "DEVICE,CONNECTION", "device"]).splitlines()
    return f"{wifi.interface}:{PROFILE}" in devices


def ensure(wifi: WifiConfig, run: Run = _run, sleep: Callable[[float], None] = time.sleep) -> str:
    """Move a client onto the field network when it can hear it. Meant to run every minute or so.

    A client that boots before the host has started the network joins a home network instead, and NetworkManager never
    leaves a working connection for a better one. A directed scan finds the hidden network without dropping the
    current connection, so this only switches when the switch can work. Needs root. Returns what it found or did."""
    if on_field(wifi, run):
        return "on the field network"
    if wifi.role is Role.AP:
        run(["nmcli", "connection", "up", PROFILE])
        return "field network restarted"
    _quiet(run, ["nmcli", "device", "wifi", "rescan", "ssid", wifi.ssid])  # refused while a scan runs: use the last
    for _ in range(SCAN_WAITS):  # the scan reports after a few seconds
        sleep(2.0)
        heard = run(["nmcli", "-t", "-f", "SSID", "device", "wifi", "list", "--rescan", "no"]).splitlines()
        if wifi.ssid in heard:
            run(["nmcli", "connection", "up", PROFILE])
            return "joined the field network"
    return "field network not in range"


def _quiet(run: Run, command: list[str]) -> bool:
    """Run a command whose failure is an answer (not active, nothing to reset)."""
    try:
        run(command)
    except subprocess.CalledProcessError:
        return False
    return True


def confirm(run: Run = _run) -> bool:
    """Keep the change: cancel a pending undo. False if none was pending."""
    if not _quiet(run, ["systemctl", "is-active", "--quiet", f"{REVERT_UNIT}.timer"]):
        return False
    run(["systemctl", "stop", f"{REVERT_UNIT}.timer"])
    return True
