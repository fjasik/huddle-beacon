"""Node configuration, from a TOML file. Paths are relative to the file.

beacon_id = 1
venue_id = 3
port = 8441                                 # peer API, mutual TLS
dev_port = 8541                             # status page and dev CLI, plain HTTP on 127.0.0.1 only
phone_port = 8641                           # phones over WebSocket (leave out for no phone listener)
phone_host = "0.0.0.0"                      # where it listens; 127.0.0.1 is enough for emulators and the PC
ble = false                                 # phones over Bluetooth LE too (Linux with BlueZ; the [ble] extra)
ble_adapter = "hci0"
ble_psm = 129                               # the L2CAP channel phones open (0x81)
host = "127.0.0.1"                          # where the peer API listens
advertise_url = "https://127.0.0.1:8441"    # what the roster tells other beacons (default: from host and port)
data_dir = "node1"                          # the database
peers = ["https://127.0.0.1:8442"]          # seed addresses; more come from the roster and mDNS
key_file = "node1/beacon.key"               # this beacon's Ed25519 key
cert_file = "node1/beacon.crt"              # its X.509 certificate (TLS)
compact_cert_file = "node1/beacon.cert"     # its compact certificate (roster, phones)
ca_file = "venue-ca.crt"                    # the venue CA: who to trust
venue_pub_file = "venue.pub"                # the venue public key (32 bytes, hex)
mdns = false
gossip_interval_s = 1.5
gossip_fanout = 2
roster_interval_s = 600

[control]                                   # huddle-node (beacon/control/)
main_id = 1                                 # the node that collects from the others and serves the panel
pin_hash = "pbkdf2-sha256$..."              # the panel's PIN for actions (tools/provision.py makes it)
panel_port = 8500                           # the panel, plain HTTP on every address
api_port = 8451                             # the node API, mutual TLS (default 8450 + beacon_id)

[wifi]                                      # optional: the field network (beacon/wifi.py)
role = "client"                             # "ap" on the beacon that hosts it
ssid = "huddle field"
psk_file = "wifi.psk"                       # its password
country = "ES"

[uwb]                                       # optional: the UWB anchor huddle-node runs (beacon/uwb.py)
enabled = false
mac = "00:a1"
initiator = true
responders = ["a3", "a4"]
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from beacon.uwb import UwbConfig
from beacon.wifi import WifiConfig

PEER_PORT_BASE = 8440
DEV_PORT_BASE = 8540
PHONE_PORT_BASE = 8640
PATH_FIELDS = ("data_dir", "key_file", "cert_file", "compact_cert_file", "ca_file", "venue_pub_file")


@dataclass(frozen=True)
class Config:
    beacon_id: int
    venue_id: int
    port: int
    data_dir: Path
    key_file: Path
    cert_file: Path
    compact_cert_file: Path
    ca_file: Path
    venue_pub_file: Path
    dev_port: int = 0
    phone_port: int | None = None
    phone_host: str = "0.0.0.0"
    ble: bool = False
    ble_adapter: str = "hci0"
    ble_psm: int = 0x0081
    host: str = "0.0.0.0"
    advertise_url: str = ""
    peers: list[str] = field(default_factory=list)
    mdns: bool = False
    gossip_interval_s: float = 1.5
    gossip_fanout: int = 2
    roster_interval_s: float = 600.0
    wifi: WifiConfig | None = None
    uwb: UwbConfig | None = None
    control: ControlConfig = field(default_factory=lambda: ControlConfig())

    @property
    def name(self) -> str:
        return f"beacon-{self.beacon_id}"

    @property
    def is_main(self) -> bool:
        return self.beacon_id == self.control.main_id

    @property
    def api_port(self) -> int:
        return self.control.api_port or node_api_port(self.beacon_id)

    @classmethod
    def load(cls, path: Path) -> Config:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        if "wifi" in raw:
            raw["wifi"] = WifiConfig.from_toml(raw["wifi"], path.parent, raw["beacon_id"])
        if "uwb" in raw:
            raw["uwb"] = UwbConfig.from_toml(raw["uwb"])
        raw["control"] = ControlConfig(**raw.get("control", {}))
        for key in PATH_FIELDS:
            value = Path(raw[key])
            raw[key] = value if value.is_absolute() else path.parent / value
        return cls(**raw)


@dataclass(frozen=True)
class ControlConfig:
    """huddle-node's own settings (beacon/control/)."""

    main_id: int = 1
    pin_hash: str = ""
    """an empty hash refuses every action"""
    panel_port: int = 8500
    api_port: int = 0
    """0: 8450 + beacon_id"""
    check_interval_s: float = 60.0
    collect_interval_s: float = 10.0


NODE_API_PORT_BASE = 8450
PIN_ITERATIONS = 200_000


def node_api_port(beacon_id: int) -> int:
    return NODE_API_PORT_BASE + beacon_id


def hash_pin(pin: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, PIN_ITERATIONS)
    return f"pbkdf2-sha256${PIN_ITERATIONS}${salt.hex()}${digest.hex()}"


def check_pin(pin: str, pin_hash: str) -> bool:
    try:
        scheme, iterations, salt, expected = pin_hash.split("$")
    except ValueError:
        return False
    if scheme != "pbkdf2-sha256":
        return False
    digest = hashlib.pbkdf2_hmac("sha256", pin.encode(), bytes.fromhex(salt), int(iterations))
    return hmac.compare_digest(digest.hex(), expected)


def ports(beacon_id: int) -> dict[str, int]:
    """The usual ports of beacon N: 844N peers, 854N status page, 864N phones. Unique per beacon, so several can share
    one machine."""
    return {
        "port": PEER_PORT_BASE + beacon_id,
        "dev_port": DEV_PORT_BASE + beacon_id,
        "phone_port": PHONE_PORT_BASE + beacon_id,
    }


def _toml_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    if isinstance(value, str | Path):
        return json.dumps(str(value))
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    raise TypeError(f"no TOML form for {value!r}")


def render(values: Mapping[str, object]) -> str:
    """A config file with these settings, in the order given (the reverse of `Config.load`). A mapping (such as
    `wifi`) is a table, written after the plain settings."""
    plain = "".join(f"{k} = {_toml_value(v)}\n" for k, v in values.items() if not isinstance(v, Mapping))
    tables = "".join(f"\n[{k}]\n{render(v)}" for k, v in values.items() if isinstance(v, Mapping))
    return plain + tables
