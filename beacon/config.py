"""A node's settings: built-in defaults, then its profile's preset, then its own config file."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import tomllib
from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Literal, cast

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    ValidationInfo,
    computed_field,
    model_validator,
)

PEER_PORT_BASE = 8440
NODE_API_PORT_BASE = 8450
DEV_PORT_BASE = 8540
PHONE_PORT_BASE = 8640
FIELD_SUBNET = "10.42.0"
ETC = Path("/etc/huddle-beacon")
PIN_ITERATIONS = 200_000


class ConfigError(ValueError):
    pass


class Profile(StrEnum):
    REFERENCE = "reference"
    FULL = "full"
    LIGHT = "light"


class Band(StrEnum):
    GHZ_2_4 = "2.4"
    GHZ_5 = "5"


class UwbRole(StrEnum):
    INITIATOR = "initiator"
    RESPONDER = "responder"


# 5 GHz: only the channels that need no radar detection anywhere in the EU.
CHANNELS: dict[Band, tuple[int, ...]] = {Band.GHZ_2_4: tuple(range(1, 14)), Band.GHZ_5: (36, 40, 44, 48)}


def field_address(node_id: int) -> str:
    return f"{FIELD_SUBNET}.{node_id}"


def uwb_mac(node_id: int) -> str:
    return f"00:{0xA0 + node_id:02x}"


def _beside_config(path: Path, info: ValidationInfo) -> Path:
    base = (info.context or {}).get("base")
    return path if path.is_absolute() or base is None else base / path


ConfigPath = Annotated[Path, AfterValidator(_beside_config)]
Port = Annotated[int, Field(ge=0, le=65535)]  # 0 picks a free port: tests, and several nodes on one PC
Mac = Annotated[str, Field(pattern=r"^[0-9a-f]{2}:[0-9a-f]{2}$")]


class Section(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class NodeSection(Section):
    profile: Profile = Profile.FULL
    id: int = Field(ge=1, le=0x5F)  # its UWB address, 00:(a0 + id), must fit in one byte
    venue_id: int = Field(ge=0)


class WifiSection(Section):
    enabled: bool = True
    ssid: str = "huddle field"
    band: Band = Band.GHZ_2_4
    channel: int = 6
    country: str = Field("ES", pattern=r"^[A-Z]{2}$")
    interface: str = "wlan0"
    power_save: bool = False

    @model_validator(mode="after")
    def _channel_in_band(self) -> WifiSection:
        if self.channel not in CHANNELS[self.band]:
            allowed = ", ".join(map(str, CHANNELS[self.band]))
            raise ValueError(f"channel {self.channel} is not a {self.band} GHz channel: use one of {allowed}")
        return self


class BleSection(Section):
    enabled: bool = True
    adapter: str = "hci0"
    psm: int = Field(0x81, ge=0x80, le=0xFF)


class BeaconSection(Section):
    enabled: bool = True
    host: str = "0.0.0.0"
    port: Port
    dev_port: Port
    phone_port: Port
    phone_host: str = "0.0.0.0"
    advertise_url: str = ""
    peers: list[str] = []
    mdns: bool = False
    data_dir: ConfigPath = Path("/var/lib/huddle-beacon")
    gossip_interval_s: float = Field(1.5, gt=0)
    gossip_fanout: int = Field(2, ge=1)
    roster_interval_s: float = Field(600.0, gt=0)


class UwbSession(Section):
    id: int = 42
    channel: Literal[5, 9] = 9
    preamble_index: int = Field(10, ge=9, le=12)
    slot_rstu: int = Field(2400, ge=1)
    ranging_interval_ms: int = Field(200, ge=1)
    slots_per_round: int = Field(25, ge=1)


class UwbSection(Section):
    enabled: bool = True
    port: str = "/dev/uci0"
    mac: Mac
    role: UwbRole = UwbRole.RESPONDER
    time_reference: bool = False
    responders: list[Mac] = []
    start_delay_s: float = Field(0.0, ge=0)
    user: str = "qorvo"
    tool: str = "/home/qorvo/UWB-Qorvo-Tools/.venv/bin/run_fira_dt"
    session: UwbSession = Field(default_factory=UwbSession)

    # Shown by `config show`, for Ansible.
    @computed_field  # type: ignore[prop-decorator]
    @property
    def over_usb(self) -> bool:
        return self.port.startswith("ftdi://")

    @model_validator(mode="after")
    def _only_the_initiator_keeps_time(self) -> UwbSection:
        if self.time_reference and self.role is not UwbRole.INITIATOR:
            raise ValueError("only the initiator can be the time reference")
        return self


class ClockSection(Section):
    enabled: bool = True


class ControlSection(Section):
    main_id: int = Field(1, ge=1)
    api_port: Port
    panel: bool = True
    panel_port: Port = 8500
    pin_hash: str = ""
    check_interval_s: float = Field(60.0, gt=0)
    collect_interval_s: float = Field(10.0, gt=0)
    nodes: list[int] = []


class TrustSection(Section):
    key_file: ConfigPath = ETC / "beacon.key"
    cert_file: ConfigPath = ETC / "beacon.crt"
    compact_cert_file: ConfigPath = ETC / "beacon.cert"
    ca_file: ConfigPath = ETC / "venue-ca.crt"
    venue_pub_file: ConfigPath = ETC / "venue.pub"


class LogsSection(Section):
    level: Literal["debug", "info", "warning"] = "info"


PRESETS: dict[Profile, dict[str, dict[str, Any]]] = {
    # The initiator waits for the responders, which boot at the same time.
    Profile.REFERENCE: {"uwb": {"role": UwbRole.INITIATOR, "time_reference": True, "start_delay_s": 30.0}},
    Profile.FULL: {},
    Profile.LIGHT: {"ble": {"enabled": False}, "beacon": {"enabled": False}, "uwb": {"port": "ftdi://FT4222"}},
}


def derived(node_id: int) -> dict[str, dict[str, Any]]:
    return {
        "beacon": {
            "port": PEER_PORT_BASE + node_id,
            "dev_port": DEV_PORT_BASE + node_id,
            "phone_port": PHONE_PORT_BASE + node_id,
        },
        "uwb": {"mac": uwb_mac(node_id)},
        "control": {"api_port": NODE_API_PORT_BASE + node_id},
    }


def merge(*layers: Mapping[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for layer in layers:
        for key, value in layer.items():
            current = merged.get(key)
            merged[key] = (
                merge(current, value) if isinstance(current, Mapping) and isinstance(value, Mapping) else value
            )
    return merged


class Config(Section):
    version: Literal[1] = 1
    node: NodeSection
    wifi: WifiSection = Field(default_factory=WifiSection)
    ble: BleSection = Field(default_factory=BleSection)
    beacon: BeaconSection
    uwb: UwbSection
    clock: ClockSection = Field(default_factory=ClockSection)
    control: ControlSection
    trust: TrustSection = Field(default_factory=TrustSection)
    logs: LogsSection = Field(default_factory=LogsSection)

    @classmethod
    def load(cls, path: Path) -> Config:
        try:
            raw = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as err:
            raise ConfigError(f"{path}: {err}") from None
        return cls.from_mapping(raw, base=path.parent)

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any], base: Path | None = None) -> Config:
        # The node table comes first: its ID and profile are the layers under everything else.
        node = _validated(NodeSection, raw.get("node", {}), "node")
        layers = merge(derived(node.id), PRESETS[node.profile], raw)
        return cast(Config, _validated(cls, layers, context={"base": base}))

    @model_validator(mode="after")
    def _consistent(self) -> Config:
        if self.is_reference != (self.node.id == self.control.main_id):
            raise ValueError(f"the reference profile belongs to node control.main_id ({self.control.main_id})")
        if self.ble.enabled and not self.beacon.enabled:
            raise ValueError("ble needs the beacon: phones reach their groups through it")
        if self.node.id in self.control.nodes:
            raise ValueError("control.nodes lists the other nodes, not this one")
        if self.uwb.enabled and self.uwb.role is UwbRole.INITIATOR and not self.uwb.responders:
            raise ValueError("uwb: an initiator needs responders to poll")
        return self

    @property
    def name(self) -> str:
        return f"beacon-{self.node.id}"

    @property
    def is_reference(self) -> bool:
        return self.node.profile is Profile.REFERENCE

    def address_of(self, node_id: int) -> str:
        # Without the field network, every node runs on this machine.
        return field_address(node_id) if self.wifi.enabled else "127.0.0.1"

    def problems_on(self, board: str) -> list[str]:
        problems = []
        if "Zero" in board and self.wifi.enabled and self.wifi.band is Band.GHZ_5:
            problems.append('a Pi Zero 2 W has no 5 GHz Wi-Fi: set wifi.band = "2.4"')
        return problems


def _validated(model: type[Section], data: Any, prefix: str = "", context: dict[str, Any] | None = None) -> Any:
    try:
        return model.model_validate(data, context=context)
    except ValidationError as err:
        lines = []
        for error in err.errors():
            where = ".".join(str(part) for part in (prefix, *error["loc"]) if part != "")
            lines.append(f"{where or 'config'}: {error['msg'].removeprefix('Value error, ')}")
        raise ConfigError("\n".join(lines)) from None


def render(raw: Mapping[str, Any]) -> str:
    """The config file for these settings, sshd-style: every setting's default commented out, overrides below it."""
    config = Config.from_mapping(raw)  # never write a file that would not load
    defaults = merge(derived(config.node.id), PRESETS[config.node.profile])
    lines = [f"version = {config.version}", "", "[node]", f"#profile = {toml_value(Profile.FULL)}"]
    lines += [f"{key} = {toml_value(raw['node'][key])}" for key in NodeSection.model_fields if key in raw["node"]]
    for name, field in Config.model_fields.items():
        if name in ("version", "node"):
            continue
        section = cast(type[Section], field.annotation)
        lines += _render_section(name, _validated(section, defaults.get(name, {}), name), raw.get(name, {}))
    return "\n".join(lines) + "\n"


def _render_section(name: str, default: Section, overrides: Mapping[str, Any]) -> list[str]:
    lines = ["", f"[{name}]"]
    tables = []
    for key, value in default:
        if isinstance(value, Section):
            tables.append((f"{name}.{key}", value, overrides.get(key, {})))
            continue
        lines.append(f"#{key} = {toml_value(value)}")
        if key in overrides:
            lines.append(f"{key} = {toml_value(overrides[key])}")
    for table in tables:
        lines += _render_section(*table)
    return lines


def toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    if isinstance(value, Path):
        return json.dumps(value.as_posix())
    if isinstance(value, str):
        return json.dumps(str(value))
    if isinstance(value, list | tuple):
        return "[" + ", ".join(toml_value(v) for v in value) + "]"
    raise TypeError(f"no TOML form for {value!r}")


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
