"""What the node API and the panel exchange. These models are the schemas of the generated OpenAPI specs
(docs/openapi/), so a field added here is documented there by `python tools/openapi.py`."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class PartHealth(BaseModel):
    """One part of a node (bluetooth, wifi, beacon, uwb, clock, certificate) at its last check."""

    ok: bool
    detail: str = Field(description="why, in a few words")
    data: dict[str, Any] = Field(default_factory=dict, description="the numbers behind it, per part")


class Power(BaseModel):
    """From the Pi's firmware (vcgencmd get_throttled). A Pi 4 cannot measure watts; under-voltage is what matters on
    a power bank: the supply sagged below about 4.63 V."""

    under_voltage_now: bool
    throttled_now: bool
    under_voltage_since_boot: bool
    throttled_since_boot: bool
    raw: str = Field(description="the firmware's bit field, e.g. 0x50000")


class System(BaseModel):
    model: str = Field(description="e.g. Raspberry Pi 4 Model B Rev 1.5")
    uptime_s: int
    clock_unix_ms: int = Field(description="this node's wall clock when it answered")
    cpu_temp_c: float | None
    load_1m: float
    memory_used_pct: float
    disk_used_pct: float = Field(description="of the root file system (records and logs live there)")
    power: Power | None


class Station(BaseModel):
    """A client of the field network, as the host sees it. The Pi's Wi-Fi driver gives no signal here."""

    mac: str
    tx_bitrate_mbit: float | None
    rx_bitrate_mbit: float | None
    tx_failed: int | None = Field(description="packets to it that were never acknowledged, since it joined")
    inactive_ms: int | None
    connected_s: int | None


class WifiLink(BaseModel):
    """The field network from this node: the host lists its clients, a client reports the host's signal."""

    role: str = Field(description="ap (hosts the field network) or client")
    on_field: bool
    address: str
    signal_dbm: int | None = Field(None, description="the host as this client hears it")
    tx_bitrate_mbit: float | None = None
    rx_bitrate_mbit: float | None = None
    tx_failed: int | None = None
    stations: list[Station] = Field(default_factory=list)


class Clock(BaseModel):
    """chrony: the main node serves time on the field network, the others follow it."""

    source: str = Field(description="what this node follows: the main node, an internet server, or itself")
    stratum: int
    offset_ms: float = Field(description="how far this clock is from its source (chrony's estimate)")
    synced: bool


class Telemetry(BaseModel):
    """Everything one node knows about itself. GET /telemetry on the node API."""

    node: str = Field(description="beacon-N")
    beacon_id: int
    main: bool = Field(description="this node collects from the others and serves the panel")
    ok: bool = Field(description="every part is fine")
    parts: dict[str, PartHealth]
    system: System
    wifi: WifiLink | None
    clock: Clock | None


class Ping(BaseModel):
    """The main node pinging another over the field network."""

    sent: int
    loss_pct: float
    rtt_min_ms: float | None
    rtt_avg_ms: float | None
    rtt_max_ms: float | None
    jitter_ms: float | None = Field(description="mean deviation of the round trips")


class NodeView(BaseModel):
    """One node as the main node sees it."""

    node: str
    beacon_id: int
    address: str
    reachable: bool
    error: str | None = None
    seen_s_ago: float | None = Field(description="since its telemetry last arrived")
    request_ms: float | None = Field(description="round trip of the telemetry request (mutual TLS)")
    clock_offset_ms: float | None = Field(description="its clock minus the main's, from the request timing")
    ping: Ping | None
    telemetry: Telemetry | None


class Sample(BaseModel):
    """One point of a node's history (every collection, about 10 s apart)."""

    t: int = Field(description="Unix ms on the main node")
    reachable: bool
    signal_dbm: int | None
    rtt_ms: float | None
    loss_pct: float | None
    clock_offset_ms: float | None
    cpu_temp_c: float | None
    records: int | None
    under_voltage: bool | None


class Overview(BaseModel):
    """The panel's view: every node, now and over the last two hours. GET /api/overview."""

    main: str
    generated_unix_ms: int
    nodes: list[NodeView]
    history: dict[str, list[Sample]] = Field(description="per node, oldest first")


class LogPart(StrEnum):
    BEACON = "beacon"
    UWB = "uwb"
    NODE = "node"


class Logs(BaseModel):
    node: str
    part: LogPart
    lines: list[str]


class Action(StrEnum):
    RESTART_PART = "restart_part"
    RESTART_NODE = "restart_node"
    REBOOT = "reboot"
    SHUTDOWN = "shutdown"
    UWB_ON = "uwb_on"
    UWB_OFF = "uwb_off"


class ActionRequest(BaseModel):
    """POST /action on the node API (the main node or an operator only)."""

    action: Action
    part: str | None = Field(None, description="for restart_part: bluetooth, wifi, beacon, uwb or clock")


class PanelAction(ActionRequest):
    """POST /api/action on the panel: an action on one node, with the PIN."""

    node: int = Field(description="beacon ID")
    pin: str


class SetClock(BaseModel):
    """POST /api/clock on the panel: set the main node's clock from the phone's (chrony passes it on)."""

    unix_ms: int
    pin: str


class Result(BaseModel):
    ok: bool
    detail: str


def schema_to_oas_3_0(schema: Any) -> None:
    """Pydantic's JSON schema in OpenAPI 3.0's dialect, in place. Replaces aiohttp-pydantic 2.x's own, which fails on
    an optional nested model (`wifi: WifiLink | None` is `anyOf: [{$ref}, {type: null}]`) and drops the items of an
    optional list. Registered through the library's hook (`add_or_replace_translater`) by node_api and panel."""
    if not isinstance(schema, dict):
        return
    for key in ("properties", "$defs"):
        for sub in (schema.get(key) or {}).values():
            schema_to_oas_3_0(sub)
    for key in ("items", "additionalProperties"):
        schema_to_oas_3_0(schema.get(key))
    if (any_of := schema.get("anyOf")) is not None:
        for element in any_of:
            schema_to_oas_3_0(element)
        rest = [e for e in any_of if e.get("type") != "null"]
        if len(rest) < len(any_of):
            schema["nullable"] = True
            if schema.get("default", ...) is None:
                del schema["default"]
            if len(rest) == 1:
                del schema["anyOf"]
                only = rest[0]
                if "$ref" in only:
                    schema["allOf"] = [only]  # 3.0 ignores anything next to a $ref
                else:
                    schema.update(only)
            else:
                schema["anyOf"] = rest
    if "const" in schema:
        schema["enum"] = [schema.pop("const")]


def register_oas() -> None:
    from aiohttp_pydantic.oas.pydantic_schema_to_oas import add_or_replace_translater

    add_or_replace_translater("3.0.0", schema_to_oas_3_0)
