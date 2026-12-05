"""The main node's collector: every 10 s it asks each node for its telemetry over the node API (mutual TLS) and
pings it, and keeps two hours of history for the panel. It also relays the panel's log requests and actions.

Who the nodes are comes from the beacon's roster (the beacons already know each other); each node's API is on the
same address as its beacon, port 8450 + its ID. The clock offset is measured like NTP: the node's clock against the
middle of the request's round trip.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import ssl
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import aiohttp

from beacon.config import node_api_port
from beacon.control import system
from beacon.control.models import (
    ActionRequest,
    LogPart,
    Logs,
    NodeView,
    Overview,
    Ping,
    Result,
    Sample,
    Telemetry,
)
from beacon.net.client import _server_identity
from beacon.wifi import SUBNET

log = logging.getLogger("huddle-node")

HISTORY_S = 2 * 3600


@dataclass(frozen=True)
class Target:
    beacon_id: int
    host: str
    port: int

    @property
    def name(self) -> str:
        return f"beacon-{self.beacon_id}"

    @property
    def url(self) -> str:
        return f"https://{self.host}:{self.port}"


def targets_from(
    roster: list[dict[str, Any]], self_id: int, port_of: Callable[[int], int] = node_api_port
) -> list[Target]:
    """The other nodes, from the beacon's roster: [{"beacon": "beacon-2", "url": "https://10.42.0.2:8442"}, ...].
    A beacon listed at several addresses (field network and home network) is reached at its field one."""
    found: dict[int, Target] = {}
    for entry in roster:
        name, url = str(entry.get("beacon", "")), str(entry.get("url", ""))
        if not name.startswith("beacon-") or not url:
            continue
        beacon_id = int(name.removeprefix("beacon-"))
        host = urlsplit(url).hostname
        if beacon_id == self_id or not host:
            continue
        if beacon_id not in found or host.startswith(f"{SUBNET}."):
            found[beacon_id] = Target(beacon_id, host, port_of(beacon_id))
    return [found[k] for k in sorted(found)]


class NodeRefused(Exception):
    pass


class Collector:
    def __init__(
        self,
        self_id: int,
        local: Callable[[], Telemetry],
        roster: Callable[[], list[dict[str, Any]]],
        client_ssl: ssl.SSLContext,
        interval_s: float = 10.0,
        pinger: Callable[[str], Ping] = system.ping,
        port_of: Callable[[int], int] = node_api_port,
    ) -> None:
        self.port_of = port_of
        self.self_id = self_id
        self.local = local
        self.roster = roster
        self.client_ssl = client_ssl
        self.interval_s = interval_s
        self.pinger = pinger
        self.views: dict[int, NodeView] = {}
        self.history: dict[str, deque[Sample]] = {}
        self._session: aiohttp.ClientSession | None = None

    def _client(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                connector=aiohttp.TCPConnector(ssl=self.client_ssl), timeout=aiohttp.ClientTimeout(total=8)
            )
        return self._session

    async def _call(self, target: Target, method: str, path: str, **kwargs: Any) -> Any:
        """One request to a node's API; checks the answer came from that node's certificate."""
        async with self._client().request(method, target.url + path, **kwargs) as response:
            peer = _server_identity(response)
            if peer is None or peer.name != target.name:
                raise NodeRefused(f"{target.url} answered as {peer.name if peer else 'nobody'}, not {target.name}")
            if response.status != 200:
                raise NodeRefused(f"{target.name}: {response.status} {await response.text()}")
            return await response.json()

    def targets(self) -> list[Target]:
        return targets_from(self.roster(), self.self_id, self.port_of)

    async def _one(self, target: Target) -> NodeView:
        ping_task = asyncio.create_task(asyncio.to_thread(self.pinger, target.host))
        sent = time.time() * 1000
        try:
            body = await self._call(target, "GET", "/telemetry")
            back = time.time() * 1000
            telemetry = Telemetry.model_validate(body)
            view = NodeView(
                node=target.name,
                beacon_id=target.beacon_id,
                address=target.host,
                reachable=True,
                seen_s_ago=0.0,
                request_ms=round(back - sent, 1),
                clock_offset_ms=round(telemetry.system.clock_unix_ms - (sent + back) / 2, 1),
                ping=await ping_task,
                telemetry=telemetry,
            )
        except (aiohttp.ClientError, TimeoutError, NodeRefused, ValueError) as err:
            last = self.views.get(target.beacon_id)
            seen = last.seen_s_ago + self.interval_s if last and last.seen_s_ago is not None else None
            view = NodeView(
                node=target.name,
                beacon_id=target.beacon_id,
                address=target.host,
                reachable=False,
                error=str(err) or type(err).__name__,
                seen_s_ago=seen,
                request_ms=None,
                clock_offset_ms=None,
                ping=await ping_task,
                telemetry=last.telemetry if last else None,  # the last known, marked unreachable
            )
        return view

    async def collect_once(self) -> None:
        mine = self.local()
        views = [
            NodeView(
                node=mine.node,
                beacon_id=mine.beacon_id,
                address="this node",
                reachable=True,
                seen_s_ago=0.0,
                request_ms=None,
                clock_offset_ms=0.0,
                ping=None,
                telemetry=mine,
            )
        ]
        views += await asyncio.gather(*(self._one(t) for t in self.targets()))
        now = int(time.time() * 1000)
        for view in views:
            self.views[view.beacon_id] = view
            self._remember(now, view)

    def _remember(self, now: int, view: NodeView) -> None:
        series = self.history.setdefault(view.node, deque(maxlen=max(1, int(HISTORY_S / self.interval_s))))
        t = view.telemetry if view.reachable else None
        series.append(
            Sample(
                t=now,
                reachable=view.reachable,
                signal_dbm=t.wifi.signal_dbm if t and t.wifi else None,
                rtt_ms=view.ping.rtt_avg_ms if view.ping else None,
                loss_pct=view.ping.loss_pct if view.ping else None,
                clock_offset_ms=view.clock_offset_ms,
                cpu_temp_c=t.system.cpu_temp_c if t else None,
                records=t.parts["beacon"].data.get("records") if t and "beacon" in t.parts else None,
                under_voltage=t.system.power.under_voltage_now if t and t.system.power else None,
            )
        )

    def overview(self, main: str) -> Overview:
        return Overview(
            main=main,
            generated_unix_ms=int(time.time() * 1000),
            nodes=[self.views[k] for k in sorted(self.views)],
            history={name: list(series) for name, series in self.history.items()},
        )

    def _target(self, beacon_id: int) -> Target:
        for target in self.targets():
            if target.beacon_id == beacon_id:
                return target
        raise NodeRefused(f"beacon-{beacon_id} is not in the roster")

    async def logs(self, beacon_id: int, part: LogPart, lines: int) -> Logs:
        body = await self._call(self._target(beacon_id), "GET", "/logs", params={"part": part.value, "lines": lines})
        return Logs.model_validate(body)

    async def act(self, beacon_id: int, request: ActionRequest) -> Result:
        body = await self._call(self._target(beacon_id), "POST", "/action", json=request.model_dump(mode="json"))
        return Result.model_validate(body)

    async def run(self, stopping: asyncio.Event) -> None:
        while not stopping.is_set():
            try:
                await self.collect_once()
            except Exception:  # the panel shows stale data rather than the collector dying
                log.exception("collector: a round failed")
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stopping.wait(), self.interval_s)
        if self._session:
            await self._session.close()
