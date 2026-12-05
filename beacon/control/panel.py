"""The panel: one page for a phone on the field network, http://10.42.0.1:8500/. Every node serves it; the main node's
shows every node (the collector), another node's shows itself (for when the main is down).

Plain HTTP: a phone's browser cannot present a client certificate. Reading is open (the field network's password
already keeps strangers out); every action needs the PIN, and five wrong PINs in a minute lock actions for a minute.
The API is typed (aiohttp-pydantic): its OpenAPI spec is at /oas/spec and in docs/openapi/panel.json.
"""

from __future__ import annotations

import time
from collections import deque
from importlib import resources
from typing import Protocol

from aiohttp import web
from aiohttp_pydantic import PydanticView, oas
from aiohttp_pydantic.oas.typing import r200, r400, r403, r429, r502

from beacon.config import check_pin
from beacon.control.models import LogPart, Logs, Overview, PanelAction, Result, SetClock, register_oas

SPEC_VERSION = "1"
register_oas()
PIN_TRIES = 5
PIN_WINDOW_S = 60.0


class PanelBackend(Protocol):
    """What the panel needs from huddle-node (beacon/control/supervisor.py)."""

    pin_hash: str

    def overview(self) -> Overview: ...

    async def node_logs(self, beacon_id: int, part: LogPart, lines: int) -> Logs: ...

    async def node_act(self, request: PanelAction) -> Result: ...

    async def set_clock(self, unix_ms: int) -> Result: ...

    async def bundle(self) -> bytes: ...


class PinGuard:
    """Checks the PIN; after PIN_TRIES wrong ones within PIN_WINDOW_S, refuses every try until the window passes."""

    def __init__(self, pin_hash: str, now: object = time.monotonic) -> None:
        self.pin_hash = pin_hash
        self.now = now
        self.failures: deque[float] = deque()

    def locked(self) -> bool:
        now = self.now()  # type: ignore[operator]
        while self.failures and now - self.failures[0] > PIN_WINDOW_S:
            self.failures.popleft()
        return len(self.failures) >= PIN_TRIES

    def check(self, pin: str) -> bool:
        if self.locked():
            return False
        if self.pin_hash and check_pin(pin, self.pin_hash):
            return True
        self.failures.append(self.now())  # type: ignore[operator]
        return False


BACKEND_KEY = web.AppKey("backend", PanelBackend)
GUARD_KEY = web.AppKey("guard", PinGuard)


def _refused(request: web.Request) -> web.Response | None:
    if request.app[GUARD_KEY].locked():
        return web.json_response("too many wrong PINs: wait a minute", status=429)
    return None


class OverviewView(PydanticView):
    async def get(self) -> r200[Overview]:
        """Every node now and its last two hours (on a node other than the main: itself only).

        Tags: panel
        Status Codes:
            200: the overview
        """
        return web.json_response(self.request.app[BACKEND_KEY].overview().model_dump(mode="json"))


class LogsView(PydanticView):
    async def get(self, node: int, part: LogPart, lines: int = 200) -> r200[Logs] | r400[str] | r502[str]:
        """The newest lines of one node's log (beacon, uwb or node).

        Tags: panel
        Status Codes:
            200: the lines, oldest first
            400: lines out of range (1-5000)
            502: that node did not answer
        """
        if not 1 <= lines <= 5000:
            return web.json_response("lines: 1-5000", status=400)
        try:
            logs = await self.request.app[BACKEND_KEY].node_logs(node, part, lines)
        except Exception as err:
            return web.json_response(f"beacon-{node}: {err}", status=502)
        return web.json_response(logs.model_dump(mode="json"))


class ActionView(PydanticView):
    async def post(self, action: PanelAction) -> r200[Result] | r403[str] | r429[str] | r502[str]:
        """Do something on one node: restart a part or the node, reboot, shut down, UWB on or off. Needs the PIN.

        Tags: panel
        Status Codes:
            200: what was done
            403: wrong PIN
            429: too many wrong PINs; wait a minute
            502: that node did not answer
        """
        if refused := _refused(self.request):
            return refused
        if not self.request.app[GUARD_KEY].check(action.pin):
            return web.json_response("wrong PIN", status=403)
        try:
            result = await self.request.app[BACKEND_KEY].node_act(action)
        except Exception as err:
            return web.json_response(f"beacon-{action.node}: {err}", status=502)
        return web.json_response(result.model_dump(mode="json"))


class ClockView(PydanticView):
    async def post(self, clock: SetClock) -> r200[Result] | r403[str] | r429[str]:
        """Set this node's clock from the phone's (on the main node, chrony then brings the others in line).

        Tags: panel
        Status Codes:
            200: what was done
            403: wrong PIN
            429: too many wrong PINs; wait a minute
        """
        if refused := _refused(self.request):
            return refused
        if not self.request.app[GUARD_KEY].check(clock.pin):
            return web.json_response("wrong PIN", status=403)
        result = await self.request.app[BACKEND_KEY].set_clock(clock.unix_ms)
        return web.json_response(result.model_dump(mode="json"))


async def _page(_: web.Request) -> web.Response:
    html = resources.files("beacon.control").joinpath("panel.html").read_text(encoding="utf-8")
    return web.Response(text=html, content_type="text/html")


async def _bundle(request: web.Request) -> web.Response:
    """A .tar.gz of every node's telemetry, history and logs, to send for debugging."""
    data = await request.app[BACKEND_KEY].bundle()
    name = time.strftime("huddle-debug-%Y%m%d-%H%M%S.tar.gz")
    return web.Response(
        body=data,
        content_type="application/gzip",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


def build_panel(backend: PanelBackend) -> web.Application:
    app = web.Application()
    app[BACKEND_KEY] = backend
    app[GUARD_KEY] = PinGuard(backend.pin_hash)
    app.router.add_get("/", _page)
    app.router.add_get("/api/bundle", _bundle)
    app.router.add_view("/api/overview", OverviewView)
    app.router.add_view("/api/logs", LogsView)
    app.router.add_view("/api/action", ActionView)
    app.router.add_view("/api/clock", ClockView)
    oas.setup(app, title_spec="Huddle panel API", version_spec=SPEC_VERSION)  # /oas (needs internet), /oas/spec
    return app
