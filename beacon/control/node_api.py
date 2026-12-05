"""The node API: how nodes talk to each other about themselves (telemetry, logs, actions). Port 8450 + beacon_id,
mutual TLS with the venue certificates, checked as the beacon's peer API checks them (beacon/net/server.py): a
certificate signed by the venue CA, not revoked. Reading is open to any beacon or operator; an action only to the
main node (which runs the panel) or an operator (a laptop with an operator certificate).

The beacon's peer API (port 844N) carries group records; this one carries the control plane. Two servers, so neither
can take the other down, and actions run here, in huddle-node, which has the rights they need.
"""

from __future__ import annotations

import logging
from typing import Any, Protocol

from aiohttp import web
from aiohttp_pydantic import PydanticView
from aiohttp_pydantic.oas.typing import r200, r400, r403

from beacon.control.models import ActionRequest, LogPart, Logs, Result, Telemetry, register_oas
from beacon.trust.certs import CertError, PeerIdentity, Role, identity_of

log = logging.getLogger("huddle-node")
register_oas()


class NodeControl(Protocol):
    """What the node API needs from huddle-node (beacon/control/supervisor.py)."""

    main_id: int

    def telemetry(self) -> Telemetry: ...

    async def logs(self, part: LogPart, lines: int) -> list[str]: ...

    async def act(self, request: ActionRequest, by: str) -> Result: ...

    def is_revoked(self, peer: PeerIdentity) -> bool: ...


CONTROL_KEY = web.AppKey("control", NodeControl)
BEACON_ID_KEY = web.AppKey("beacon_id", int)
PEER_KEY = web.RequestKey("peer", PeerIdentity)


def may_act(peer: PeerIdentity, main_id: int) -> bool:
    return peer.role is Role.OPERATOR or (peer.role is Role.BEACON and peer.name == f"beacon-{main_id}")


class TelemetryView(PydanticView):
    async def get(self) -> r200[Telemetry]:
        """This node now: its parts, the Pi, its power, the field network and its clock.

        Tags: node
        Status Codes:
            200: the node's telemetry
        """
        return web.json_response(self.request.app[CONTROL_KEY].telemetry().model_dump(mode="json"))


class LogsView(PydanticView):
    async def get(self, part: LogPart, lines: int = 200) -> r200[Logs] | r400[str]:
        """The newest lines of one part's log: beacon, uwb (the anchor's output) or node (huddle-node itself).

        Tags: node
        Status Codes:
            200: the lines, oldest first
            400: lines out of range (1-5000)
        """
        if not 1 <= lines <= 5000:
            return web.json_response("lines: 1-5000", status=400)
        control = self.request.app[CONTROL_KEY]
        found = await control.logs(part, lines)
        name = f"beacon-{self.request.app[BEACON_ID_KEY]}"
        return web.json_response(Logs(node=name, part=part, lines=found).model_dump(mode="json"))


class ActionView(PydanticView):
    async def post(self, action: ActionRequest) -> r200[Result] | r403[str]:
        """Restart a part or the node, reboot, shut down, switch UWB on or off. Only the main node or an operator.

        Tags: node
        Status Codes:
            200: what was done (ok false: it could not be)
            403: the caller may not act on this node
        """
        control = self.request.app[CONTROL_KEY]
        peer = self.request[PEER_KEY]
        if not may_act(peer, control.main_id):
            return web.json_response(f"{peer.name} may not act on this node", status=403)
        result = await control.act(action, by=peer.name)
        return web.json_response(result.model_dump(mode="json"))


def build_node_api(control: NodeControl, beacon_id: int) -> web.Application:
    @web.middleware
    async def identify(request: web.Request, handler: Any) -> web.StreamResponse:
        try:
            peer = identity_of(request.transport.get_extra_info("ssl_object") if request.transport else None)
        except CertError as err:
            raise web.HTTPForbidden(text=str(err)) from err
        if peer is None:
            raise web.HTTPUnauthorized(text="a venue certificate is required")
        if control.is_revoked(peer):
            log.warning("node API: REFUSED %s, its certificate is revoked", peer.name)
            raise web.HTTPForbidden(text="revoked")
        request[PEER_KEY] = peer
        response: web.StreamResponse = await handler(request)
        return response

    app = web.Application(middlewares=[identify])
    app[CONTROL_KEY] = control
    app[BEACON_ID_KEY] = beacon_id
    app.router.add_view("/telemetry", TelemetryView)
    app.router.add_view("/logs", LogsView)
    app.router.add_view("/action", ActionView)
    return app
