"""One beacon node: trust, store, ingest, sync engine, peers, gossip, roster, discovery, the two HTTP APIs and the
phone listeners."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

import aiohttp
from aiohttp import web

from beacon.config import Config, field_address
from beacon.ingest import Ingest
from beacon.net.client import HttpPeerLink
from beacon.net.server import build_dev_app, build_peer_app
from beacon.phone.hub import PhoneHub
from beacon.phone.pipe import PhoneListener
from beacon.phone.ws import WsListener
from beacon.records.payloads import encode_payload
from beacon.records.venue import VENUE_CHANNEL, VenueBody, VenueType, sign_venue_record
from beacon.store import Store
from beacon.sync import SyncEngine
from beacon.sync.discovery import Discovery
from beacon.sync.gossip import Gossiper
from beacon.sync.peers import PeerTable
from beacon.trust.certs import Role, read_key, tls_context, verify_compact
from beacon.trust.state import RosterEntry, Trust

log = logging.getLogger(__name__)


class Node:
    def __init__(self, config: Config) -> None:
        self.config = config
        trust, beacon = config.trust, config.beacon
        self.key = read_key(trust.key_file)
        venue_pub = bytes.fromhex(trust.venue_pub_file.read_text().strip())
        me = verify_compact(trust.compact_cert_file.read_bytes(), venue_pub, int(time.time()))
        if me.pub != self.key.pub or me.role is not Role.BEACON or me.id != config.node.id:
            raise ValueError(f"{trust.compact_cert_file} is not {config.name}'s certificate for this key")
        self.trust = Trust(venue_pub, me)

        beacon.data_dir.mkdir(parents=True, exist_ok=True)
        self.store = Store(beacon.data_dir / "huddle.db")
        self.ingest = Ingest(self.store, venue=self.trust)
        self.engine = SyncEngine(self.store, self.ingest)
        self.peers = PeerTable(beacon.peers)
        self.port = beacon.port
        self.dev_port = beacon.dev_port
        self.started = time.monotonic()
        self._session: aiohttp.ClientSession | None = None
        self._runners: list[web.AppRunner] = []
        self._tasks: list[asyncio.Task[None]] = []
        self._discovery: Discovery | None = None
        self.gossiper = Gossiper(
            self.engine,
            self.peers,
            link_to=lambda url: HttpPeerLink(self._client(), url, self.trust.is_revoked),
            interval_s=beacon.gossip_interval_s,
            fanout=beacon.gossip_fanout,
        )
        self.trust.on_roster.append(self._roster_changed)
        self.trust.on_revoke.append(self._revoked)
        self.trust.learn(self.store.list_channel(VENUE_CHANNEL))  # what we knew before a restart
        self.ingest.subscribe(self.trust.listener)  # before gossip, so a revocation applies before anything is pushed
        self.ingest.subscribe(self.gossiper.on_new)
        self.phones = PhoneHub(self.store, self.ingest, self.key, me, self.engine.digest)
        self.ingest.subscribe(self.phones.on_new)
        self.phone_listeners: list[PhoneListener] = [WsListener(self.phones, beacon.phone_host, beacon.phone_port)]
        if config.ble.enabled:
            from beacon.phone.gatt import BleGatt  # needs dbus-fast and BlueZ: Linux only
            from beacon.phone.l2cap import L2capListener

            ble = config.ble
            gatt = BleGatt(config.node.venue_id, config.node.id, ble.psm, ble.adapter)
            self.phone_listeners.append(L2capListener(self.phones, ble.psm, gatt))

    @property
    def advertise_url(self) -> str:
        # The port is only known once listening: 0 in the config picks a free one.
        host = field_address(self.config.node.id) if self.config.wifi.enabled else self.config.beacon.host
        return self.config.beacon.advertise_url or f"https://{host}:{self.port}"

    def _tls(self, server: bool) -> Any:
        trust = self.config.trust
        return tls_context(server, trust.cert_file, trust.key_file, trust.ca_file)

    def _client(self) -> aiohttp.ClientSession:
        if self._session is None:
            ssl = self._tls(server=False)
            self._session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=ssl))
        return self._session

    def _roster_changed(self, entry: RosterEntry) -> None:
        if entry.pub == self.key.pub or entry.url == self.advertise_url:
            return
        log.info("roster: beacon-%d is at %s", entry.beacon_id, entry.url)
        self.peers.add(entry.url)

    def _revoked(self, pub: bytes, beacon_id: int) -> None:
        if pub == self.key.pub:
            log.error("THIS BEACON (beacon-%d) HAS BEEN REVOKED by the venue: other beacons will refuse it", beacon_id)
            return
        log.warning("REVOKED: beacon-%d (key %s); no longer syncing with it", beacon_id, pub.hex()[:8])
        for peer in self.peers.all():
            if self.gossiper.peer_key(peer.url) == pub:
                self.peers.remove(peer.url)

    async def start(self, gossip: bool = True) -> None:
        """`gossip=False` leaves out the periodic rounds and roster refresh (tests drive them); pushes still happen."""
        beacon = self.config.beacon
        self.port = await self._serve(build_peer_app(self), beacon.host, beacon.port, self._tls(server=True))
        self.dev_port = await self._serve(build_dev_app(self), "127.0.0.1", beacon.dev_port, None)
        for listener in self.phone_listeners:
            await listener.start()
        me = self.trust.me
        log.info(
            "%s up: peers over mTLS at %s, status page http://127.0.0.1:%d/ | key %s, venue %d (venue key %s), "
            "certificate valid until %s | %d records, %d seed peers",
            me.name,
            self.advertise_url,
            self.dev_port,
            self.key.pub.hex()[:8],
            me.venue_id,
            self.trust.venue_pub.hex()[:8],
            time.strftime("%Y-%m-%d", time.localtime(me.expires)),
            self.store.count(),
            len(self.peers.all()),
        )
        for listener in self.phone_listeners:
            log.info("phones connect at %s", listener.address)
        self.announce()
        if self.config.beacon.mdns:
            self._discovery = Discovery(me.name, me.venue_id, self.config.beacon.host, self.port, self._found)
            try:
                await self._discovery.start()
            except OSError as err:
                log.warning("mDNS unavailable (%s); using seed peers and the roster only", err)
                self._discovery = None
        if gossip:
            self._tasks.append(asyncio.create_task(self.gossiper.run()))
            self._tasks.append(asyncio.create_task(self._refresh_roster()))

    def _found(self, url: str) -> None:
        if url != self.advertise_url:
            self.peers.add(url)

    async def _serve(self, app: web.Application, host: str, port: int, ssl: Any) -> int:
        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        await web.TCPSite(runner, host, port, ssl_context=ssl).start()
        self._runners.append(runner)
        return int(runner.addresses[0][1])

    def announce(self) -> None:
        """Write this beacon's roster record (where to reach it, its certificate) if missing or out of date."""
        current = self.trust.roster.get(self.key.pub)
        if (
            current is not None
            and current.url == self.advertise_url
            and time.time() - current.ts / 1000 < self.config.beacon.roster_interval_s
        ):
            return
        payload = {"beacon_id": self.config.node.id, "url": self.advertise_url, "cert": self.trust.me.wire}
        body = VenueBody(
            VenueType.BEACON,
            self.key.pub,
            seq=self.store.max_seq(VENUE_CHANNEL, self.key.pub) + 1,
            ts=int(time.time() * 1000),
            payload=encode_payload(payload),
        )
        self.ingest([sign_venue_record(body, self.key).wire], "self (roster)")

    async def _refresh_roster(self) -> None:
        while True:
            await asyncio.sleep(self.config.beacon.roster_interval_s)
            self.announce()

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        await self.gossiper.settle()
        await self.phones.close()
        for listener in self.phone_listeners:
            await listener.stop()
        if self._discovery:
            await self._discovery.stop()
        for runner in self._runners:
            await runner.cleanup()
        if self._session:
            await self._session.close()
        self.store.close()

    def status(self) -> dict[str, Any]:
        summary = self.store.summary()
        return {
            "beacon": self.config.name,
            "venue_id": self.config.node.venue_id,
            "key": self.key.pub.hex(),
            "url": self.advertise_url,
            "uptime_s": round(time.monotonic() - self.started),
            "digest": self.engine.digest().hex()[:16],
            "records": self.store.count(),
            "conflicts": self.store.conflict_count(),
            "groups": {
                channel.hex(): {
                    "members_writing": len(signers),
                    "held": sum(c + len(above) for c, above in signers.values()),
                }
                for channel, signers in summary.items()
                if channel != VENUE_CHANNEL
            },
            "roster": [
                {"beacon": f"beacon-{e.beacon_id}", "url": e.url, "key": e.pub.hex()[:8]}
                for e in sorted(self.trust.roster.values(), key=lambda e: e.beacon_id)
            ],
            "revoked": [f"beacon-{beacon_id}" for beacon_id in sorted(self.trust.revoked.values())],
            "phone_listeners": [listener.address for listener in self.phone_listeners],
            "phones": self.phones.status(),
            "peers": [
                {
                    "url": p.url,
                    "name": self.gossiper.peer_name(p.url),
                    "up": self.peers.is_up(p),
                    "failures": p.failures,
                    "last_ok_s_ago": None if p.last_ok is None else round(time.monotonic() - p.last_ok, 1),
                }
                for p in self.peers.all()
            ],
        }
