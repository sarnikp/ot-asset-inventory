"""The inventory engine: feed it packets, get assets and a communication map.

Strictly passive. The engine only ever reads frames that were already on the
wire; it never sends, replays or modifies traffic.
"""
from __future__ import annotations

import ipaddress
from typing import Iterable, Optional

from . import vendors
from .model import Asset, Edge
from .packets import Packet
from .protocols import REGISTRY, ProtocolParser
from .roles import infer_roles


class Context:
    """Handed to protocol parsers for one packet. Collects what they learn."""

    def __init__(self, inv: "Inventory", pkt: Packet, edge: Optional[Edge],
                 client: Optional[str], server: Optional[str], from_server: bool):
        self.inv = inv
        self.pkt = pkt
        self.edge = edge
        self.client = client
        self.server = server
        self.from_server = from_server

    @property
    def sender(self) -> Optional[str]:
        return self.pkt.src_ip

    def identify(self, ip: Optional[str], field: str, value, source: str, confidence: str = "high") -> None:
        if ip is None:
            return
        self.inv.asset(ip).set_identity(field, value, source, confidence, self.pkt.ts)

    def address(self, ip: Optional[str], proto: str, value) -> None:
        if ip is None or value is None:
            return
        self.inv.asset(ip).protocol_addrs.setdefault(proto, set()).add(str(value))

    def tag(self, ip: Optional[str], tag: str) -> None:
        if ip is not None:
            self.inv.asset(ip).tags.add(tag)

    def serves(self, ip: Optional[str], proto: str) -> None:
        if ip is not None:
            self.inv.asset(ip).served.add(proto)

    def uses(self, ip: Optional[str], proto: str) -> None:
        if ip is not None:
            self.inv.asset(ip).consumed.add(proto)

    def operation(self, category: str, function: str) -> None:
        """Record a request the client made (read / write / program / control / ...)."""
        if self.edge is not None:
            self.edge.operations[category] += 1
            self.edge.functions[function] += 1
        if self.client is not None:
            self.inv.asset(self.client).ops_sent[category] += 1


class Inventory:
    def __init__(self, include_non_ot: bool = False):
        self.assets: dict[str, Asset] = {}
        self.edges: dict[tuple, Edge] = {}
        self.include_non_ot = include_non_ot
        self.packets = 0
        self.decoded = 0
        self.ot_packets = 0
        self.first_ts: Optional[float] = None
        self.last_ts: Optional[float] = None
        self._mac_only: dict[str, Asset] = {}

    # ------------------------------------------------------------------ assets
    def asset(self, ip: str) -> Asset:
        a = self.assets.get(ip)
        if a is None:
            a = Asset(key=ip, ip=ip)
            self.assets[ip] = a
        return a

    def mac_asset(self, mac: str) -> Asset:
        """An asset known only by MAC (e.g. PROFINET DCP before IP assignment)."""
        for a in self.assets.values():
            if mac in a.macs:
                return a
        a = self._mac_only.get(mac)
        if a is None:
            a = Asset(key=mac)
            a.macs.add(mac)
            a.mac_vendor = vendors.oui_vendor(mac)
            self._mac_only[mac] = a
        return a

    def _bind_mac(self, ip: str, mac: Optional[str], vlan: Optional[int]) -> None:
        if not mac or mac == "ff:ff:ff:ff:ff:ff" or int(mac[:2], 16) & 1:
            return
        a = self.asset(ip)
        if mac not in a.macs:
            a.macs.add(mac)
            if a.mac_vendor is None:
                a.mac_vendor = vendors.oui_vendor(mac)
            orphan = self._mac_only.pop(mac, None)
            if orphan is not None:
                _merge(a, orphan)
        if vlan is not None:
            a.vlans.add(vlan)

    # ------------------------------------------------------------------ feeding
    def feed(self, packets: Iterable[Optional[Packet]]) -> "Inventory":
        for p in packets:
            self.packets += 1
            if p is not None:
                self.add(p)
        return self

    def add(self, p: Packet) -> None:
        self.decoded += 1
        if self.first_ts is None or p.ts < self.first_ts:
            self.first_ts = p.ts
        if self.last_ts is None or p.ts > self.last_ts:
            self.last_ts = p.ts

        if p.proto == "arp":
            if p.arp_sender_ip and p.arp_sender_ip != "0.0.0.0" and p.arp_sender_ip in self.assets:
                self._bind_mac(p.arp_sender_ip, p.arp_sender_mac, p.vlan)
            return
        if p.proto == "profinet":
            parser = REGISTRY.get("profinet-dcp")
            if parser is not None:
                ctx = Context(self, p, None, None, None, False)
                if parser.parse(ctx, p):
                    self.ot_packets += 1
            return
        if p.proto not in ("tcp", "udp") or p.src_ip is None:
            return

        parser, server_port, from_server = _match(p)
        if parser is None and not self.include_non_ot:
            return
        self.ot_packets += parser is not None

        src_routable = _is_unicast(p.src_ip)
        if src_routable:
            self._bind_mac(p.src_ip, p.src_mac, p.vlan)
            sa = self.asset(p.src_ip)
            sa.seen(p.ts, len(p.payload))
            if p.ttl:
                sa.ttls[_initial_ttl(p.ttl)] += 1
        if _is_unicast(p.dst_ip):
            self._bind_mac(p.dst_ip, p.dst_mac, p.vlan)
            self.asset(p.dst_ip)

        proto_name = parser.name if parser else f"{p.proto}/{min(p.sport, p.dport)}"
        if from_server:
            client, server = p.dst_ip, p.src_ip
        else:
            client, server = p.src_ip, p.dst_ip
        edge = None
        if _is_unicast(client) and server is not None:
            key = (client, server, proto_name)
            edge = self.edges.get(key)
            if edge is None:
                edge = Edge(client, server, proto_name, p.proto, server_port)
                self.edges[key] = edge
            edge.seen(p.ts, len(p.payload))
        if parser is None:
            return
        # Who serves and who consumes. Broadcast/multicast "servers" are not assets.
        if _is_unicast(server):
            if from_server:
                self.asset(server).served.add(parser.name)
        if _is_unicast(client):
            self.asset(client).consumed.add(parser.name)
        if p.payload:
            parser.parse(Context(self, p, edge, client, server, from_server), p)

    # ------------------------------------------------------------------ results
    def finalize(self) -> "Inventory":
        for a in list(self._mac_only.values()):
            self.assets[a.key] = a
        self._mac_only.clear()
        infer_roles(self)
        return self

    def summary(self) -> dict:
        return {
            "packets": self.packets,
            "decoded": self.decoded,
            "ot_packets": self.ot_packets,
            "assets": len(self.assets),
            "connections": len(self.edges),
            "first_seen": self.first_ts,
            "last_seen": self.last_ts,
        }


def _merge(into: Asset, other: Asset) -> None:
    for e in other.evidence:
        into.set_identity(e.field, e.value, e.source, e.confidence, e.ts)
    into.tags |= other.tags
    into.served |= other.served
    for k, v in other.protocol_addrs.items():
        into.protocol_addrs.setdefault(k, set()).update(v)


def _match(p: Packet) -> tuple[Optional[ProtocolParser], Optional[int], bool]:
    """Find the parser for a packet and whether it was sent by the server side."""
    by_dst = REGISTRY.by_port(p.proto, p.dport)
    by_src = REGISTRY.by_port(p.proto, p.sport)
    if by_dst and by_src:
        # Peer-to-peer on the same port (BACnet, ENIP UDP). Requests go to the port,
        # replies come from it; treat the lower-address side as "server" only for
        # replies we can recognize. Default: sender is the client.
        return by_dst, p.dport, bool(by_src.is_response(p))
    if by_dst:
        return by_dst, p.dport, False
    if by_src:
        return by_src, p.sport, True
    return None, None, False


def _is_unicast(ip: Optional[str]) -> bool:
    if not ip:
        return False
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return not (a.is_multicast or a.is_unspecified or ip.endswith(".255") or a == ipaddress.IPv4Address("255.255.255.255"))


def _initial_ttl(ttl: int) -> int:
    for t in (32, 64, 128, 255):
        if ttl <= t:
            return t
    return 255
