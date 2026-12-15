"""EtherNet/IP + CIP: ListIdentity responses, explicit-messaging service profiling."""
from __future__ import annotations

import struct

from .. import vendors
from . import REGISTRY, ProtocolParser

NAME = "enip"

COMMANDS = {0x0001: "ListServices(UDP)", 0x0004: "ListServices", 0x0063: "ListIdentity",
            0x0064: "ListInterfaces", 0x0065: "RegisterSession", 0x0066: "UnRegisterSession",
            0x006F: "SendRRData", 0x0070: "SendUnitData"}

CIP_SERVICES = {
    0x01: ("read", "Get Attributes All"), 0x02: ("write", "Set Attributes All"),
    0x03: ("read", "Get Attribute List"), 0x04: ("write", "Set Attribute List"),
    0x05: ("control", "Reset"), 0x06: ("control", "Start"), 0x07: ("control", "Stop"),
    0x08: ("program", "Create"), 0x09: ("program", "Delete"), 0x0A: ("read", "Multiple Service Packet"),
    0x0E: ("read", "Get Attribute Single"), 0x10: ("write", "Set Attribute Single"),
    0x4B: ("program", "Execute PCCC"), 0x4C: ("read", "Read Tag"), 0x4D: ("write", "Write Tag"),
    0x4E: ("write", "Read Modify Write Tag"), 0x52: ("read", "Read Tag Fragmented"),
    0x53: ("write", "Write Tag Fragmented"), 0x54: ("other", "Forward Open"),
    0x5B: ("other", "Large Forward Open"), 0x4F: ("other", "Forward Close"),
}


def is_response(pkt) -> bool:
    # For UDP/44818 <-> 44818 a ListIdentity with data items is a reply.
    p = pkt.payload
    if len(p) < 26:
        return False
    cmd, length = struct.unpack("<HH", p[:4])
    return cmd == 0x0063 and length > 0


def parse(ctx, pkt) -> bool:
    p = pkt.payload
    if pkt.dport == 2222 or pkt.sport == 2222:
        ctx.tag(pkt.src_ip, "cip-implicit-io")
        return True
    if len(p) < 24:
        return False
    cmd, length, _session, status = struct.unpack("<HHII", p[:12])
    if cmd not in COMMANDS:
        return False
    body = p[24:24 + length]
    if cmd == 0x0063 and length > 0:
        _list_identity(ctx, pkt, body)
        return True
    if ctx.from_server:
        return True
    if cmd == 0x0063:
        ctx.operation("discovery", "ListIdentity")
    elif cmd in (0x006F, 0x0070):
        _cpf(ctx, body, cmd == 0x0070)
    return True


def _list_identity(ctx, pkt, body: bytes) -> None:
    count = struct.unpack("<H", body[:2])[0]
    off = 2
    for _ in range(count):
        itype, ilen = struct.unpack("<HH", body[off:off + 4])
        item = body[off + 4:off + 4 + ilen]
        off += 4 + ilen
        if itype != 0x000C or len(item) < 33:
            continue
        sock_ip = ".".join(str(b) for b in item[6:10])
        target = pkt.src_ip
        vendor_id, dev_type, product_code = struct.unpack("<HHH", item[18:24])
        rev_major, rev_minor = item[24], item[25]
        serial = struct.unpack("<I", item[28:32])[0]
        nlen = item[32]
        name = item[33:33 + nlen].decode("latin-1")
        src = "enip:list-identity"
        ctx.serves(target, NAME)
        ctx.identify(target, "vendor", vendors.cip_vendor(vendor_id) or f"CIP vendor {vendor_id}", src)
        ctx.identify(target, "device_type", vendors.cip_device_type(dev_type) or f"CIP type {dev_type}", src)
        ctx.identify(target, "product_code", product_code, src)
        ctx.identify(target, "product_name", name, src)
        ctx.identify(target, "model", name, src, "medium")
        ctx.identify(target, "firmware", f"{rev_major}.{rev_minor:03d}", src)
        ctx.identify(target, "serial_number", f"0x{serial:08x}", src)
        if sock_ip not in ("0.0.0.0", target):
            ctx.address(target, "enip_advertised_ip", sock_ip)


def _cpf(ctx, body: bytes, connected: bool) -> None:
    if len(body) < 8:
        return
    count = struct.unpack("<H", body[6:8])[0]
    off = 8
    for _ in range(count):
        itype, ilen = struct.unpack("<HH", body[off:off + 4])
        data = body[off + 4:off + 4 + ilen]
        off += 4 + ilen
        if itype == 0x00B2 and data:
            _cip(ctx, data)
        elif itype == 0x00B1 and len(data) > 2:
            _cip(ctx, data[2:])


def _cip(ctx, msg: bytes) -> None:
    service = msg[0]
    if service & 0x80:
        return
    if service == 0x52 and len(msg) > 2:
        # Unconnected Send: unwrap the embedded request.
        path_words = msg[1]
        inner = msg[2 + path_words * 2 + 2:]
        if len(inner) > 2:
            inner_len = struct.unpack("<H", inner[:2])[0]
            embedded = inner[2:2 + inner_len]
            if embedded and not embedded[0] & 0x80:
                service = embedded[0]
    cat, name = CIP_SERVICES.get(service, ("other", f"CIP service 0x{service:02x}"))
    ctx.operation(cat, name)
    if service in (0x05, 0x06, 0x07, 0x4B, 0x08, 0x09):
        ctx.tag(ctx.client, "engineering-protocol:cip")


REGISTRY.register(ProtocolParser(NAME, [("tcp", 44818), ("udp", 44818), ("udp", 2222)], parse,
                                 is_response=is_response,
                                 description="EtherNet/IP + CIP (ListIdentity, service profiling)"))
