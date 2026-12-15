"""IEC 60870-5-104 (TCP 2404): controlling vs controlled station, common addresses, commands."""
from __future__ import annotations

import struct

from . import REGISTRY, ProtocolParser

NAME = "iec104"


def _cat(type_id: int) -> tuple[str, str]:
    if 45 <= type_id <= 69:
        return "control", f"Command (type {type_id})"
    if type_id == 100:
        return "read", "Interrogation"
    if type_id == 101:
        return "read", "Counter Interrogation"
    if type_id == 102:
        return "read", "Read"
    if type_id == 103:
        return "control", "Clock Sync"
    if type_id == 105:
        return "control", "Reset Process"
    if 110 <= type_id <= 113:
        return "write", f"Parameter (type {type_id})"
    if 120 <= type_id <= 127:
        return "program", f"File Transfer (type {type_id})"
    return "other", f"Type {type_id}"


def parse(ctx, pkt) -> bool:
    p = pkt.payload
    off = 0
    found = False
    while off + 6 <= len(p) and p[off] == 0x68:
        length = p[off + 1]
        apci = p[off + 2:off + 6]
        asdu = p[off + 6:off + 2 + length]
        off += 2 + length
        found = True
        if apci[0] & 0x01 == 0 and len(asdu) >= 6:  # I-format
            type_id = asdu[0]
            common_addr = struct.unpack("<H", asdu[4:6])[0]
            ctx.address(ctx.server, "iec104_common_address", common_addr)
            if not ctx.from_server:
                ctx.operation(*_cat(type_id))
    if found:
        ctx.tag(ctx.server, "iec104-controlled-station")
        ctx.tag(ctx.client, "iec104-controlling-station")
    return found


REGISTRY.register(ProtocolParser(NAME, [("tcp", 2404)], parse,
                                 description="IEC 60870-5-104 (ASDU types, common address)"))
