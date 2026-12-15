"""DNP3 over TCP/UDP 20000: master/outstation roles, link addresses, app function codes."""
from __future__ import annotations

import struct

from . import REGISTRY, ProtocolParser

NAME = "dnp3"

FUNCS = {
    0: ("control", "Confirm"), 1: ("read", "Read"), 2: ("write", "Write"),
    3: ("control", "Select"), 4: ("control", "Operate"), 5: ("control", "Direct Operate"),
    6: ("control", "Direct Operate No Ack"), 7: ("control", "Immediate Freeze"),
    13: ("control", "Cold Restart"), 14: ("control", "Warm Restart"),
    15: ("program", "Initialize Data"), 16: ("program", "Initialize Application"),
    17: ("control", "Start Application"), 18: ("control", "Stop Application"),
    20: ("control", "Enable Unsolicited"), 21: ("control", "Disable Unsolicited"),
    23: ("diagnostic", "Delay Measurement"), 24: ("diagnostic", "Record Current Time"),
    25: ("program", "Open File"), 26: ("program", "Close File"), 27: ("program", "Delete File"),
    28: ("diagnostic", "Get File Info"), 29: ("program", "Authenticate File"),
    30: ("program", "Abort File"),
}


def _frames(payload: bytes):
    off = 0
    while off + 10 <= len(payload):
        if payload[off] != 0x05 or payload[off + 1] != 0x64:
            return
        length = payload[off + 2]
        if length < 5:
            return
        ctrl = payload[off + 3]
        dst, src = struct.unpack("<HH", payload[off + 4:off + 8])
        user = length - 5
        blocks = (user + 15) // 16
        total = 10 + user + 2 * blocks
        first = payload[off + 10:off + 10 + min(16, user)]
        yield ctrl, dst, src, first
        off += total


def parse(ctx, pkt) -> bool:
    found = False
    for ctrl, dst, src, data in _frames(pkt.payload):
        found = True
        from_master = bool(ctrl & 0x80)
        sender, receiver = pkt.src_ip, pkt.dst_ip
        if from_master:
            ctx.address(sender, "dnp3_master", src)
            ctx.address(receiver, "dnp3_outstation", dst)
            ctx.tag(sender, "dnp3-master")
            ctx.tag(receiver, "dnp3-outstation")
        else:
            ctx.address(sender, "dnp3_outstation", src)
            ctx.address(receiver, "dnp3_master", dst)
            ctx.tag(sender, "dnp3-outstation")
            ctx.tag(receiver, "dnp3-master")
        if len(data) >= 3 and from_master:
            fc = data[2]
            cat, name = FUNCS.get(fc, ("other", f"FC {fc}"))
            ctx.operation(cat, name)
        elif len(data) >= 3 and data[2] == 130:
            ctx.tag(sender, "dnp3-unsolicited")
    return found


REGISTRY.register(ProtocolParser(NAME, [("tcp", 20000), ("udp", 20000)], parse,
                                 description="DNP3 (master/outstation, link addresses, function codes)"))
