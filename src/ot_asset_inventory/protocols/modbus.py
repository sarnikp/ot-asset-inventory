"""Modbus/TCP: function-code profiling and Read Device Identification (FC 43/14)."""
from __future__ import annotations

import struct

from . import REGISTRY, ProtocolParser

NAME = "modbus"

READ = {1: "Read Coils", 2: "Read Discrete Inputs", 3: "Read Holding Registers",
        4: "Read Input Registers", 7: "Read Exception Status", 20: "Read File Record",
        24: "Read FIFO Queue"}
WRITE = {5: "Write Single Coil", 6: "Write Single Register", 15: "Write Multiple Coils",
         16: "Write Multiple Registers", 21: "Write File Record", 22: "Mask Write Register",
         23: "Read/Write Multiple Registers"}
DIAG = {8: "Diagnostics", 11: "Get Comm Event Counter", 12: "Get Comm Event Log",
        17: "Report Server ID", 43: "Encapsulated Interface (MEI)"}
# Vendor programming channels carried in Modbus function codes.
PROGRAM = {90: "Schneider UMAS", 125: "Schneider Unity (legacy)", 126: "Schneider Modsoft/Concept"}

DEVICE_ID_OBJECTS = {0: "vendor", 1: "product_code", 2: "firmware", 4: "product_name",
                     5: "model", 6: "name"}


def _pdus(payload: bytes):
    off = 0
    while off + 8 <= len(payload):
        tid, pid, length = struct.unpack("!HHH", payload[off:off + 6])
        if pid != 0 or length < 2 or length > 254:
            return
        unit = payload[off + 6]
        pdu = payload[off + 7:off + 6 + length]
        yield tid, unit, pdu
        off += 6 + length


def parse(ctx, pkt) -> bool:
    found = False
    for _tid, unit, pdu in _pdus(pkt.payload):
        found = True
        fc = pdu[0]
        if ctx.from_server:
            ctx.address(ctx.server, "modbus_unit", unit)
            if fc == 0x2B and len(pdu) > 7 and pdu[1] == 0x0E:
                _device_id(ctx, pdu)
            elif fc == 17 and len(pdu) > 2:
                # Report Server ID: byte count, server id, run indicator, vendor data
                data = pdu[2:2 + pdu[1]]
                text = bytes(b for b in data[2:] if 32 <= b < 127).decode()
                if len(text) >= 4:
                    ctx.identify(ctx.server, "product_name", text, "modbus:report-server-id", "medium")
            continue
        base = fc & 0x7F
        if base in READ:
            ctx.operation("read", READ[base])
        elif base in WRITE:
            ctx.operation("write", WRITE[base])
        elif base in DIAG:
            ctx.operation("diagnostic", DIAG[base])
        elif base in PROGRAM:
            ctx.operation("program", PROGRAM[base])
            ctx.tag(ctx.client, "engineering-protocol:umas")
        else:
            ctx.operation("other", f"FC {base}")
    return found


def _device_id(ctx, pdu: bytes) -> None:
    n = pdu[6]
    off = 7
    for _ in range(n):
        obj, ln = pdu[off], pdu[off + 1]
        val = pdu[off + 2:off + 2 + ln].decode("latin-1")
        off += 2 + ln
        field = DEVICE_ID_OBJECTS.get(obj)
        if field:
            ctx.identify(ctx.server, field, val, "modbus:device-id")
        elif obj == 3:
            ctx.identify(ctx.server, "vendor_url", val, "modbus:device-id")


REGISTRY.register(ProtocolParser(NAME, [("tcp", 502)], parse,
                                 description="Modbus/TCP (FC profiling, FC43/14 device identification)"))
