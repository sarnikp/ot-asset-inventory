"""Siemens S7comm / S7comm-plus on ISO-TSAP (TCP 102).

Identity comes from SZL (system status list) responses an engineering tool or
HMI already requested: SZL 0x0011 (module identification: order number,
firmware) and SZL 0x001C (component identification: PLC name, module name,
plant ID, serial number). Rack/slot come from the COTP connection request.
"""
from __future__ import annotations

import struct

from . import REGISTRY, ProtocolParser

NAME = "s7comm"

JOB_FUNCS = {
    0x04: ("read", "Read Var"), 0x05: ("write", "Write Var"), 0xF0: ("other", "Setup Communication"),
    0x1A: ("program", "Request Download"), 0x1B: ("program", "Download Block"),
    0x1C: ("program", "Download Ended"), 0x1D: ("program", "Start Upload"),
    0x1E: ("program", "Upload"), 0x1F: ("program", "End Upload"),
    0x28: ("control", "PI Service"), 0x29: ("control", "PLC Stop"),
}
USERDATA_GROUPS = {1: "Programmer commands", 2: "Cyclic data", 3: "Block functions",
                   4: "CPU functions", 5: "Security", 7: "Time functions"}

SZL_COMPONENT = {1: "name", 2: "model", 3: "plant_id", 5: "serial_number", 7: "product_name",
                 11: "location"}


def _tpkts(payload: bytes):
    off = 0
    while off + 7 <= len(payload):
        if payload[off] != 0x03 or payload[off + 1] != 0x00:
            return
        length = struct.unpack("!H", payload[off + 2:off + 4])[0]
        if length < 7:
            return
        yield payload[off + 4:off + length]
        off += length


def parse(ctx, pkt) -> bool:
    found = False
    for cotp in _tpkts(pkt.payload):
        found = True
        li, pdu_type = cotp[0], cotp[1] & 0xF0
        if pdu_type in (0xE0, 0xD0):  # Connection Request / Confirm
            _tsap(ctx, cotp[7:1 + li], pdu_type == 0xE0)
            continue
        if pdu_type != 0xF0:
            continue
        s7 = cotp[1 + li:]
        if not s7:
            continue
        if s7[0] == 0x72:
            ctx.tag(ctx.server, "s7comm-plus")
            ctx.tag(ctx.server, "likely S7-1200/S7-1500")
            if not ctx.from_server and len(s7) >= 13:
                opcode = s7[4] if len(s7) > 4 else 0
                ctx.operation("other", f"S7comm-plus opcode 0x{opcode:02x}")
            continue
        if s7[0] in (0x01, 0x0D, 0x0E):
            # ISO session layer on TSAP 102 is MMS (IEC 61850 / ICCP), not S7.
            ctx.tag(ctx.server, "iso-session (likely IEC 61850 MMS)")
            continue
        if s7[0] != 0x32 or len(s7) < 10:
            continue
        rosctr = s7[1]
        plen, dlen = struct.unpack("!HH", s7[6:10])
        hdr = 12 if rosctr in (2, 3) else 10
        param = s7[hdr:hdr + plen]
        data = s7[hdr + plen:hdr + plen + dlen]
        if rosctr == 1 and param:
            cat, name = JOB_FUNCS.get(param[0], ("other", f"Function 0x{param[0]:02x}"))
            ctx.operation(cat, name)
            if cat == "program" or param[0] == 0x29:
                ctx.tag(ctx.client, "engineering-protocol:s7")
        elif rosctr == 7 and len(param) >= 8:
            method = param[4]
            group = param[5] & 0x0F
            sub = param[6]
            if method == 0x11:
                name = USERDATA_GROUPS.get(group, f"Group {group}")
                if group == 4 and sub == 1 and len(data) >= 8:
                    szl_id, szl_idx = struct.unpack("!HH", data[4:8])
                    name = f"Read SZL 0x{szl_id:04x}"
                cat = "program" if group in (1, 3, 5) else "diagnostic"
                ctx.operation(cat, name)
                if group in (1, 3):
                    ctx.tag(ctx.client, "engineering-protocol:s7")
            elif group == 4 and sub == 1 and ctx.from_server:
                _szl_response(ctx, data)
    return found


def _tsap(ctx, params: bytes, is_request: bool) -> None:
    off = 0
    while off + 2 <= len(params):
        code, ln = params[off], params[off + 1]
        val = params[off + 2:off + 2 + ln]
        if code == 0xC2 and len(val) == 2:  # called (destination) TSAP
            rack, slot = val[1] >> 5, val[1] & 0x1F
            target = ctx.server
            ctx.address(target, "s7_rack_slot", f"{rack}/{slot}")
            conn_type = {1: "PG", 2: "OP", 3: "S7 basic"}.get(val[0], f"0x{val[0]:02x}")
            if is_request:
                ctx.address(ctx.client, "s7_connection_type", conn_type)
                if conn_type == "PG":
                    ctx.tag(ctx.client, "engineering-protocol:s7")
        off += 2 + ln


def _szl_response(ctx, data: bytes) -> None:
    if len(data) < 12 or data[0] != 0xFF:
        return
    szl_id, _idx, rec_len, count = struct.unpack("!HHHH", data[4:12])
    recs = data[12:]
    for i in range(count):
        rec = recs[i * rec_len:(i + 1) * rec_len]
        if len(rec) < rec_len or rec_len < 4:
            break
        index = struct.unpack("!H", rec[:2])[0]
        if (szl_id & 0x00FF) == 0x11 and rec_len >= 28:
            order = rec[2:22].decode("latin-1").strip()
            ausbg, ausbe = rec[24:26], rec[26:28]
            if index == 0x0001 and order:
                ctx.identify(ctx.server, "part_number", order, "s7:szl-0x0011")
                ctx.identify(ctx.server, "vendor", "Siemens", "s7:szl-0x0011")
            elif index == 0x0006 and order:
                ctx.identify(ctx.server, "part_number", order, "s7:szl-0x0011", "medium")
                ctx.identify(ctx.server, "hardware_version", str(struct.unpack("!H", ausbe)[0]),
                             "s7:szl-0x0011")
            elif index == 0x0007 and ausbg[0:1] == b"V":
                ctx.identify(ctx.server, "firmware", f"V{ausbg[1]}.{ausbe[0]}.{ausbe[1]}",
                             "s7:szl-0x0011")
        elif (szl_id & 0x00FF) == 0x1C and rec_len >= 34:
            field = SZL_COMPONENT.get(index)
            if field:
                text = rec[2:34].split(b"\x00", 1)[0].decode("latin-1").strip()
                ctx.identify(ctx.server, field, text, "s7:szl-0x001c")
                if field in ("model", "product_name"):
                    ctx.identify(ctx.server, "vendor", "Siemens", "s7:szl-0x001c")


REGISTRY.register(ProtocolParser(NAME, [("tcp", 102)], parse,
                                 description="Siemens S7comm / S7comm-plus (SZL identity, job functions)"))
