"""BACnet/IP (UDP 47808): I-Am, ReadProperty / ReadPropertyMultiple acks."""
from __future__ import annotations

import struct

from .. import vendors
from . import REGISTRY, ProtocolParser

NAME = "bacnet"

PROPS = {121: "vendor", 70: "model", 44: "firmware", 12: "application_software",
         77: "name", 58: "location", 28: "description", 120: "vendor_id"}
CONFIRMED = {
    12: ("read", "ReadProperty"), 14: ("read", "ReadPropertyMultiple"),
    15: ("write", "WriteProperty"), 16: ("write", "WritePropertyMultiple"),
    6: ("read", "AtomicReadFile"), 7: ("program", "AtomicWriteFile"),
    17: ("control", "DeviceCommunicationControl"), 20: ("control", "ReinitializeDevice"),
    5: ("read", "SubscribeCOV"), 26: ("read", "ReadRange"),
    8: ("write", "AddListElement"), 9: ("write", "RemoveListElement"),
    10: ("program", "CreateObject"), 11: ("program", "DeleteObject"),
}
UNCONFIRMED = {0: "I-Am", 1: "I-Have", 7: "Who-Has", 8: "Who-Is", 6: "TimeSynchronization",
               2: "UnconfirmedCOVNotification", 3: "UnconfirmedEventNotification"}


def _apdu(payload: bytes):
    if len(payload) < 4 or payload[0] != 0x81:
        return None
    func = payload[1]
    off = 4
    if func == 0x04:  # Forwarded-NPDU carries original source B/IP address
        off += 6
    elif func not in (0x0A, 0x0B):
        return None
    npdu = payload[off:]
    if len(npdu) < 2 or npdu[0] != 0x01:
        return None
    ctrl = npdu[1]
    i = 2
    if ctrl & 0x80:
        return None  # network layer message
    if ctrl & 0x20:
        dlen = npdu[i + 2]
        i += 3 + dlen
    if ctrl & 0x08:
        slen = npdu[i + 2]
        i += 3 + slen
    if ctrl & 0x20:
        i += 1  # hop count
    return npdu[i:]


def is_response(pkt) -> bool:
    apdu = _apdu(pkt.payload)
    if not apdu:
        return False
    t = apdu[0] >> 4
    return t in (2, 3, 4, 5, 6, 7) or (t == 1 and len(apdu) > 1 and apdu[1] in (0, 1))


def _tag(buf: bytes, i: int):
    """Return (tag_number, is_context, length_or_type, value_start)."""
    b = buf[i]
    num, ctx, lvt = b >> 4, bool(b & 0x08), b & 0x07
    i += 1
    if num == 15:
        num = buf[i]
        i += 1
    if ctx and lvt in (6, 7):
        return num, ctx, lvt, i  # opening / closing tag
    if lvt == 5:
        lvt = buf[i]
        i += 1
        if lvt == 254:
            lvt = struct.unpack("!H", buf[i:i + 2])[0]
            i += 2
        elif lvt == 255:
            lvt = struct.unpack("!I", buf[i:i + 4])[0]
            i += 4
    return num, ctx, lvt, i


def _uint(b: bytes) -> int:
    return int.from_bytes(b, "big") if b else 0


def _app_value(buf: bytes, i: int):
    """Decode one application-tagged value; return (value, next_index)."""
    num, ctx, ln, s = _tag(buf, i)
    if num == 1 and not ctx:  # Boolean: value lives in the LVT bits
        return bool(ln), s
    raw = buf[s:s + ln]
    if num == 7:  # CharacterString
        charset = raw[0] if raw else 0
        text = raw[1:].decode("utf-16-be" if charset == 4 else "utf-8", errors="replace")
        return text, s + ln
    if num in (2, 9):  # Unsigned / Enumerated
        return _uint(raw), s + ln
    if num == 12:
        return _uint(raw), s + ln
    return raw.hex(), s + ln


def _skip_to_closing(buf: bytes, i: int, num: int) -> int:
    depth = 0
    while i < len(buf):
        t, ctx, lvt, s = _tag(buf, i)
        if ctx and lvt == 6:
            depth += 1
            i = s
        elif ctx and lvt == 7:
            if depth == 0 and t == num:
                return s
            depth -= 1
            i = s
        else:
            i = s + lvt
    return i


def parse(ctx, pkt) -> bool:
    apdu = _apdu(pkt.payload)
    if apdu is None or not apdu:
        return False
    ptype = apdu[0] >> 4
    sender = pkt.src_ip
    if ptype == 1 and len(apdu) >= 2:
        svc = apdu[1]
        if svc == 0:  # I-Am
            _i_am(ctx, sender, apdu[2:])
        elif svc in UNCONFIRMED and not ctx.from_server:
            ctx.operation("discovery" if svc in (7, 8) else "other", UNCONFIRMED[svc])
        return True
    if ptype == 0 and len(apdu) >= 4:
        seg = apdu[0] & 0x08
        svc = apdu[5 if seg else 3]
        cat, name = CONFIRMED.get(svc, ("other", f"Service {svc}"))
        ctx.operation(cat, name)
        if cat in ("control", "program"):
            ctx.tag(ctx.client, "bacnet-management")
        return True
    if ptype == 3 and len(apdu) >= 3:
        seg = apdu[0] & 0x08
        svc = apdu[4 if seg else 2]
        body = apdu[5 if seg else 3:]
        if seg and apdu[2] != 0:
            return True  # only the first segment is parsed
        ctx.serves(sender, NAME)
        if svc == 12:
            _read_property_ack(ctx, sender, body)
        elif svc == 14:
            _rpm_ack(ctx, sender, body)
        return True
    return True


def _i_am(ctx, ip, data: bytes) -> None:
    num, c, ln, s = _tag(data, 0)
    if num != 12 or ln != 4:
        return
    oid = struct.unpack("!I", data[s:s + 4])[0]
    instance = oid & 0x3FFFFF
    i = s + 4
    _max_apdu, i = _app_value(data, i)
    _seg, i = _app_value(data, i)
    vendor_id, i = _app_value(data, i)
    ctx.serves(ip, NAME)
    ctx.address(ip, "bacnet_device_instance", instance)
    ctx.tag(ip, "bacnet-device")
    if isinstance(vendor_id, int):
        ctx.identify(ip, "vendor", vendors.bacnet_vendor(vendor_id) or f"BACnet vendor {vendor_id}",
                     "bacnet:i-am", "medium")


def _store(ctx, ip, oid: int, prop: int, value) -> None:
    obj_type = oid >> 22
    if obj_type != 8:  # Device object only
        return
    field = PROPS.get(prop)
    src = "bacnet:read-property"
    if field == "vendor_id" and isinstance(value, int):
        ctx.identify(ip, "vendor", vendors.bacnet_vendor(value) or f"BACnet vendor {value}", src)
    elif field == "application_software":
        ctx.identify(ip, "firmware", value, src, "medium")
    elif field in ("vendor", "model", "firmware", "name", "location"):
        ctx.identify(ip, field, value, src)
    elif field == "description":
        ctx.identify(ip, "product_name", value, src, "low")


def _read_property_ack(ctx, ip, body: bytes) -> None:
    num, c, ln, s = _tag(body, 0)
    oid = struct.unpack("!I", body[s:s + 4])[0]
    i = s + 4
    num, c, ln, s = _tag(body, i)
    prop = _uint(body[s:s + ln])
    i = s + ln
    num, c, ln, s = _tag(body, i)
    if num == 2 and c and ln not in (6, 7):  # array index
        i = s + ln
        num, c, ln, s = _tag(body, i)
    if num == 3 and ln == 6:
        value, _ = _app_value(body, s)
        _store(ctx, ip, oid, prop, value)


def _rpm_ack(ctx, ip, body: bytes) -> None:
    i = 0
    while i < len(body):
        num, c, ln, s = _tag(body, i)
        if num != 0 or not c:
            return
        oid = struct.unpack("!I", body[s:s + 4])[0]
        i = s + 4
        num, c, ln, s = _tag(body, i)  # opening [1]
        if not (num == 1 and ln == 6):
            return
        i = s
        while i < len(body):
            num, c, ln, s = _tag(body, i)
            if num == 1 and c and ln == 7:
                i = s
                break
            prop = _uint(body[s:s + ln])  # [2] property identifier
            i = s + ln
            num, c, ln, s = _tag(body, i)
            if num == 3 and c and ln not in (6, 7):
                i = s + ln
                num, c, ln, s = _tag(body, i)
            if num == 4 and ln == 6:  # property value
                value, _ = _app_value(body, s)
                _store(ctx, ip, oid, prop, value)
                i = _skip_to_closing(body, s, 4)
            elif num == 5 and ln == 6:  # property access error
                i = _skip_to_closing(body, s, 5)
            else:
                return


REGISTRY.register(ProtocolParser(NAME, [("udp", 47808)], parse, is_response=is_response,
                                 description="BACnet/IP (I-Am, ReadProperty/RPM device properties)"))
