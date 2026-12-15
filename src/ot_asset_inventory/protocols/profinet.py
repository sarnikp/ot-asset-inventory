"""PROFINET DCP (Ethertype 0x8892): Identify responses name and describe IO devices."""
from __future__ import annotations

import struct

from .. import vendors
from . import REGISTRY, ProtocolParser

NAME = "profinet-dcp"

ROLES = {0x01: "IO-Device", 0x02: "IO-Controller", 0x04: "IO-Multidevice", 0x08: "IO-Supervisor"}


def parse(ctx, pkt) -> bool:
    d = pkt.payload
    if len(d) < 12:
        return False
    frame_id = struct.unpack("!H", d[:2])[0]
    if frame_id not in (0xFEFD, 0xFEFE, 0xFEFF):
        # Cyclic real-time IO frames: just note the device speaks PROFINET RT.
        if 0x8000 <= frame_id < 0xC000 and pkt.src_mac:
            ctx.inv.mac_asset(pkt.src_mac).tags.add("profinet-rt")
            return True
        return False
    service_id, service_type = d[2], d[3]
    if frame_id == 0xFEFE and service_id == 5:
        if pkt.src_mac:
            a = ctx.inv.mac_asset(pkt.src_mac)
            a.tags.add("profinet-dcp-identify-sender")
            a.ops_sent["discovery"] += 1
        return True
    if not (service_id == 5 and service_type & 0x01 and frame_id == 0xFEFF):
        return True
    length = struct.unpack("!H", d[10:12])[0]
    blocks = d[12:12 + length]
    asset = ctx.inv.mac_asset(pkt.src_mac)
    src = "profinet:dcp-identify"
    i = 0
    ip = None
    found: dict[str, str] = {}
    while i + 4 <= len(blocks):
        opt, sub, blen = blocks[i], blocks[i + 1], struct.unpack("!H", blocks[i + 2:i + 4])[0]
        val = blocks[i + 4:i + 4 + blen]
        i += 4 + blen + (blen & 1)
        data = val[2:]  # skip BlockInfo
        if (opt, sub) == (2, 1):
            found["model"] = data.decode("latin-1").strip()
        elif (opt, sub) == (2, 2):
            found["name"] = data.decode("latin-1").strip()
        elif (opt, sub) == (2, 3) and len(data) >= 4:
            vid, did = struct.unpack("!HH", data[:4])
            found["vendor"] = vendors.profinet_vendor(vid) or f"PROFINET vendor 0x{vid:04x}"
            found["product_code"] = f"0x{vid:04x}:0x{did:04x}"
        elif (opt, sub) == (2, 4) and data:
            found["device_type"] = ", ".join(v for k, v in ROLES.items() if data[0] & k) or "unknown"
        elif (opt, sub) == (1, 2) and len(data) >= 12:
            ip = ".".join(str(b) for b in data[:4])
    if ip and ip != "0.0.0.0":
        ctx.inv._bind_mac(ip, pkt.src_mac, pkt.vlan)
        asset = ctx.inv.asset(ip)
    for k, v in found.items():
        asset.set_identity(k, v, src, "high", pkt.ts)
    asset.served.add(NAME)
    asset.tags.add("profinet-device")
    return True


REGISTRY.register(ProtocolParser(NAME, [], parse,
                                 description="PROFINET DCP Identify (name of station, vendor/device ID, role)"))
