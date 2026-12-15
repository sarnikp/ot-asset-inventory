"""Minimal, dependency-free readers for pcap / pcapng and L2-L4 decoding.

Only what an asset inventory needs: Ethernet (+802.1Q), ARP, IPv4, TCP and UDP.
Everything is read-only; nothing here ever writes to the network.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import BinaryIO, Iterator, Optional

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113

ETH_IPV4 = 0x0800
ETH_ARP = 0x0806
ETH_VLAN = 0x8100
ETH_PROFINET = 0x8892


@dataclass
class Frame:
    ts: float
    linktype: int
    data: bytes


@dataclass
class Packet:
    ts: float
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    vlan: Optional[int] = None
    ethertype: Optional[int] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    ttl: Optional[int] = None
    proto: Optional[str] = None  # "tcp" | "udp" | "arp" | other
    sport: Optional[int] = None
    dport: Optional[int] = None
    tcp_flags: int = 0
    payload: bytes = b""
    # ARP specifics
    arp_sender_ip: Optional[str] = None
    arp_sender_mac: Optional[str] = None


def mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def ip_str(b: bytes) -> str:
    return ".".join(str(x) for x in b)


class PcapError(ValueError):
    pass


def read_frames(fh: BinaryIO) -> Iterator[Frame]:
    """Yield frames from a classic pcap or a pcapng stream."""
    magic = fh.read(4)
    if len(magic) < 4:
        return
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _read_pcapng(fh, magic)
        return
    endian = {
        b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
        b"\xa1\xb2\xc3\xd4": (">", 1e-6),
        b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
        b"\xa1\xb2\x3c\x4d": (">", 1e-9),
    }.get(magic)
    if endian is None:
        raise PcapError("not a pcap or pcapng file")
    e, scale = endian
    hdr = fh.read(20)
    if len(hdr) < 20:
        raise PcapError("truncated pcap header")
    _vmaj, _vmin, _tz, _sig, _snap, linktype = struct.unpack(e + "HHiIII", hdr)
    linktype &= 0x0FFFFFFF
    while True:
        rec = fh.read(16)
        if len(rec) < 16:
            return
        sec, frac, incl, _orig = struct.unpack(e + "IIII", rec)
        data = fh.read(incl)
        if len(data) < incl:
            return
        yield Frame(sec + frac * scale, linktype, data)


def _read_pcapng(fh: BinaryIO, first: bytes) -> Iterator[Frame]:
    e = "<"
    interfaces: list[tuple[int, float]] = []
    block_type = struct.unpack("<I", first)[0]
    pending_type: Optional[int] = block_type
    while True:
        if pending_type is None:
            raw = fh.read(4)
            if len(raw) < 4:
                return
            btype_raw = raw
        else:
            btype_raw = struct.pack("<I", pending_type)
            pending_type = None
        blen_raw = fh.read(4)
        if len(blen_raw) < 4:
            return
        if btype_raw == b"\x0a\x0d\x0d\x0a":
            bom = fh.read(4)
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(e + "I", blen_raw)[0]
            fh.read(blen - 12)
            interfaces = []
            continue
        btype = struct.unpack(e + "I", btype_raw)[0]
        blen = struct.unpack(e + "I", blen_raw)[0]
        if blen < 12:
            raise PcapError("corrupt pcapng block")
        body = fh.read(blen - 8)
        if len(body) < blen - 8:
            return
        body = body[:-4]
        if btype == 1:  # Interface Description Block
            linktype = struct.unpack(e + "H", body[:2])[0]
            tsres = 1e-6
            opts = body[8:]
            i = 0
            while i + 4 <= len(opts):
                code, olen = struct.unpack(e + "HH", opts[i:i + 4])
                if code == 0:
                    break
                if code == 9 and olen >= 1:
                    v = opts[i + 4]
                    tsres = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                i += 4 + ((olen + 3) & ~3)
            interfaces.append((linktype, tsres))
        elif btype == 6:  # Enhanced Packet Block
            ifid, tsh, tsl, caplen, _orig = struct.unpack(e + "IIIII", body[:20])
            linktype, tsres = interfaces[ifid] if ifid < len(interfaces) else (LINKTYPE_ETHERNET, 1e-6)
            yield Frame(((tsh << 32) | tsl) * tsres, linktype, body[20:20 + caplen])
        elif btype == 3:  # Simple Packet Block
            linktype, _ = interfaces[0] if interfaces else (LINKTYPE_ETHERNET, 1e-6)
            yield Frame(0.0, linktype, body[4:])


def decode(frame: Frame) -> Optional[Packet]:
    """Decode a frame into a Packet. Returns None if it is not understood."""
    d = frame.data
    p = Packet(ts=frame.ts)
    if frame.linktype == LINKTYPE_ETHERNET:
        if len(d) < 14:
            return None
        p.dst_mac, p.src_mac = mac_str(d[0:6]), mac_str(d[6:12])
        et = struct.unpack("!H", d[12:14])[0]
        off = 14
        while et in (ETH_VLAN, 0x88A8) and len(d) >= off + 4:
            tci, et = struct.unpack("!HH", d[off:off + 4])
            p.vlan = tci & 0x0FFF
            off += 4
        p.ethertype = et
        l3 = d[off:]
    elif frame.linktype == LINKTYPE_LINUX_SLL:
        if len(d) < 16:
            return None
        if struct.unpack("!H", d[4:6])[0] == 6:
            p.src_mac = mac_str(d[6:12])
        et = struct.unpack("!H", d[14:16])[0]
        p.ethertype = et
        l3 = d[16:]
    elif frame.linktype == LINKTYPE_RAW:
        et = ETH_IPV4 if d[:1] and d[0] >> 4 == 4 else 0
        p.ethertype = et
        l3 = d
    else:
        return None

    if et == ETH_ARP:
        if len(l3) >= 28 and l3[4] == 6 and l3[5] == 4:
            p.proto = "arp"
            p.arp_sender_mac = mac_str(l3[8:14])
            p.arp_sender_ip = ip_str(l3[14:18])
        return p
    if et == ETH_PROFINET:
        p.proto = "profinet"
        p.payload = l3
        return p
    if et != ETH_IPV4 or len(l3) < 20:
        return p
    ihl = (l3[0] & 0x0F) * 4
    total = struct.unpack("!H", l3[2:4])[0]
    p.ttl = l3[8]
    proto = l3[9]
    p.src_ip, p.dst_ip = ip_str(l3[12:16]), ip_str(l3[16:20])
    frag = struct.unpack("!H", l3[6:8])[0] & 0x1FFF
    l4 = l3[ihl:total] if total >= ihl else l3[ihl:]
    if frag:
        return p
    if proto == 6 and len(l4) >= 20:
        p.proto = "tcp"
        p.sport, p.dport = struct.unpack("!HH", l4[:4])
        doff = (l4[12] >> 4) * 4
        p.tcp_flags = l4[13]
        p.payload = l4[doff:]
    elif proto == 17 and len(l4) >= 8:
        p.proto = "udp"
        p.sport, p.dport = struct.unpack("!HH", l4[:4])
        p.payload = l4[8:]
    else:
        p.proto = str(proto)
    return p
