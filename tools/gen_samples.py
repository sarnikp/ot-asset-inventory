#!/usr/bin/env python3
"""Generate the synthetic sample captures in samples/.

Everything here is fabricated for a fictional plant ("Riverside water
treatment"). No real customer traffic. Packets are built byte-by-byte from the
protocol specifications so the captures are reproducible and license-clean;
they open normally in Wireshark.

    python tools/gen_samples.py samples/
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

BASE_TS = 1765800000.0  # fixed so output is byte-for-byte reproducible


# --------------------------------------------------------------------- framing
def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def mac(s: str) -> bytes:
    return bytes(int(x, 16) for x in s.split(":"))


def ip(s: str) -> bytes:
    return bytes(int(x) for x in s.split("."))


def eth(dst: str, src: str, ethertype: int, payload: bytes, vlan: int | None = None) -> bytes:
    if vlan is not None:
        return mac(dst) + mac(src) + struct.pack("!HHH", 0x8100, vlan, ethertype) + payload
    return mac(dst) + mac(src) + struct.pack("!H", ethertype) + payload


def ipv4(src: str, dst: str, proto: int, payload: bytes, ttl: int, ident: int = 0) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident & 0xFFFF, 0x4000, ttl, proto, 0,
                      ip(src), ip(dst))
    hdr = hdr[:10] + struct.pack("!H", checksum(hdr)) + hdr[12:]
    return hdr + payload


def tcp(src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes) -> bytes:
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 64240, 0, 0)
    pseudo = ip(src) + ip(dst) + struct.pack("!BBH", 0, 6, len(hdr) + len(payload))
    c = checksum(pseudo + hdr + payload)
    return hdr[:16] + struct.pack("!H", c) + hdr[18:] + payload


def udp(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    pseudo = ip(src) + ip(dst) + struct.pack("!BBH", 0, 17, len(hdr) + len(payload))
    c = checksum(pseudo + hdr + payload) or 0xFFFF
    return hdr[:6] + struct.pack("!H", c) + payload


class Host:
    def __init__(self, name: str, addr: str, hw: str, ttl: int):
        self.name, self.ip, self.mac, self.ttl = name, addr, hw, ttl


class Capture:
    def __init__(self):
        self.frames: list[tuple[float, bytes]] = []
        self.t = BASE_TS
        self.ident = 1

    def add(self, frame: bytes, dt: float = 0.01) -> None:
        self.t += dt
        self.frames.append((self.t, frame))

    def ip_frame(self, a: Host, b: Host, proto: int, l4: bytes, dst_mac: str | None = None, vlan=None, dst_ip=None):
        self.ident += 1
        self.add(eth(dst_mac or b.mac, a.mac, 0x0800, ipv4(a.ip, dst_ip or b.ip, proto, l4, a.ttl, self.ident), vlan))

    def arp_reply(self, a: Host, b: Host) -> None:
        body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + mac(a.mac) + ip(a.ip) + mac(b.mac) + ip(b.ip)
        self.add(eth(b.mac, a.mac, 0x0806, body))

    def udp(self, a: Host, b: Host, sport: int, dport: int, payload: bytes, broadcast: str | None = None):
        dst_ip = broadcast or b.ip
        dst_mac = "ff:ff:ff:ff:ff:ff" if broadcast else b.mac
        self.ip_frame(a, b, 17, udp(a.ip, dst_ip, sport, dport, payload), dst_mac=dst_mac, dst_ip=dst_ip)

    def write_pcap(self, path: Path) -> None:
        with path.open("wb") as fh:
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, f in self.frames:
                sec = int(ts)
                usec = int(round((ts - sec) * 1e6))
                fh.write(struct.pack("<IIII", sec, usec, len(f), len(f)) + f)

    def write_pcapng(self, path: Path) -> None:
        def block(btype: int, body: bytes) -> bytes:
            body += b"\x00" * (-len(body) % 4)
            n = len(body) + 12
            return struct.pack("<II", btype, n) + body + struct.pack("<I", n)
        with path.open("wb") as fh:
            fh.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
            fh.write(block(1, struct.pack("<HHI", 1, 0, 65535)))
            for ts, f in self.frames:
                us = int(round(ts * 1e6))
                fh.write(block(6, struct.pack("<IIIII", 0, us >> 32, us & 0xFFFFFFFF, len(f), len(f)) + f))


class TcpSession:
    """A TCP conversation with handshake, data in both directions and teardown."""

    def __init__(self, cap: Capture, client: Host, server: Host, sport: int, dport: int):
        self.cap, self.c, self.s, self.sport, self.dport = cap, client, server, sport, dport
        self.cseq, self.sseq = 1000 + sport * 7, 50000 + dport * 3
        cap.ip_frame(client, server, 6, tcp(client.ip, server.ip, sport, dport, self.cseq, 0, 0x02, b""))
        cap.ip_frame(server, client, 6, tcp(server.ip, client.ip, dport, sport, self.sseq, self.cseq + 1, 0x12, b""))
        self.cseq += 1
        self.sseq += 1
        cap.ip_frame(client, server, 6, tcp(client.ip, server.ip, sport, dport, self.cseq, self.sseq, 0x10, b""))

    def request(self, data: bytes) -> None:
        self.cap.ip_frame(self.c, self.s, 6, tcp(self.c.ip, self.s.ip, self.sport, self.dport,
                                                 self.cseq, self.sseq, 0x18, data))
        self.cseq += len(data)

    def reply(self, data: bytes) -> None:
        self.cap.ip_frame(self.s, self.c, 6, tcp(self.s.ip, self.c.ip, self.dport, self.sport,
                                                 self.sseq, self.cseq, 0x18, data))
        self.sseq += len(data)

    def exchange(self, req: bytes, rsp: bytes) -> None:
        self.request(req)
        self.reply(rsp)

    def close(self) -> None:
        self.cap.ip_frame(self.c, self.s, 6, tcp(self.c.ip, self.s.ip, self.sport, self.dport,
                                                 self.cseq, self.sseq, 0x11, b""))
        self.cap.ip_frame(self.s, self.c, 6, tcp(self.s.ip, self.c.ip, self.dport, self.sport,
                                                 self.sseq, self.cseq + 1, 0x11, b""))


# ------------------------------------------------------------------ the plant
HMI = Host("hmi", "10.10.20.10", "02:00:00:20:00:10", 128)
EWS = Host("ews", "10.10.20.20", "02:00:00:20:00:20", 128)
SCADA = Host("scada-master", "10.10.20.30", "02:00:00:20:00:30", 64)
S7PLC = Host("s7-plc", "10.10.30.10", "00:1b:1b:30:00:10", 30)
ET200 = Host("et200sp", "10.10.30.11", "00:1b:1b:30:00:11", 64)
M340 = Host("m340", "10.10.30.20", "00:80:f4:30:00:20", 64)
CLX = Host("compactlogix", "10.10.30.30", "00:1d:9c:30:00:30", 64)
RTU = Host("rtu-dnp3", "10.10.40.5", "02:00:00:40:00:05", 64)
RTU104 = Host("rtu-104", "10.10.40.6", "02:00:00:40:00:06", 64)
BMS_CTL = Host("bacnet-ctl", "10.10.50.10", "02:00:00:50:00:10", 255)
BMS_WS = Host("bms-ws", "10.10.50.100", "02:00:00:50:01:00", 128)
UA_GW = Host("opcua-gw", "10.10.60.10", "02:00:00:60:00:10", 64)
HIST = Host("historian", "10.10.60.20", "02:00:00:60:00:20", 128)


# Modbus -------------------------------------------------------------------
def mbap(tid: int, unit: int, pdu: bytes) -> bytes:
    return struct.pack("!HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def modbus(cap: Capture) -> None:
    s = TcpSession(cap, HMI, M340, 49201, 502)
    objs = [(0, b"Schneider Electric"), (1, b"BMX P34 2020"), (2, b"v3.10"),
            (3, b"www.se.com"), (4, b"Modicon M340"), (5, b"BMX P34 2020")]
    body = b"".join(bytes([o, len(v)]) + v for o, v in objs)
    s.exchange(mbap(1, 255, bytes([0x2B, 0x0E, 0x01, 0x00])),
               mbap(1, 255, bytes([0x2B, 0x0E, 0x01, 0x83, 0x00, 0x00, len(objs)]) + body))
    for i in range(6):
        s.exchange(mbap(2 + i, 1, struct.pack("!BHH", 3, 0, 10)),
                   mbap(2 + i, 1, bytes([3, 20]) + bytes(20)))
    s.exchange(mbap(20, 1, struct.pack("!BHH", 6, 40, 1)), mbap(20, 1, struct.pack("!BHH", 6, 40, 1)))
    s.close()
    # The engineering workstation uses UMAS (FC 90) to read the PLC project info.
    e = TcpSession(cap, EWS, M340, 49710, 502)
    e.exchange(mbap(1, 0, bytes([0x5A, 0x00, 0x02])), mbap(1, 0, bytes([0x5A, 0x00, 0xFE]) + bytes(8)))
    e.close()


# S7comm --------------------------------------------------------------------
def tpkt(cotp: bytes) -> bytes:
    return struct.pack("!BBH", 3, 0, len(cotp) + 4) + cotp


def cotp_cr(src_tsap: bytes, dst_tsap: bytes) -> bytes:
    params = b"\xc0\x01\x0a" + b"\xc1\x02" + src_tsap + b"\xc2\x02" + dst_tsap
    body = b"\xe0\x00\x00\x00\x01\x00" + params
    return bytes([len(body)]) + body


def cotp_cc(src_tsap: bytes, dst_tsap: bytes) -> bytes:
    params = b"\xc0\x01\x0a" + b"\xc1\x02" + src_tsap + b"\xc2\x02" + dst_tsap
    body = b"\xd0\x00\x01\x00\x02\x00" + params
    return bytes([len(body)]) + body


DT = b"\x02\xf0\x80"


def s7_job(ref: int, param: bytes, data: bytes = b"") -> bytes:
    return tpkt(DT + struct.pack("!BBHHHH", 0x32, 1, 0, ref, len(param), len(data)) + param + data)


def s7_ack_data(ref: int, param: bytes, data: bytes = b"") -> bytes:
    return tpkt(DT + struct.pack("!BBHHHHBB", 0x32, 3, 0, ref, len(param), len(data), 0, 0) + param + data)


def s7_userdata(ref: int, param: bytes, data: bytes) -> bytes:
    return tpkt(DT + struct.pack("!BBHHHH", 0x32, 7, 0, ref, len(param), len(data)) + param + data)


def szl_request(ref: int, szl_id: int, index: int) -> bytes:
    param = bytes([0x00, 0x01, 0x12, 0x04, 0x11, 0x44, 0x01, 0x00])
    data = bytes([0xFF, 0x09]) + struct.pack("!HHH", 4, szl_id, index)
    return s7_userdata(ref, param, data)


def szl_response(ref: int, szl_id: int, rec_len: int, records: list[bytes]) -> bytes:
    param = bytes([0x00, 0x01, 0x12, 0x08, 0x12, 0x84, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00])
    szl = struct.pack("!HHHH", szl_id, 0, rec_len, len(records)) + b"".join(records)
    data = bytes([0xFF, 0x09]) + struct.pack("!H", len(szl)) + szl
    return s7_userdata(ref, param, data)


def s7(cap: Capture) -> None:
    def ident(index: int, order: str, bgtyp: int, ausbg: bytes, ausbe: bytes) -> bytes:
        return struct.pack("!H", index) + order.encode().ljust(20) + struct.pack("!H", bgtyp) + ausbg + ausbe

    def comp(index: int, text: str) -> bytes:
        return struct.pack("!H", index) + text.encode().ljust(32, b"\x00")

    # HMI: an OP connection reading process values.
    h = TcpSession(cap, HMI, S7PLC, 49300, 102)
    h.exchange(tpkt(cotp_cr(b"\x10\x00", b"\x02\x02")), tpkt(cotp_cc(b"\x10\x00", b"\x02\x02")))
    h.exchange(s7_job(1, bytes([0xF0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0xE0])),
               s7_ack_data(1, bytes([0xF0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0xF0])))
    read_item = bytes([0x12, 0x0A, 0x10, 0x02, 0x00, 0x10, 0x00, 0x01, 0x84, 0x00, 0x00, 0x00])
    for i in range(5):
        h.exchange(s7_job(2 + i, bytes([0x04, 0x01]) + read_item),
                   s7_ack_data(2 + i, bytes([0x04, 0x01]), bytes([0xFF, 0x04, 0x00, 0x80]) + bytes(16)))
    h.close()

    # Engineering workstation: PG connection, identity reads, then a block download.
    e = TcpSession(cap, EWS, S7PLC, 49800, 102)
    e.exchange(tpkt(cotp_cr(b"\x01\x00", b"\x01\x02")), tpkt(cotp_cc(b"\x01\x00", b"\x01\x02")))
    e.exchange(s7_job(1, bytes([0xF0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0xE0])),
               s7_ack_data(1, bytes([0xF0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0xF0])))
    e.exchange(szl_request(2, 0x0011, 0x0000), szl_response(2, 0x0011, 28, [
        ident(0x0001, "6ES7 315-2EH14-0AB0 ", 0, b"\x00\x0c", b"\x00\x00"),
        ident(0x0006, "6ES7 315-2EH14-0AB0 ", 0, b"\x00\x0c", b"\x00\x04"),
        ident(0x0007, "                    ", 0, b"V\x03", b"\x02\x06"),
    ]))
    e.exchange(szl_request(3, 0x001C, 0x0000), szl_response(3, 0x001C, 34, [
        comp(1, "PLC_INTAKE"), comp(2, "CPU 315-2 PN/DP"), comp(3, "RIVERSIDE-WTP"),
        comp(4, "Original Siemens Equipment"), comp(5, "S C-X4U421302009"),
        comp(7, "CPU 315-2 PN/DP"), comp(11, "Intake pump house"),
    ]))
    e.exchange(s7_job(4, bytes([0x1A, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09]) + b"_0800001P"),
               s7_ack_data(4, bytes([0x1A])))
    e.close()


# EtherNet/IP ----------------------------------------------------------------
def encap(cmd: int, data: bytes, session: int = 0) -> bytes:
    return struct.pack("<HHII8sI", cmd, len(data), session, 0, b"\x00" * 8, 0) + data


def enip(cap: Capture) -> None:
    # ListIdentity broadcast from the HMI, unicast reply from the controller.
    cap.udp(HMI, CLX, 50111, 44818, encap(0x63, b""), broadcast="10.10.30.255")
    name = b"1769-L33ER/A LOGIX5333ER"
    item = (struct.pack("<H", 1) + struct.pack(">HH4s8s", 2, 44818, ip(CLX.ip), b"\x00" * 8)
            + struct.pack("<HHHBBHI", 1, 14, 108, 32, 11, 0x0060, 0x60A1B2C3) + bytes([len(name)]) + name + b"\x03")
    cap.udp(CLX, HMI, 44818, 50111, encap(0x63, struct.pack("<HHH", 1, 0x0C, len(item)) + item))

    s = TcpSession(cap, HMI, CLX, 49400, 44818)
    s.exchange(encap(0x65, struct.pack("<HH", 1, 0)), encap(0x65, struct.pack("<HH", 1, 0), session=0x1234))
    tag = b"\x91\x08Tank1_Lv"
    read_tag = bytes([0x4C, len(tag) // 2]) + tag + struct.pack("<H", 1)
    ucmm = bytes([0x52, 0x02, 0x20, 0x06, 0x24, 0x01, 0x0A, 0xF0]) + struct.pack("<H", len(read_tag)) + read_tag \
        + bytes([0x01, 0x00, 0x01, 0x00])
    cpf = struct.pack("<IHH", 0, 10, 2) + struct.pack("<HH", 0, 0) + struct.pack("<HH", 0xB2, len(ucmm)) + ucmm
    for _ in range(4):
        s.exchange(encap(0x6F, cpf, 0x1234),
                   encap(0x6F, struct.pack("<IHH", 0, 10, 2) + struct.pack("<HH", 0, 0)
                         + struct.pack("<HH", 0xB2, 8) + bytes([0xCC, 0, 0, 0, 0xCA, 0, 0, 0]), 0x1234))
    write_tag = bytes([0x4D, len(tag) // 2]) + tag + struct.pack("<HH", 0xCA, 1) + struct.pack("<f", 3.5)
    cpf_w = struct.pack("<IHH", 0, 10, 2) + struct.pack("<HH", 0, 0) + struct.pack("<HH", 0xB2, len(write_tag)) + write_tag
    s.exchange(encap(0x6F, cpf_w, 0x1234),
               encap(0x6F, struct.pack("<IHH", 0, 10, 2) + struct.pack("<HH", 0, 0)
                     + struct.pack("<HH", 0xB2, 4) + bytes([0xCD, 0, 0, 0]), 0x1234))
    s.close()


# DNP3 -----------------------------------------------------------------------
def crc_dnp(data: bytes) -> bytes:
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return struct.pack("<H", ~crc & 0xFFFF)


def dnp3_frame(ctrl: int, dst: int, src: int, user: bytes) -> bytes:
    hdr = struct.pack("<BBBBHH", 0x05, 0x64, 5 + len(user), ctrl, dst, src)
    out = hdr + crc_dnp(hdr)
    for i in range(0, len(user), 16):
        blk = user[i:i + 16]
        out += blk + crc_dnp(blk)
    return out


def dnp3(cap: Capture) -> None:
    s = TcpSession(cap, SCADA, RTU, 49500, 20000)
    # Class 0123 integrity poll (Read, g60v1..v4) and responses.
    poll = bytes([0xC0, 0xC0, 0x01, 0x3C, 0x02, 0x06, 0x3C, 0x03, 0x06, 0x3C, 0x04, 0x06, 0x3C, 0x01, 0x06])
    rsp = bytes([0xC0, 0xC0, 0x81, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x03, 0x81, 0x81, 0x01, 0x81])
    for i in range(3):
        s.exchange(dnp3_frame(0xC4, 10, 1, poll), dnp3_frame(0x44, 1, 10, rsp))
    # Direct operate on a binary output (g12v1) - a control action.
    op = bytes([0xC1, 0xC1, 0x05, 0x0C, 0x01, 0x28, 0x01, 0x00, 0x00, 0x00, 0x03, 0x01, 0xE8, 0x03, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00])
    s.exchange(dnp3_frame(0xC4, 10, 1, op), dnp3_frame(0x44, 1, 10, bytes([0xC1, 0xC1, 0x81, 0x00, 0x00])))
    # Unsolicited response from the outstation.
    s.reply(dnp3_frame(0x44, 1, 10, bytes([0xC2, 0xF2, 0x82, 0x00, 0x00, 0x02, 0x01, 0x28, 0x01, 0x00, 0x00, 0x00, 0x81])))
    s.close()


# IEC 60870-5-104 ---------------------------------------------------------------
def iec104(cap: Capture) -> None:
    s = TcpSession(cap, SCADA, RTU104, 49600, 2404)
    s.exchange(bytes([0x68, 0x04, 0x07, 0x00, 0x00, 0x00]), bytes([0x68, 0x04, 0x0B, 0x00, 0x00, 0x00]))  # STARTDT
    gi = bytes([100, 0x01, 0x06, 0x00]) + struct.pack("<H", 7) + bytes([0, 0, 0, 20])
    s.exchange(bytes([0x68, 4 + len(gi), 0, 0, 0, 0]) + gi,
               bytes([0x68, 4 + len(gi), 0, 0, 2, 0]) + bytes([100, 0x01, 0x07, 0x00]) + struct.pack("<H", 7) + bytes([0, 0, 0, 20]))
    meas = bytes([13, 0x01, 0x03, 0x00]) + struct.pack("<H", 7) + bytes([0x01, 0x10, 0x00]) + struct.pack("<f", 4.2) + b"\x00"
    s.reply(bytes([0x68, 4 + len(meas), 2, 0, 2, 0]) + meas)
    sc = bytes([45, 0x01, 0x06, 0x00]) + struct.pack("<H", 7) + bytes([0x05, 0x20, 0x00, 0x81])
    s.exchange(bytes([0x68, 4 + len(sc), 2, 0, 4, 0]) + sc, bytes([0x68, 0x04, 0x01, 0x00, 0x04, 0x00]))
    s.close()


# BACnet/IP -------------------------------------------------------------------
def bvlc(func: int, npdu_apdu: bytes) -> bytes:
    return struct.pack("!BBH", 0x81, func, 4 + len(npdu_apdu)) + npdu_apdu


def bacnet_str(ctx_tag: int | None, text: str) -> bytes:
    raw = b"\x00" + text.encode()
    if len(raw) < 5:
        return bytes([0x70 | len(raw)]) + raw
    return bytes([0x75, len(raw)]) + raw


def bacnet(cap: Capture) -> None:
    npdu = b"\x01\x00"
    # Who-Is broadcast and I-Am reply (device 1001, vendor 5).
    cap.udp(BMS_WS, BMS_CTL, 47808, 47808, bvlc(0x0B, b"\x01\x20\xff\xff\x00\xff" + b"\x10\x08"),
            broadcast="10.10.50.255")
    oid_dev = struct.pack("!I", (8 << 22) | 1001)
    i_am = b"\x10\x00" + b"\xc4" + oid_dev + b"\x22\x05\xc4" + b"\x91\x00" + b"\x21\x05"
    cap.udp(BMS_CTL, BMS_WS, 47808, 47808, bvlc(0x0B, npdu + i_am), broadcast="10.10.50.255")
    # ReadPropertyMultiple for vendor-name, model-name, firmware-revision, object-name, location.
    props = [121, 70, 44, 77, 58]
    req = b"\x00\x05\x01\x0e" + b"\x0c" + oid_dev + b"\x1e" + b"".join(bytes([0x09, p]) for p in props) + b"\x1f"
    cap.udp(BMS_WS, BMS_CTL, 47808, 47808, bvlc(0x0A, b"\x01\x04" + req))
    values = {121: "Johnson Controls", 70: "MS-NAE5510-3", 44: "12.0.1.212", 77: "NAE-CHILLER-PLANT",
              58: "Admin building B1"}
    body = b"\x0c" + oid_dev + b"\x1e"
    for p in props:
        body += bytes([0x29, p]) + b"\x4e" + bacnet_str(None, values[p]) + b"\x4f"
    body += b"\x1f"
    cap.udp(BMS_CTL, BMS_WS, 47808, 47808, bvlc(0x0A, npdu + b"\x30\x01\x0e" + body))
    # A ReadProperty (present-value of analog-input 1) and a WriteProperty to a setpoint.
    ai1 = struct.pack("!I", (0 << 22) | 1)
    cap.udp(BMS_WS, BMS_CTL, 47808, 47808, bvlc(0x0A, b"\x01\x04" + b"\x00\x05\x02\x0c\x0c" + ai1 + b"\x19\x55"))
    cap.udp(BMS_CTL, BMS_WS, 47808, 47808,
            bvlc(0x0A, npdu + b"\x30\x02\x0c\x0c" + ai1 + b"\x19\x55\x3e\x44" + struct.pack("!f", 21.5) + b"\x3f"))
    av3 = struct.pack("!I", (2 << 22) | 3)
    cap.udp(BMS_WS, BMS_CTL, 47808, 47808,
            bvlc(0x0A, b"\x01\x04" + b"\x00\x05\x03\x0f\x0c" + av3 + b"\x19\x55\x3e\x44" + struct.pack("!f", 7.0) + b"\x3f"))
    cap.udp(BMS_CTL, BMS_WS, 47808, 47808, bvlc(0x0A, npdu + b"\x20\x03\x0f"))


# OPC UA ------------------------------------------------------------------------
def ua_str(s: str | None) -> bytes:
    if s is None:
        return struct.pack("<i", -1)
    b = s.encode()
    return struct.pack("<i", len(b)) + b


def ua_chunk(mtype: bytes, body: bytes) -> bytes:
    return mtype + b"F" + struct.pack("<I", 8 + len(body)) + body


def app_description(uri: str, product: str, name: str, app_type: int) -> bytes:
    return (ua_str(uri) + ua_str(product) + b"\x02" + ua_str(name) + struct.pack("<I", app_type)
            + ua_str(None) + ua_str(None) + struct.pack("<i", 0))


def ua_msg(type_id: int, body: bytes, seq: int) -> bytes:
    return ua_chunk(b"MSG", struct.pack("<IIII", 1, 1, seq, seq) + b"\x01\x00" + struct.pack("<H", type_id) + body)


UA_TIME = struct.pack("<q", 134100000000000000)  # fixed DateTime (100 ns since 1601)
EMPTY_EXT = b"\x00\x00\x00"  # ExtensionObject with null NodeId, no body


def ua_bytes(b: bytes | None) -> bytes:
    return struct.pack("<i", -1) if b is None else struct.pack("<i", len(b)) + b


def request_header(handle: int) -> bytes:
    return (b"\x00\x00" + UA_TIME + struct.pack("<II", handle, 0) + ua_str(None)
            + struct.pack("<I", 10000) + EMPTY_EXT)


def response_header(handle: int) -> bytes:
    return UA_TIME + struct.pack("<II", handle, 0) + b"\x00" + struct.pack("<i", -1) + EMPTY_EXT


def opcua(cap: Capture) -> None:
    s = TcpSession(cap, HIST, UA_GW, 49900, 4840)
    url = "opc.tcp://10.10.60.10:4840/riverside"
    s.exchange(ua_chunk(b"HEL", struct.pack("<IIIII", 0, 65536, 65536, 0, 0) + ua_str(url)),
               ua_chunk(b"ACK", struct.pack("<IIIII", 0, 65536, 65536, 0, 0)))
    policy = "http://opcfoundation.org/UA/SecurityPolicy#None"
    asym = ua_str(policy) + ua_bytes(None) + ua_bytes(None)
    opn_req = (struct.pack("<I", 0) + asym + struct.pack("<II", 1, 1) + b"\x01\x00\xbe\x01"
               + request_header(1) + struct.pack("<III", 0, 0, 1) + ua_bytes(b"") + struct.pack("<I", 3600000))
    opn_rsp = (struct.pack("<I", 1) + asym + struct.pack("<II", 1, 1) + b"\x01\x00\xc1\x01"
               + response_header(1) + struct.pack("<I", 0) + struct.pack("<II", 1, 1) + UA_TIME
               + struct.pack("<I", 3600000) + ua_bytes(b""))
    s.exchange(ua_chunk(b"OPN", opn_req), ua_chunk(b"OPN", opn_rsp))
    client_desc = app_description("urn:riverside:historian", "urn:example:historian-collector",
                                  "Riverside Historian Collector", 1)
    server_desc = app_description("urn:riverside:opcua:gateway", "urn:example:ua-gateway",
                                  "Riverside UA Gateway", 0)
    create_req = (request_header(2) + client_desc + ua_str(None) + ua_str(url) + ua_str("historian-session")
                  + ua_bytes(b"\x11" * 32) + ua_bytes(None) + struct.pack("<dI", 1200000.0, 0))
    token_policy = ua_str("anonymous") + struct.pack("<I", 0) + ua_str(None) + ua_str(None) + ua_str(None)
    endpoint = (ua_str(url) + server_desc + ua_bytes(None) + struct.pack("<I", 1) + ua_str(policy)
                + struct.pack("<i", 1) + token_policy
                + ua_str("http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary") + b"\x00")
    create_rsp = (response_header(2) + b"\x01\x01\x10\x27" + b"\x01\x01\x11\x27" + struct.pack("<d", 1200000.0)
                  + ua_bytes(b"\x22" * 32) + ua_bytes(None) + struct.pack("<i", 1) + endpoint
                  + struct.pack("<i", 0) + ua_str(None) + ua_bytes(None) + struct.pack("<I", 0))
    s.exchange(ua_msg(461, create_req, 2), ua_msg(464, create_rsp, 2))
    # Read the Value attribute (13) of ns=2;i=1001 and get a Double back.
    read_req = (struct.pack("<dI", 0.0, 0) + struct.pack("<i", 1) + b"\x01\x02\xe9\x03"
                + struct.pack("<I", 13) + ua_str(None) + struct.pack("<H", 0) + ua_str(None))
    read_rsp = struct.pack("<i", 1) + b"\x01\x0b" + struct.pack("<d", 4.2) + struct.pack("<i", -1)
    for i in range(4):
        s.exchange(ua_msg(631, request_header(3 + i) + read_req, 3 + i),
                   ua_msg(634, response_header(3 + i) + read_rsp, 3 + i))
    s.close()


# PROFINET DCP -----------------------------------------------------------------
def dcp_block(opt: int, sub: int, data: bytes, info: bool = True) -> bytes:
    payload = (b"\x00\x00" if info else b"") + data
    blk = bytes([opt, sub]) + struct.pack("!H", len(payload)) + payload
    return blk + (b"\x00" if len(payload) % 2 else b"")


def profinet(cap: Capture) -> None:
    ident = struct.pack("!HBBIHH", 0xFEFE, 5, 0, 0x1001, 1, 4) + b"\xff\xff\x00\x00"
    cap.add(eth("01:0e:cf:00:00:00", S7PLC.mac, 0x8892, ident.ljust(46, b"\x00")))
    blocks = (dcp_block(2, 1, b"ET200SP") + dcp_block(2, 2, b"et200sp-intake-1")
              + dcp_block(2, 3, struct.pack("!HH", 0x002A, 0x0313)) + dcp_block(2, 4, b"\x01\x00")
              + dcp_block(1, 2, ip(ET200.ip) + ip("255.255.255.0") + ip("10.10.30.1")))
    resp = struct.pack("!HBBIHH", 0xFEFF, 5, 1, 0x1001, 0, len(blocks)) + blocks
    cap.add(eth(S7PLC.mac, ET200.mac, 0x8892, resp))
    # A couple of cyclic RT frames from the IO device.
    for _ in range(2):
        cap.add(eth(S7PLC.mac, ET200.mac, 0x8892, struct.pack("!H", 0x8001) + bytes(40)), dt=0.001)


# ARP so MACs bind to IPs even for hosts that only receive.
def arp(cap: Capture) -> None:
    for h in (HMI, EWS, SCADA, S7PLC, M340, CLX, RTU, RTU104, BMS_CTL, BMS_WS, UA_GW, HIST):
        cap.arp_reply(h, HMI if h is not HMI else EWS)


SCENARIOS = {
    "modbus_device_id": [modbus],
    "s7comm_szl": [s7],
    "enip_list_identity": [enip],
    "dnp3_poll_operate": [dnp3],
    "iec104_interrogation": [iec104],
    "bacnet_device_props": [bacnet],
    "opcua_session": [opcua],
    "profinet_dcp": [profinet],
}


def main(outdir: str) -> None:
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    for name, steps in SCENARIOS.items():
        cap = Capture()
        for step in steps:
            step(cap)
        cap.write_pcap(out / f"{name}.pcap")
    plant = Capture()
    for step in (modbus, s7, enip, dnp3, iec104, bacnet, opcua, profinet, arp):
        step(plant)
    plant.write_pcap(out / "riverside_plant.pcap")
    plant.write_pcapng(out / "riverside_plant.pcapng")
    print(f"wrote {len(SCENARIOS) + 2} captures to {out}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "samples")
