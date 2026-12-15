import io
import struct

import pytest

from ot_asset_inventory.packets import PcapError, Frame, decode, read_frames
from conftest import SAMPLES


def frames(name):
    with open(SAMPLES / name, "rb") as fh:
        return list(read_frames(fh))


def test_pcap_and_pcapng_give_identical_frames():
    a, b = frames("riverside_plant.pcap"), frames("riverside_plant.pcapng")
    assert len(a) == len(b) > 100
    assert [f.data for f in a] == [f.data for f in b]
    assert all(abs(x.ts - y.ts) < 1e-5 for x, y in zip(a, b))


def test_rejects_non_capture():
    with pytest.raises(PcapError):
        list(read_frames(io.BytesIO(b"this is not a pcap file at all")))


def test_truncated_capture_stops_cleanly():
    data = (SAMPLES / "riverside_plant.pcap").read_bytes()
    for cut in (30, 100, len(data) // 2, len(data) - 3):
        list(read_frames(io.BytesIO(data[:cut])))


def test_decode_vlan_tcp():
    payload = b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x01"
    tcp = struct.pack("!HHIIBBHHH", 50000, 502, 1, 0, 0x50, 0x18, 1000, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0,
                     bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])) + tcp
    eth = bytes(6) + bytes([2, 0, 0, 0, 0, 1]) + struct.pack("!HHH", 0x8100, 42, 0x0800) + ip
    p = decode(Frame(0.0, 1, eth))
    assert (p.vlan, p.src_ip, p.dst_ip, p.proto, p.dport, p.payload) == (42, "10.0.0.1", "10.0.0.2", "tcp", 502, payload)
