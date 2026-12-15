"""Passive live capture on Linux using an AF_PACKET socket (receive only).

The socket is opened for reading; this module never calls send(). For other
platforms, pipe a capture tool into the analyzer instead:

    tcpdump -i eth0 -U -w - | ot-inventory analyze - -o out/
"""
from __future__ import annotations

import socket
import sys
import time
from typing import Iterator, Optional

from .packets import LINKTYPE_ETHERNET, Frame

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_MR_PROMISC = 1


def capture(interface: str, duration: Optional[float] = None, count: Optional[int] = None,
            promiscuous: bool = True) -> Iterator[Frame]:
    if not sys.platform.startswith("linux"):
        raise OSError("live capture is Linux-only; pipe tcpdump/dumpcap output into 'analyze -' instead")
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
    try:
        sock.bind((interface, 0))
        if promiscuous:
            import struct
            ifindex = socket.if_nametoindex(interface)
            mreq = struct.pack("iHH8s", ifindex, PACKET_MR_PROMISC, 0, b"")
            sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)
        sock.settimeout(1.0)
        end = time.time() + duration if duration else None
        seen = 0
        while True:
            if end is not None and time.time() >= end:
                return
            if count is not None and seen >= count:
                return
            try:
                data = sock.recv(65535)
            except socket.timeout:
                continue
            seen += 1
            yield Frame(time.time(), LINKTYPE_ETHERNET, data)
    finally:
        sock.close()
