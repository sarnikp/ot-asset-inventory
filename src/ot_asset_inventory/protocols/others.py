"""Port-only identification for common OT protocols without a deep parser (yet).

These still create assets and edges in the communication map, so nothing OT on
the wire is silently dropped. Each one is a good first contribution target.
"""
from __future__ import annotations

from . import REGISTRY, ProtocolParser

PORT_ONLY = {
    "omron-fins": [("udp", 9600), ("tcp", 9600)],
    "melsec": [("tcp", 5007), ("udp", 5006)],
    "ge-srtp": [("tcp", 18245)],
    "hart-ip": [("tcp", 5094), ("udp", 5094)],
    "niagara-fox": [("tcp", 1911), ("tcp", 4911)],
    "pcworx": [("tcp", 1962)],
    "codesys": [("tcp", 1217), ("tcp", 2455), ("tcp", 11740)],
    "proconos": [("tcp", 20547)],
    "mqtt": [("tcp", 1883), ("tcp", 8883)],
}


def _noop(ctx, pkt) -> bool:
    return True


for _name, _ports in PORT_ONLY.items():
    if _ports:
        REGISTRY.register(ProtocolParser(_name, _ports, _noop, description=f"{_name} (port-based)"))
