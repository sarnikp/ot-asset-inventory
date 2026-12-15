"""Protocol parsers. Each module registers a ProtocolParser in REGISTRY."""
from __future__ import annotations

import struct
from typing import Callable, Optional

from ..packets import Packet


class ProtocolParser:
    def __init__(self, name: str, ports: list[tuple[str, int]],
                 parse: Callable, is_response: Optional[Callable[[Packet], bool]] = None,
                 description: str = ""):
        self.name = name
        self.ports = ports
        self._parse = parse
        self._is_response = is_response
        self.description = description

    def parse(self, ctx, pkt: Packet) -> bool:
        try:
            return bool(self._parse(ctx, pkt))
        except (IndexError, ValueError, UnicodeDecodeError, KeyError, struct.error):
            # Truncated or malformed traffic must never stop an inventory run.
            return False

    def is_response(self, pkt: Packet) -> bool:
        if self._is_response is None:
            return False
        try:
            return self._is_response(pkt)
        except (IndexError, ValueError, struct.error):
            return False


class Registry:
    def __init__(self):
        self._by_name: dict[str, ProtocolParser] = {}
        self._by_port: dict[tuple[str, int], ProtocolParser] = {}

    def register(self, parser: ProtocolParser) -> ProtocolParser:
        self._by_name[parser.name] = parser
        for key in parser.ports:
            self._by_port[key] = parser
        return parser

    def get(self, name: str) -> Optional[ProtocolParser]:
        return self._by_name.get(name)

    def by_port(self, transport: Optional[str], port: Optional[int]) -> Optional[ProtocolParser]:
        if transport is None or port is None:
            return None
        return self._by_port.get((transport, port))

    def names(self) -> list[str]:
        return sorted(self._by_name)

    def __iter__(self):
        return iter(self._by_name.values())


REGISTRY = Registry()

# Import for side effects (registration). Order is not significant.
from . import modbus, dnp3, s7comm, enip, bacnet, opcua, profinet, iec104, others  # noqa: E402,F401
