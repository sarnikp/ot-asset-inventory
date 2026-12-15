"""Data model: assets, communication edges and the evidence that backs them."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Optional

# Identity attributes we try to fill. Order matters for CSV output.
IDENTITY_FIELDS = (
    "vendor",
    "model",
    "product_name",
    "part_number",
    "product_code",
    "device_type",
    "firmware",
    "hardware_version",
    "serial_number",
    "name",
    "plant_id",
    "location",
    "application_uri",
)

# Confidence ranks: protocol-level self identification beats MAC OUI guesses.
CONFIDENCE = {"low": 1, "medium": 2, "high": 3}


@dataclass
class Evidence:
    field: str
    value: str
    source: str
    confidence: str
    ts: float

    def as_dict(self) -> dict[str, Any]:
        return {"field": self.field, "value": self.value, "source": self.source,
                "confidence": self.confidence, "ts": round(self.ts, 6)}


@dataclass
class Asset:
    key: str
    ip: Optional[str] = None
    macs: set[str] = field(default_factory=set)
    mac_vendor: Optional[str] = None
    vlans: set[int] = field(default_factory=set)
    identity: dict[str, str] = field(default_factory=dict)
    _identity_conf: dict[str, int] = field(default_factory=dict, repr=False)
    evidence: list[Evidence] = field(default_factory=list)
    served: set[str] = field(default_factory=set)      # protocols this asset answers on
    consumed: set[str] = field(default_factory=set)    # protocols this asset initiates
    protocol_addrs: dict[str, set[str]] = field(default_factory=dict)  # e.g. dnp3 -> {"10"}
    tags: set[str] = field(default_factory=set)
    ops_sent: Counter = field(default_factory=Counter)  # category -> count (as client)
    ttls: Counter = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    packets: int = 0
    bytes: int = 0
    role: str = "unknown"
    role_reason: str = ""
    purdue_level: Optional[str] = None

    def seen(self, ts: float, size: int) -> None:
        self.packets += 1
        self.bytes += size
        if self.first_seen is None or ts < self.first_seen:
            self.first_seen = ts
        if self.last_seen is None or ts > self.last_seen:
            self.last_seen = ts

    def set_identity(self, name: str, value: Any, source: str, confidence: str, ts: float) -> None:
        if value is None:
            return
        value = str(value).strip().strip("\x00").strip()
        if not value:
            return
        rank = CONFIDENCE[confidence]
        if not any(e.field == name and e.value == value and e.source == source for e in self.evidence):
            self.evidence.append(Evidence(name, value, source, confidence, ts))
        if rank >= self._identity_conf.get(name, 0):
            self.identity[name] = value
            self._identity_conf[name] = rank

    @property
    def os_guess(self) -> Optional[str]:
        if not self.ttls:
            return None
        ttl = self.ttls.most_common(1)[0][0]
        if ttl > 128:
            return "network device / RTOS (initial TTL 255)"
        if ttl > 64:
            return "Windows (initial TTL 128)"
        if ttl > 32:
            return "Linux / embedded (initial TTL 64)"
        return "embedded (initial TTL 32)"

    @property
    def confidence(self) -> str:
        best = max(self._identity_conf.values(), default=0)
        return {3: "high", 2: "medium", 1: "low"}.get(best, "none")

    def as_dict(self) -> dict[str, Any]:
        return {
            "asset_id": self.key,
            "ip": self.ip,
            "macs": sorted(self.macs),
            "mac_vendor": self.mac_vendor,
            "vlans": sorted(self.vlans),
            "role": self.role,
            "role_reason": self.role_reason,
            "purdue_level": self.purdue_level,
            **{k: self.identity.get(k) for k in IDENTITY_FIELDS},
            "identity_confidence": self.confidence,
            "os_guess": self.os_guess,
            "protocols_served": sorted(self.served),
            "protocols_used": sorted(self.consumed),
            "protocol_addresses": {k: sorted(v) for k, v in sorted(self.protocol_addrs.items())},
            "operations_sent": dict(sorted(self.ops_sent.items())),
            "tags": sorted(self.tags),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "packets": self.packets,
            "bytes": self.bytes,
            "evidence": [e.as_dict() for e in self.evidence],
        }


@dataclass
class Edge:
    src: str
    dst: str
    protocol: str
    transport: str
    port: Optional[int]
    packets: int = 0
    bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    operations: Counter = field(default_factory=Counter)  # e.g. "read" / "write" / "program"
    functions: Counter = field(default_factory=Counter)   # protocol specific names

    def seen(self, ts: float, size: int) -> None:
        self.packets += 1
        self.bytes += size
        if self.first_seen is None or ts < self.first_seen:
            self.first_seen = ts
        if self.last_seen is None or ts > self.last_seen:
            self.last_seen = ts

    def as_dict(self) -> dict[str, Any]:
        return {
            "src": self.src, "dst": self.dst, "protocol": self.protocol,
            "transport": self.transport, "port": self.port,
            "packets": self.packets, "bytes": self.bytes,
            "first_seen": self.first_seen, "last_seen": self.last_seen,
            "operations": dict(sorted(self.operations.items())),
            "functions": dict(self.functions.most_common()),
        }
