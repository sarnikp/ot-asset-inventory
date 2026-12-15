"""OPC UA binary (TCP 4840): endpoint URLs, security policy, application descriptions."""
from __future__ import annotations

import struct

from . import REGISTRY, ProtocolParser

NAME = "opcua"

POLICY_PREFIX = "http://opcfoundation.org/UA/SecurityPolicy#"
WEAK_POLICIES = {"None", "Basic128Rsa15", "Basic256"}
APP_TYPES = {0: "Server", 1: "Client", 2: "ClientAndServer", 3: "DiscoveryServer"}
# Binary encoding NodeIds of a few service messages (namespace 0).
SERVICES = {428: "GetEndpointsRequest", 431: "GetEndpointsResponse",
            461: "CreateSessionRequest", 464: "CreateSessionResponse",
            467: "ActivateSessionRequest", 631: "ReadRequest", 673: "WriteRequest",
            527: "BrowseRequest", 787: "CreateSubscriptionRequest", 712: "CallRequest",
            422: "FindServersRequest", 425: "FindServersResponse"}
SERVICE_CAT = {"ReadRequest": "read", "WriteRequest": "write", "CallRequest": "control",
               "BrowseRequest": "discovery", "GetEndpointsRequest": "discovery",
               "FindServersRequest": "discovery", "CreateSubscriptionRequest": "read",
               "CreateSessionRequest": "other", "ActivateSessionRequest": "other"}


def _string(buf: bytes, i: int):
    n = struct.unpack("<i", buf[i:i + 4])[0]
    i += 4
    if n < 0:
        return None, i
    if n > len(buf) - i:
        raise ValueError("string overruns buffer")
    return buf[i:i + n].decode("utf-8", errors="replace"), i + n


def _chunks(payload: bytes):
    off = 0
    while off + 8 <= len(payload):
        mtype = payload[off:off + 3]
        size = struct.unpack("<I", payload[off + 4:off + 8])[0]
        if mtype not in (b"HEL", b"ACK", b"OPN", b"CLO", b"MSG", b"ERR", b"RHE") or size < 8:
            return
        yield mtype.decode(), payload[off:off + size]
        off += size


def parse(ctx, pkt) -> bool:
    found = False
    for mtype, chunk in _chunks(pkt.payload):
        found = True
        if mtype == "HEL" and len(chunk) >= 32:
            url, _ = _string(chunk, 28)
            ctx.address(ctx.server, "opcua_endpoint", url)
            ctx.operation("discovery", "Hello")
        elif mtype == "OPN" and len(chunk) >= 16:
            policy, i = _string(chunk, 12)
            if policy:
                short = policy.replace(POLICY_PREFIX, "")
                ctx.address(ctx.server, "opcua_security_policy", short)
                if short in WEAK_POLICIES:
                    ctx.tag(ctx.server, f"opcua-weak-policy:{short}")
                cert_len = struct.unpack("<i", chunk[i:i + 4])[0]
                if cert_len > 0 and ctx.from_server:
                    ctx.tag(ctx.server, "opcua-certificate-seen")
        elif mtype == "MSG":
            _msg(ctx, chunk)
    return found


def _msg(ctx, chunk: bytes) -> None:
    # header(8) channel(4) token(4) seq(4) request(4) then the type NodeId.
    body = chunk[24:]
    if len(body) < 4:
        return
    enc = body[0]
    if enc == 0x01:  # four-byte NodeId
        type_id = struct.unpack("<H", body[2:4])[0]
        rest = body[4:]
    elif enc == 0x00:
        type_id = body[1]
        rest = body[2:]
    else:
        return  # encrypted or unusual encoding: nothing to read passively
    name = SERVICES.get(type_id)
    if name and name.endswith("Request") and not ctx.from_server:
        ctx.operation(SERVICE_CAT.get(name, "other"), name)
    if name in ("CreateSessionRequest", "CreateSessionResponse", "GetEndpointsResponse",
                "FindServersResponse"):
        target = ctx.server if ctx.from_server else ctx.client
        _application_description(ctx, target, rest)


def _application_description(ctx, ip, buf: bytes) -> None:
    """Find the first ApplicationDescription (starts with an applicationUri string)."""
    i = 0
    while i + 8 < len(buf):
        n = struct.unpack("<i", buf[i:i + 4])[0]
        if 4 < n < 512 and buf[i + 4:i + 8] in (b"urn:", b"http"):
            try:
                app_uri, j = _string(buf, i)
                product_uri, j = _string(buf, j)
                mask = buf[j]
                j += 1
                if mask & 1:
                    _locale, j = _string(buf, j)
                text = None
                if mask & 2:
                    text, j = _string(buf, j)
                app_type = struct.unpack("<I", buf[j:j + 4])[0]
            except (ValueError, IndexError, struct.error):
                i += 1
                continue
            if app_type not in APP_TYPES:
                i += 1
                continue
            src = "opcua:application-description"
            ctx.identify(ip, "application_uri", app_uri, src)
            if product_uri:
                ctx.identify(ip, "product_name", product_uri, src, "medium")
            if text:
                ctx.identify(ip, "name", text, src, "medium")
            ctx.tag(ip, f"opcua-{APP_TYPES[app_type].lower()}")
            return
        i += 1


REGISTRY.register(ProtocolParser(NAME, [("tcp", 4840)], parse,
                                 description="OPC UA binary (endpoint, security policy, application description)"))
