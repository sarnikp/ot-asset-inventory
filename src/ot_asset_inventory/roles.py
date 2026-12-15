"""Heuristic role and Purdue-level inference from what each asset did on the wire.

Every rule writes a short human-readable reason, so an analyst can see *why*
a host was called an engineering workstation instead of trusting a label.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .inventory import Inventory

CONTROLLER_PROTOCOLS = {"modbus", "s7comm", "enip", "omron-fins", "melsec", "ge-srtp",
                        "pcworx", "codesys", "proconos", "profinet-dcp"}
FIELD_PROTOCOLS = {"dnp3", "iec104"}
BMS_PROTOCOLS = {"bacnet", "niagara-fox"}


def infer_roles(inv: "Inventory") -> None:
    for a in inv.assets.values():
        served = a.served
        used = a.consumed
        tags = a.tags
        ops = a.ops_sent
        eng = any(t.startswith("engineering-protocol:") for t in tags) or ops.get("program", 0) > 0
        dev_type = (a.identity.get("device_type") or "").lower()

        if "IO-Controller" in (a.identity.get("device_type") or ""):
            role, reason, level = "PLC / controller", "PROFINET DCP role IO-Controller", "1"
        elif served & CONTROLLER_PROTOCOLS and ("plc" in dev_type or "controller" in dev_type
                                                 or a.identity.get("part_number")
                                                 or served & {"s7comm"}):
            role = "PLC / controller"
            reason = f"answers {', '.join(sorted(served & CONTROLLER_PROTOCOLS))}"
            level = "1"
        elif "dnp3-outstation" in tags or "iec104-controlled-station" in tags:
            role, reason, level = "RTU / outstation", "responds as DNP3 outstation / IEC-104 controlled station", "1"
        elif "bacnet-device" in tags or served & BMS_PROTOCOLS:
            role, reason, level = "BMS controller", "announces itself as a BACnet device", "1"
        elif "profinet-device" in tags or "IO-Device" in (a.identity.get("device_type") or ""):
            role, reason, level = "Field I/O device", "PROFINET IO-Device", "0"
        elif served & CONTROLLER_PROTOCOLS:
            role = "PLC / controller"
            reason = f"answers {', '.join(sorted(served & CONTROLLER_PROTOCOLS))}"
            level = "1"
        elif "opcua" in served:
            role, reason, level = "OPC UA server (SCADA / historian / gateway)", "answers OPC UA", "3"
        elif eng:
            role = "Engineering workstation"
            reason = "sends programming / configuration requests (" + ", ".join(
                sorted(t.split(":", 1)[1] for t in tags if t.startswith("engineering-protocol:")) or ["program ops"]) + ")"
            level = "2"
        elif "dnp3-master" in tags or "iec104-controlling-station" in tags:
            role, reason, level = "SCADA master", "polls outstations (DNP3 / IEC-104)", "2"
        elif used & (CONTROLLER_PROTOCOLS | BMS_PROTOCOLS) and (ops.get("write", 0) or ops.get("read", 0)):
            role = "HMI / SCADA client"
            reason = f"polls controllers over {', '.join(sorted(used))}"
            level = "2"
        elif used == {"opcua"} or "opcua-client" in tags:
            role, reason, level = "OPC UA client", "connects to OPC UA servers", "3"
        elif used:
            role, reason, level = "OT client", f"talks {', '.join(sorted(used))}", None
        else:
            role, reason, level = "unknown", "no OT behaviour observed", None

        # A host that both programs PLCs and serves OPC UA is still worth flagging.
        if eng and role not in ("Engineering workstation",):
            tags.add("engineering-activity")
        a.role, a.role_reason = role, reason
        a.purdue_level = f"L{level} (inferred)" if level is not None else None
