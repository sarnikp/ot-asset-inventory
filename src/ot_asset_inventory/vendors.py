"""Vendor lookup tables (MAC OUI, ODVA CIP vendor IDs, BACnet vendor IDs).

The tables in ./data were extracted from Wireshark's public registries
(see data/README.md for provenance) by tools/extract_tables.py.
"""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Optional


@lru_cache(maxsize=None)
def _table(name: str) -> dict[str, str]:
    with resources.files(__package__).joinpath("data", name).open("r", encoding="utf-8") as fh:
        return json.load(fh)


def oui_vendor(mac: str) -> Optional[str]:
    return _table("ics_oui.json").get(mac[:8].upper())


def cip_vendor(vendor_id: int) -> Optional[str]:
    return _table("cip_vendors.json").get(str(vendor_id))


def cip_device_type(code: int) -> Optional[str]:
    return _table("cip_device_types.json").get(str(code))


def bacnet_vendor(vendor_id: int) -> Optional[str]:
    return _table("bacnet_vendors.json").get(str(vendor_id))


# A short, hand-checked list of PROFINET vendor IDs (PI organisation registry).
PROFINET_VENDORS = {
    0x002A: "Siemens AG",
    0x00B0: "Phoenix Contact",
}


def profinet_vendor(vendor_id: int) -> Optional[str]:
    return PROFINET_VENDORS.get(vendor_id)
