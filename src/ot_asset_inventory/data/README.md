# Lookup tables

| File | Contents | Source |
|---|---|---|
| `cip_vendors.json` | ODVA CIP vendor ID → name | Wireshark `epan/dissectors/packet-cip.c` (`cip_vendor_vals`) |
| `cip_device_types.json` | CIP device type code → name | Wireshark `epan/dissectors/packet-cip.c` (`cip_devtype_vals`) |
| `bacnet_vendors.json` | ASHRAE BACnet vendor ID → name | Wireshark `epan/dissectors/data-bacnet.c` (`BACnetVendorIdentifiers`) |
| `ics_oui.json` | MAC OUI (MA-L) → organisation, filtered to ICS/OT vendors | Wireshark `epan/manuf-data.c`, generated from the IEEE public OUI listing |
| `graph_template.html` | Template for the interactive network view | This project |

The tables are factual identifier registries published by ODVA, ASHRAE and the
IEEE. They were pulled from the Wireshark project (GPL-2.0-or-later), which
maintains them, by `tools/extract_tables.py` on 2026-12-15. To refresh them, run that script against a
Wireshark source checkout.
