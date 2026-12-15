#!/usr/bin/env python3
"""Rebuild the vendor lookup tables from a Wireshark source checkout.

    python tools/extract_tables.py <wireshark-src> src/ot_asset_inventory/data

Expects packet-cip.c, data-bacnet.c and manuf-data.c in <wireshark-src> (flat
directory) - fetch them from epan/ and epan/dissectors/ of the Wireshark repo.
"""
import json, re, sys
src, out = sys.argv[1], sys.argv[2]
def table(path, name):
    text = open(path, encoding="utf-8", errors="replace").read()
    start = text.index(name + "[] = {")
    body = text[start:text.index("};", start)]
    res = {}
    for m in re.finditer(r'\{\s*(0x[0-9A-Fa-f]+|\d+)\s*,\s*"((?:[^"\\]|\\.)*)"\s*\}', body):
        res[str(int(m.group(1), 0))] = m.group(2).replace('\\"', '"')
    return res
cip = {k: v for k, v in table(f"{src}/packet-cip.c", "cip_vendor_vals").items() if v != "Reserved"}
dev = table(f"{src}/packet-cip.c", "cip_devtype_vals")
bac = table(f"{src}/data-bacnet.c", "BACnetVendorIdentifiers")
KW = ["siemens","rockwell","allen-bradley","schneider","modicon","omron","mitsubishi","abb","honeywell","emerson",
      "yokogawa","ge fanuc","general electric","ge intelligent","phoenix contact","wago","beckhoff","moxa","hirschmann",
      "belden","b&r","bachmann","pilz","turck","sick ag","hms ","anybus","prosoft","red lion","digi international",
      "westermo","schweitzer","sel ","johnson controls","trane","tridium","delta controls","automated logic","danfoss",
      "festo","endress","krohne","vega ","pepperl","balluff","ifm ","lenze","sew-eurodrive","eaton","hitachi","fuji electric",
      "keyence","yaskawa","bosch rexroth","rexroth","weidm","lantronix","advantech","opto 22","kepware","ruggedcom",
      "inductive automation","telemecanique","national instruments","schneider","codesys","3s-smart","softing","helmholz","janitza","semikron","woodward","triconex",
      "valmet","metso","foxboro","invensys","aveva","wonderware","landis","itron","sensus","nr electric","sifang","nari"]
text = open(f"{src}/manuf-data.c", encoding="utf-8", errors="replace").read()
oui = {}
for m in re.finditer(r'\{ \{ 0x([0-9A-F]{2}), 0x([0-9A-F]{2}), 0x([0-9A-F]{2}) \}, "[^"]*",\s*"((?:[^"\\]|\\.)*)" \}', text):
    name = m.group(4)
    low = name.lower()
    if any(k in low for k in KW):
        oui[f"{m.group(1)}:{m.group(2)}:{m.group(3)}"] = name.strip().rstrip(",")
for fn, d in [("cip_vendors.json", cip), ("cip_device_types.json", dev), ("bacnet_vendors.json", bac), ("ics_oui.json", oui)]:
    json.dump(d, open(f"{out}/{fn}", "w"), indent=0, sort_keys=True, ensure_ascii=False)
    print(fn, len(d))
