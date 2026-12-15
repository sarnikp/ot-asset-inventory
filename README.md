# ot-asset-inventory

**Passive OT/ICS asset inventory from packet captures or a live interface.**
A modern, dependency-free successor to the ideas behind the archived NSA
[GRASSMARLIN](https://github.com/nsacyber/GRASSMARLIN): point it at a PCAP from
a SPAN port or TAP and it tells you which controllers, RTUs, HMIs and
engineering workstations are on the network, what they are (vendor, model, order
number, firmware, serial where the protocol reveals it), who talks to whom, and
which conversations carry writes, control commands or program downloads.

![Communication map generated from the sample plant capture](docs/network-graph.png)

> **Strictly passive.** The tool only reads frames that were already on the wire.
> It never sends, scans, replays or modifies traffic, so it is safe to run
> against production OT captures. A test (`test_package_never_transmits`)
> enforces that the package contains no send/connect calls.

## Why

You cannot defend what you don't know you have. In OT, active scanning can
crash fragile devices, so the first inventory usually comes from passive
traffic analysis. Commercial platforms do this well. Open-source options are
archived (GRASSMARLIN) or need a full Zeek/Suricata deployment. This tool is a
small, readable, scriptable middle ground that you can run on a laptop against a
PCAP during an assessment.

## What it extracts

| Protocol | Port / type | Identity it can recover | Behaviour it profiles |
|---|---|---|---|
| Modbus/TCP | tcp/502 | Vendor, product code, revision, model, product and application name (FC 43/14 Read Device ID), Report Server ID | Read / write / diagnostic function codes, Schneider UMAS (FC 90) programming |
| Siemens S7comm / S7comm-plus | tcp/102 | Order number (MLFB), firmware, hardware version (SZL 0x0011), PLC name, module, plant ID, serial number, location (SZL 0x001C), rack/slot, PG/OP connection type | Read/Write Var, block download/upload, PLC stop, SZL reads; S7comm-plus flags S7-1200/1500; ISO-session on 102 flagged as likely IEC 61850 MMS |
| EtherNet/IP + CIP | tcp+udp/44818, udp/2222 | Vendor (ODVA table), device type, product code, revision, serial, product name (ListIdentity) | CIP services incl. Read/Write Tag, Unconnected Send unwrapping, Start/Stop/Reset, implicit I/O |
| DNP3 | tcp+udp/20000 | Master / outstation link addresses | Read, Write, Select/Operate, Direct Operate, restarts, file ops, unsolicited responses |
| IEC 60870-5-104 | tcp/2404 | Common (ASDU) address, controlling vs controlled station | Interrogation, commands, parameter loads, file transfer |
| BACnet/IP | udp/47808 | Device instance and vendor (I-Am); vendor-name, model-name, firmware-revision, object-name, location (ReadProperty / ReadPropertyMultiple) | ReadProperty, WriteProperty, ReinitializeDevice, DeviceCommunicationControl... |
| OPC UA binary | tcp/4840 | Endpoint URL, application URI, product URI, application name (CreateSession / GetEndpoints) | Security policy (flags `None`, `Basic128Rsa15`, `Basic256`), Read/Write/Call/Browse |
| PROFINET DCP | ethertype 0x8892 | Name of station, device vendor/ID, device role, IP config (Identify response) | Identify requests, cyclic RT frames |
| Omron FINS, MELSEC, GE SRTP, HART-IP, Niagara Fox, PCWorx, CODESYS, ProConOS, MQTT | various | Port-based protocol tag only | Mapped in the communication graph |

On top of that, for every asset: MAC addresses with ICS-vendor OUI lookup
(Siemens, Rockwell, Schneider, ABB, Moxa, Phoenix Contact...), VLANs, an OS
family guess from the initial TTL, protocols served vs. used, first/last seen,
packet and byte counts, and an **evidence trail** that records which
protocol field produced each attribute and with what confidence.

### Roles and Purdue levels

Roles are inferred from behaviour, and each comes with the reason it was chosen:

- **PLC / controller** answers S7, Modbus, EtherNet/IP, or announces itself as a PROFINET IO-Controller
- **RTU / outstation** answers as a DNP3 outstation or IEC-104 controlled station
- **BMS controller** is a BACnet device
- **Field I/O device** is a PROFINET IO-Device
- **Engineering workstation** sends program downloads, PLC stop, UMAS, PG connections, CIP start/stop
- **SCADA master** polls DNP3 / IEC-104 outstations
- **HMI / SCADA client** reads/writes controllers without programming them
- **OPC UA server / client** are usually the gateway, historian or MES side

Each role maps to an inferred Purdue level (L0–L3), which drives the vertical
bands in the graph view. These are inferences, so the output labels them that way.

## Install

Python 3.9+ and nothing else (no scapy, no tshark).

```bash
git clone https://github.com/sarnikp/ot-asset-inventory
cd ot-asset-inventory
pip install .            # provides the `ot-inventory` command
# or run in place: PYTHONPATH=src python -m ot_asset_inventory ...
```

## Usage

```bash
# Analyse one or more captures (pcap or pcapng)
ot-inventory analyze samples/riverside_plant.pcap -o out/

# Read from stdin, e.g. live from tcpdump on any OS
tcpdump -i eth1 -U -w - 'not port 22' | ot-inventory analyze - -o out/

# Native passive sniffing on Linux (needs root / CAP_NET_RAW; receive-only socket)
sudo ot-inventory live -i eth1 --duration 300 -o out/

# Only some formats; include non-OT IT conversations in the map too
ot-inventory analyze capture.pcapng -f json -f html --include-non-ot

# What is supported
ot-inventory protocols
```

Console output for the bundled sample plant:

```
150 frames, 138 OT packets, 13 assets, 11 connections

ASSET         ROLE                              VENDOR                            MODEL / NAME                   FIRMWARE    PROTOCOLS
10.10.20.10   HMI / SCADA client                                                                                             enip,modbus,s7comm
10.10.20.20   Engineering workstation                                                                                        modbus,s7comm
10.10.20.30   SCADA master                                                                                                   dnp3,iec104
10.10.30.10   PLC / controller                  Siemens                           CPU 315-2 PN/DP                V3.2.6      s7comm
10.10.30.11   Field I/O device                  Siemens AG                        ET200SP                                    profinet-dcp
10.10.30.20   PLC / controller                  Schneider Electric                BMX P34 2020                   v3.10       modbus
10.10.30.30   PLC / controller                  Rockwell Automation/Allen-Bradle  1769-L33ER/A LOGIX5333ER       32.011      enip
10.10.40.5    RTU / outstation                                                                                               dnp3
10.10.40.6    RTU / outstation                                                                                               iec104
10.10.50.10   BMS controller                    Johnson Controls                  MS-NAE5510-3                   12.0.1.212  bacnet
10.10.50.100  HMI / SCADA client                                                                                             bacnet
10.10.60.10   OPC UA server (SCADA / historian                                    Riverside UA Gateway                       opcua
10.10.60.20   OPC UA client                                                       Riverside Historian Collector              opcua
```

## Outputs

| File | What it is |
|---|---|
| `inventory.json` | Full inventory: summary, assets (with evidence trail), connections (with operation and function counts) |
| `assets.csv` | One row per asset. Stable column set, good for spreadsheets and CMDB / vulnerability-matching imports |
| `connections.csv` | One row per client → server conversation, with read / write / program / control / diagnostic counts |
| `network.graphml` | For Gephi, yEd or Cytoscape |
| `network.html` | Self-contained interactive map (no CDN, works offline): Purdue bands, red dashed edges for write/program/control traffic, search, click for details |

See [`docs/example-output/`](docs/example-output/) for the files produced from the sample plant.

### Asset CSV columns

`asset_id, ip, mac, mac_vendor, vlan, role, purdue_level, vendor, model,
product_name, part_number, product_code, device_type, firmware,
hardware_version, serial_number, name, plant_id, location, application_uri,
identity_confidence, os_guess, protocols_served, protocols_used,
protocol_addresses, operations_sent, tags, first_seen, last_seen, packets, bytes`

Multi-valued cells use `;` as the separator.

## Sample captures

[`samples/`](samples/) holds synthetic captures of a fictional plant
("Riverside water treatment"), one per protocol plus a combined
`riverside_plant.pcap` / `.pcapng`. They are built byte by byte from the
protocol specs by [`tools/gen_samples.py`](tools/gen_samples.py), so they are
reproducible, contain no real customer data, and decode cleanly in Wireshark
(no expert errors). A test regenerates them and checks they match byte for byte.

For real-world traffic, public ICS PCAP collections (e.g. the 4SICS / Netresec
captures or `automayt/ICS-pcap`) work well. You can also capture your own from
a lab such as the companion `ot-lab-in-a-box` project.

## How it works

```
pcap / pcapng / AF_PACKET ─► packets.py (Ethernet, VLAN, ARP, IPv4, TCP/UDP, PROFINET)
                              │
                              ▼
                     inventory.py ── port registry ──► protocols/<proto>.py
                     (assets, edges,                    (identity + operations
                      MAC binding)                       via a small Context API)
                              │
                              ▼
                         roles.py (role + Purdue inference with reasons)
                              │
                              ▼
                        export.py (JSON, CSV, GraphML, HTML)
```

Adding a protocol means one file in `protocols/` that registers its ports and
a `parse(ctx, pkt)` function. Malformed traffic is caught per packet, so one
bad frame never stops a run. A fuzz test mutates every sample frame to check this.

## Limitations

- No TCP stream reassembly: messages split across segments are skipped (rare for
  ICS request/response traffic, but it happens with large S7 SZL lists).
- Identity depends on what was on the wire. If nobody asked the PLC for its SZL
  or Device ID during the capture, you get role and protocol, not firmware.
  Captures that include engineering activity or HMI start-up are the richest.
- Encrypted protocols (OPC UA SignAndEncrypt, S7comm-plus integrity, CIP Security)
  show up as assets and edges without identity.
- Role and Purdue level are heuristics. The `role_reason` and evidence fields
  are there so that analysts can check them.
- Directed broadcast detection assumes `.255`, and IPv6 is not decoded yet.

## Development

```bash
pip install -e '.[dev]'
pytest -q
python tools/gen_samples.py samples/        # rebuild the sample captures
python tools/extract_tables.py <wireshark-src-dir> src/ot_asset_inventory/data   # refresh vendor tables
```

## Credits and data

Vendor tables in `src/ot_asset_inventory/data/` are extracted from Wireshark's
public registries. See [data/README.md](src/ot_asset_inventory/data/README.md).

## License

MIT. See [LICENSE](LICENSE). For defensive use, research and education on networks you are authorised to monitor.
