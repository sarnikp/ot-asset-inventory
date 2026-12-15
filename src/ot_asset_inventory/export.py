"""Exporters: JSON, CSV, GraphML and a self-contained interactive HTML graph."""
from __future__ import annotations

import csv
import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .inventory import Inventory
from .model import IDENTITY_FIELDS

ASSET_CSV_FIELDS = ("asset_id", "ip", "mac", "mac_vendor", "vlan", "role", "purdue_level",
                    *IDENTITY_FIELDS, "identity_confidence", "os_guess",
                    "protocols_served", "protocols_used", "protocol_addresses",
                    "operations_sent", "tags", "first_seen", "last_seen", "packets", "bytes")
EDGE_CSV_FIELDS = ("src", "dst", "protocol", "transport", "port", "packets", "bytes",
                   "first_seen", "last_seen", "reads", "writes", "program", "control",
                   "diagnostic", "discovery", "other", "functions")


def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts is not None else None


def to_dict(inv: Inventory, source: str = "") -> dict[str, Any]:
    assets = sorted(inv.assets.values(), key=lambda a: _sort_key(a.key))
    return {
        "tool": "ot-asset-inventory",
        "version": __version__,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": source,
        "summary": {**inv.summary(), "first_seen": _iso(inv.first_ts), "last_seen": _iso(inv.last_ts)},
        "assets": [_iso_times(a.as_dict()) for a in assets],
        "connections": [_iso_times(e.as_dict()) for e in
                        sorted(inv.edges.values(), key=lambda e: (-e.packets, e.src, e.dst))],
    }


def _iso_times(d: dict) -> dict:
    for k in ("first_seen", "last_seen"):
        d[k] = _iso(d.get(k))
    return d


def _sort_key(key: str):
    parts = key.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return (0, tuple(int(p) for p in parts))
    return (1, key)


def write_json(data: dict, path: Path) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _flat(v) -> str:
    if v is None:
        return ""
    if isinstance(v, list):
        return ";".join(str(x) for x in v)
    if isinstance(v, dict):
        return ";".join(f"{k}={_flat(x) if not isinstance(x, list) else '|'.join(map(str, x))}"
                        for k, x in v.items())
    return str(v)


def write_assets_csv(data: dict, path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=ASSET_CSV_FIELDS)
        w.writeheader()
        for a in data["assets"]:
            row = {k: _flat(a.get(k)) for k in ASSET_CSV_FIELDS}
            row["mac"] = _flat(a.get("macs"))
            row["vlan"] = _flat(a.get("vlans"))
            w.writerow(row)


def write_connections_csv(data: dict, path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=EDGE_CSV_FIELDS)
        w.writeheader()
        for e in data["connections"]:
            ops = e["operations"]
            w.writerow({
                **{k: _flat(e.get(k)) for k in ("src", "dst", "protocol", "transport", "port",
                                                "packets", "bytes", "first_seen", "last_seen")},
                "reads": ops.get("read", 0), "writes": ops.get("write", 0),
                "program": ops.get("program", 0), "control": ops.get("control", 0),
                "diagnostic": ops.get("diagnostic", 0), "discovery": ops.get("discovery", 0),
                "other": ops.get("other", 0), "functions": _flat(e["functions"]),
            })


def graph(data: dict) -> dict:
    nodes = []
    ids = set()
    for a in data["assets"]:
        ids.add(a["asset_id"])
        nodes.append({
            "id": a["asset_id"], "role": a["role"], "level": a["purdue_level"],
            "label": a.get("name") or a.get("model") or a.get("product_name") or a["asset_id"],
            "vendor": a.get("vendor") or a.get("mac_vendor"),
            "details": {k: v for k, v in a.items() if v not in (None, [], {}, "") and k != "evidence"},
        })
    links = []
    for e in data["connections"]:
        if e["src"] in ids and e["dst"] in ids:
            ops = e["operations"]
            links.append({"source": e["src"], "target": e["dst"], "protocol": e["protocol"],
                          "packets": e["packets"],
                          "risky": bool(ops.get("write") or ops.get("program") or ops.get("control")),
                          "operations": ops})
    return {"nodes": nodes, "links": links}


def write_graphml(data: dict, path: Path) -> None:
    g = graph(data)
    esc = lambda s: html.escape(str(s if s is not None else ""), quote=True)  # noqa: E731
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
           '<key id="label" for="node" attr.name="label" attr.type="string"/>',
           '<key id="role" for="node" attr.name="role" attr.type="string"/>',
           '<key id="vendor" for="node" attr.name="vendor" attr.type="string"/>',
           '<key id="level" for="node" attr.name="purdue_level" attr.type="string"/>',
           '<key id="protocol" for="edge" attr.name="protocol" attr.type="string"/>',
           '<key id="packets" for="edge" attr.name="packets" attr.type="int"/>',
           '<key id="risky" for="edge" attr.name="write_or_program" attr.type="boolean"/>',
           '<graph id="ot" edgedefault="directed">']
    for n in g["nodes"]:
        out.append(f'<node id="{esc(n["id"])}"><data key="label">{esc(n["label"])}</data>'
                   f'<data key="role">{esc(n["role"])}</data><data key="vendor">{esc(n["vendor"])}</data>'
                   f'<data key="level">{esc(n["level"])}</data></node>')
    for i, l in enumerate(g["links"]):
        out.append(f'<edge id="e{i}" source="{esc(l["source"])}" target="{esc(l["target"])}">'
                   f'<data key="protocol">{esc(l["protocol"])}</data><data key="packets">{l["packets"]}</data>'
                   f'<data key="risky">{str(l["risky"]).lower()}</data></edge>')
    out += ["</graph>", "</graphml>", ""]
    path.write_text("\n".join(out), encoding="utf-8")


def write_html(data: dict, path: Path) -> None:
    template = (Path(__file__).parent / "data" / "graph_template.html").read_text(encoding="utf-8")
    payload = json.dumps({"graph": graph(data), "summary": data["summary"], "source": data["source"],
                          "version": data["version"]}, ensure_ascii=False)
    payload = payload.replace("</", "<\\/")
    path.write_text(template.replace("/*__DATA__*/null", payload), encoding="utf-8")


def write_all(inv: Inventory, outdir: Path, source: str = "", formats=("json", "csv", "graphml", "html")) -> dict:
    outdir.mkdir(parents=True, exist_ok=True)
    data = to_dict(inv, source)
    written = {}
    if "json" in formats:
        write_json(data, outdir / "inventory.json"); written["json"] = outdir / "inventory.json"
    if "csv" in formats:
        write_assets_csv(data, outdir / "assets.csv"); written["assets_csv"] = outdir / "assets.csv"
        write_connections_csv(data, outdir / "connections.csv"); written["connections_csv"] = outdir / "connections.csv"
    if "graphml" in formats:
        write_graphml(data, outdir / "network.graphml"); written["graphml"] = outdir / "network.graphml"
    if "html" in formats:
        write_html(data, outdir / "network.html"); written["html"] = outdir / "network.html"
    return written
