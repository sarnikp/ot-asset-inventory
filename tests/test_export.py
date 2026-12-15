import csv
import json
import xml.etree.ElementTree as ET

from ot_asset_inventory.cli import main
from ot_asset_inventory.export import ASSET_CSV_FIELDS, write_all
from conftest import SAMPLES


def test_all_formats(plant, tmp_path):
    written = write_all(plant, tmp_path, "riverside_plant.pcap")
    data = json.loads(written["json"].read_text())
    assert data["summary"]["assets"] == 13
    assert {a["asset_id"] for a in data["assets"]} >= {"10.10.30.10", "10.10.50.10"}
    assert all("evidence" in a for a in data["assets"])
    rows = list(csv.DictReader(written["assets_csv"].open()))
    assert tuple(rows[0].keys()) == ASSET_CSV_FIELDS
    s7 = next(r for r in rows if r["ip"] == "10.10.30.10")
    assert s7["part_number"] == "6ES7 315-2EH14-0AB0" and s7["firmware"] == "V3.2.6"
    conns = list(csv.DictReader(written["connections_csv"].open()))
    assert any(c["program"] != "0" for c in conns)
    root = ET.parse(written["graphml"]).getroot()
    ns = {"g": "http://graphml.graphdrawing.org/xmlns"}
    assert len(root.findall(".//g:node", ns)) == 13
    html = written["html"].read_text()
    assert "/*__DATA__*/null" not in html and "PLC_INTAKE" in html


def test_html_escapes_hostile_names(plant, tmp_path):
    a = plant.assets["10.10.30.10"]
    a.identity["name"] = "</script><script>alert(1)</script>"
    try:
        html = write_all(plant, tmp_path, formats=("html",))["html"].read_text()
        assert "</script><script>alert(1)" not in html
    finally:
        a.identity["name"] = "PLC_INTAKE"


def test_cli_end_to_end(tmp_path, capsys):
    rc = main(["analyze", str(SAMPLES / "riverside_plant.pcapng"), "-o", str(tmp_path), "-f", "json"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Engineering workstation" in out
    assert (tmp_path / "inventory.json").exists()
    assert not (tmp_path / "assets.csv").exists()
