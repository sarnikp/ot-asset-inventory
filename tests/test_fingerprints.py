"""Each sample capture must yield the identity a real analyst would expect."""
from conftest import analyze


def ident(inv, ip):
    return inv.assets[ip].identity


def test_modbus_device_identification():
    inv = analyze("modbus_device_id.pcap")
    plc = inv.assets["10.10.30.20"]
    assert plc.identity["vendor"] == "Schneider Electric"
    assert plc.identity["model"] == "BMX P34 2020"
    assert plc.identity["firmware"] == "v3.10"
    assert plc.mac_vendor == "Telemecanique Electrique"
    assert plc.role == "PLC / controller"
    hmi, ews = inv.assets["10.10.20.10"], inv.assets["10.10.20.20"]
    assert hmi.role == "HMI / SCADA client"
    assert ews.role == "Engineering workstation"
    assert "engineering-protocol:umas" in ews.tags


def test_s7_szl_identity_and_rack_slot():
    inv = analyze("s7comm_szl.pcap")
    plc = inv.assets["10.10.30.10"]
    i = plc.identity
    assert i["part_number"] == "6ES7 315-2EH14-0AB0"
    assert i["firmware"] == "V3.2.6"
    assert i["name"] == "PLC_INTAKE"
    assert i["plant_id"] == "RIVERSIDE-WTP"
    assert i["serial_number"] == "S C-X4U421302009"
    assert i["vendor"] == "Siemens"
    assert plc.protocol_addrs["s7_rack_slot"] == {"0/2"}
    ews = inv.assets["10.10.20.20"]
    assert ews.role == "Engineering workstation"
    assert ews.protocol_addrs["s7_connection_type"] == {"PG"}
    assert inv.assets["10.10.20.10"].protocol_addrs["s7_connection_type"] == {"OP"}
    edge = inv.edges[("10.10.20.20", "10.10.30.10", "s7comm")]
    assert edge.operations["program"] >= 1
    assert "Request Download" in edge.functions


def test_enip_list_identity():
    inv = analyze("enip_list_identity.pcap")
    i = ident(inv, "10.10.30.30")
    assert i["vendor"] == "Rockwell Automation/Allen-Bradley"
    assert i["device_type"] == "Programmable Logic Controller"
    assert i["product_name"] == "1769-L33ER/A LOGIX5333ER"
    assert i["firmware"] == "32.011"
    assert i["serial_number"] == "0x60a1b2c3"
    edge = inv.edges[("10.10.20.10", "10.10.30.30", "enip")]
    assert edge.functions["Read Tag"] == 4
    assert edge.functions["Write Tag"] == 1
    # The broadcast ListIdentity must not create a phantom asset.
    assert "10.10.30.255" not in inv.assets


def test_dnp3_roles_and_addresses():
    inv = analyze("dnp3_poll_operate.pcap")
    master, rtu = inv.assets["10.10.20.30"], inv.assets["10.10.40.5"]
    assert master.protocol_addrs["dnp3_master"] == {"1"}
    assert rtu.protocol_addrs["dnp3_outstation"] == {"10"}
    assert rtu.role == "RTU / outstation"
    assert master.role == "SCADA master"
    assert "dnp3-unsolicited" in rtu.tags
    edge = inv.edges[("10.10.20.30", "10.10.40.5", "dnp3")]
    assert edge.functions["Read"] == 3
    assert edge.functions["Direct Operate"] == 1


def test_iec104():
    inv = analyze("iec104_interrogation.pcap")
    rtu = inv.assets["10.10.40.6"]
    assert rtu.protocol_addrs["iec104_common_address"] == {"7"}
    assert rtu.role == "RTU / outstation"
    ops = inv.edges[("10.10.20.30", "10.10.40.6", "iec104")].operations
    assert ops["read"] == 1 and ops["control"] == 1


def test_bacnet_device_properties():
    inv = analyze("bacnet_device_props.pcap")
    ctl = inv.assets["10.10.50.10"]
    assert ctl.identity["vendor"] == "Johnson Controls"
    assert ctl.identity["model"] == "MS-NAE5510-3"
    assert ctl.identity["firmware"] == "12.0.1.212"
    assert ctl.identity["name"] == "NAE-CHILLER-PLANT"
    assert ctl.identity["location"] == "Admin building B1"
    assert ctl.protocol_addrs["bacnet_device_instance"] == {"1001"}
    assert ctl.role == "BMS controller"
    edge = inv.edges[("10.10.50.100", "10.10.50.10", "bacnet")]
    assert edge.functions["WriteProperty"] == 1
    # I-Am vendor id (medium) must not override the vendor-name property (high)
    assert any(e.source == "bacnet:i-am" for e in ctl.evidence)


def test_opcua_session():
    inv = analyze("opcua_session.pcap")
    gw, hist = inv.assets["10.10.60.10"], inv.assets["10.10.60.20"]
    assert gw.identity["application_uri"] == "urn:riverside:opcua:gateway"
    assert gw.identity["name"] == "Riverside UA Gateway"
    assert hist.identity["application_uri"] == "urn:riverside:historian"
    assert gw.protocol_addrs["opcua_security_policy"] == {"None"}
    assert "opcua-weak-policy:None" in gw.tags
    assert gw.protocol_addrs["opcua_endpoint"] == {"opc.tcp://10.10.60.10:4840/riverside"}
    assert gw.role.startswith("OPC UA server")
    assert hist.role == "OPC UA client"
    assert inv.edges[("10.10.60.20", "10.10.60.10", "opcua")].functions["ReadRequest"] == 4


def test_profinet_dcp():
    inv = analyze("profinet_dcp.pcap")
    io = inv.assets["10.10.30.11"]
    assert io.identity["name"] == "et200sp-intake-1"
    assert io.identity["model"] == "ET200SP"
    assert io.identity["vendor"] == "Siemens AG"
    assert io.identity["product_code"] == "0x002a:0x0313"
    assert io.role == "Field I/O device"
    assert "profinet-rt" in io.tags
    # The IO controller that sent Identify is known only by MAC in this capture.
    assert "00:1b:1b:30:00:10" in inv.assets


def test_full_plant(plant):
    roles = {ip: a.role for ip, a in plant.assets.items()}
    assert len(plant.assets) == 13
    assert roles["10.10.20.20"] == "Engineering workstation"
    assert sum(r == "PLC / controller" for r in roles.values()) == 3
    # MAC learned from traffic binds to the IP asset, with OUI vendor
    assert plant.assets["10.10.30.30"].mac_vendor == "Rockwell Automation"
    # The PROFINET controller MAC merged into the S7 PLC's IP asset
    assert "00:1b:1b:30:00:10" not in plant.assets
    assert plant.assets["10.10.30.10"].os_guess.startswith("embedded")
