"""Tests for topology map formatters (table/tree, JSON, Mermaid, DOT)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from netmapper.discovery import DeviceInfo, DiscoveryResult, InterfaceInfo, MacEntry, PortMacs
from netmapper.map_formatters import (
    GraphvizError,
    compile_dot_bytes,
    compile_dot_file,
    format_topology_dot,
    format_topology_html,
    format_topology_json,
    format_topology_mermaid,
    format_topology_table,
)
from netmapper.topology import (
    CrawledDevice,
    PinnedMac,
    TopologyLink,
    TopologyMap,
    UnmanagedSegment,
    UnreachableNeighbor,
)


def _sample_topology() -> TopologyMap:
    rtr = CrawledDevice(
        device_id='Router "Core"',
        mgmt_ip="10.0.0.1",
        all_ips=("10.0.0.1",),
        chassis_mac="74:4d:28:c1:57:72",
        own_macs=frozenset({"74:4d:28:c1:57:72"}),
        role="router",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.0.1", 'Router "Core"', "RouterOS RB1100", ".1"),
            ports=(
                PortMacs(
                    interface=InterfaceInfo(9, "ether9", "ether9", None, "up", None),
                    entries=(MacEntry("18:fd:74:56:a6:55", 1, ("10.0.0.2",), "qbridge"),),
                ),
            ),
            sources_used=("qbridge",),
        ),
        neighbors=(),
        depth=0,
    )
    sw1 = CrawledDevice(
        device_id="SW-1",
        mgmt_ip="10.0.0.2",
        all_ips=("10.0.0.2",),
        chassis_mac="18:fd:74:56:a6:55",
        own_macs=frozenset({"18:fd:74:56:a6:55"}),
        role="switch",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.0.2", "SW-1", "CSS326 SwOS", ".2"),
            ports=(
                PortMacs(
                    interface=InterfaceInfo(1, "SFP1", "SFP1", None, "up", None),
                    entries=(MacEntry("74:4d:28:c1:57:72", None, ("10.0.0.1",), "bridge"),),
                ),
                PortMacs(
                    interface=InterfaceInfo(2, "Port2", "Port2", None, "up", None),
                    entries=(MacEntry("aa:bb:cc:dd:ee:01", None, ("10.0.0.50",), "bridge"),),
                ),
            ),
            sources_used=("bridge",),
        ),
        neighbors=(),
        depth=1,
    )
    ap1 = CrawledDevice(
        device_id="AP-1",
        mgmt_ip="10.0.0.3",
        all_ips=("10.0.0.3",),
        chassis_mac="aa:bb:cc:dd:ee:ff",
        own_macs=frozenset({"aa:bb:cc:dd:ee:ff"}),
        role="ap",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.0.3", "AP-1", "RBwAPG", ".1"),
            ports=(),
            sources_used=(),
        ),
        neighbors=(),
        depth=1,
    )

    return TopologyMap(
        seed_host="10.0.0.1",
        seed_device_id='Router "Core"',
        devices=(rtr, sw1, ap1),
        links=(
            TopologyLink('Router "Core"', "ether9", "SW-1", "SFP1", "fdb"),
            # Redundant loop link back to SW-1 via unmanaged-1 to verify cycle safety
            TopologyLink('Router "Core"', "ether6", "unmanaged-1", "-", "unmanaged"),
            TopologyLink("SW-1", "Port10", "unmanaged-1", "-", "unmanaged"),
            TopologyLink("AP-1", "ether1", "unmanaged-1", "-", "unmanaged"),
        ),
        unmanaged_segments=(
            UnmanagedSegment(
                segment_id="unmanaged-1",
                members=(
                    ("AP-1", "ether1"),
                    ('Router "Core"', "ether6"),
                    ("SW-1", "Port10"),
                ),
            ),
        ),
        unreachable=(
            UnreachableNeighbor(
                host="10.0.0.99",
                name="SW-OLD",
                mac="00:11:22:33:44:55",
                platform="MikroTik 2.1",
                protocol="mndp",
                seen_on_device_id="SW-1",
                seen_on_port="Port2",
                error="Timeout",
            ),
        ),
    )


def test_format_topology_table_tree_cycles_and_unreachable() -> None:
    topo = _sample_topology()
    rendered = format_topology_table(topo)
    assert "Devices            : 3" in rendered
    assert "Links              : 4" in rendered
    assert "Unmanaged Segments : 1" in rendered
    assert "Unreachable        : 1" in rendered
    assert "Discovered Devices" in rendered
    assert "Topology Links" in rendered
    assert "Topology Tree" in rendered
    assert "ether9 <-> SFP1  SW-1" in rendered
    assert "[loop/" in rendered
    assert "Unreachable / Non-SNMP Neighbors" in rendered
    assert "SW-OLD" in rendered
    assert "SW-1:Port2" in rendered


def test_format_topology_json_roundtrip() -> None:
    topo = _sample_topology()
    data = json.loads(format_topology_json(topo))
    assert data["seed"]["host"] == "10.0.0.1"
    assert data["summary"] == {
        "device_count": 3,
        "link_count": 4,
        "unmanaged_segment_count": 1,
        "unreachable_count": 1,
        "unique_mac_count": 3,
    }
    assert len(data["devices"]) == 3
    assert len(data["links"]) == 4
    assert data["unmanaged_segments"][0]["segment_id"] == "unmanaged-1"
    assert data["unreachable"][0]["seen_on_device_id"] == "SW-1"


def test_format_topology_mermaid_and_dot() -> None:
    topo = _sample_topology()

    mmd = format_topology_mermaid(topo)
    assert mmd.startswith("flowchart LR\n")
    assert 'n0(["Router \'Core\'<br/>10.0.0.1<br/>(1 MACs)"])' in mmd
    assert 'n1["SW-1<br/>10.0.0.2<br/>(2 MACs)"]' in mmd
    assert 'n2{{"AP-1<br/>10.0.0.3<br/>(0 MACs)"}}' in mmd
    assert 'u0[["unmanaged-1<br/>(3 ports)"]]' in mmd
    assert 'n0 ---|"ether9 <-> SFP1"| n1' in mmd
    assert "classDef router" in mmd

    dot = format_topology_dot(topo)
    assert dot.startswith("graph netmapper {\n")
    assert "rankdir=LR;" in dot
    assert "layout=" not in dot
    assert 'n0 [label="Router \\"Core\\"\\n10.0.0.1\\n(1 MACs)", shape="octagon"' in dot
    assert 'n2 [label="AP-1\\n10.0.0.3\\n(0 MACs)", shape="hexagon"' in dot
    assert 'u0 [label="unmanaged-1\\n3 ports", shape="ellipse", style="filled,dashed"' in dot
    assert 'n0 -- n1 [label="ether9 <-> SFP1"];' in dot
    assert dot.rstrip().endswith("}")

    dot_twopi = format_topology_dot(topo, layout="twopi")
    assert 'layout="twopi";' in dot_twopi
    assert 'root="n0";' in dot_twopi
    assert 'overlap="false";' in dot_twopi

    with pytest.raises(ValueError, match="Unsupported Graphviz layout"):
        format_topology_dot(topo, layout="unknown")


def test_format_topology_dot_orients_edges_from_seed() -> None:
    def _dev(name: str, role: str) -> CrawledDevice:
        return CrawledDevice(
            device_id=name,
            mgmt_ip="10.0.0.1",
            all_ips=("10.0.0.1",),
            chassis_mac=None,
            own_macs=frozenset(),
            role=role,
            discovery=DiscoveryResult(
                device=DeviceInfo("10.0.0.1", name, "RouterOS", ".1"),
                ports=(),
                sources_used=(),
            ),
            neighbors=(),
            depth=0,
        )

    topo = TopologyMap(
        seed_host="10.0.0.1",
        seed_device_id="Router",
        devices=(_dev("Router", "router"), _dev("SW-1", "switch"), _dev("AP-1", "ap")),
        # Provide links in reverse leaf->root order to confirm BFS parent->child orientation.
        links=(
            TopologyLink("AP-1", "ether1", "SW-1", "Port21", "lldp"),
            TopologyLink("SW-1", "SFP1", "Router", "ether9", "fdb"),
        ),
        unmanaged_segments=(),
        unreachable=(),
    )
    dot = format_topology_dot(topo)
    assert 'n0 -- n1 [label="ether9 <-> SFP1"];' in dot
    assert 'n1 -- n2 [label="Port21 <-> ether1"];' in dot
    assert dot.index("n0 -- n1") < dot.index("n1 -- n2")


def test_compile_dot_file_and_bytes_svg_pdf(tmp_path: Path) -> None:
    dot_source = format_topology_dot(_sample_topology())
    dot_path = tmp_path / "netmapper.dot"
    svg_path = tmp_path / "out" / "netmapper.svg"
    pdf_path = tmp_path / "out" / "netmapper.pdf"
    dot_path.write_text(dot_source, encoding="utf-8")

    compile_dot_file(dot_path, svg_path, "svg")
    compile_dot_file(dot_path, pdf_path, "pdf")

    svg_text = svg_path.read_text(encoding="utf-8")
    assert "<svg" in svg_text
    assert "</svg>" in svg_text
    assert "10.0.0.2" in svg_text
    assert pdf_path.read_bytes().startswith(b"%PDF-")

    assert b"<svg" in compile_dot_bytes(dot_source, "svg")
    assert compile_dot_bytes(dot_source, "pdf").startswith(b"%PDF-")


def test_compile_dot_errors(tmp_path: Path) -> None:
    bad_dot = tmp_path / "broken.dot"
    bad_dot.write_text("not valid graphviz {{{", encoding="utf-8")

    with pytest.raises(GraphvizError, match="failed"):
        compile_dot_file(bad_dot, tmp_path / "broken.svg", "svg")

    with pytest.raises(GraphvizError, match="failed"):
        compile_dot_bytes("not valid graphviz {{{", "pdf")

    with patch("netmapper.map_formatters.subprocess.run", side_effect=FileNotFoundError):
        with pytest.raises(GraphvizError, match="not found"):
            compile_dot_bytes("graph g { a -- b; }", "svg")

    with patch(
        "netmapper.map_formatters.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd=["dot"], timeout=1.5),
    ):
        with pytest.raises(GraphvizError, match="timed out"):
            compile_dot_file(bad_dot, tmp_path / "t.pdf", "pdf", timeout=1.5)

    with pytest.raises(ValueError, match="Unsupported Graphviz format"):
        compile_dot_file(bad_dot, tmp_path / "x.png", "png")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="Unsupported Graphviz format"):
        compile_dot_bytes("graph g {}", "png")  # type: ignore[arg-type]


def test_format_topology_vendor_model_and_pinned_macs(tmp_path: Path) -> None:
    rtr = CrawledDevice(
        device_id="MainRouter",
        mgmt_ip="10.0.0.1",
        all_ips=("10.0.0.1",),
        chassis_mac="74:4d:28:c1:57:72",
        own_macs=frozenset({"74:4d:28:c1:57:72"}),
        role="router",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.0.1", "MainRouter", "RouterOS RB1100x4", ".1.3.6.1.4.1.14988.1"),
            ports=(),
            sources_used=("qbridge",),
        ),
        neighbors=(),
        depth=0,
        vendor="MikroTik",
        model="RB1100x4",
    )
    sw1 = CrawledDevice(
        device_id="SW-ACCESS-1",
        mgmt_ip="10.0.1.2",
        all_ips=("10.0.1.2",),
        chassis_mac="dc:2c:6e:a6:ff:5b",
        own_macs=frozenset({"dc:2c:6e:a6:ff:5b"}),
        role="switch",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.1.2", "SW-ACCESS-1", "CRS326-24G-2S+ SwOS v2.19", ".1.3.6.1.4.1.14988.2"),
            ports=(),
            sources_used=("bridge",),
        ),
        neighbors=(),
        depth=1,
        vendor="MikroTik",
        model="CRS326-24G-2S+",
    )
    topo = TopologyMap(
        seed_host="10.0.0.1",
        seed_device_id="MainRouter",
        devices=(rtr, sw1),
        links=(TopologyLink("MainRouter", "ether9", "SW-ACCESS-1", "Port23", "fdb"),),
        unmanaged_segments=(),
        unreachable=(),
        pinned_macs=(
            PinnedMac(
                mac="00:80:91:00:00:01",
                label="Office-Printer",
                vendor="Toshiba",
                model="e-STUDIO2822AM",
                ips=("10.0.2.20",),
                vlan=None,
                attached_device_id="SW-ACCESS-1",
                attached_port="Port2_TOSHIBA",
                matched_device_id=None,
                source="bridge",
            ),
            PinnedMac(
                mac="dc:2c:6e:a6:ff:5b",
                label="Core-Floor-Switch",
                vendor="MikroTik",
                model="CRS326-24G-2S+",
                ips=("10.0.1.2",),
                vlan=None,
                attached_device_id="SW-ACCESS-1",
                attached_port=None,
                matched_device_id="SW-ACCESS-1",
                source="self",
            ),
            PinnedMac(
                mac="00:00:74:00:00:02",
                label="Missing-Ricoh",
                vendor="RICOH COMPANY, LTD.",
                model=None,
                ips=(),
                vlan=None,
                attached_device_id=None,
                attached_port=None,
                matched_device_id=None,
                source=None,
            ),
        ),
    )

    table = format_topology_table(topo)
    assert "Pinned MACs        : 3" in table
    assert "Vendor" in table
    assert "MikroTik" in table
    assert "RB1100x4" in table
    assert "CRS326-24G-2S+" in table
    assert "SW-ACCESS-1 [switch, MikroTik CRS326-24G-2S+, 10.0.1.2, 0 MAC(s)] [pinned]" in table
    assert "Port2_TOSHIBA -> Office-Printer [mac, Toshiba e-STUDIO2822AM, 00:80:91:00:00:01, 10.0.2.20] (bridge)" in table
    assert "(not found)" in table
    assert "(device)" in table

    payload = json.loads(format_topology_json(topo))
    assert payload["devices"][0]["vendor"] == "MikroTik"
    assert payload["devices"][0]["model"] == "RB1100x4"
    assert len(payload["pinned_macs"]) == 3
    assert payload["pinned_macs"][0]["attached_port"] == "Port2_TOSHIBA"
    assert payload["pinned_macs"][2]["attached_device_id"] is None

    mmd = format_topology_mermaid(topo)
    assert 'n0(["MainRouter<br/>MikroTik RB1100x4<br/>10.0.0.1<br/>(0 MACs)"])' in mmd
    assert 'm0(["Office-Printer<br/>Toshiba e-STUDIO2822AM<br/>00:80:91:00:00:01<br/>10.0.2.20"])' in mmd
    assert 'n1 -.-|"Port2_TOSHIBA"| m0' in mmd
    assert "classDef endpoint" in mmd
    assert "class m0 endpoint" in mmd
    # Matched device and missing MAC must not become detached orphan endpoint nodes
    assert "m1" not in mmd

    dot = format_topology_dot(topo)
    assert 'n0 [label="MainRouter\\nMikroTik RB1100x4\\n10.0.0.1\\n(0 MACs)"' in dot
    assert 'peripheries=2, penwidth="2.2"' in dot
    assert 'm0 [label="Office-Printer\\nToshiba e-STUDIO2822AM\\n00:80:91:00:00:01\\n10.0.2.20", shape="note"' in dot
    assert 'n1 -- m0 [label="Port2_TOSHIBA", style="dashed"' in dot
    assert "m1" not in dot

    dot_file = tmp_path / "pinned.dot"
    svg_file = tmp_path / "pinned.svg"
    pdf_file = tmp_path / "pinned.pdf"
    dot_file.write_text(dot, encoding="utf-8")
    compile_dot_file(dot_file, svg_file, "svg")
    compile_dot_file(dot_file, pdf_file, "pdf")
    svg_text = svg_file.read_text(encoding="utf-8")
    assert "<svg" in svg_text
    assert "e&#45;STUDIO2822AM" in svg_text
    assert pdf_file.read_bytes().startswith(b"%PDF-")


def test_format_topology_html_self_contained_and_escaped() -> None:
    topo = _sample_topology()
    rendered = format_topology_html(topo)
    assert rendered.startswith("<!DOCTYPE html>\n")
    assert '<script id="netmapper-data" type="application/json">' in rendered
    assert "Collapse APs" in rendered
    assert "Tree (LR)" in rendered
    assert "Tree (TB)" in rendered
    assert "btn-layout-tb" in rendered
    assert "Radial" in rendered
    assert 'Router "Core"' not in rendered.split('<script id="netmapper-data"', 1)[1].split("</script>", 1)[0] or "</script>" not in rendered.split('<script id="netmapper-data"', 1)[1].split("</script>", 1)[0]
    # Ensure embedded JSON round-trips back to full topology payload
    json_block = rendered.split('<script id="netmapper-data" type="application/json">', 1)[1].split("</script>", 1)[0]
    parsed = json.loads(json_block)
    assert parsed["seed"]["device_id"] == 'Router "Core"'
    assert len(parsed["devices"]) == 3
    assert "const identityHits = [];" in rendered
    assert "function rebuildGraph(newData)" in rendered
    assert "netmapper-update" in rendered
    assert "netmapper-highlight" in rendered
    assert "netmapper-retry-unreachable" in rendered
    assert "collapseApsActive" in rendered
    assert "function roleIconSvg(role)" in rendered
    assert "function vendorIconSpec(vendor)" in rendered
    assert "vendor-inline-icon" in rendered
    assert "snmp-public-badge" in rendered
    assert "public_fallback" in rendered
    assert "btn-refresh-device-snmp" in rendered
    assert 'e.label.split(" <-> ")' in rendered
    assert "mac-detail" in rendered
    assert "netmapper-check-http" in rendered
    assert "linkPortsByDev" in rendered
    assert "canonKey" in rendered
    assert "netmapper-rescan-state" in rendered
    assert "mac_vendors" in parsed


def test_show_community_in_table_and_json() -> None:
    from dataclasses import replace

    topo = _sample_topology()
    devices = (
        replace(topo.devices[0], snmp_community="newcomm"),
        replace(topo.devices[1], snmp_community="public"),
        topo.devices[2],
    )
    topo_with_comm = replace(topo, devices=devices)

    default_table = format_topology_table(topo_with_comm)
    assert "Community" not in default_table
    assert "newcomm" not in default_table

    comm_table = format_topology_table(topo_with_comm, show_community=True)
    assert "Community" in comm_table
    assert "newcomm" in comm_table
    assert "public" in comm_table

    default_json = json.loads(format_topology_json(topo_with_comm))
    assert "snmp_community" not in default_json["devices"][0]

    comm_json = json.loads(format_topology_json(topo_with_comm, show_community=True))
    assert [d["snmp_community"] for d in comm_json["devices"]] == [
        "newcomm",
        "public",
        None,
    ]
