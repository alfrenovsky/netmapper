"""Tests for topology map formatters (table/tree, JSON, Mermaid, DOT)."""

from __future__ import annotations

import json

from nettopo.discovery import DeviceInfo, DiscoveryResult, InterfaceInfo, MacEntry, PortMacs
from nettopo.map_formatters import (
    format_topology_dot,
    format_topology_json,
    format_topology_mermaid,
    format_topology_table,
)
from nettopo.topology import (
    CrawledDevice,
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
    assert 'n0(["Router \'Core\' (10.0.0.1, 1 MACs)"])' in mmd
    assert 'n1["SW-1 (10.0.0.2, 2 MACs)"]' in mmd
    assert 'n2{{"AP-1 (10.0.0.3, 0 MACs)"}}' in mmd
    assert 'u0[["unmanaged-1 (3 ports)"]]' in mmd
    assert 'n0 ---|"ether9 <-> SFP1"| n1' in mmd
    assert "classDef router" in mmd

    dot = format_topology_dot(topo)
    assert dot.startswith("graph nettopo {\n")
    assert 'n0 [label="Router \\"Core\\" (10.0.0.1, 1 MACs)", shape="octagon"];' in dot
    assert 'u0 [label="unmanaged-1 (3 ports)", shape="ellipse", style="dashed"];' in dot
    assert 'n0 -- n1 [label="ether9 <-> SFP1"];' in dot
    assert dot.rstrip().endswith("}")
