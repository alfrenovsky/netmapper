"""Tests for multi-device SNMP topology crawling and link inference."""

from __future__ import annotations

from collections.abc import Sequence

import pytest

from netmapper.config import SnmpConfig
from netmapper.mibs import (
    OID_DOT1D_BASE_BRIDGE_ADDRESS,
    OID_DOT1D_BASE_PORT_IFINDEX,
    OID_DOT1D_TP_FDB_PORT,
    OID_DOT1D_TP_FDB_STATUS,
    OID_DOT1Q_TP_FDB_PORT,
    OID_DOT1Q_TP_FDB_STATUS,
    OID_IF_NAME,
    OID_IF_OPER_STATUS,
    OID_IF_PHYS_ADDRESS,
    OID_IF_TYPE,
    OID_IP_NET_TO_MEDIA_PHYS,
    OID_IP_NET_TO_MEDIA_TYPE,
    OID_LLDP_LOC_PORT_DESC,
    OID_LLDP_LOC_PORT_ID,
    OID_LLDP_REM_CHASSIS_ID,
    OID_LLDP_REM_CHASSIS_SUBTYPE,
    OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE,
    OID_LLDP_REM_PORT_DESC,
    OID_LLDP_REM_PORT_ID,
    OID_LLDP_REM_SYS_NAME,
    OID_MTXR_NEIGHBOR_IDENTITY,
    OID_MTXR_NEIGHBOR_IFINDEX,
    OID_MTXR_NEIGHBOR_IP,
    OID_MTXR_NEIGHBOR_MAC,
    OID_MTXR_NEIGHBOR_PLATFORM,
    OID_MTXR_NEIGHBOR_VERSION,
    OID_SYS_DESCR,
    OID_SYS_NAME,
    OID_SYS_OBJECT_ID,
)
from netmapper.snmp import SnmpTimeoutError, SnmpVarBind
from netmapper.topology import crawl_topology, parse_mac_spec


def _mac_to_oid_suffix(mac: str) -> str:
    return ".".join(str(int(part, 16)) for part in mac.split(":"))


def _mac_to_hex(mac: str) -> str:
    return " ".join(part.upper() for part in mac.split(":"))


class MultiFakeSnmpClient:
    """Per-host fake SNMP client routing requests by config.host."""

    def __init__(
        self,
        config: SnmpConfig,
        devices_by_host: dict[str, dict[str, object]],
    ) -> None:
        self.config = config
        self.debug = False
        self._devices = devices_by_host

    def get(
        self, oids: Sequence[str], *, hex_strings: bool = False
    ) -> list[SnmpVarBind]:
        dev = self._devices.get(self.config.host)
        if dev is None:
            raise SnmpTimeoutError(f"Timeout polling {self.config.host}")
        scalars: dict[str, SnmpVarBind] = dev["scalars"]  # type: ignore[assignment]
        return [scalars[oid] for oid in oids if oid in scalars]

    def walk(
        self,
        oid: str,
        *,
        hex_strings: bool = False,
        community_override: str | None = None,
        context_override: str | None = None,
    ) -> list[SnmpVarBind]:
        dev = self._devices.get(self.config.host)
        if dev is None:
            raise SnmpTimeoutError(f"Timeout polling {self.config.host}")
        walks: dict[str, list[SnmpVarBind]] = dev["walks"]  # type: ignore[assignment]
        return walks.get(oid, [])


def _make_swos_device(
    *,
    name: str,
    chassis_mac: str,
    ports: dict[int, tuple[str, str]],
    fdb: list[tuple[int, str]],
    descr: str = "CSS326-24G-2S+ SwOS v2.18",
) -> dict[str, object]:
    scalars = {
        OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", name),
        OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", descr),
        OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.2"),
        OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
            OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(chassis_mac)
        ),
    }
    if_names = []
    if_statuses = []
    if_phys = []
    bports = []
    for idx, (pname, pmac) in ports.items():
        if_names.append(SnmpVarBind(f"{OID_IF_NAME}.{idx}", "STRING", pname))
        if_statuses.append(SnmpVarBind(f"{OID_IF_OPER_STATUS}.{idx}", "INTEGER", "1"))
        if_phys.append(SnmpVarBind(f"{OID_IF_PHYS_ADDRESS}.{idx}", "Hex-STRING", _mac_to_hex(pmac)))
        bports.append(SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.{idx}", "INTEGER", str(idx)))

    fdb_ports = []
    fdb_statuses = []
    for port_idx, mac in fdb:
        suffix = _mac_to_oid_suffix(mac)
        fdb_ports.append(SnmpVarBind(f"{OID_DOT1D_TP_FDB_PORT}.{suffix}", "INTEGER", str(port_idx)))
        fdb_statuses.append(SnmpVarBind(f"{OID_DOT1D_TP_FDB_STATUS}.{suffix}", "INTEGER", "3"))

    return {
        "scalars": scalars,
        "walks": {
            OID_IF_NAME: if_names,
            OID_IF_OPER_STATUS: if_statuses,
            OID_IF_PHYS_ADDRESS: if_phys,
            OID_DOT1D_BASE_PORT_IFINDEX: bports,
            OID_DOT1D_TP_FDB_PORT: fdb_ports,
            OID_DOT1D_TP_FDB_STATUS: fdb_statuses,
        },
    }


def test_multihop_swos_chain_and_arp_enrichment_no_shortcuts() -> None:
    # Chain: Router(10.0.0.1):ether9 <-> SW1(10.0.0.2):SFP2 / Port23 <-> SW2(10.0.0.3):SFP1 / Port24 <-> SW3(10.0.0.4):SFP1
    # Plus RouterOS mirrors SW1, SW2, SW3 into BOTH lldpRemTable and mtxrNeighborTable AND has BR_LAN ARP!
    rtr_mac = "74:4d:28:c1:57:72"
    sw1_mac = "18:fd:74:56:a6:55"
    sw2_mac = "18:fd:74:56:8a:7d"
    sw3_mac = "18:fd:74:56:98:e6"
    pc_mac = "b4:2e:99:cb:6d:ce"
    unreach_mac = "de:ad:be:ef:00:01"

    router_dev = {
        "scalars": {
            OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "MainRouter"),
            OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "RouterOS RB1100x4"),
            OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"),
            OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(rtr_mac)
            ),
        },
        "walks": {
            OID_IF_NAME: [
                SnmpVarBind(f"{OID_IF_NAME}.9", "STRING", "ether9_LAN"),
                SnmpVarBind(f"{OID_IF_NAME}.20", "STRING", "BR_LAN"),
            ],
            OID_IF_OPER_STATUS: [
                SnmpVarBind(f"{OID_IF_OPER_STATUS}.9", "INTEGER", "1"),
                SnmpVarBind(f"{OID_IF_OPER_STATUS}.20", "INTEGER", "1"),
            ],
            OID_IF_PHYS_ADDRESS: [
                SnmpVarBind(f"{OID_IF_PHYS_ADDRESS}.9", "Hex-STRING", _mac_to_hex(rtr_mac)),
            ],
            OID_DOT1D_BASE_PORT_IFINDEX: [
                SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.9", "INTEGER", "9"),
            ],
            OID_DOT1Q_TP_FDB_PORT: [
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.1.{_mac_to_oid_suffix(sw1_mac)}", "INTEGER", "9"),
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.1.{_mac_to_oid_suffix(sw2_mac)}", "INTEGER", "9"),
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.1.{_mac_to_oid_suffix(sw3_mac)}", "INTEGER", "9"),
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.1.{_mac_to_oid_suffix(unreach_mac)}", "INTEGER", "9"),
            ],
            OID_DOT1Q_TP_FDB_STATUS: [
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.1.{_mac_to_oid_suffix(sw1_mac)}", "INTEGER", "3"),
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.1.{_mac_to_oid_suffix(sw2_mac)}", "INTEGER", "3"),
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.1.{_mac_to_oid_suffix(sw3_mac)}", "INTEGER", "3"),
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.1.{_mac_to_oid_suffix(unreach_mac)}", "INTEGER", "3"),
            ],
            OID_IP_NET_TO_MEDIA_PHYS: [
                SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.20.10.0.0.2", "Hex-STRING", _mac_to_hex(sw1_mac)),
                SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.20.10.0.0.3", "Hex-STRING", _mac_to_hex(sw2_mac)),
                SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.20.10.0.0.4", "Hex-STRING", _mac_to_hex(sw3_mac)),
                SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.20.10.0.0.99", "Hex-STRING", _mac_to_hex(pc_mac)),
            ],
            OID_IP_NET_TO_MEDIA_TYPE: [
                SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_TYPE}.20.10.0.0.2", "INTEGER", "3"),
                SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_TYPE}.20.10.0.0.3", "INTEGER", "3"),
                SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_TYPE}.20.10.0.0.4", "INTEGER", "3"),
                SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_TYPE}.20.10.0.0.99", "INTEGER", "3"),
            ],
            # RouterOS mirrors all 3 switches into LLDP on port 9 AND mtxrNeighbor
            OID_LLDP_LOC_PORT_DESC: [SnmpVarBind(f"{OID_LLDP_LOC_PORT_DESC}.9", "STRING", "ether9_LAN")],
            OID_LLDP_REM_CHASSIS_SUBTYPE: [
                SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_SUBTYPE}.0.9.1", "INTEGER", "4"),
                SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_SUBTYPE}.0.9.2", "INTEGER", "4"),
                SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_SUBTYPE}.0.9.3", "INTEGER", "4"),
            ],
            OID_LLDP_REM_CHASSIS_ID: [
                SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_ID}.0.9.1", "Hex-STRING", _mac_to_hex(sw1_mac)),
                SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_ID}.0.9.2", "Hex-STRING", _mac_to_hex(sw2_mac)),
                SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_ID}.0.9.3", "Hex-STRING", _mac_to_hex(sw3_mac)),
            ],
            OID_LLDP_REM_SYS_NAME: [
                SnmpVarBind(f"{OID_LLDP_REM_SYS_NAME}.0.9.1", "STRING", "SW-EDGE-1"),
                SnmpVarBind(f"{OID_LLDP_REM_SYS_NAME}.0.9.2", "STRING", "SW-EDGE-2"),
                SnmpVarBind(f"{OID_LLDP_REM_SYS_NAME}.0.9.3", "STRING", "SW-EDGE-3"),
            ],
            OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE: [
                SnmpVarBind(f"{OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE}.0.9.1.1.4.10.0.0.2", "INTEGER", "1"),
                SnmpVarBind(f"{OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE}.0.9.2.1.4.10.0.0.3", "INTEGER", "1"),
                SnmpVarBind(f"{OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE}.0.9.3.1.4.10.0.0.4", "INTEGER", "1"),
            ],
            OID_MTXR_NEIGHBOR_IP: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IP}.1", "IpAddress", "10.0.0.50"),
            ],
            OID_MTXR_NEIGHBOR_MAC: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_MAC}.1", "Hex-STRING", _mac_to_hex(unreach_mac)),
            ],
            OID_MTXR_NEIGHBOR_IDENTITY: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IDENTITY}.1", "STRING", "SW-UNREACHABLE"),
            ],
            OID_MTXR_NEIGHBOR_PLATFORM: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_PLATFORM}.1", "STRING", "MikroTik"),
            ],
            OID_MTXR_NEIGHBOR_VERSION: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_VERSION}.1", "STRING", "2.18"),
            ],
            OID_MTXR_NEIGHBOR_IFINDEX: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IFINDEX}.1", "INTEGER", "9"),
            ],
        },
    }

    sw1 = _make_swos_device(
        name="SW-EDGE-1",
        chassis_mac=sw1_mac,
        ports={1: ("SFP2", "18:fd:74:56:a6:56"), 23: ("Port23", "18:fd:74:56:a6:6d")},
        fdb=[
            (1, rtr_mac),
            (23, sw2_mac),
            (23, sw3_mac),
            (23, pc_mac),
        ],
    )
    sw2 = _make_swos_device(
        name="SW-EDGE-2",
        chassis_mac=sw2_mac,
        ports={1: ("SFP1", "18:fd:74:56:8a:7e"), 24: ("Port24", "18:fd:74:56:8a:96")},
        fdb=[
            (1, rtr_mac),
            (1, sw1_mac),
            (24, sw3_mac),
            (24, pc_mac),
            (24, unreach_mac),
        ],
    )
    sw3 = _make_swos_device(
        name="SW-EDGE-3",
        chassis_mac=sw3_mac,
        ports={1: ("SFP1", "18:fd:74:56:98:e7"), 19: ("Port19-PC", "18:fd:74:56:98:fa")},
        fdb=[
            (1, rtr_mac),
            (1, sw1_mac),
            (1, sw2_mac),
            (19, pc_mac),
            (19, unreach_mac),
        ],
    )

    devices_by_host = {
        "10.0.0.1": router_dev,
        "10.0.0.2": sw1,
        "10.0.0.3": sw2,
        "10.0.0.4": sw3,
    }
    cfg = SnmpConfig(host="10.0.0.1", version="2c", community="public")
    import io

    progress_err = io.StringIO()
    topo = crawl_topology(
        cfg,
        client_factory=lambda c: MultiFakeSnmpClient(c, devices_by_host),
        workers=2,
        show_progress=True,
        stderr=progress_err,
    )
    progress_text = progress_err.getvalue()
    assert "Scanning 10.0.0.1..." in progress_text
    assert "Scanning SW-EDGE-1 (10.0.0.2)..." in progress_text
    assert "Scanned MainRouter (10.0.0.1)" in progress_text

    assert [d.device_id for d in topo.devices] == [
        "MainRouter",
        "SW-EDGE-1",
        "SW-EDGE-2",
        "SW-EDGE-3",
    ]
    assert [d.role for d in topo.devices] == ["router", "switch", "switch", "switch"]
    assert topo.devices[0].vendor == "MikroTik"
    assert topo.devices[0].model == "RB1100x4"
    assert topo.devices[1].vendor == "MikroTik"
    assert topo.devices[1].model == "CSS326-24G-2S+"

    # Exact linear chain without transitive Router -> SW2 or Router -> SW3 shortcuts
    link_tuples = {
        (lnk.src_device_id, lnk.src_port, lnk.dst_device_id, lnk.dst_port)
        for lnk in topo.links
    }
    assert link_tuples == {
        ("MainRouter", "ether9_LAN", "SW-EDGE-1", "SFP2"),
        ("SW-EDGE-1", "Port23", "SW-EDGE-2", "SFP1"),
        ("SW-EDGE-2", "Port24", "SW-EDGE-3", "SFP1"),
    }

    # Global ARP enrichment populated PC IP onto SW-EDGE-3 Port19-PC
    sw3_dev = next(d for d in topo.devices if d.device_id == "SW-EDGE-3")
    port19 = next(p for p in sw3_dev.discovery.ports if p.interface.name == "Port19-PC")
    assert port19.entries[0].mac == pc_mac
    assert port19.entries[0].ips == ("10.0.0.99",)

    # Unreachable neighbor attributed to most-specific port: SW-EDGE-3:Port19-PC (2 MACs) rather than MainRouter:ether9_LAN
    assert len(topo.unreachable) == 1
    assert topo.unreachable[0].host == "10.0.0.50"
    assert topo.unreachable[0].seen_on_device_id == "SW-EDGE-3"
    assert topo.unreachable[0].seen_on_port == "Port19-PC"


def test_unmanaged_segment_detection_and_duplicate_name_disambiguation() -> None:
    # Three devices connected through one shared unmanaged switch
    rtr_mac = "aa:00:00:00:00:01"
    sw_a_mac = "aa:00:00:00:00:02"
    sw_b_mac = "aa:00:00:00:00:03"
    ap_mac = "aa:00:00:00:00:04"

    router_dev = {
        "scalars": {
            OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "Core"),
            OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "RouterOS RB1100x4"),
            OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"),
            OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(rtr_mac)
            ),
        },
        "walks": {
            OID_IF_NAME: [
                SnmpVarBind(f"{OID_IF_NAME}.6", "STRING", "ether6"),
                SnmpVarBind(f"{OID_IF_NAME}.7", "STRING", "ether7"),
            ],
            OID_IF_OPER_STATUS: [
                SnmpVarBind(f"{OID_IF_OPER_STATUS}.6", "INTEGER", "1"),
                SnmpVarBind(f"{OID_IF_OPER_STATUS}.7", "INTEGER", "1"),
            ],
            OID_DOT1D_BASE_PORT_IFINDEX: [
                SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.6", "INTEGER", "6"),
                SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.7", "INTEGER", "7"),
            ],
            OID_DOT1Q_TP_FDB_PORT: [
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.1.{_mac_to_oid_suffix(sw_a_mac)}", "INTEGER", "6"),
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.1.{_mac_to_oid_suffix(sw_b_mac)}", "INTEGER", "6"),
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.1.{_mac_to_oid_suffix(ap_mac)}", "INTEGER", "7"),
            ],
            OID_DOT1Q_TP_FDB_STATUS: [
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.1.{_mac_to_oid_suffix(sw_a_mac)}", "INTEGER", "3"),
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.1.{_mac_to_oid_suffix(sw_b_mac)}", "INTEGER", "3"),
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.1.{_mac_to_oid_suffix(ap_mac)}", "INTEGER", "3"),
            ],
            OID_IP_NET_TO_MEDIA_PHYS: [
                SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.7.10.0.0.10", "Hex-STRING", _mac_to_hex(ap_mac)),
            ],
            OID_IP_NET_TO_MEDIA_TYPE: [
                SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_TYPE}.7.10.0.0.10", "INTEGER", "3"),
            ],
            OID_MTXR_NEIGHBOR_IP: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IP}.1", "IpAddress", "10.0.0.2"),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IP}.2", "IpAddress", "10.0.0.3"),
                # Also advertise Core's own extra IP to test MAC-based dedup
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IP}.3", "IpAddress", "10.0.0.99"),
            ],
            OID_MTXR_NEIGHBOR_MAC: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_MAC}.1", "Hex-STRING", _mac_to_hex(sw_a_mac)),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_MAC}.2", "Hex-STRING", _mac_to_hex(sw_b_mac)),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_MAC}.3", "Hex-STRING", _mac_to_hex(rtr_mac)),
            ],
            OID_MTXR_NEIGHBOR_IDENTITY: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IDENTITY}.1", "STRING", "MikroTik"),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IDENTITY}.2", "STRING", "MikroTik"),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IDENTITY}.3", "STRING", "Core"),
            ],
            OID_MTXR_NEIGHBOR_IFINDEX: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IFINDEX}.1", "INTEGER", "6"),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IFINDEX}.2", "INTEGER", "6"),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IFINDEX}.3", "INTEGER", "6"),
            ],
        },
    }

    sw_a = _make_swos_device(
        name="MikroTik",
        chassis_mac=sw_a_mac,
        ports={1: ("SFP1", sw_a_mac)},
        fdb=[(1, rtr_mac), (1, sw_b_mac)],
    )
    sw_b = _make_swos_device(
        name="MikroTik",
        chassis_mac=sw_b_mac,
        ports={1: ("SFP1", sw_b_mac)},
        fdb=[(1, rtr_mac), (1, sw_a_mac)],
    )
    # AP discovered via --probe-arp
    ap = _make_swos_device(
        name="AP-1",
        chassis_mac=ap_mac,
        ports={1: ("ether1", ap_mac)},
        fdb=[],
        descr="RouterOS RBwAPG-5HacT2HnD",
    )
    ap["scalars"][OID_SYS_OBJECT_ID] = SnmpVarBind(  # type: ignore[index]
        OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"
    )

    devices_by_host = {
        "10.0.0.1": router_dev,
        "10.0.0.2": sw_a,
        "10.0.0.3": sw_b,
        "10.0.0.10": ap,
    }
    cfg = SnmpConfig(host="10.0.0.1", version="2c", community="public")

    topo_with_ap = crawl_topology(
        cfg,
        client_factory=lambda c: MultiFakeSnmpClient(c, devices_by_host),
        probe_arp=True,
    )
    ids = {d.device_id for d in topo_with_ap.devices}
    assert ids == {"Core", "MikroTik@10.0.0.2", "MikroTik@10.0.0.3", "AP-1"}
    assert len(topo_with_ap.unmanaged_segments) == 1
    assert topo_with_ap.unmanaged_segments[0].segment_id == "unmanaged-1"
    assert len(topo_with_ap.unmanaged_segments[0].members) == 3

    # AP attached via one-sided fallback on Core:ether7
    ap_links = [lnk for lnk in topo_with_ap.links if lnk.dst_device_id == "AP-1"]
    assert len(ap_links) == 1
    assert ap_links[0].src_device_id == "Core"
    assert ap_links[0].src_port == "ether7"

    # --switches-only drops AP-1
    topo_sw_only = crawl_topology(
        cfg,
        client_factory=lambda c: MultiFakeSnmpClient(c, devices_by_host),
        probe_arp=True,
        switches_only=True,
    )
    assert all(d.role != "ap" for d in topo_sw_only.devices)
    assert "AP-1" not in {d.device_id for d in topo_sw_only.devices}


def test_capsman_virtual_iftype_does_not_merge_ap_into_router() -> None:
    rtr_mac = "74:4d:28:c1:57:72"
    sw_mac = "74:4d:28:ff:9d:a7"
    ap_mac = "e4:8d:8c:72:be:d8"

    router_dev = {
        "scalars": {
            OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "MainRouter"),
            OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "RouterOS RB1100x4"),
            OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"),
            OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(rtr_mac)
            ),
        },
        "walks": {
            OID_IF_NAME: [
                SnmpVarBind(f"{OID_IF_NAME}.2", "STRING", "ether2_LAB_A"),
                SnmpVarBind(f"{OID_IF_NAME}.1572", "STRING", "cap-LAB-A"),
            ],
            OID_IF_TYPE: [
                SnmpVarBind(f"{OID_IF_TYPE}.2", "INTEGER", "6"),
                SnmpVarBind(f"{OID_IF_TYPE}.1572", "INTEGER", "1"),  # CAPsMAN virtual
            ],
            OID_IF_OPER_STATUS: [
                SnmpVarBind(f"{OID_IF_OPER_STATUS}.2", "INTEGER", "1"),
                SnmpVarBind(f"{OID_IF_OPER_STATUS}.1572", "INTEGER", "1"),
            ],
            OID_IF_PHYS_ADDRESS: [
                SnmpVarBind(f"{OID_IF_PHYS_ADDRESS}.2", "Hex-STRING", _mac_to_hex(rtr_mac)),
                SnmpVarBind(f"{OID_IF_PHYS_ADDRESS}.1572", "Hex-STRING", _mac_to_hex(ap_mac)),
            ],
            OID_DOT1D_BASE_PORT_IFINDEX: [
                SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.2", "INTEGER", "2"),
            ],
            OID_DOT1Q_TP_FDB_PORT: [
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.1.{_mac_to_oid_suffix(sw_mac)}", "INTEGER", "2"),
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.1.{_mac_to_oid_suffix(ap_mac)}", "INTEGER", "2"),
            ],
            OID_DOT1Q_TP_FDB_STATUS: [
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.1.{_mac_to_oid_suffix(sw_mac)}", "INTEGER", "3"),
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.1.{_mac_to_oid_suffix(ap_mac)}", "INTEGER", "3"),
            ],
            OID_MTXR_NEIGHBOR_IP: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IP}.1", "IpAddress", "10.65.1.253"),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IP}.2", "IpAddress", "10.65.1.21"),
            ],
            OID_MTXR_NEIGHBOR_MAC: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_MAC}.1", "Hex-STRING", _mac_to_hex(sw_mac)),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_MAC}.2", "Hex-STRING", _mac_to_hex(ap_mac)),
            ],
            OID_MTXR_NEIGHBOR_IDENTITY: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IDENTITY}.1", "STRING", "LabSwitch"),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IDENTITY}.2", "STRING", "AP-LAB-A"),
            ],
            OID_MTXR_NEIGHBOR_IFINDEX: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IFINDEX}.1", "INTEGER", "2"),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IFINDEX}.2", "INTEGER", "2"),
            ],
        },
    }

    sw_a = _make_swos_device(
        name="LabSwitch",
        chassis_mac=sw_mac,
        ports={21: ("Port21", "74:4d:28:ff:9d:bb"), 23: ("Port23", "74:4d:28:ff:9d:bd")},
        fdb=[(23, rtr_mac), (21, ap_mac)],
    )
    ap_a = _make_swos_device(
        name="AP-LAB-A",
        chassis_mac=ap_mac,
        ports={1: ("ether1", ap_mac)},
        fdb=[(1, rtr_mac), (1, sw_mac)],
        descr="RouterOS RBwAPG-5HacT2HnD",
    )
    ap_a["scalars"][OID_SYS_OBJECT_ID] = SnmpVarBind(  # type: ignore[index]
        OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"
    )

    devices_by_host = {
        "10.65.1.1": router_dev,
        "10.65.1.253": sw_a,
        "10.65.1.21": ap_a,
    }
    cfg = SnmpConfig(host="10.65.1.1", version="2c", community="public")
    topo = crawl_topology(
        cfg,
        client_factory=lambda c: MultiFakeSnmpClient(c, devices_by_host),
    )

    assert {d.device_id for d in topo.devices} == {
        "MainRouter",
        "LabSwitch",
        "AP-LAB-A",
    }
    assert topo.unmanaged_segments == ()
    link_tuples = {
        (lnk.src_device_id, lnk.src_port, lnk.dst_device_id, lnk.dst_port)
        for lnk in topo.links
    }
    assert link_tuples == {
        ("AP-LAB-A", "ether1", "LabSwitch", "Port21"),
        ("LabSwitch", "Port23", "MainRouter", "ether2_LAB_A"),
    }


def test_bridge_svi_arp_skipped_when_physical_port_sees_peer() -> None:
    rtr_mac = "74:4d:28:c1:57:72"
    cumulus_mac = "b8:69:f4:5e:9a:2c"
    srv_mac = "04:f4:1c:86:e2:1d"

    router_dev = {
        "scalars": {
            OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "MainRouter"),
            OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "RouterOS RB1100x4"),
            OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"),
            OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(rtr_mac)
            ),
        },
        "walks": {
            OID_IF_NAME: [
                SnmpVarBind(f"{OID_IF_NAME}.11", "STRING", "ether11_SERVERS"),
                SnmpVarBind(f"{OID_IF_NAME}.16", "STRING", "BR_Servers"),
            ],
            OID_IF_TYPE: [
                SnmpVarBind(f"{OID_IF_TYPE}.11", "INTEGER", "6"),
                SnmpVarBind(f"{OID_IF_TYPE}.16", "INTEGER", "209"),
            ],
            OID_IF_OPER_STATUS: [
                SnmpVarBind(f"{OID_IF_OPER_STATUS}.11", "INTEGER", "1"),
                SnmpVarBind(f"{OID_IF_OPER_STATUS}.16", "INTEGER", "1"),
            ],
            OID_IF_PHYS_ADDRESS: [
                SnmpVarBind(f"{OID_IF_PHYS_ADDRESS}.11", "Hex-STRING", _mac_to_hex(rtr_mac)),
            ],
            OID_IP_NET_TO_MEDIA_PHYS: [
                SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.16.10.0.2.10", "Hex-STRING", _mac_to_hex(cumulus_mac)),
                SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.16.10.0.2.11", "Hex-STRING", _mac_to_hex(srv_mac)),
            ],
            OID_IP_NET_TO_MEDIA_TYPE: [
                SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_TYPE}.16.10.0.2.10", "INTEGER", "3"),
                SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_TYPE}.16.10.0.2.11", "INTEGER", "3"),
            ],
            OID_MTXR_NEIGHBOR_IP: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IP}.1", "IpAddress", "10.0.2.10"),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IP}.2", "IpAddress", "10.0.2.11"),
            ],
            OID_MTXR_NEIGHBOR_MAC: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_MAC}.1", "Hex-STRING", _mac_to_hex(cumulus_mac)),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_MAC}.2", "Hex-STRING", _mac_to_hex(srv_mac)),
            ],
            OID_MTXR_NEIGHBOR_IDENTITY: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IDENTITY}.1", "STRING", "SW-DIST-1"),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IDENTITY}.2", "STRING", "SW-DIST-2"),
            ],
            OID_MTXR_NEIGHBOR_IFINDEX: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IFINDEX}.1", "INTEGER", "11"),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IFINDEX}.2", "INTEGER", "11"),
            ],
        },
    }

    sw_cumulus = _make_swos_device(
        name="SW-DIST-1",
        chassis_mac=cumulus_mac,
        ports={17: ("Port17", "b8:69:f4:5e:9a:3c"), 25: ("SFP1", "b8:69:f4:5e:9a:44")},
        fdb=[(17, rtr_mac), (25, srv_mac)],
    )
    sw_srv = _make_swos_device(
        name="SW-DIST-2",
        chassis_mac=srv_mac,
        ports={24: ("SFP24", "04:f4:1c:86:e2:34")},
        fdb=[(24, rtr_mac), (24, cumulus_mac)],
    )

    devices_by_host = {
        "10.0.2.1": router_dev,
        "10.0.2.10": sw_cumulus,
        "10.0.2.11": sw_srv,
    }
    cfg = SnmpConfig(host="10.0.2.1", version="2c", community="public")
    topo = crawl_topology(
        cfg,
        client_factory=lambda c: MultiFakeSnmpClient(c, devices_by_host),
    )

    link_tuples = {
        (lnk.src_device_id, lnk.src_port, lnk.dst_device_id, lnk.dst_port)
        for lnk in topo.links
    }
    assert link_tuples == {
        ("MainRouter", "ether11_SERVERS", "SW-DIST-1", "Port17"),
        ("SW-DIST-1", "SFP1", "SW-DIST-2", "SFP24"),
    }


def test_crawl_retries_transient_timeout_and_skips_mtxr_on_swos() -> None:
    rtr_mac = "74:4d:28:c1:57:72"
    sw_mac = "dc:2c:6e:a6:ff:5b"

    router_dev = {
        "scalars": {
            OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "MainRouter"),
            OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "RouterOS RB1100x4"),
            OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"),
            OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(rtr_mac)
            ),
        },
        "walks": {
            OID_IF_NAME: [SnmpVarBind(f"{OID_IF_NAME}.9", "STRING", "ether9_LAN")],
            OID_IF_OPER_STATUS: [SnmpVarBind(f"{OID_IF_OPER_STATUS}.9", "INTEGER", "1")],
            OID_IF_PHYS_ADDRESS: [
                SnmpVarBind(f"{OID_IF_PHYS_ADDRESS}.9", "Hex-STRING", _mac_to_hex(rtr_mac))
            ],
            OID_DOT1D_BASE_PORT_IFINDEX: [
                SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.9", "INTEGER", "9")
            ],
            OID_DOT1Q_TP_FDB_PORT: [
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.1.{_mac_to_oid_suffix(sw_mac)}", "INTEGER", "9")
            ],
            OID_DOT1Q_TP_FDB_STATUS: [
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.1.{_mac_to_oid_suffix(sw_mac)}", "INTEGER", "3")
            ],
            OID_MTXR_NEIGHBOR_IP: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IP}.1", "IpAddress", "10.0.0.2")
            ],
            OID_MTXR_NEIGHBOR_MAC: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_MAC}.1", "Hex-STRING", _mac_to_hex(sw_mac))
            ],
            OID_MTXR_NEIGHBOR_IDENTITY: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IDENTITY}.1", "STRING", "SW-FLAKY")
            ],
            OID_MTXR_NEIGHBOR_IFINDEX: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IFINDEX}.1", "INTEGER", "9")
            ],
        },
    }
    sw_flaky = _make_swos_device(
        name="SW-FLAKY",
        chassis_mac=sw_mac,
        ports={23: ("Port23", sw_mac)},
        fdb=[(23, rtr_mac)],
    )
    devices_by_host = {"10.0.0.1": router_dev, "10.0.0.2": sw_flaky}

    sw_configs: list[SnmpConfig] = []
    sw_walked_oids: list[str] = []
    sw_fdb_attempts = 0

    class FlakySwosClient(MultiFakeSnmpClient):
        def walk(
            self,
            oid: str,
            *,
            hex_strings: bool = False,
            community_override: str | None = None,
            context_override: str | None = None,
        ) -> list[SnmpVarBind]:
            nonlocal sw_fdb_attempts
            if self.config.host == "10.0.0.2":
                sw_walked_oids.append(oid)
                if oid == OID_DOT1D_TP_FDB_PORT:
                    sw_fdb_attempts += 1
                    if sw_fdb_attempts == 1:
                        raise SnmpTimeoutError("Timeout: transient FDB bulkwalk drop")
            return super().walk(
                oid,
                hex_strings=hex_strings,
                community_override=community_override,
                context_override=context_override,
            )

    def _factory(c: SnmpConfig) -> FlakySwosClient:
        if c.host == "10.0.0.2":
            sw_configs.append(c)
        return FlakySwosClient(c, devices_by_host)

    cfg = SnmpConfig(
        host="10.0.0.1",
        version="2c",
        community="public",
        timeout=3.0,
        max_repetitions=25,
    )
    topo = crawl_topology(cfg, client_factory=_factory, workers=4)

    assert [d.device_id for d in topo.devices] == ["MainRouter", "SW-FLAKY"]
    assert topo.unreachable == ()
    assert len(topo.links) == 1
    assert (
        topo.links[0].src_device_id,
        topo.links[0].src_port,
        topo.links[0].dst_device_id,
        topo.links[0].dst_port,
    ) == ("MainRouter", "ether9_LAN", "SW-FLAKY", "Port23")
    assert sw_configs[-1].timeout >= 5.0
    assert sw_configs[-1].max_repetitions <= 10
    assert OID_MTXR_NEIGHBOR_MAC not in sw_walked_oids


def test_locate_pinned_macs_leaf_over_trunk_snmp_enrichment_matched_and_not_found() -> None:
    assert parse_mac_spec("00:80:91:00:00:01=Toshiba-OO") == (
        "00:80:91:00:00:01",
        "Toshiba-OO",
    )
    assert parse_mac_spec("00-80-91-00-00-01") == ("00:80:91:00:00:01", None)
    assert parse_mac_spec("0080.9100.0001") == ("00:80:91:00:00:01", None)
    assert parse_mac_spec("008091000001 = Printer ") == (
        "00:80:91:00:00:01",
        "Printer",
    )
    with pytest.raises(ValueError, match="Invalid MAC"):
        parse_mac_spec("not-a-mac")

    rtr_mac = "74:4d:28:c1:57:72"
    sw1_mac = "18:fd:74:56:a6:55"
    sw2_mac = "18:fd:74:56:8a:7d"
    printer_mac = "00:80:91:00:00:01"
    extra_host_mac = "aa:bb:cc:dd:ee:01"
    unseen_mac = "00:00:74:00:00:02"

    router_dev = {
        "scalars": {
            OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "MainRouter"),
            OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "RouterOS RB1100x4"),
            OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"),
            OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(rtr_mac)
            ),
        },
        "walks": {
            OID_IF_NAME: [
                SnmpVarBind(f"{OID_IF_NAME}.9", "STRING", "ether9_LAN"),
                SnmpVarBind(f"{OID_IF_NAME}.20", "STRING", "BR_LAN"),
            ],
            OID_IF_TYPE: [
                SnmpVarBind(f"{OID_IF_TYPE}.9", "INTEGER", "6"),
                SnmpVarBind(f"{OID_IF_TYPE}.20", "INTEGER", "209"),
            ],
            OID_IF_OPER_STATUS: [
                SnmpVarBind(f"{OID_IF_OPER_STATUS}.9", "INTEGER", "1"),
                SnmpVarBind(f"{OID_IF_OPER_STATUS}.20", "INTEGER", "1"),
            ],
            OID_IF_PHYS_ADDRESS: [
                SnmpVarBind(f"{OID_IF_PHYS_ADDRESS}.9", "Hex-STRING", _mac_to_hex(rtr_mac)),
            ],
            OID_DOT1D_BASE_PORT_IFINDEX: [
                SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.9", "INTEGER", "9"),
            ],
            # Router trunk sees printer_mac with only 2 MACs (fewer than SW1 leaf port!),
            # to verify trunk exclusion still pins onto SW1 leaf Port2_TOSHIBA.
            OID_DOT1Q_TP_FDB_PORT: [
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.1.{_mac_to_oid_suffix(sw1_mac)}", "INTEGER", "9"),
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.1.{_mac_to_oid_suffix(printer_mac)}", "INTEGER", "9"),
            ],
            OID_DOT1Q_TP_FDB_STATUS: [
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.1.{_mac_to_oid_suffix(sw1_mac)}", "INTEGER", "3"),
                SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.1.{_mac_to_oid_suffix(printer_mac)}", "INTEGER", "3"),
            ],
            OID_IP_NET_TO_MEDIA_PHYS: [
                SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.20.10.0.2.20", "Hex-STRING", _mac_to_hex(printer_mac)),
            ],
            OID_IP_NET_TO_MEDIA_TYPE: [
                SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_TYPE}.20.10.0.2.20", "INTEGER", "3"),
            ],
            OID_MTXR_NEIGHBOR_IP: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IP}.1", "IpAddress", "10.0.0.2"),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IP}.2", "IpAddress", "10.0.0.3"),
            ],
            OID_MTXR_NEIGHBOR_MAC: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_MAC}.1", "Hex-STRING", _mac_to_hex(sw1_mac)),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_MAC}.2", "Hex-STRING", _mac_to_hex(sw2_mac)),
            ],
            OID_MTXR_NEIGHBOR_IDENTITY: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IDENTITY}.1", "STRING", "SW-1"),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IDENTITY}.2", "STRING", "SW-2"),
            ],
            OID_MTXR_NEIGHBOR_IFINDEX: [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IFINDEX}.1", "INTEGER", "9"),
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IFINDEX}.2", "INTEGER", "9"),
            ],
        },
    }
    sw1 = _make_swos_device(
        name="SW-1",
        chassis_mac=sw1_mac,
        ports={
            2: ("Port2_TOSHIBA", "18:fd:74:56:a6:56"),
            23: ("Port23", "18:fd:74:56:a6:6d"),
        },
        fdb=[
            (23, rtr_mac),
            (2, printer_mac),
            (2, extra_host_mac),
            (2, "00:11:22:33:44:01"),
            (2, "00:11:22:33:44:02"),
        ],
    )
    sw2 = _make_swos_device(
        name="SW-2",
        chassis_mac=sw2_mac,
        ports={1: ("SFP1", "18:fd:74:56:8a:7e")},
        fdb=[(1, rtr_mac)],
    )
    # Printer SNMP responder on 10.0.2.20
    printer_dev = {
        "scalars": {
            OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "TOSHIBA e-STUDIO2822AM"),
            OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "TOSHIBA e-STUDIO2822AM"),
            OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.1129.2.3.74.1"),
        },
        "walks": {},
    }

    devices_by_host = {
        "10.0.0.1": router_dev,
        "10.0.0.2": sw1,
        "10.0.0.3": sw2,
        "10.0.2.20": printer_dev,
    }
    cfg = SnmpConfig(host="10.0.0.1", version="2c", community="public")
    topo = crawl_topology(
        cfg,
        client_factory=lambda c: MultiFakeSnmpClient(c, devices_by_host),
        target_macs=[
            parse_mac_spec(printer_mac),
            parse_mac_spec(f"{sw1_mac}=Core-Uplink-SW"),
            parse_mac_spec(f"{unseen_mac}=Missing-Ricoh"),
        ],
    )

    assert len(topo.pinned_macs) == 3
    pin_printer, pin_sw1, pin_missing = topo.pinned_macs

    assert pin_printer.mac == printer_mac
    assert pin_printer.label == "TOSHIBA e-STUDIO2822AM"
    assert pin_printer.vendor == "Toshiba"
    assert pin_printer.model == "e-STUDIO2822AM"
    assert pin_printer.ips == ("10.0.2.20",)
    assert pin_printer.attached_device_id == "SW-1"
    assert pin_printer.attached_port == "Port2_TOSHIBA"
    assert pin_printer.matched_device_id is None
    assert pin_printer.source == "bridge"

    assert pin_sw1.mac == sw1_mac
    assert pin_sw1.label == "Core-Uplink-SW"
    assert pin_sw1.matched_device_id == "SW-1"
    assert pin_sw1.attached_device_id == "SW-1"
    assert pin_sw1.attached_port is None
    assert pin_sw1.vendor == "MikroTik"
    assert pin_sw1.model == "CSS326-24G-2S+"

    assert pin_missing.mac == unseen_mac
    assert pin_missing.label == "Missing-Ricoh"
    assert pin_missing.attached_device_id is None
    assert pin_missing.vendor is not None
    assert "ricoh" in pin_missing.vendor.lower()

    # Also test unmanaged segment pinning when observed on unmanaged-segment ports
    from netmapper.topology import TopologyLink, UnmanagedSegment, locate_pinned_macs

    host_on_unmanaged = "00:11:22:33:44:99"
    sw_a_mac = "aa:00:00:00:00:02"
    sw_b_mac = "aa:00:00:00:00:03"
    devices_unm = crawl_topology(
        cfg,
        client_factory=lambda c: MultiFakeSnmpClient(
            c,
            {
                "10.0.0.1": {
                    "scalars": router_dev["scalars"],
                    "walks": {
                        OID_IF_NAME: [SnmpVarBind(f"{OID_IF_NAME}.6", "STRING", "ether6")],
                        OID_IF_OPER_STATUS: [SnmpVarBind(f"{OID_IF_OPER_STATUS}.6", "INTEGER", "1")],
                        OID_DOT1D_BASE_PORT_IFINDEX: [
                            SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.6", "INTEGER", "6")
                        ],
                        OID_DOT1Q_TP_FDB_PORT: [
                            SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.1.{_mac_to_oid_suffix(host_on_unmanaged)}", "INTEGER", "6"),
                        ],
                        OID_DOT1Q_TP_FDB_STATUS: [
                            SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.1.{_mac_to_oid_suffix(host_on_unmanaged)}", "INTEGER", "3"),
                        ],
                    },
                }
            },
        ),
    ).devices
    seg = UnmanagedSegment(segment_id="unmanaged-1", members=(("MainRouter", "ether6"), ("SW-X", "Port1")))
    unm_pins = locate_pinned_macs(
        devices_unm,
        (TopologyLink("MainRouter", "ether6", "unmanaged-1", "-", "unmanaged"),),
        (seg,),
        [(host_on_unmanaged, "Hub-Host")],
    )
    assert len(unm_pins) == 1
    assert unm_pins[0].attached_device_id == "unmanaged-1"
    assert unm_pins[0].attached_port == "-"


def test_resolve_neighbor_interfaces_normalizes_unifi_and_bridge_lldp_ports() -> None:
    from netmapper.discovery import InterfaceInfo
    from netmapper.mibs import NeighborEntry
    from netmapper.topology import _resolve_neighbor_interfaces

    ifaces = [
        InterfaceInfo(26, "0/26", "0/26", "SFP_ 2", "up", None),
        InterfaceInfo(15, "sfp-sfpplus3", "sfp-sfpplus3", "SW Core", "up", None),
    ]
    nbrs = [
        NeighborEntry(None, "Slot: 0 Port: 26 10G - Level", "10.1.0.2", None, "SW-FING-CORE", "SFP_ 2", None, "lldp"),
        NeighborEntry(None, "Bridge/sfp-sfpplus3", "10.1.0.2", None, "SW-FING-CORE", "SFP28 32", None, "lldp"),
    ]
    resolved = _resolve_neighbor_interfaces(nbrs, ifaces)
    assert resolved[0].local_if_index == 26
    assert resolved[0].local_port_name == "0/26"
    assert resolved[1].local_if_index == 15
    assert resolved[1].local_port_name == "sfp-sfpplus3"


def test_crawl_unlimited_depth_default_and_explicit_cap() -> None:
    # Linear 6-hop chain (depth 0..5) should crawl completely by default, and cap at --max-depth 2
    devices_by_host: dict[str, dict[str, object]] = {}
    for hop in range(6):
        ip = f"10.0.0.{hop + 1}"
        mac = f"aa:00:00:00:00:0{hop + 1}"
        walks: dict[str, list[SnmpVarBind]] = {
            OID_IF_NAME: [SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "port1")],
            OID_IF_OPER_STATUS: [SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1")],
        }
        if hop < 5:
            next_ip = f"10.0.0.{hop + 2}"
            next_mac = f"aa:00:00:00:00:0{hop + 2}"
            walks[OID_MTXR_NEIGHBOR_IP] = [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IP}.1", "IpAddress", next_ip)
            ]
            walks[OID_MTXR_NEIGHBOR_MAC] = [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_MAC}.1", "Hex-STRING", _mac_to_hex(next_mac))
            ]
            walks[OID_MTXR_NEIGHBOR_IDENTITY] = [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IDENTITY}.1", "STRING", f"SW-{hop + 2}")
            ]
            walks[OID_MTXR_NEIGHBOR_IFINDEX] = [
                SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IFINDEX}.1", "INTEGER", "1")
            ]
        devices_by_host[ip] = {
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", f"SW-{hop + 1}"),
                OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "RouterOS RB1100x4"),
                OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"),
                OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                    OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(mac)
                ),
            },
            "walks": walks,
        }

    cfg = SnmpConfig(host="10.0.0.1", version="2c", community="public")
    topo_unlimited = crawl_topology(
        cfg,
        client_factory=lambda c: MultiFakeSnmpClient(c, devices_by_host),
    )
    assert len(topo_unlimited.devices) == 6
    assert topo_unlimited.devices[-1].depth == 5

    topo_capped = crawl_topology(
        cfg,
        client_factory=lambda c: MultiFakeSnmpClient(c, devices_by_host),
        max_depth=2,
    )
    assert [d.device_id for d in topo_capped.devices] == ["SW-1", "SW-2", "SW-3"]


def test_classify_device_role_treats_unifi_u6_u7_as_ap_even_with_arp_only() -> None:
    from netmapper.discovery import DeviceInfo, DiscoveryResult, InterfaceInfo, MacEntry, PortMacs
    from netmapper.topology import classify_device_role

    u6_discovery = DiscoveryResult(
        device=DeviceInfo(
            host="10.1.0.71",
            sys_name="AP-Aula-SS-Buffet",
            sys_descr="U6-LR, 6.6.77, Linux 4.4.153",
            sys_object_id=".1.3.6.1.4.1.4413",
        ),
        ports=(
            PortMacs(
                interface=InterfaceInfo(1, "eth0", "eth0", None, "up", None),
                entries=(MacEntry("aa:bb:cc:dd:ee:ff", None, ("10.1.0.200",), "arp"),),
            ),
        ),
        sources_used=("arp",),
    )
    assert classify_device_role(u6_discovery) == "ap"

    u6_plus_discovery = DiscoveryResult(
        device=DeviceInfo(
            host="10.1.0.72",
            sys_name="AP-U6-Plus",
            sys_descr="U6+, 6.6.77, Linux 4.4.153",
            sys_object_id=".1.3.6.1.4.1.41112",
        ),
        ports=(
            PortMacs(
                interface=InterfaceInfo(1, "eth0", "eth0", None, "up", None),
                entries=(MacEntry("aa:bb:cc:dd:ee:01", None, ("10.1.0.201",), "arp"),),
            ),
        ),
        sources_used=("arp",),
    )
    assert classify_device_role(u6_plus_discovery) == "ap"

    eap690e_discovery = DiscoveryResult(
        device=DeviceInfo(
            host="10.1.0.73",
            sys_name="AP-EAP690E",
            sys_descr="Linux EAP690E HD",
            sys_object_id=".1.3.6.1.4.1.11863",
        ),
        ports=(
            PortMacs(
                interface=InterfaceInfo(1, "eth0", "eth0", None, "up", None),
                entries=(MacEntry("aa:bb:cc:dd:ee:02", None, ("10.1.0.202",), "arp"),),
            ),
        ),
        sources_used=("arp",),
    )
    assert classify_device_role(eap690e_discovery) == "ap"


def test_crawl_fallback_community_recovers_neighbor_and_endpoint() -> None:
    sw_mac = "00:11:22:33:44:55"
    rtr_mac = "aa:bb:cc:dd:ee:01"
    devices_by_host = {
        "10.0.0.1": {
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "CoreRouter"),
                OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "RouterOS CCR"),
                OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"),
                OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                    OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(rtr_mac)
                ),
            },
            "walks": {
                OID_IF_NAME: [SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "ether1")],
                OID_IF_OPER_STATUS: [SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1")],
                OID_DOT1D_BASE_PORT_IFINDEX: [
                    SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.1", "INTEGER", "1")
                ],
                OID_DOT1Q_TP_FDB_PORT: [
                    SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.1.{_mac_to_oid_suffix(sw_mac)}", "INTEGER", "1"),
                ],
                OID_DOT1Q_TP_FDB_STATUS: [
                    SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.1.{_mac_to_oid_suffix(sw_mac)}", "INTEGER", "3"),
                ],
                OID_MTXR_NEIGHBOR_IP: [
                    SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IP}.1", "IpAddress", "10.0.0.2")
                ],
                OID_MTXR_NEIGHBOR_MAC: [
                    SnmpVarBind(f"{OID_MTXR_NEIGHBOR_MAC}.1", "Hex-STRING", _mac_to_hex(sw_mac))
                ],
                OID_MTXR_NEIGHBOR_IDENTITY: [
                    SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IDENTITY}.1", "STRING", "Omada-SW")
                ],
                OID_MTXR_NEIGHBOR_IFINDEX: [
                    SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IFINDEX}.1", "INTEGER", "1")
                ],
            },
        },
        "10.0.0.2": {
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "Omada-SW"),
                OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "Omada 6-Port 10GE L2+ Managed Switch"),
                OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.11863.1"),
                OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                    OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(sw_mac)
                ),
            },
            "walks": {
                OID_IF_NAME: [SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "Gi1/0/1")],
                OID_IF_OPER_STATUS: [SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1")],
            },
        },
    }

    class CommunityCheckedFakeClient(MultiFakeSnmpClient):
        def _require_auth(self) -> None:
            if self.config.host == "10.0.0.2" and self.config.community != "alt-comm":
                raise SnmpTimeoutError("Timed out")

        def get(self, oids, *, hex_strings: bool = False):
            self._require_auth()
            return super().get(oids, hex_strings=hex_strings)

        def walk(self, oid, *, hex_strings: bool = False):
            self._require_auth()
            return super().walk(oid, hex_strings=hex_strings)

    cfg = SnmpConfig(
        host="10.0.0.1",
        version="2c",
        community="public",
        fallback_communities=("alt-comm",),
    )
    topo = crawl_topology(
        cfg,
        client_factory=lambda c: CommunityCheckedFakeClient(c, devices_by_host),
    )
    assert [d.device_id for d in topo.devices] == ["CoreRouter", "Omada-SW"]
    assert {d.device_id: d.snmp_community for d in topo.devices} == {
        "CoreRouter": "public",
        "Omada-SW": "alt-comm",
    }
    assert topo.unreachable == ()


def test_probe_arp_vendors_filters_by_oui_and_skips_other_clients() -> None:
    rtr_mac = "aa:bb:cc:dd:ee:01"
    tplink_ap_mac = "24:2f:d0:90:03:00"  # TP-Link
    pc_mac = "00:11:22:33:44:55"  # Non-target OUI

    devices_by_host = {
        "10.0.0.1": {
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "CoreRouter"),
                OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "RouterOS CCR"),
                OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"),
                OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                    OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(rtr_mac)
                ),
            },
            "walks": {
                OID_IF_NAME: [SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "ether1")],
                OID_IF_OPER_STATUS: [SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1")],
                OID_IP_NET_TO_MEDIA_PHYS: [
                    SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.1.10.0.0.50", "Hex-STRING", _mac_to_hex(tplink_ap_mac)),
                    SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.1.10.0.0.99", "Hex-STRING", _mac_to_hex(pc_mac)),
                ],
            },
        },
        "10.0.0.50": {
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "Omada-AP"),
                OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "Linux EAP690E HD"),
                OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.11863.1"),
            },
            "walks": {
                OID_IF_NAME: [SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "br0")],
                OID_IF_OPER_STATUS: [SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1")],
            },
        },
    }

    probed_hosts: list[str] = []

    class TrackingFakeClient(MultiFakeSnmpClient):
        def get(self, oids, *, hex_strings: bool = False):
            probed_hosts.append(self.config.host)
            return super().get(oids, hex_strings=hex_strings)

    cfg = SnmpConfig(host="10.0.0.1", version="2c", community="public")
    topo = crawl_topology(
        cfg,
        client_factory=lambda c: TrackingFakeClient(c, devices_by_host),
        probe_arp_vendors=("mikrotik,ubiquiti,tp-link",),
    )
    assert [d.device_id for d in topo.devices] == ["CoreRouter", "Omada-AP"]
    assert "10.0.0.50" in probed_hosts
    assert "10.0.0.99" not in probed_hosts


def test_default_auto_probe_arp_discovers_infra_and_crawls_behind_it() -> None:
    rtr_mac = "aa:bb:cc:dd:ee:01"
    tplink_sw_mac = "24:2f:d0:90:03:00"  # TP-Link
    pc_mac = "00:11:22:33:44:55"  # Non-infra OUI

    devices_by_host = {
        "10.0.0.1": {
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "CoreRouter"),
                OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "RouterOS CCR"),
                OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"),
                OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                    OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(rtr_mac)
                ),
            },
            "walks": {
                OID_IF_NAME: [SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "ether1")],
                OID_IF_OPER_STATUS: [SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1")],
                OID_IP_NET_TO_MEDIA_PHYS: [
                    SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.1.10.0.0.50", "Hex-STRING", _mac_to_hex(tplink_sw_mac)),
                    SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.1.10.0.0.99", "Hex-STRING", _mac_to_hex(pc_mac)),
                ],
            },
        },
        "10.0.0.50": {
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "Omada-SW"),
                OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "TP-Link Switch"),
                OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.11863.1"),
            },
            "walks": {
                OID_IF_NAME: [SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "Gi1/0/1")],
                OID_IF_OPER_STATUS: [SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1")],
                OID_LLDP_REM_CHASSIS_SUBTYPE: [SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_SUBTYPE}.0.1.1", "INTEGER", "4")],
                OID_LLDP_LOC_PORT_ID: [SnmpVarBind(f"{OID_LLDP_LOC_PORT_ID}.1", "STRING", "Gi1/0/1")],
                OID_LLDP_REM_CHASSIS_ID: [SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_ID}.0.1.1", "Hex-STRING", "de ad be ef 00 02")],
                OID_LLDP_REM_PORT_ID: [SnmpVarBind(f"{OID_LLDP_REM_PORT_ID}.0.1.1", "STRING", "eth0")],
                OID_LLDP_REM_SYS_NAME: [SnmpVarBind(f"{OID_LLDP_REM_SYS_NAME}.0.1.1", "STRING", "Behind-AP")],
                OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE: [SnmpVarBind(f"{OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE}.0.1.1.1.4.10.0.0.51", "INTEGER", "1")],
            },
        },
        "10.0.0.51": {
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "Behind-AP"),
                OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "U6-Lite"),
                OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.41112.1"),
            },
            "walks": {
                OID_IF_NAME: [SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "eth0")],
                OID_IF_OPER_STATUS: [SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1")],
            },
        },
    }

    cfg = SnmpConfig(host="10.0.0.1", version="2c", community="public")
    topo = crawl_topology(
        cfg,
        client_factory=lambda c: MultiFakeSnmpClient(c, devices_by_host),
    )
    assert [d.device_id for d in topo.devices] == ["CoreRouter", "Omada-SW", "Behind-AP"]

    topo_disabled = crawl_topology(
        cfg,
        client_factory=lambda c: MultiFakeSnmpClient(c, devices_by_host),
        auto_probe_arp=False,
    )
    assert [d.device_id for d in topo_disabled.devices] == ["CoreRouter"]


def test_jetdirect_printers_are_excluded_during_crawl() -> None:
    rtr_mac = "aa:bb:cc:dd:ee:01"
    hp_printer_mac = "00:11:0a:aa:bb:cc"  # Hewlett Packard OUI

    devices_by_host = {
        "10.0.0.1": {
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "CoreRouter"),
                OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "RouterOS CCR"),
                OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"),
                OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                    OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(rtr_mac)
                ),
            },
            "walks": {
                OID_IF_NAME: [SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "ether1")],
                OID_IF_OPER_STATUS: [SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1")],
                OID_IP_NET_TO_MEDIA_PHYS: [
                    SnmpVarBind(
                        f"{OID_IP_NET_TO_MEDIA_PHYS}.1.10.0.0.88",
                        "Hex-STRING",
                        _mac_to_hex(hp_printer_mac),
                    ),
                ],
            },
        },
        "10.0.0.88": {
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "NPI123456"),
                OID_SYS_DESCR: SnmpVarBind(
                    OID_SYS_DESCR,
                    "STRING",
                    "HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153",
                ),
                OID_SYS_OBJECT_ID: SnmpVarBind(
                    OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.11.2.3.9.1"
                ),
            },
            "walks": {},
        },
    }

    cfg = SnmpConfig(host="10.0.0.1", version="2c", community="public")
    topo = crawl_topology(
        cfg,
        client_factory=lambda c: MultiFakeSnmpClient(c, devices_by_host),
        probe_arp=True,
    )
    assert [d.device_id for d in topo.devices] == ["CoreRouter"]


def test_router_svi_arp_does_not_block_downstream_fdb_links() -> None:
    from netmapper.discovery import DeviceInfo, DiscoveryResult, InterfaceInfo, MacEntry, PortMacs
    from netmapper.topology import CrawledDevice, infer_topology_links

    rtr = CrawledDevice(
        device_id="RTR",
        mgmt_ip="10.0.0.1",
        all_ips=("10.0.0.1",),
        chassis_mac="aa:aa:aa:aa:aa:01",
        own_macs=frozenset({"aa:aa:aa:aa:aa:01"}),
        role="router",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.0.1", "RTR", "RouterOS", ".1"),
            ports=(
                PortMacs(
                    interface=InterfaceInfo(1, "sfp1", "sfp1", None, "up", None),
                    entries=(MacEntry("bb:bb:bb:bb:bb:01", 1, ("10.0.0.2",), "qbridge"),),
                ),
                PortMacs(
                    interface=InterfaceInfo(99, "Bridge", "Bridge", None, "up", None, if_type=209),
                    entries=(
                        MacEntry("cc:cc:cc:cc:cc:01", None, ("10.0.0.3",), "arp"),
                        MacEntry("dd:dd:dd:dd:dd:01", None, ("10.0.0.4",), "arp"),
                    ),
                ),
            ),
            sources_used=("qbridge", "arp"),
        ),
        neighbors=(),
        depth=0,
    )
    sw1 = CrawledDevice(
        device_id="SW1",
        mgmt_ip="10.0.0.2",
        all_ips=("10.0.0.2",),
        chassis_mac="bb:bb:bb:bb:bb:01",
        own_macs=frozenset({"bb:bb:bb:bb:bb:01"}),
        role="switch",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.0.2", "SW1", "SwOS", ".2"),
            ports=(
                PortMacs(
                    interface=InterfaceInfo(1, "SFP1", "SFP1", None, "up", None),
                    entries=(MacEntry("aa:aa:aa:aa:aa:01", None, ("10.0.0.1",), "bridge"),),
                ),
                PortMacs(
                    interface=InterfaceInfo(24, "Port24", "Port24", None, "up", None),
                    entries=(
                        MacEntry("cc:cc:cc:cc:cc:01", None, ("10.0.0.3",), "bridge"),
                        MacEntry("dd:dd:dd:dd:dd:01", None, ("10.0.0.4",), "bridge"),
                    ),
                ),
            ),
            sources_used=("bridge",),
        ),
        neighbors=(),
        depth=1,
    )
    sw2 = CrawledDevice(
        device_id="SW2",
        mgmt_ip="10.0.0.3",
        all_ips=("10.0.0.3",),
        chassis_mac="cc:cc:cc:cc:cc:01",
        own_macs=frozenset({"cc:cc:cc:cc:cc:01"}),
        role="switch",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.0.3", "SW2", "HPE", ".3"),
            ports=(
                PortMacs(
                    interface=InterfaceInfo(24, "24", "24", None, "up", None),
                    entries=(MacEntry("bb:bb:bb:bb:bb:01", 1, ("10.0.0.2",), "qbridge"),),
                ),
                PortMacs(
                    interface=InterfaceInfo(14, "14", "14", None, "up", None),
                    entries=(MacEntry("dd:dd:dd:dd:dd:01", 1, ("10.0.0.4",), "qbridge"),),
                ),
            ),
            sources_used=("qbridge",),
        ),
        neighbors=(),
        depth=2,
    )
    ap1 = CrawledDevice(
        device_id="AP1",
        mgmt_ip="10.0.0.4",
        all_ips=("10.0.0.4",),
        chassis_mac="dd:dd:dd:dd:dd:01",
        own_macs=frozenset({"dd:dd:dd:dd:dd:01"}),
        role="ap",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.0.4", "AP1", "UAP-AC-LR", ".4"),
            ports=(),
            sources_used=("arp",),
        ),
        neighbors=(),
        depth=3,
    )

    links, _, _ = infer_topology_links([rtr, sw1, sw2, ap1], ())
    pairs = {tuple(sorted((l.src_device_id, l.dst_device_id))) for l in links}
    assert ("RTR", "SW1") in pairs
    assert ("SW1", "SW2") in pairs
    assert ("AP1", "SW2") in pairs


def test_crawl_emits_live_snapshots_during_multihop_crawl() -> None:
    rtr_mac = "aa:bb:cc:dd:ee:01"
    sw_mac = "aa:bb:cc:dd:ee:02"
    devices_by_host = {
        "10.0.0.1": {
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "CoreRouter"),
                OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "RouterOS CCR"),
                OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"),
                OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                    OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(rtr_mac)
                ),
            },
            "walks": {
                OID_IF_NAME: [SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "ether1")],
                OID_IF_OPER_STATUS: [SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1")],
                OID_LLDP_REM_CHASSIS_SUBTYPE: [SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_SUBTYPE}.0.1.1", "INTEGER", "4")],
                OID_LLDP_LOC_PORT_ID: [SnmpVarBind(f"{OID_LLDP_LOC_PORT_ID}.1", "STRING", "ether1")],
                OID_LLDP_REM_CHASSIS_ID: [SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_ID}.0.1.1", "Hex-STRING", _mac_to_hex(sw_mac))],
                OID_LLDP_REM_PORT_ID: [SnmpVarBind(f"{OID_LLDP_REM_PORT_ID}.0.1.1", "STRING", "SFP1")],
                OID_LLDP_REM_SYS_NAME: [SnmpVarBind(f"{OID_LLDP_REM_SYS_NAME}.0.1.1", "STRING", "SW-1")],
                OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE: [SnmpVarBind(f"{OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE}.0.1.1.1.4.10.0.0.2", "INTEGER", "1")],
            },
        },
        "10.0.0.2": {
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "SW-1"),
                OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "SwOS CSS326"),
                OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.2"),
                OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                    OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(sw_mac)
                ),
            },
            "walks": {
                OID_IF_NAME: [SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "SFP1")],
                OID_IF_OPER_STATUS: [SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1")],
            },
        },
    }

    snapshots: list[int] = []
    cfg = SnmpConfig(host="10.0.0.1", version="2c", community="public")
    topo = crawl_topology(
        cfg,
        client_factory=lambda c: MultiFakeSnmpClient(c, devices_by_host),
        on_snapshot=lambda snap: snapshots.append(len(snap.devices)),
    )
    assert len(topo.devices) == 2
    assert snapshots == [1, 2]


def test_lldp_neighbor_without_mgmt_ip_resolves_via_arp_and_skips_unnamed_clients() -> None:
    rtr_mac = "aa:bb:cc:dd:ee:01"
    sw_mac = "48:a9:8a:86:58:89"  # MikroTik OUI
    pc_mac = "1c:1b:0d:3e:43:79"  # GIGA-BYTE OUI
    devices_by_host = {
        "10.0.0.1": {
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "CoreRouter"),
                OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "RouterOS CCR"),
                OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"),
                OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                    OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(rtr_mac)
                ),
            },
            "walks": {
                OID_IF_NAME: [
                    SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "ether1"),
                    SnmpVarBind(f"{OID_IF_NAME}.2", "STRING", "ether2"),
                ],
                OID_IF_OPER_STATUS: [
                    SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1"),
                    SnmpVarBind(f"{OID_IF_OPER_STATUS}.2", "INTEGER", "1"),
                ],
                OID_IP_NET_TO_MEDIA_PHYS: [
                    SnmpVarBind(
                        f"{OID_IP_NET_TO_MEDIA_PHYS}.1.10.0.0.2",
                        "Hex-STRING",
                        _mac_to_hex(sw_mac),
                    ),
                    SnmpVarBind(
                        f"{OID_IP_NET_TO_MEDIA_PHYS}.2.10.0.0.99",
                        "Hex-STRING",
                        _mac_to_hex(pc_mac),
                    ),
                ],
                OID_LLDP_REM_CHASSIS_SUBTYPE: [
                    SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_SUBTYPE}.0.1.1", "INTEGER", "4"),
                    SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_SUBTYPE}.0.2.2", "INTEGER", "4"),
                ],
                OID_LLDP_LOC_PORT_ID: [
                    SnmpVarBind(f"{OID_LLDP_LOC_PORT_ID}.1", "STRING", "ether1"),
                    SnmpVarBind(f"{OID_LLDP_LOC_PORT_ID}.2", "STRING", "ether2"),
                ],
                OID_LLDP_REM_CHASSIS_ID: [
                    SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_ID}.0.1.1", "Hex-STRING", _mac_to_hex(sw_mac)),
                    SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_ID}.0.2.2", "Hex-STRING", _mac_to_hex(pc_mac)),
                ],
                OID_LLDP_REM_PORT_ID: [
                    SnmpVarBind(f"{OID_LLDP_REM_PORT_ID}.0.1.1", "STRING", "SFP1"),
                    SnmpVarBind(f"{OID_LLDP_REM_PORT_ID}.0.2.2", "STRING", "eth0"),
                ],
                OID_LLDP_REM_SYS_NAME: [
                    SnmpVarBind(f"{OID_LLDP_REM_SYS_NAME}.0.1.1", "STRING", "SW-NoMgmtIP"),
                ],
            },
        },
        "10.0.0.2": {
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "SW-NoMgmtIP"),
                OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "SwOS CSS326"),
                OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.2"),
                OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                    OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex(sw_mac)
                ),
            },
            "walks": {
                OID_IF_NAME: [SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "SFP1")],
                OID_IF_OPER_STATUS: [SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1")],
            },
        },
    }

    cfg = SnmpConfig(host="10.0.0.1", version="2c", community="public")
    topo = crawl_topology(
        cfg,
        auto_probe_arp=False,
        client_factory=lambda c: MultiFakeSnmpClient(c, devices_by_host),
    )
    assert [d.device_id for d in topo.devices] == ["CoreRouter", "SW-NoMgmtIP"]
    assert topo.unreachable == ()


def test_vlan_interface_arp_does_not_create_false_unmanaged_segment() -> None:
    from netmapper.discovery import DeviceInfo, DiscoveryResult, InterfaceInfo, MacEntry, PortMacs
    from netmapper.mibs import NeighborEntry
    from netmapper.topology import CrawledDevice, infer_topology_links

    sw_mac = "00:11:22:33:44:01"
    ap1_mac = "00:11:22:33:44:11"
    ap2_mac = "00:11:22:33:44:12"

    sw = CrawledDevice(
        device_id="SW-HALL",
        mgmt_ip="10.0.0.1",
        all_ips=("10.0.0.1",),
        chassis_mac=sw_mac,
        own_macs=(sw_mac,),
        role="switch",
        vendor="HP",
        model="2530",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.0.1", "SW-HALL", "HP Switch", ".1"),
            ports=(
                PortMacs(InterfaceInfo(1, "Port1", "Port1", None, "up", None, 6), ()),
                PortMacs(InterfaceInfo(2, "Port2", "Port2", None, "up", None, 6), ()),
                PortMacs(
                    InterfaceInfo(100, "Vlan-interface1", "Vlan-interface1", None, "up", None, 53),
                    (
                        MacEntry(ap1_mac, None, ("10.0.0.11",), "arp"),
                        MacEntry(ap2_mac, None, ("10.0.0.12",), "arp"),
                    ),
                ),
            ),
            sources_used=("arp",),
        ),
        neighbors=(
            NeighborEntry("lldp", "Port1", 1, "AP1", "10.0.0.11", ap1_mac, "br0", None),
            NeighborEntry("lldp", "Port2", 2, "AP2", "10.0.0.12", ap2_mac, "br0", None),
        ),
        depth=0,
    )
    ap1 = CrawledDevice(
        device_id="AP1",
        mgmt_ip="10.0.0.11",
        all_ips=("10.0.0.11",),
        chassis_mac=ap1_mac,
        own_macs=(ap1_mac,),
        role="ap",
        vendor="Ubiquiti",
        model="U6+",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.0.11", "AP1", "U6+", ".2"),
            ports=(
                PortMacs(
                    InterfaceInfo(1, "br0", "br0", None, "up", None, 209),
                    (MacEntry(sw_mac, None, ("10.0.0.1",), "arp"),),
                ),
            ),
            sources_used=("arp",),
        ),
        neighbors=(),
        depth=1,
    )
    ap2 = CrawledDevice(
        device_id="AP2",
        mgmt_ip="10.0.0.12",
        all_ips=("10.0.0.12",),
        chassis_mac=ap2_mac,
        own_macs=(ap2_mac,),
        role="ap",
        vendor="Ubiquiti",
        model="U6+",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.0.12", "AP2", "U6+", ".2"),
            ports=(
                PortMacs(
                    InterfaceInfo(1, "br0", "br0", None, "up", None, 209),
                    (MacEntry(sw_mac, None, ("10.0.0.1",), "arp"),),
                ),
            ),
            sources_used=("arp",),
        ),
        neighbors=(),
        depth=1,
    )

    links, segments, _ = infer_topology_links([sw, ap1, ap2], ())
    assert segments == ()
    pairs = {tuple(sorted((l.src_device_id, l.dst_device_id))) for l in links}
    assert pairs == {("AP1", "SW-HALL"), ("AP2", "SW-HALL")}


def test_disconnected_switch_with_aps_attaches_to_seed_tree() -> None:
    from netmapper.discovery import DeviceInfo, DiscoveryResult, InterfaceInfo, MacEntry, PortMacs
    from netmapper.topology import CrawledDevice, infer_topology_links

    core_mac = "00:11:22:33:44:01"
    hall_mac = "00:11:22:33:44:02"
    ap1_mac = "00:11:22:33:44:11"

    core = CrawledDevice(
        device_id="CORE",
        mgmt_ip="10.0.0.1",
        all_ips=("10.0.0.1",),
        chassis_mac=core_mac,
        own_macs=(core_mac,),
        role="switch",
        vendor="MikroTik",
        model="CSS326",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.0.1", "CORE", "CSS326", ".1"),
            ports=(
                PortMacs(
                    InterfaceInfo(15, "Port15", "Port15", None, "up", None, 6),
                    (
                        MacEntry(hall_mac, None, (), "bridge"),
                        MacEntry(ap1_mac, None, (), "bridge"),
                    ),
                ),
            ),
            sources_used=("bridge",),
        ),
        neighbors=(),
        depth=0,
    )
    hall = CrawledDevice(
        device_id="SW-HALL",
        mgmt_ip="10.0.0.2",
        all_ips=("10.0.0.2",),
        chassis_mac=hall_mac,
        own_macs=(hall_mac,),
        role="switch",
        vendor="TP-Link",
        model="Omada",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.0.2", "SW-HALL", "Omada Switch", ".2"),
            ports=(
                PortMacs(
                    InterfaceInfo(1, "Port1", "Port1", None, "up", None, 6),
                    (MacEntry(ap1_mac, None, (), "qbridge"),),
                ),
                # Uplink port did not learn CORE's MAC (e.g. only saw downstream traffic)
                PortMacs(InterfaceInfo(6, "Port6", "Port6", None, "up", None, 6), ()),
            ),
            sources_used=("qbridge",),
        ),
        neighbors=(),
        depth=1,
    )
    ap1 = CrawledDevice(
        device_id="AP-Alpha",
        mgmt_ip="10.0.0.11",
        all_ips=("10.0.0.11",),
        chassis_mac=ap1_mac,
        own_macs=(ap1_mac,),
        role="ap",
        vendor="Ubiquiti",
        model="U6+",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.0.11", "AP-Alpha", "U6+", ".3"),
            ports=(
                PortMacs(
                    InterfaceInfo(1, "br0", "br0", None, "up", None, 209),
                    (MacEntry(hall_mac, None, ("10.0.0.2",), "arp"),),
                ),
            ),
            sources_used=("arp",),
        ),
        neighbors=(),
        depth=1,
    )

    links, segments, _ = infer_topology_links([core, hall, ap1], ())
    assert segments == ()
    pairs = {tuple(sorted((l.src_device_id, l.dst_device_id))) for l in links}
    assert pairs == {("AP-Alpha", "SW-HALL"), ("CORE", "SW-HALL")}


def test_arp_only_router_does_not_create_false_unmanaged_segment() -> None:
    from netmapper.discovery import DeviceInfo, DiscoveryResult, InterfaceInfo, MacEntry, PortMacs
    from netmapper.mibs import NeighborEntry
    from netmapper.topology import CrawledDevice, infer_topology_links

    cumulus_mac = "b8:69:f4:5e:9a:2c"
    srv_mac = "04:f4:1c:86:e2:1d"
    dude_mac = "bc:24:11:54:73:2c"

    cumulus = CrawledDevice(
        device_id="SW-DIST-1",
        mgmt_ip="10.0.2.10",
        all_ips=("10.0.2.10",),
        chassis_mac=cumulus_mac,
        own_macs=(cumulus_mac,),
        role="switch",
        vendor="MikroTik",
        model="CSS326",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.2.10", "SW-DIST-1", "CSS326 SwOS", ".1"),
            ports=(
                PortMacs(
                    InterfaceInfo(25, "SFP1", "SFP1", None, "up", None, 6),
                    (
                        MacEntry(srv_mac, None, (), "bridge"),
                        MacEntry(dude_mac, None, (), "bridge"),
                    ),
                ),
            ),
            sources_used=("bridge",),
        ),
        neighbors=(NeighborEntry("stp", "SFP1", 25, None, None, srv_mac, None, None),),
        depth=0,
    )
    srv = CrawledDevice(
        device_id="SW-DIST-2",
        mgmt_ip="10.0.2.11",
        all_ips=("10.0.2.11",),
        chassis_mac=srv_mac,
        own_macs=(srv_mac,),
        role="switch",
        vendor="MikroTik",
        model="CRS326",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.2.11", "SW-DIST-2", "CRS326 SwOS", ".1"),
            ports=(
                PortMacs(
                    InterfaceInfo(19, "SFP19", "SFP19", None, "up", None, 6),
                    (MacEntry(dude_mac, None, (), "bridge"),),
                ),
            ),
            sources_used=("bridge",),
        ),
        neighbors=(),
        depth=1,
    )
    dude = CrawledDevice(
        device_id="dude",
        mgmt_ip="10.0.2.2",
        all_ips=("10.0.2.2",),
        chassis_mac=None,
        own_macs=(dude_mac,),
        role="router",
        vendor="MikroTik",
        model="x86",
        discovery=DiscoveryResult(
            device=DeviceInfo("10.0.2.2", "dude", "RouterOS x86", ".1"),
            ports=(
                PortMacs(
                    InterfaceInfo(1, "ether1", "ether1", None, "up", dude_mac, 6),
                    (
                        MacEntry(cumulus_mac, None, ("10.0.2.10",), "arp"),
                        MacEntry(srv_mac, None, ("10.0.2.11",), "arp"),
                    ),
                ),
            ),
            sources_used=("arp",),
        ),
        neighbors=(
            NeighborEntry("mndp", "ether1", 1, "SW-DIST-1", None, cumulus_mac, "10.0.2.10", None),
        ),
        depth=1,
    )

    links, segments, _ = infer_topology_links([cumulus, srv, dude], ())
    assert segments == ()
    pairs = {tuple(sorted((l.src_device_id, l.dst_device_id))) for l in links}
    assert ("SW-DIST-1", "SW-DIST-2") in pairs


def test_non_snmp_arp_vendor_devices_recorded_as_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    import netmapper.topology as topo_mod
    from netmapper.html_formatter import format_topology_html
    from netmapper.map_formatters import format_topology_json

    vendor_by_mac = {
        "aa:11:11:00:00:01": "TP-Link",
        "aa:11:11:00:00:02": "Cisco",
        "aa:11:11:00:00:03": "Huawei",
        "aa:11:11:00:00:04": "Ubiquiti",
        "aa:11:11:00:00:05": "Dell",
    }
    monkeypatch.setattr(topo_mod, "lookup_mac_vendor", lambda mac: vendor_by_mac.get(mac))

    devices_by_host: dict[str, dict[str, object]] = {
        "10.0.0.1": {
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "CORE"),
                OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "RouterOS CCR"),
                OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"),
                OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                    OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex("00:00:00:00:00:01")
                ),
            },
            "walks": {
                OID_IF_NAME: [SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "ether1")],
                OID_IF_OPER_STATUS: [SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1")],
                OID_IP_NET_TO_MEDIA_PHYS: [
                    SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.1.10.0.0.11", "Hex-STRING", _mac_to_hex("aa:11:11:00:00:01")),
                    SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.1.10.0.0.12", "Hex-STRING", _mac_to_hex("aa:11:11:00:00:02")),
                    SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.1.10.0.0.13", "Hex-STRING", _mac_to_hex("aa:11:11:00:00:03")),
                    SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.1.10.0.0.14", "Hex-STRING", _mac_to_hex("aa:11:11:00:00:04")),
                    SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.1.10.0.0.15", "Hex-STRING", _mac_to_hex("aa:11:11:00:00:05")),
                ],
            },
        }
    }

    cfg = SnmpConfig(host="10.0.0.1", version="2c", community="public")
    topo = crawl_topology(
        cfg,
        client_factory=lambda c: MultiFakeSnmpClient(c, devices_by_host),
    )

    unreach_hosts = {u.host: u for u in topo.unreachable}
    assert set(unreach_hosts) == {"10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14"}
    for host, u in unreach_hosts.items():
        assert u.error == "No SNMP"
        assert u.protocol == "arp"
        assert u.seen_on_device_id == "CORE"
        assert u.seen_on_port == "ether1"

    html = format_topology_html(topo)
    assert "__unreach_" in html
    assert "#dc2626" in html
    assert "No SNMP" in html
    payload = format_topology_json(topo)
    assert '"error": "No SNMP"' in payload


def test_crawl_auto_falls_back_to_public_and_marks_flag() -> None:
    from netmapper.map_formatters import format_topology_json

    devices_by_host: dict[str, dict[str, object]] = {
        "10.0.0.1": {
            "community": "secret",
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "CORE"),
                OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "RouterOS CCR"),
                OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.1"),
                OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                    OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex("00:00:00:00:00:01")
                ),
            },
            "walks": {
                OID_MTXR_NEIGHBOR_IP: [
                    SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IP}.1", "IpAddress", "10.0.0.2")
                ],
                OID_MTXR_NEIGHBOR_MAC: [
                    SnmpVarBind(f"{OID_MTXR_NEIGHBOR_MAC}.1", "Hex-STRING", _mac_to_hex("00:00:00:00:00:02"))
                ],
                OID_MTXR_NEIGHBOR_IDENTITY: [
                    SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IDENTITY}.1", "STRING", "SW-PUB")
                ],
                OID_MTXR_NEIGHBOR_IFINDEX: [
                    SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IFINDEX}.1", "INTEGER", "1")
                ],
            },
        },
        "10.0.0.2": {
            "community": "public",
            "scalars": {
                OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", "SW-PUB"),
                OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", "CSS326 SwOS"),
                OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", ".1.3.6.1.4.1.14988.2"),
                OID_DOT1D_BASE_BRIDGE_ADDRESS: SnmpVarBind(
                    OID_DOT1D_BASE_BRIDGE_ADDRESS, "Hex-STRING", _mac_to_hex("00:00:00:00:00:02")
                ),
            },
            "walks": {},
        },
    }

    class PublicFallbackClient(MultiFakeSnmpClient):
        def get(self, oids, *, hex_strings: bool = False):  # type: ignore[override]
            if self.config.host == "10.0.0.2" and self.config.community != "public":
                raise SnmpTimeoutError("Timed out")
            return super().get(oids, hex_strings=hex_strings)

        def walk(self, oid, *, hex_strings: bool = False):  # type: ignore[override]
            if self.config.host == "10.0.0.2" and self.config.community != "public":
                raise SnmpTimeoutError("Timed out")
            return super().walk(oid, hex_strings=hex_strings)

    cfg = SnmpConfig(host="10.0.0.1", version="2c", community="secret")
    topo = crawl_topology(
        cfg,
        client_factory=lambda c: PublicFallbackClient(c, devices_by_host),
    )

    by_id = {d.device_id: d for d in topo.devices}
    assert by_id["CORE"].snmp_public_fallback is False
    assert by_id["SW-PUB"].snmp_public_fallback is True
    assert by_id["SW-PUB"].snmp_community == "public"
    assert '"snmp_public_fallback": true' in format_topology_json(topo)
