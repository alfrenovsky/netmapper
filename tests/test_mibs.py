"""Tests for SNMP MIB parsers."""

from __future__ import annotations

from netmapper.mibs import (
    OID_CDP_CACHE_ADDRESS,
    OID_CDP_CACHE_DEVICE_ID,
    OID_CDP_CACHE_DEVICE_PORT,
    OID_CDP_CACHE_PLATFORM,
    OID_CISCO_VTP_VLAN_STATE,
    OID_DOT1D_BASE_PORT_IFINDEX,
    OID_DOT1D_TP_FDB_PORT,
    OID_DOT1D_TP_FDB_STATUS,
    OID_DOT1Q_TP_FDB_PORT,
    OID_DOT1Q_TP_FDB_STATUS,
    OID_DOT1Q_VLAN_FDB_ID,
    OID_IF_NAME,
    OID_IF_OPER_STATUS,
    OID_IF_PHYS_ADDRESS,
    OID_IP_NET_TO_MEDIA_PHYS,
    OID_IP_NET_TO_MEDIA_TYPE,
    OID_IP_NET_TO_PHYSICAL_PHYS,
    OID_IP_NET_TO_PHYSICAL_TYPE,
    OID_LLDP_LOC_PORT_DESC,
    OID_LLDP_LOC_PORT_ID,
    OID_LLDP_REM_CHASSIS_ID,
    OID_LLDP_REM_CHASSIS_SUBTYPE,
    OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE,
    OID_LLDP_REM_PORT_DESC,
    OID_LLDP_REM_PORT_ID,
    OID_LLDP_REM_SYS_DESC,
    OID_LLDP_REM_SYS_NAME,
    OID_MTXR_NEIGHBOR_IDENTITY,
    OID_MTXR_NEIGHBOR_IFINDEX,
    OID_MTXR_NEIGHBOR_IP,
    OID_MTXR_NEIGHBOR_MAC,
    OID_MTXR_NEIGHBOR_PLATFORM,
    OID_MTXR_NEIGHBOR_VERSION,
    ArpEntry,
    FdbEntry,
    NeighborEntry,
    mac_from_oid_octets,
    normalize_mac,
    oid_suffix_ints,
    parse_bridge_fdb,
    parse_cdp_neighbors,
    parse_cisco_active_vlans,
    parse_dot1q_vlan_fdb_map,
    parse_int_table,
    parse_ip_net_to_media,
    parse_ip_net_to_physical,
    parse_lldp_neighbors,
    parse_mac_table,
    parse_mikrotik_neighbors,
    parse_qbridge_fdb,
    parse_str_table,
)
from netmapper.snmp import SnmpVarBind


def test_normalize_mac_and_oid_octets() -> None:
    assert normalize_mac("00 1A 2B 3C 4D 5E") == "00:1a:2b:3c:4d:5e"
    assert normalize_mac("00:1a:2b:3c:4d:5e") == "00:1a:2b:3c:4d:5e"
    assert normalize_mac("00-1A-2B-3C-4D-5E") == "00:1a:2b:3c:4d:5e"
    assert normalize_mac("001a.2b3c.4d5e") == "00:1a:2b:3c:4d:5e"
    assert normalize_mac("001A2B3C4D5E") == "00:1a:2b:3c:4d:5e"
    # Printable ASCII bytes decoded from -Ox Hex-STRING ("ABCDEF" -> 41 42 43 44 45 46)
    assert normalize_mac("41 42 43 44 45 46") == "41:42:43:44:45:46"

    assert normalize_mac("") is None
    assert normalize_mac("00 00 00 00 00 00") is None
    assert normalize_mac("00:00:00:00:00:00") is None
    assert normalize_mac("not-a-mac") is None
    assert normalize_mac("00 11 22 33") is None

    assert mac_from_oid_octets([0, 26, 43, 60, 77, 94]) == "00:1a:2b:3c:4d:5e"
    assert mac_from_oid_octets([0, 0, 0, 0, 0, 0]) is None
    assert mac_from_oid_octets([0, 1, 256, 3, 4, 5]) is None
    assert mac_from_oid_octets([1, 2, 3]) is None


def test_oid_suffix_ints_exact_boundary() -> None:
    assert oid_suffix_ints(".1.3.6.1.2.1.2.2.1.2.10", ".1.3.6.1.2.1.2.2.1.2") == [10]
    # Must NOT match .20 when base is .2
    assert oid_suffix_ints(".1.3.6.1.2.1.2.2.1.20.10", ".1.3.6.1.2.1.2.2.1.2") is None
    assert oid_suffix_ints(".1.3.6.1.2.1.2.2.1.2", ".1.3.6.1.2.1.2.2.1.2") is None


def test_basic_table_parsers() -> None:
    names = parse_str_table(
        [
            SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "ether1"),
            SnmpVarBind(f"{OID_IF_NAME}.10", "STRING", "ether10"),
        ],
        OID_IF_NAME,
    )
    assert names == {1: "ether1", 10: "ether10"}

    statuses = parse_int_table(
        [
            SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1"),
            SnmpVarBind(f"{OID_IF_OPER_STATUS}.10", "INTEGER", "2"),
        ],
        OID_IF_OPER_STATUS,
    )
    assert statuses == {1: 1, 10: 2}

    bports = parse_int_table(
        [SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.3", "INTEGER", "10")],
        OID_DOT1D_BASE_PORT_IFINDEX,
    )
    assert bports == {3: 10}

    macs = parse_mac_table(
        [
            SnmpVarBind(f"{OID_IF_PHYS_ADDRESS}.1", "Hex-STRING", "AA BB CC DD EE FF"),
            SnmpVarBind(f"{OID_IF_PHYS_ADDRESS}.2", "Hex-STRING", "00 00 00 00 00 00"),
        ],
        OID_IF_PHYS_ADDRESS,
    )
    assert macs == {1: "aa:bb:cc:dd:ee:ff"}


def test_qbridge_and_bridge_parsers() -> None:
    vlan_map = parse_dot1q_vlan_fdb_map(
        [
            SnmpVarBind(f"{OID_DOT1Q_VLAN_FDB_ID}.0.10", "Gauge32", "1"),
            SnmpVarBind(f"{OID_DOT1Q_VLAN_FDB_ID}.0.20", "Gauge32", "2"),
        ]
    )
    assert vlan_map == {1: 10, 2: 20}

    q_entries = parse_qbridge_fdb(
        port_vbs=[
            SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.1.0.17.34.51.68.85", "INTEGER", "5"),
            SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.2.170.187.204.221.238.255", "INTEGER", "6"),
            # port 0 (self/discard) skipped
            SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.1.10.20.30.40.50.60", "INTEGER", "0"),
        ],
        status_vbs=[
            SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.1.0.17.34.51.68.85", "INTEGER", "3"),
            SnmpVarBind(
                f"{OID_DOT1Q_TP_FDB_STATUS}.2.170.187.204.221.238.255", "INTEGER", "4"
            ),
        ],
        vlan_by_fdb=vlan_map,
    )
    assert q_entries == [
        FdbEntry("00:11:22:33:44:55", bridge_port=5, vlan=10, status=3, source="qbridge"),
        FdbEntry("aa:bb:cc:dd:ee:ff", bridge_port=6, vlan=20, status=4, source="qbridge"),
    ]

    b_entries = parse_bridge_fdb(
        port_vbs=[
            SnmpVarBind(f"{OID_DOT1D_TP_FDB_PORT}.0.17.34.51.68.85", "INTEGER", "2"),
        ],
        status_vbs=[
            SnmpVarBind(f"{OID_DOT1D_TP_FDB_STATUS}.0.17.34.51.68.85", "INTEGER", "3"),
        ],
        vlan=100,
        source="cisco-vlan",
    )
    assert b_entries == [
        FdbEntry(
            "00:11:22:33:44:55",
            bridge_port=2,
            vlan=100,
            status=3,
            source="cisco-vlan",
        )
    ]


def test_cisco_vtp_vlans_skips_reserved_and_inactive() -> None:
    vbs = [
        SnmpVarBind(f"{OID_CISCO_VTP_VLAN_STATE}.1.1", "INTEGER", "1"),
        SnmpVarBind(f"{OID_CISCO_VTP_VLAN_STATE}.1.20", "INTEGER", "1"),
        SnmpVarBind(f"{OID_CISCO_VTP_VLAN_STATE}.1.30", "INTEGER", "2"),  # suspended
        SnmpVarBind(f"{OID_CISCO_VTP_VLAN_STATE}.1.1002", "INTEGER", "1"),  # fddi
        SnmpVarBind(f"{OID_CISCO_VTP_VLAN_STATE}.1.1005", "INTEGER", "1"),  # trnet
        SnmpVarBind(f"{OID_CISCO_VTP_VLAN_STATE}.1.10", "INTEGER", "1"),
    ]
    assert parse_cisco_active_vlans(vbs) == [1, 10, 20]


def test_ip_net_to_physical_ipv4_and_ipv6_and_net_to_media() -> None:
    phys_vbs = [
        SnmpVarBind(
            f"{OID_IP_NET_TO_PHYSICAL_PHYS}.7.1.4.192.168.1.50",
            "Hex-STRING",
            "00 11 22 33 44 55",
        ),
        SnmpVarBind(
            f"{OID_IP_NET_TO_PHYSICAL_PHYS}.7.2.16.254.128.0.0.0.0.0.0.2.17.34.255.254.51.68.85",
            "Hex-STRING",
            "00 11 22 33 44 55",
        ),
        # Zero MAC skipped
        SnmpVarBind(
            f"{OID_IP_NET_TO_PHYSICAL_PHYS}.7.1.4.192.168.1.1",
            "Hex-STRING",
            "00 00 00 00 00 00",
        ),
    ]
    type_vbs = [
        SnmpVarBind(f"{OID_IP_NET_TO_PHYSICAL_TYPE}.7.1.4.192.168.1.50", "INTEGER", "3"),
        SnmpVarBind(
            f"{OID_IP_NET_TO_PHYSICAL_TYPE}.7.2.16.254.128.0.0.0.0.0.0.2.17.34.255.254.51.68.85",
            "INTEGER",
            "3",
        ),
    ]
    arp_entries = parse_ip_net_to_physical(phys_vbs, type_vbs)
    assert arp_entries == [
        ArpEntry(if_index=7, ip="192.168.1.50", mac="00:11:22:33:44:55", entry_type=3),
        ArpEntry(
            if_index=7,
            ip="fe80::211:22ff:fe33:4455",
            mac="00:11:22:33:44:55",
            entry_type=3,
        ),
    ]

    media_entries = parse_ip_net_to_media(
        [
            SnmpVarBind(
                f"{OID_IP_NET_TO_MEDIA_PHYS}.3.10.20.30.40",
                "Hex-STRING",
                "DE AD BE EF 00 01",
            )
        ],
        [SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_TYPE}.3.10.20.30.40", "INTEGER", "4")],
    )
    assert media_entries == [
        ArpEntry(if_index=3, ip="10.20.30.40", mac="de:ad:be:ef:00:01", entry_type=4)
    ]


def test_parse_lldp_neighbors() -> None:
    entries = parse_lldp_neighbors(
        loc_port_id_vbs=[SnmpVarBind(f"{OID_LLDP_LOC_PORT_ID}.2", "STRING", "ether2")],
        loc_port_desc_vbs=[
            SnmpVarBind(f"{OID_LLDP_LOC_PORT_DESC}.2", "STRING", "ether2_UPLINK")
        ],
        rem_chassis_subtype_vbs=[
            SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_SUBTYPE}.0.2.1", "INTEGER", "4")
        ],
        rem_chassis_id_vbs=[
            SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_ID}.0.2.1", "Hex-STRING", "2C C8 1B A6 DA 5B")
        ],
        rem_port_id_vbs=[
            SnmpVarBind(f"{OID_LLDP_REM_PORT_ID}.0.2.1", "STRING", "Port1")
        ],
        rem_port_desc_vbs=[
            SnmpVarBind(f"{OID_LLDP_REM_PORT_DESC}.0.2.1", "STRING", "SFP1_UPLINK")
        ],
        rem_sys_name_vbs=[
            SnmpVarBind(f"{OID_LLDP_REM_SYS_NAME}.0.2.1", "STRING", "SW-DTICS")
        ],
        rem_sys_desc_vbs=[
            SnmpVarBind(
                f"{OID_LLDP_REM_SYS_DESC}.0.2.1",
                "STRING",
                "CSS326-24G-2S+ SwOS v2.18",
            )
        ],
        rem_man_addr_vbs=[
            SnmpVarBind(
                f"{OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE}.0.2.1.1.4.10.65.0.4",
                "INTEGER",
                "2",
            ),
            SnmpVarBind(
                f"{OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE}.0.2.1.2.16.254.128.0.0.0.0.0.0.0.0.0.0.0.0.0.1",
                "INTEGER",
                "2",
            ),
        ],
    )
    assert entries == [
        NeighborEntry(
            local_if_index=None,
            local_port_name="ether2_UPLINK",
            remote_ip="10.65.0.4",
            remote_mac="2c:c8:1b:a6:da:5b",
            remote_name="SW-DTICS",
            remote_port="SFP1_UPLINK",
            remote_platform="CSS326-24G-2S+ SwOS v2.18",
            protocol="lldp",
        )
    ]

    # TP-Link Omada omits lldpRemTimeMark in lldpRemManAddrIfSubtype and sends ASCII MAC in lldpRemChassisId
    omada_entries = parse_lldp_neighbors(
        loc_port_id_vbs=[SnmpVarBind(f"{OID_LLDP_LOC_PORT_ID}.4", "STRING", "Port4")],
        loc_port_desc_vbs=[],
        rem_chassis_subtype_vbs=[
            SnmpVarBind(f"{OID_LLDP_REM_CHASSIS_SUBTYPE}.725479400.4.1", "INTEGER", "4")
        ],
        rem_chassis_id_vbs=[
            SnmpVarBind(
                f"{OID_LLDP_REM_CHASSIS_ID}.725479400.4.1",
                "Hex-STRING",
                "32 34 3A 32 46 3A 44 30 3A 44 37 3A 45 33 3A 37 32",
            )
        ],
        rem_port_id_vbs=[
            SnmpVarBind(f"{OID_LLDP_REM_PORT_ID}.725479400.4.1", "STRING", "Port4")
        ],
        rem_port_desc_vbs=[],
        rem_sys_name_vbs=[
            SnmpVarBind(f"{OID_LLDP_REM_SYS_NAME}.725479400.4.1", "STRING", "SW-DETI-II-6")
        ],
        rem_sys_desc_vbs=[],
        rem_man_addr_vbs=[
            SnmpVarBind(
                f"{OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE}.4.1.1.4.10.1.0.107",
                "INTEGER",
                "2",
            )
        ],
    )
    assert omada_entries == [
        NeighborEntry(
            local_if_index=None,
            local_port_name="Port4",
            remote_ip="10.1.0.107",
            remote_mac="24:2f:d0:d7:e3:72",
            remote_name="SW-DETI-II-6",
            remote_port="Port4",
            remote_platform=None,
            protocol="lldp",
        )
    ]


def test_parse_cdp_and_mikrotik_neighbors() -> None:
    cdp = parse_cdp_neighbors(
        addr_vbs=[
            SnmpVarBind(f"{OID_CDP_CACHE_ADDRESS}.5.1", "Hex-STRING", "0A 00 02 02"),
            SnmpVarBind(f"{OID_CDP_CACHE_ADDRESS}.6.1", "Hex-STRING", "00 00 00 00"),
        ],
        dev_id_vbs=[SnmpVarBind(f"{OID_CDP_CACHE_DEVICE_ID}.5.1", "STRING", "cat-sw1")],
        dev_port_vbs=[
            SnmpVarBind(f"{OID_CDP_CACHE_DEVICE_PORT}.5.1", "STRING", "GigabitEthernet0/1")
        ],
        platform_vbs=[
            SnmpVarBind(f"{OID_CDP_CACHE_PLATFORM}.5.1", "STRING", "cisco WS-C2960")
        ],
    )
    assert cdp == [
        NeighborEntry(
            local_if_index=5,
            local_port_name=None,
            remote_ip="10.0.2.2",
            remote_mac=None,
            remote_name="cat-sw1",
            remote_port="GigabitEthernet0/1",
            remote_platform="cisco WS-C2960",
            protocol="cdp",
        )
    ]

    mtxr = parse_mikrotik_neighbors(
        ip_vbs=[
            SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IP}.1", "IpAddress", "10.65.0.4"),
            SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IP}.2", "IpAddress", "0.0.0.0"),
        ],
        mac_vbs=[
            SnmpVarBind(f"{OID_MTXR_NEIGHBOR_MAC}.1", "Hex-STRING", "2C C8 1B A6 DA 5B"),
            SnmpVarBind(f"{OID_MTXR_NEIGHBOR_MAC}.2", "Hex-STRING", "E4 8D 8C 72 BE D8"),
        ],
        version_vbs=[
            SnmpVarBind(f"{OID_MTXR_NEIGHBOR_VERSION}.1", "STRING", "2.18"),
            SnmpVarBind(f"{OID_MTXR_NEIGHBOR_VERSION}.2", "STRING", "7.20.2 (stable)"),
        ],
        platform_vbs=[
            SnmpVarBind(f"{OID_MTXR_NEIGHBOR_PLATFORM}.1", "STRING", "MikroTik"),
            SnmpVarBind(f"{OID_MTXR_NEIGHBOR_PLATFORM}.2", "STRING", "MikroTik"),
        ],
        identity_vbs=[
            SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IDENTITY}.1", "STRING", "SW-DTICS"),
            SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IDENTITY}.2", "STRING", "AP-ONLY-L2"),
        ],
        ifindex_vbs=[
            SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IFINDEX}.1", "INTEGER", "1"),
            SnmpVarBind(f"{OID_MTXR_NEIGHBOR_IFINDEX}.2", "INTEGER", "2"),
        ],
    )
    assert mtxr == [
        NeighborEntry(
            local_if_index=1,
            local_port_name=None,
            remote_ip="10.65.0.4",
            remote_mac="2c:c8:1b:a6:da:5b",
            remote_name="SW-DTICS",
            remote_port=None,
            remote_platform="MikroTik 2.18",
            protocol="mndp",
        ),
        NeighborEntry(
            local_if_index=2,
            local_port_name=None,
            remote_ip=None,
            remote_mac="e4:8d:8c:72:be:d8",
            remote_name="AP-ONLY-L2",
            remote_port=None,
            remote_platform="MikroTik 7.20.2 (stable)",
            protocol="mndp",
        ),
    ]


def test_parse_stp_neighbors() -> None:
    from netmapper.mibs import (
        OID_DOT1D_BASE_PORT_IFINDEX,
        OID_DOT1D_STP_PORT_DESIGNATED_BRIDGE,
        parse_stp_neighbors,
    )

    entries = parse_stp_neighbors(
        designated_bridge_vbs=[
            SnmpVarBind(
                f"{OID_DOT1D_STP_PORT_DESIGNATED_BRIDGE}.1",
                "Hex-STRING",
                "80 00 B8 69 F4 5E 9A 2C",
            ),
            SnmpVarBind(
                f"{OID_DOT1D_STP_PORT_DESIGNATED_BRIDGE}.25",
                "Hex-STRING",
                "80 00 04 F4 1C 86 E2 1D",
            ),
        ],
        bridge_port_ifindex_vbs=[
            SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.25", "INTEGER", "25"),
        ],
        own_macs={"b8:69:f4:5e:9a:2c"},
    )
    assert entries == [
        NeighborEntry(
            local_if_index=25,
            local_port_name=None,
            remote_ip=None,
            remote_mac="04:f4:1c:86:e2:1d",
            remote_name=None,
            remote_port=None,
            remote_platform=None,
            protocol="stp",
        )
    ]
