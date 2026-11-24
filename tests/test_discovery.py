"""Tests for auto-detect port-to-MAC discovery and ARP correlation."""

from __future__ import annotations

from collections.abc import Sequence

import pytest

from netmapper.config import SnmpConfig
from netmapper.discovery import discover_port_macs, natural_sort_key
from netmapper.mibs import (
    OID_CISCO_VTP_VLAN_STATE,
    OID_DOT1D_BASE_PORT_IFINDEX,
    OID_DOT1D_TP_FDB_PORT,
    OID_DOT1D_TP_FDB_STATUS,
    OID_DOT1Q_TP_FDB_PORT,
    OID_DOT1Q_TP_FDB_STATUS,
    OID_DOT1Q_VLAN_FDB_ID,
    OID_IF_ALIAS,
    OID_IF_DESCR,
    OID_IF_NAME,
    OID_IF_OPER_STATUS,
    OID_IF_PHYS_ADDRESS,
    OID_IP_NET_TO_MEDIA_PHYS,
    OID_IP_NET_TO_MEDIA_TYPE,
    OID_IP_NET_TO_PHYSICAL_PHYS,
    OID_IP_NET_TO_PHYSICAL_TYPE,
    OID_SYS_DESCR,
    OID_SYS_NAME,
    OID_SYS_OBJECT_ID,
)
from netmapper.snmp import SnmpAuthError, SnmpTimeoutError, SnmpVarBind


class FakeSnmpClient:
    """In-memory fake SNMP client for discovery tests."""

    def __init__(
        self,
        config: SnmpConfig,
        *,
        scalars: dict[str, SnmpVarBind] | None = None,
        walks: dict[tuple[str, str | None, str | None], list[SnmpVarBind]] | None = None,
        walk_errors: dict[tuple[str, str | None, str | None], Exception] | None = None,
    ) -> None:
        self.config = config
        self.debug = False
        self.scalars = scalars or {}
        self.walks = walks or {}
        self.walk_errors = walk_errors or {}

    def get(
        self, oids: Sequence[str], *, hex_strings: bool = False
    ) -> list[SnmpVarBind]:
        return [self.scalars[oid] for oid in oids if oid in self.scalars]

    def walk(
        self,
        oid: str,
        *,
        hex_strings: bool = False,
        community_override: str | None = None,
        context_override: str | None = None,
    ) -> list[SnmpVarBind]:
        key = (oid, community_override, context_override)
        if key in self.walk_errors:
            raise self.walk_errors[key]
        if key in self.walks:
            return self.walks[key]
        return self.walks.get((oid, None, None), [])


def _base_scalars(
    sys_name: str = "edge-router",
    sys_descr: str = "RouterOS 7",
    sys_oid: str = ".1.3.6.1.4.1.14988.1",
) -> dict[str, SnmpVarBind]:
    return {
        OID_SYS_NAME: SnmpVarBind(OID_SYS_NAME, "STRING", sys_name),
        OID_SYS_DESCR: SnmpVarBind(OID_SYS_DESCR, "STRING", sys_descr),
        OID_SYS_OBJECT_ID: SnmpVarBind(OID_SYS_OBJECT_ID, "OID", sys_oid),
    }


def _cfg(version: str = "2c") -> SnmpConfig:
    if version == "3":
        return SnmpConfig(
            host="router.example.com",
            version="3",
            v3_user="netmon",
            v3_level="authPriv",
            v3_auth_protocol="SHA-256",
            v3_auth_pass="authsecret",
            v3_priv_protocol="AES",
            v3_priv_pass="privsecret",
        )
    return SnmpConfig(host="router.example.com", version="2c", community="public")


def test_natural_sort_key_orders_interfaces_naturally() -> None:
    names = ["ether10", "ether2", "ether1", "Gi0/10", "Gi0/2"]
    assert sorted(names, key=natural_sort_key) == [
        "ether1",
        "ether2",
        "ether10",
        "Gi0/2",
        "Gi0/10",
    ]


def test_qbridge_with_bridge_port_indirection_and_arp_enrichment() -> None:
    walks = {
        (OID_IF_NAME, None, None): [
            SnmpVarBind(f"{OID_IF_NAME}.10", "STRING", "ether10"),
            SnmpVarBind(f"{OID_IF_NAME}.2", "STRING", "ether2"),
            SnmpVarBind(f"{OID_IF_NAME}.3", "STRING", "ether3"),
            SnmpVarBind(f"{OID_IF_NAME}.20", "STRING", "vlan20"),
        ],
        (OID_IF_ALIAS, None, None): [
            SnmpVarBind(f"{OID_IF_ALIAS}.2", "STRING", "Access-Lab"),
            SnmpVarBind(f"{OID_IF_ALIAS}.10", "STRING", "Uplink"),
        ],
        (OID_IF_OPER_STATUS, None, None): [
            SnmpVarBind(f"{OID_IF_OPER_STATUS}.2", "INTEGER", "1"),
            SnmpVarBind(f"{OID_IF_OPER_STATUS}.3", "INTEGER", "2"),
            SnmpVarBind(f"{OID_IF_OPER_STATUS}.10", "INTEGER", "1"),
            SnmpVarBind(f"{OID_IF_OPER_STATUS}.20", "INTEGER", "1"),
        ],
        (OID_IF_PHYS_ADDRESS, None, None): [
            SnmpVarBind(f"{OID_IF_PHYS_ADDRESS}.2", "Hex-STRING", "AA 00 00 00 00 02"),
        ],
        # bridgePort 101 -> ifIndex 2, bridgePort 102 -> ifIndex 10
        (OID_DOT1D_BASE_PORT_IFINDEX, None, None): [
            SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.101", "INTEGER", "2"),
            SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.102", "INTEGER", "10"),
        ],
        (OID_DOT1Q_VLAN_FDB_ID, None, None): [
            SnmpVarBind(f"{OID_DOT1Q_VLAN_FDB_ID}.0.20", "Gauge32", "5"),
        ],
        (OID_DOT1Q_TP_FDB_PORT, None, None): [
            # MAC 00:11:22:33:44:55 on bridgePort 101 (ifIndex 2) in fdb 5 -> vlan 20
            SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.5.0.17.34.51.68.85", "INTEGER", "101"),
            # self MAC (status 4) on bridgePort 102 (ifIndex 10)
            SnmpVarBind(f"{OID_DOT1Q_TP_FDB_PORT}.5.170.0.0.0.0.2", "INTEGER", "102"),
        ],
        (OID_DOT1Q_TP_FDB_STATUS, None, None): [
            SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.5.0.17.34.51.68.85", "INTEGER", "3"),
            SnmpVarBind(f"{OID_DOT1Q_TP_FDB_STATUS}.5.170.0.0.0.0.2", "INTEGER", "4"),
        ],
        # ARP on routed/SVI interface vlan20 (ifIndex 20) + local (type 5)
        (OID_IP_NET_TO_PHYSICAL_PHYS, None, None): [
            SnmpVarBind(
                f"{OID_IP_NET_TO_PHYSICAL_PHYS}.20.1.4.192.168.20.50",
                "Hex-STRING",
                "00 11 22 33 44 55",
            ),
            SnmpVarBind(
                f"{OID_IP_NET_TO_PHYSICAL_PHYS}.20.2.16.253.0.0.0.0.0.0.0.0.0.0.0.0.0.0.50",
                "Hex-STRING",
                "00 11 22 33 44 55",
            ),
            SnmpVarBind(
                f"{OID_IP_NET_TO_PHYSICAL_PHYS}.20.1.4.192.168.20.1",
                "Hex-STRING",
                "AA 00 00 00 00 02",
            ),
        ],
        (OID_IP_NET_TO_PHYSICAL_TYPE, None, None): [
            SnmpVarBind(f"{OID_IP_NET_TO_PHYSICAL_TYPE}.20.1.4.192.168.20.50", "INTEGER", "3"),
            SnmpVarBind(
                f"{OID_IP_NET_TO_PHYSICAL_TYPE}.20.2.16.253.0.0.0.0.0.0.0.0.0.0.0.0.0.0.50",
                "INTEGER",
                "3",
            ),
            SnmpVarBind(f"{OID_IP_NET_TO_PHYSICAL_TYPE}.20.1.4.192.168.20.1", "INTEGER", "5"),
        ],
    }

    client = FakeSnmpClient(_cfg(), scalars=_base_scalars(), walks=walks)

    # auto mode: ether2 gets L2 qbridge (enriched with both IPs), vlan20 gets ARP (since not in L2),
    # ether3 & ether10 omitted (empty / self filtered).
    res_auto = discover_port_macs(client, source="auto")
    assert res_auto.sources_used == ("qbridge", "arp")
    assert [p.interface.name for p in res_auto.ports] == ["ether2", "vlan20"]
    assert res_auto.ports[0].entries[0].ips == ("192.168.20.50", "fd00::32")
    assert res_auto.ports[0].entries[0].vlan == 20
    assert res_auto.ports[0].entries[0].source == "qbridge"
    assert res_auto.ports[1].entries[0].source == "arp"
    assert res_auto.ports[1].entries[0].ips == ("192.168.20.50", "fd00::32")

    # bridge mode: only ether2
    res_bridge = discover_port_macs(client, source="bridge")
    assert [p.interface.name for p in res_bridge.ports] == ["ether2"]
    assert res_bridge.ports[0].entries[0].ips == ("192.168.20.50", "fd00::32")

    # arp mode: only vlan20
    res_arp = discover_port_macs(client, source="arp")
    assert [p.interface.name for p in res_arp.ports] == ["vlan20"]

    # include_self + include_empty_ports + port_filter
    res_self = discover_port_macs(
        client, source="auto", include_self=True, include_empty_ports=True
    )
    assert [p.interface.name for p in res_self.ports] == [
        "ether2",
        "ether3",
        "ether10",
        "vlan20",
    ]
    assert res_self.ports[1].mac_count == 0
    assert res_self.ports[2].entries[0].mac == "aa:00:00:00:00:02"

    res_filtered = discover_port_macs(
        client, source="auto", include_empty_ports=True, port_filter="ether*"
    )
    assert [p.interface.name for p in res_filtered.ports] == [
        "ether2",
        "ether3",
        "ether10",
    ]
    res_alias = discover_port_macs(
        client, source="auto", include_empty_ports=True, port_filter="uplink"
    )
    assert [p.interface.name for p in res_alias.ports] == ["ether10"]


def test_bridge_fallback_and_pure_l3_router() -> None:
    # 1. Pure BRIDGE-MIB (no Q-BRIDGE)
    bridge_walks = {
        (OID_IF_NAME, None, None): [SnmpVarBind(f"{OID_IF_NAME}.4", "STRING", "ge-0/0/0")],
        (OID_IF_OPER_STATUS, None, None): [SnmpVarBind(f"{OID_IF_OPER_STATUS}.4", "INTEGER", "1")],
        (OID_DOT1D_BASE_PORT_IFINDEX, None, None): [
            SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.1", "INTEGER", "4")
        ],
        (OID_DOT1D_TP_FDB_PORT, None, None): [
            SnmpVarBind(f"{OID_DOT1D_TP_FDB_PORT}.1.2.3.4.5.6", "INTEGER", "1")
        ],
        (OID_DOT1D_TP_FDB_STATUS, None, None): [
            SnmpVarBind(f"{OID_DOT1D_TP_FDB_STATUS}.1.2.3.4.5.6", "INTEGER", "3")
        ],
    }
    res = discover_port_macs(
        FakeSnmpClient(_cfg(), scalars=_base_scalars(), walks=bridge_walks),
        source="auto",
    )
    assert res.sources_used == ("bridge",)
    assert res.ports[0].entries[0].mac == "01:02:03:04:05:06"
    assert res.ports[0].entries[0].vlan is None

    # 2. Pure L3 router (no bridge MIB at all, ipNetToMedia fallback)
    l3_walks = {
        (OID_IF_DESCR, None, None): [
            SnmpVarBind(f"{OID_IF_DESCR}.1", "STRING", "GigabitEthernet0/0")
        ],
        (OID_IF_OPER_STATUS, None, None): [SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1")],
        (OID_IP_NET_TO_MEDIA_PHYS, None, None): [
            SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.1.10.0.0.2", "Hex-STRING", "00 11 22 33 44 55"),
            # Interface 99 missing from IF-MIB -> synthesized
            SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.99.10.9.9.2", "Hex-STRING", "DE AD BE EF 00 99"),
        ],
        (OID_IP_NET_TO_MEDIA_TYPE, None, None): [
            SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_TYPE}.1.10.0.0.2", "INTEGER", "3"),
            SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_TYPE}.99.10.9.9.2", "INTEGER", "3"),
        ],
    }
    res_l3 = discover_port_macs(
        FakeSnmpClient(_cfg(), scalars=_base_scalars(), walks=l3_walks),
        source="auto",
    )
    assert res_l3.sources_used == ("arp",)
    assert [p.interface.name for p in res_l3.ports] == [
        "GigabitEthernet0/0",
        "ifIndex-99",
    ]


def test_cisco_per_vlan_v2c_and_v3_contexts() -> None:
    cisco_scalars = _base_scalars(
        sys_name="cat-core",
        sys_descr="Cisco IOS",
        sys_oid=".1.3.6.1.4.1.9.1.1208",
    )
    walks_v2 = {
        (OID_IF_NAME, None, None): [
            SnmpVarBind(f"{OID_IF_NAME}.10101", "STRING", "Gi1/0/1"),
            SnmpVarBind(f"{OID_IF_NAME}.10102", "STRING", "Gi1/0/2"),
        ],
        (OID_IF_OPER_STATUS, None, None): [
            SnmpVarBind(f"{OID_IF_OPER_STATUS}.10101", "INTEGER", "1"),
            SnmpVarBind(f"{OID_IF_OPER_STATUS}.10102", "INTEGER", "1"),
        ],
        (OID_CISCO_VTP_VLAN_STATE, None, None): [
            SnmpVarBind(f"{OID_CISCO_VTP_VLAN_STATE}.1.10", "INTEGER", "1"),
            SnmpVarBind(f"{OID_CISCO_VTP_VLAN_STATE}.1.20", "INTEGER", "1"),
        ],
        (OID_DOT1D_BASE_PORT_IFINDEX, "public@10", None): [
            SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.1", "INTEGER", "10101"),
        ],
        (OID_DOT1D_TP_FDB_PORT, "public@10", None): [
            SnmpVarBind(f"{OID_DOT1D_TP_FDB_PORT}.0.17.34.51.68.10", "INTEGER", "1"),
        ],
        (OID_DOT1D_TP_FDB_STATUS, "public@10", None): [
            SnmpVarBind(f"{OID_DOT1D_TP_FDB_STATUS}.0.17.34.51.68.10", "INTEGER", "3"),
        ],
    }
    walk_errors = {
        # Simulate VLAN 20 being restricted/inaccessible; VLAN 10 should still succeed
        (OID_DOT1D_BASE_PORT_IFINDEX, "public@20", None): SnmpAuthError("Denied"),
    }
    res_v2 = discover_port_macs(
        FakeSnmpClient(_cfg("2c"), scalars=cisco_scalars, walks=walks_v2, walk_errors=walk_errors)
    )
    assert res_v2.sources_used == ("cisco-vlan",)
    assert len(res_v2.ports) == 1
    assert res_v2.ports[0].interface.name == "Gi1/0/1"
    assert res_v2.ports[0].entries[0].vlan == 10
    assert res_v2.ports[0].entries[0].source == "cisco-vlan"

    # SNMPv3 uses context vlan-<id>
    walks_v3 = {
        (OID_IF_NAME, None, None): [
            SnmpVarBind(f"{OID_IF_NAME}.10102", "STRING", "Gi1/0/2"),
        ],
        (OID_IF_OPER_STATUS, None, None): [
            SnmpVarBind(f"{OID_IF_OPER_STATUS}.10102", "INTEGER", "1"),
        ],
        (OID_CISCO_VTP_VLAN_STATE, None, None): [
            SnmpVarBind(f"{OID_CISCO_VTP_VLAN_STATE}.1.20", "INTEGER", "1"),
        ],
        (OID_DOT1D_BASE_PORT_IFINDEX, None, "vlan-20"): [
            SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.2", "INTEGER", "10102"),
        ],
        (OID_DOT1D_TP_FDB_PORT, None, "vlan-20"): [
            SnmpVarBind(f"{OID_DOT1D_TP_FDB_PORT}.0.17.34.51.68.20", "INTEGER", "2"),
        ],
        (OID_DOT1D_TP_FDB_STATUS, None, "vlan-20"): [
            SnmpVarBind(f"{OID_DOT1D_TP_FDB_STATUS}.0.17.34.51.68.20", "INTEGER", "3"),
        ],
    }
    res_v3 = discover_port_macs(
        FakeSnmpClient(_cfg("3"), scalars=cisco_scalars, walks=walks_v3)
    )
    assert res_v3.ports[0].entries[0].vlan == 20
    assert res_v3.ports[0].entries[0].mac == "00:11:22:33:44:14"


def test_source_all_preserves_both_l2_and_arp() -> None:
    walks = {
        (OID_IF_NAME, None, None): [SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "eth0")],
        (OID_IF_OPER_STATUS, None, None): [SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1")],
        (OID_DOT1D_BASE_PORT_IFINDEX, None, None): [
            SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.1", "INTEGER", "1")
        ],
        (OID_DOT1D_TP_FDB_PORT, None, None): [
            SnmpVarBind(f"{OID_DOT1D_TP_FDB_PORT}.0.17.34.51.68.85", "INTEGER", "1")
        ],
        (OID_DOT1D_TP_FDB_STATUS, None, None): [
            SnmpVarBind(f"{OID_DOT1D_TP_FDB_STATUS}.0.17.34.51.68.85", "INTEGER", "3")
        ],
        (OID_IP_NET_TO_MEDIA_PHYS, None, None): [
            SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_PHYS}.1.10.0.0.2", "Hex-STRING", "00 11 22 33 44 55")
        ],
        (OID_IP_NET_TO_MEDIA_TYPE, None, None): [
            SnmpVarBind(f"{OID_IP_NET_TO_MEDIA_TYPE}.1.10.0.0.2", "INTEGER", "3")
        ],
    }
    res = discover_port_macs(
        FakeSnmpClient(_cfg(), scalars=_base_scalars(), walks=walks),
        source="all",
    )
    assert res.sources_used == ("arp", "bridge")
    assert res.ports[0].mac_count == 1
    assert res.ports[0].entry_count == 2


def test_swos_skips_arp_and_survives_fdb_status_timeout() -> None:
    swos_scalars = _base_scalars(
        sys_name="SW-ACCESS-1",
        sys_descr="CRS326-24G-2S+ SwOS v2.19",
        sys_oid=".1.3.6.1.4.1.14988.2",
    )
    walks = {
        (OID_IF_NAME, None, None): [SnmpVarBind(f"{OID_IF_NAME}.1", "STRING", "Port1")],
        (OID_IF_OPER_STATUS, None, None): [SnmpVarBind(f"{OID_IF_OPER_STATUS}.1", "INTEGER", "1")],
        (OID_DOT1D_BASE_PORT_IFINDEX, None, None): [
            SnmpVarBind(f"{OID_DOT1D_BASE_PORT_IFINDEX}.1", "INTEGER", "1")
        ],
        (OID_DOT1D_TP_FDB_PORT, None, None): [
            SnmpVarBind(f"{OID_DOT1D_TP_FDB_PORT}.0.17.34.51.68.85", "INTEGER", "1")
        ],
    }
    walk_errors = {
        (OID_IP_NET_TO_PHYSICAL_PHYS, None, None): SnmpTimeoutError("Timeout ARP v6"),
        (OID_IP_NET_TO_MEDIA_PHYS, None, None): SnmpTimeoutError("Timeout ARP v4"),
        (OID_DOT1Q_TP_FDB_PORT, None, None): SnmpTimeoutError("Timeout Q-BRIDGE"),
        (OID_DOT1D_TP_FDB_STATUS, None, None): SnmpTimeoutError("Timeout FDB status"),
    }
    client = FakeSnmpClient(
        _cfg(), scalars=swos_scalars, walks=walks, walk_errors=walk_errors
    )

    res = discover_port_macs(client, source="auto")
    assert res.sources_used == ("bridge",)
    assert len(res.ports) == 1
    assert res.ports[0].interface.name == "Port1"
    assert res.ports[0].entries[0].mac == "00:11:22:33:44:55"

    with pytest.raises(SnmpTimeoutError):
        discover_port_macs(client, source="arp")
