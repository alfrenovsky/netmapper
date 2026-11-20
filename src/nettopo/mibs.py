"""SNMP OID constants and MIB table parsers for IF-MIB, BRIDGE, Q-BRIDGE, Cisco VTP, and ARP."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass

from nettopo.snmp import SnmpVarBind

# SNMPv2-MIB system scalars
OID_SYS_DESCR = ".1.3.6.1.2.1.1.1.0"
OID_SYS_OBJECT_ID = ".1.3.6.1.2.1.1.2.0"
OID_SYS_NAME = ".1.3.6.1.2.1.1.5.0"

# IF-MIB
OID_IF_DESCR = ".1.3.6.1.2.1.2.2.1.2"
OID_IF_TYPE = ".1.3.6.1.2.1.2.2.1.3"
OID_IF_PHYS_ADDRESS = ".1.3.6.1.2.1.2.2.1.6"
OID_IF_OPER_STATUS = ".1.3.6.1.2.1.2.2.1.8"
OID_IF_NAME = ".1.3.6.1.2.1.31.1.1.1.1"
OID_IF_ALIAS = ".1.3.6.1.2.1.31.1.1.1.18"

# BRIDGE-MIB (RFC 4188)
OID_DOT1D_BASE_PORT_IFINDEX = ".1.3.6.1.2.1.17.1.4.1.2"
OID_DOT1D_TP_FDB_PORT = ".1.3.6.1.2.1.17.4.3.1.2"
OID_DOT1D_TP_FDB_STATUS = ".1.3.6.1.2.1.17.4.3.1.3"

# Q-BRIDGE-MIB (RFC 4363)
OID_DOT1Q_TP_FDB_PORT = ".1.3.6.1.2.1.17.7.1.2.2.1.2"
OID_DOT1Q_TP_FDB_STATUS = ".1.3.6.1.2.1.17.7.1.2.2.1.3"
OID_DOT1Q_VLAN_FDB_ID = ".1.3.6.1.2.1.17.7.1.4.2.1.3"

# CISCO-VTP-MIB
CISCO_ENTERPRISE_PREFIX = ".1.3.6.1.4.1.9."
OID_CISCO_VTP_VLAN_STATE = ".1.3.6.1.4.1.9.9.46.1.3.1.1.2"
_CISCO_RESERVED_VLANS = frozenset({1002, 1003, 1004, 1005})

# IP-MIB / RFC 1213 ARP / Neighbor Cache
OID_IP_NET_TO_MEDIA_PHYS = ".1.3.6.1.2.1.4.22.1.2"
OID_IP_NET_TO_MEDIA_TYPE = ".1.3.6.1.2.1.4.22.1.4"
OID_IP_NET_TO_PHYSICAL_PHYS = ".1.3.6.1.2.1.4.35.1.4"
OID_IP_NET_TO_PHYSICAL_TYPE = ".1.3.6.1.2.1.4.35.1.6"

OPER_STATUS_LABELS: dict[int, str] = {
    1: "up",
    2: "down",
    3: "testing",
    4: "unknown",
    5: "dormant",
    6: "notPresent",
    7: "lowerLayerDown",
}

_HEX_PAIR_RE = re.compile(r"^[0-9a-fA-F]{1,2}$")
_HEX_12_RE = re.compile(r"^[0-9a-fA-F]{12}$")
_INT_RE = re.compile(r"(-?\d+)")


@dataclass(frozen=True)
class FdbEntry:
    """Single forwarding database entry from Q-BRIDGE or BRIDGE MIB."""

    mac: str
    bridge_port: int
    vlan: int | None
    status: int | None
    source: str


@dataclass(frozen=True)
class ArpEntry:
    """Single ARP / IPv6 neighbor discovery entry."""

    if_index: int
    ip: str
    mac: str
    entry_type: int | None


def _parse_snmp_int(raw: str) -> int | None:
    text = raw.strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        match = _INT_RE.search(text)
        return int(match.group(1)) if match else None


def normalize_mac(raw: str) -> str | None:
    """Normalize a hex MAC representation into lowercase aa:bb:cc:dd:ee:ff, or None."""
    cleaned = raw.strip()
    if not cleaned:
        return None

    parts = [p for p in re.split(r"[\s:-]+", cleaned) if p]
    if len(parts) == 6 and all(_HEX_PAIR_RE.match(p) for p in parts):
        mac = ":".join(f"{int(p, 16):02x}" for p in parts)
    else:
        compact = re.sub(r"[\s:.-]+", "", cleaned)
        if not _HEX_12_RE.match(compact):
            return None
        lower = compact.lower()
        mac = ":".join(lower[i : i + 2] for i in range(0, 12, 2))

    if mac == "00:00:00:00:00:00":
        return None
    return mac


def mac_from_oid_octets(octets: Sequence[int]) -> str | None:
    """Convert 6 integer OID sub-identifiers into a normalized MAC address."""
    if len(octets) != 6 or any(not (0 <= b <= 255) for b in octets):
        return None
    mac = ":".join(f"{b:02x}" for b in octets)
    return None if mac == "00:00:00:00:00:00" else mac


def oid_suffix_ints(oid: str, base_oid: str) -> list[int] | None:
    """Return integer index sub-identifiers following base_oid, or None on mismatch."""
    prefix = base_oid if base_oid.endswith(".") else base_oid + "."
    if not oid.startswith(prefix):
        return None
    tail = oid[len(prefix) :]
    if not tail:
        return None
    try:
        return [int(part) for part in tail.split(".")]
    except ValueError:
        return None


def parse_int_table(
    varbinds: Sequence[SnmpVarBind], base_oid: str
) -> dict[int, int]:
    """Parse a single-int-indexed table whose values are integers."""
    result: dict[int, int] = {}
    for vb in varbinds:
        suffix = oid_suffix_ints(vb.oid, base_oid)
        if suffix is None or len(suffix) != 1:
            continue
        val = _parse_snmp_int(vb.value)
        if val is not None:
            result[suffix[0]] = val
    return result


def parse_str_table(
    varbinds: Sequence[SnmpVarBind], base_oid: str
) -> dict[int, str]:
    """Parse a single-int-indexed table whose values are strings."""
    result: dict[int, str] = {}
    for vb in varbinds:
        suffix = oid_suffix_ints(vb.oid, base_oid)
        if suffix is None or len(suffix) != 1:
            continue
        result[suffix[0]] = vb.value.strip()
    return result


def parse_mac_table(
    varbinds: Sequence[SnmpVarBind], base_oid: str
) -> dict[int, str]:
    """Parse a single-int-indexed table whose values are MAC addresses."""
    result: dict[int, str] = {}
    for vb in varbinds:
        suffix = oid_suffix_ints(vb.oid, base_oid)
        if suffix is None or len(suffix) != 1:
            continue
        mac = normalize_mac(vb.value)
        if mac is not None:
            result[suffix[0]] = mac
    return result


def parse_dot1q_vlan_fdb_map(varbinds: Sequence[SnmpVarBind]) -> dict[int, int]:
    """Map Q-BRIDGE FDB IDs to VLAN IDs from dot1qVlanFdbId varbinds."""
    vlan_by_fdb: dict[int, int] = {}
    for vb in varbinds:
        suffix = oid_suffix_ints(vb.oid, OID_DOT1Q_VLAN_FDB_ID)
        if not suffix:
            continue
        vlan_id = suffix[-1]
        fdb_id = _parse_snmp_int(vb.value)
        if fdb_id is not None and fdb_id > 0:
            vlan_by_fdb.setdefault(fdb_id, vlan_id)
    return vlan_by_fdb


def parse_qbridge_fdb(
    port_vbs: Sequence[SnmpVarBind],
    status_vbs: Sequence[SnmpVarBind],
    vlan_by_fdb: dict[int, int],
) -> list[FdbEntry]:
    """Parse Q-BRIDGE-MIB dot1qTpFdbPort / dot1qTpFdbStatus entries."""
    statuses: dict[tuple[int, str], int] = {}
    for vb in status_vbs:
        suffix = oid_suffix_ints(vb.oid, OID_DOT1Q_TP_FDB_STATUS)
        if suffix is None or len(suffix) != 7:
            continue
        mac = mac_from_oid_octets(suffix[1:])
        status = _parse_snmp_int(vb.value)
        if mac is not None and status is not None:
            statuses[(suffix[0], mac)] = status

    entries: list[FdbEntry] = []
    for vb in port_vbs:
        suffix = oid_suffix_ints(vb.oid, OID_DOT1Q_TP_FDB_PORT)
        if suffix is None or len(suffix) != 7:
            continue
        fdb_id = suffix[0]
        mac = mac_from_oid_octets(suffix[1:])
        bridge_port = _parse_snmp_int(vb.value)
        if mac is None or bridge_port is None or bridge_port <= 0:
            continue
        vlan = vlan_by_fdb.get(fdb_id, fdb_id if fdb_id > 0 else None)
        entries.append(
            FdbEntry(
                mac=mac,
                bridge_port=bridge_port,
                vlan=vlan,
                status=statuses.get((fdb_id, mac)),
                source="qbridge",
            )
        )
    return entries


def parse_bridge_fdb(
    port_vbs: Sequence[SnmpVarBind],
    status_vbs: Sequence[SnmpVarBind],
    *,
    vlan: int | None = None,
    source: str = "bridge",
) -> list[FdbEntry]:
    """Parse BRIDGE-MIB dot1dTpFdbPort / dot1dTpFdbStatus entries."""
    statuses: dict[str, int] = {}
    for vb in status_vbs:
        suffix = oid_suffix_ints(vb.oid, OID_DOT1D_TP_FDB_STATUS)
        if suffix is None or len(suffix) != 6:
            continue
        mac = mac_from_oid_octets(suffix)
        status = _parse_snmp_int(vb.value)
        if mac is not None and status is not None:
            statuses[mac] = status

    entries: list[FdbEntry] = []
    for vb in port_vbs:
        suffix = oid_suffix_ints(vb.oid, OID_DOT1D_TP_FDB_PORT)
        if suffix is None or len(suffix) != 6:
            continue
        mac = mac_from_oid_octets(suffix)
        bridge_port = _parse_snmp_int(vb.value)
        if mac is None or bridge_port is None or bridge_port <= 0:
            continue
        entries.append(
            FdbEntry(
                mac=mac,
                bridge_port=bridge_port,
                vlan=vlan,
                status=statuses.get(mac),
                source=source,
            )
        )
    return entries


def parse_cisco_active_vlans(varbinds: Sequence[SnmpVarBind]) -> list[int]:
    """Return sorted operational Cisco VLAN IDs, excluding reserved 1002-1005."""
    vlans: set[int] = set()
    for vb in varbinds:
        suffix = oid_suffix_ints(vb.oid, OID_CISCO_VTP_VLAN_STATE)
        if not suffix:
            continue
        vlan_id = suffix[-1]
        state = _parse_snmp_int(vb.value)
        if state == 1 and 1 <= vlan_id <= 4094 and vlan_id not in _CISCO_RESERVED_VLANS:
            vlans.add(vlan_id)
    return sorted(vlans)


def _decode_inet_address(addr_type: int, addr_len: int, octets: Sequence[int]) -> str | None:
    if len(octets) != addr_len or any(not (0 <= b <= 255) for b in octets):
        return None
    if addr_type == 1 and addr_len == 4:
        return str(ipaddress.IPv4Address(bytes(octets)))
    if addr_type == 2 and addr_len == 16:
        return str(ipaddress.IPv6Address(bytes(octets)))
    if addr_type == 3 and addr_len == 8:
        return str(ipaddress.IPv4Address(bytes(octets[:4])))
    if addr_type == 4 and addr_len == 20:
        return str(ipaddress.IPv6Address(bytes(octets[:16])))
    return None


def parse_ip_net_to_physical(
    phys_vbs: Sequence[SnmpVarBind],
    type_vbs: Sequence[SnmpVarBind],
) -> list[ArpEntry]:
    """Parse IP-MIB ipNetToPhysicalPhysAddress and ipNetToPhysicalType tables."""
    types_by_key: dict[tuple[int, ...], int] = {}
    for vb in type_vbs:
        suffix = oid_suffix_ints(vb.oid, OID_IP_NET_TO_PHYSICAL_TYPE)
        if suffix is None or len(suffix) < 4:
            continue
        entry_type = _parse_snmp_int(vb.value)
        if entry_type is not None:
            types_by_key[tuple(suffix)] = entry_type

    entries: list[ArpEntry] = []
    for vb in phys_vbs:
        suffix = oid_suffix_ints(vb.oid, OID_IP_NET_TO_PHYSICAL_PHYS)
        if suffix is None or len(suffix) < 4:
            continue
        if_index, addr_type, addr_len = suffix[0], suffix[1], suffix[2]
        ip_str = _decode_inet_address(addr_type, addr_len, suffix[3:])
        mac = normalize_mac(vb.value)
        if ip_str is None or mac is None:
            continue
        entries.append(
            ArpEntry(
                if_index=if_index,
                ip=ip_str,
                mac=mac,
                entry_type=types_by_key.get(tuple(suffix)),
            )
        )
    return entries


def parse_ip_net_to_media(
    phys_vbs: Sequence[SnmpVarBind],
    type_vbs: Sequence[SnmpVarBind],
) -> list[ArpEntry]:
    """Parse RFC 1213 ipNetToMediaPhysAddress and ipNetToMediaType tables (IPv4)."""
    types_by_key: dict[tuple[int, ...], int] = {}
    for vb in type_vbs:
        suffix = oid_suffix_ints(vb.oid, OID_IP_NET_TO_MEDIA_TYPE)
        if suffix is None or len(suffix) != 5:
            continue
        entry_type = _parse_snmp_int(vb.value)
        if entry_type is not None:
            types_by_key[tuple(suffix)] = entry_type

    entries: list[ArpEntry] = []
    for vb in phys_vbs:
        suffix = oid_suffix_ints(vb.oid, OID_IP_NET_TO_MEDIA_PHYS)
        if suffix is None or len(suffix) != 5:
            continue
        if_index = suffix[0]
        octets = suffix[1:]
        if any(not (0 <= b <= 255) for b in octets):
            continue
        ip_str = str(ipaddress.IPv4Address(bytes(octets)))
        mac = normalize_mac(vb.value)
        if mac is None:
            continue
        entries.append(
            ArpEntry(
                if_index=if_index,
                ip=ip_str,
                mac=mac,
                entry_type=types_by_key.get(tuple(suffix)),
            )
        )
    return entries
