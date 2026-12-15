"""SNMP OID constants and MIB table parsers for IF-MIB, BRIDGE, Q-BRIDGE, Cisco VTP, and ARP."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass

from netmapper.snmp import SnmpVarBind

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
OID_DOT1D_BASE_BRIDGE_ADDRESS = ".1.3.6.1.2.1.17.1.1.0"
OID_DOT1D_BASE_PORT_IFINDEX = ".1.3.6.1.2.1.17.1.4.1.2"
OID_DOT1D_STP_PORT_DESIGNATED_BRIDGE = ".1.3.6.1.2.1.17.2.15.1.8"
OID_DOT1D_STP_PORT_DESIGNATED_PORT = ".1.3.6.1.2.1.17.2.15.1.9"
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

# LLDP-MIB (IEEE 802.1AB)
OID_LLDP_LOC_PORT_ID = ".1.0.8802.1.1.2.1.3.7.1.3"
OID_LLDP_LOC_PORT_DESC = ".1.0.8802.1.1.2.1.3.7.1.4"
OID_LLDP_REM_CHASSIS_SUBTYPE = ".1.0.8802.1.1.2.1.4.1.1.4"
OID_LLDP_REM_CHASSIS_ID = ".1.0.8802.1.1.2.1.4.1.1.5"
OID_LLDP_REM_PORT_ID = ".1.0.8802.1.1.2.1.4.1.1.7"
OID_LLDP_REM_PORT_DESC = ".1.0.8802.1.1.2.1.4.1.1.8"
OID_LLDP_REM_SYS_NAME = ".1.0.8802.1.1.2.1.4.1.1.9"
OID_LLDP_REM_SYS_DESC = ".1.0.8802.1.1.2.1.4.1.1.10"
OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE = ".1.0.8802.1.1.2.1.4.2.1.3"

# CISCO-CDP-MIB
OID_CDP_CACHE_ADDRESS = ".1.3.6.1.4.1.9.9.23.1.2.1.1.4"
OID_CDP_CACHE_DEVICE_ID = ".1.3.6.1.4.1.9.9.23.1.2.1.1.6"
OID_CDP_CACHE_DEVICE_PORT = ".1.3.6.1.4.1.9.9.23.1.2.1.1.7"
OID_CDP_CACHE_PLATFORM = ".1.3.6.1.4.1.9.9.23.1.2.1.1.8"

# MIKROTIK-MIB (mtxrNeighborTable)
OID_MTXR_NEIGHBOR_IP = ".1.3.6.1.4.1.14988.1.1.11.1.1.2"
OID_MTXR_NEIGHBOR_MAC = ".1.3.6.1.4.1.14988.1.1.11.1.1.3"
OID_MTXR_NEIGHBOR_VERSION = ".1.3.6.1.4.1.14988.1.1.11.1.1.4"
OID_MTXR_NEIGHBOR_PLATFORM = ".1.3.6.1.4.1.14988.1.1.11.1.1.5"
OID_MTXR_NEIGHBOR_IDENTITY = ".1.3.6.1.4.1.14988.1.1.11.1.1.6"
OID_MTXR_NEIGHBOR_IFINDEX = ".1.3.6.1.4.1.14988.1.1.11.1.1.8"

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


@dataclass(frozen=True)
class NeighborEntry:
    """Neighbor advertisement discovered via LLDP, CDP, or MikroTik MNDP."""

    local_if_index: int | None
    local_port_name: str | None
    remote_ip: str | None
    remote_mac: str | None
    remote_name: str | None
    remote_port: str | None
    remote_platform: str | None
    protocol: str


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


def _parse_3int_str_map(
    varbinds: Sequence[SnmpVarBind], base_oid: str
) -> dict[tuple[int, int, int], str]:
    out: dict[tuple[int, int, int], str] = {}
    for vb in varbinds:
        suffix = oid_suffix_ints(vb.oid, base_oid)
        if suffix is None or len(suffix) != 3:
            continue
        val = vb.value.strip()
        if val:
            out[(suffix[0], suffix[1], suffix[2])] = val
    return out


def _decode_lldp_chassis_mac(raw_chassis: str) -> str | None:
    """Decode an LLDP MAC chassis ID from 6-octet hex or ASCII-hex bytes."""
    direct = normalize_mac(raw_chassis)
    if direct is not None:
        return direct
    parts = [p for p in re.split(r"[\s:-]+", raw_chassis.strip()) if p]
    if 12 <= len(parts) <= 17 and all(_HEX_PAIR_RE.match(p) for p in parts):
        try:
            decoded = bytes(int(p, 16) for p in parts).decode("ascii")
        except UnicodeDecodeError:
            return None
        return normalize_mac(decoded)
    return None


def parse_lldp_neighbors(
    loc_port_id_vbs: Sequence[SnmpVarBind],
    loc_port_desc_vbs: Sequence[SnmpVarBind],
    rem_chassis_subtype_vbs: Sequence[SnmpVarBind],
    rem_chassis_id_vbs: Sequence[SnmpVarBind],
    rem_port_id_vbs: Sequence[SnmpVarBind],
    rem_port_desc_vbs: Sequence[SnmpVarBind],
    rem_sys_name_vbs: Sequence[SnmpVarBind],
    rem_sys_desc_vbs: Sequence[SnmpVarBind],
    rem_man_addr_vbs: Sequence[SnmpVarBind],
) -> list[NeighborEntry]:
    """Parse LLDP-MIB local ports and remote neighbor tables."""
    loc_ids = parse_str_table(loc_port_id_vbs, OID_LLDP_LOC_PORT_ID)
    loc_descs = parse_str_table(loc_port_desc_vbs, OID_LLDP_LOC_PORT_DESC)
    loc_ports: dict[int, str] = {}
    for port_num in set(loc_ids) | set(loc_descs):
        name = loc_descs.get(port_num) or loc_ids.get(port_num) or ""
        if name:
            loc_ports[port_num] = name

    chassis_subtypes: dict[tuple[int, int, int], int] = {}
    for vb in rem_chassis_subtype_vbs:
        suffix = oid_suffix_ints(vb.oid, OID_LLDP_REM_CHASSIS_SUBTYPE)
        if suffix is None or len(suffix) != 3:
            continue
        parsed = _parse_snmp_int(vb.value)
        if parsed is not None:
            chassis_subtypes[(suffix[0], suffix[1], suffix[2])] = parsed

    chassis_ids = _parse_3int_str_map(rem_chassis_id_vbs, OID_LLDP_REM_CHASSIS_ID)
    rem_port_ids = _parse_3int_str_map(rem_port_id_vbs, OID_LLDP_REM_PORT_ID)
    rem_port_descs = _parse_3int_str_map(rem_port_desc_vbs, OID_LLDP_REM_PORT_DESC)
    rem_sys_names = _parse_3int_str_map(rem_sys_name_vbs, OID_LLDP_REM_SYS_NAME)
    rem_sys_descs = _parse_3int_str_map(rem_sys_desc_vbs, OID_LLDP_REM_SYS_DESC)

    man_ips: dict[tuple[int, int, int], str] = {}
    man_ips_by_port_rem: dict[tuple[int, int], str] = {}
    for vb in rem_man_addr_vbs:
        suffix = oid_suffix_ints(vb.oid, OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE)
        if suffix is None or len(suffix) < 5:
            continue
        if len(suffix) >= 6:
            addr_str = _decode_inet_address(suffix[3], suffix[4], suffix[5:])
            if addr_str and addr_str != "0.0.0.0":
                key = (suffix[0], suffix[1], suffix[2])
                if key not in man_ips or ("." in addr_str and "." not in man_ips[key]):
                    man_ips[key] = addr_str
                continue
        # Some agents (e.g. TP-Link Omada) omit lldpRemTimeMark from lldpRemManAddrTable
        addr_str = _decode_inet_address(suffix[2], suffix[3], suffix[4:])
        if addr_str and addr_str != "0.0.0.0":
            port_rem = (suffix[0], suffix[1])
            if port_rem not in man_ips_by_port_rem or (
                "." in addr_str and "." not in man_ips_by_port_rem[port_rem]
            ):
                man_ips_by_port_rem[port_rem] = addr_str

    all_keys = sorted(
        set(chassis_subtypes)
        | set(chassis_ids)
        | set(rem_port_ids)
        | set(rem_port_descs)
        | set(rem_sys_names)
        | set(rem_sys_descs)
        | set(man_ips)
    )
    entries: list[NeighborEntry] = []
    for key in all_keys:
        _, local_port_num, rem_idx = key
        raw_chassis = chassis_ids.get(key, "")
        remote_mac = (
            _decode_lldp_chassis_mac(raw_chassis)
            if chassis_subtypes.get(key) == 4
            else None
        )
        remote_port = rem_port_descs.get(key) or rem_port_ids.get(key) or None
        remote_ip = man_ips.get(key) or man_ips_by_port_rem.get(
            (local_port_num, rem_idx)
        )
        entries.append(
            NeighborEntry(
                local_if_index=None,
                local_port_name=loc_ports.get(local_port_num),
                remote_ip=remote_ip,
                remote_mac=remote_mac,
                remote_name=rem_sys_names.get(key) or None,
                remote_port=remote_port,
                remote_platform=rem_sys_descs.get(key) or None,
                protocol="lldp",
            )
        )
    return entries


def _decode_cdp_ipv4(raw_hex: str) -> str | None:
    parts = [p for p in re.split(r"[\s:-]+", raw_hex.strip()) if p]
    if len(parts) != 4 or not all(_HEX_PAIR_RE.match(p) for p in parts):
        return None
    octets = bytes(int(p, 16) for p in parts)
    addr = str(ipaddress.IPv4Address(octets))
    return None if addr == "0.0.0.0" else addr


def parse_cdp_neighbors(
    addr_vbs: Sequence[SnmpVarBind],
    dev_id_vbs: Sequence[SnmpVarBind],
    dev_port_vbs: Sequence[SnmpVarBind],
    platform_vbs: Sequence[SnmpVarBind],
) -> list[NeighborEntry]:
    """Parse CISCO-CDP-MIB cache tables."""
    ips: dict[tuple[int, int], str] = {}
    for vb in addr_vbs:
        suffix = oid_suffix_ints(vb.oid, OID_CDP_CACHE_ADDRESS)
        if suffix is None or len(suffix) != 2:
            continue
        ip_str = _decode_cdp_ipv4(vb.value)
        if ip_str:
            ips[(suffix[0], suffix[1])] = ip_str

    def _str_2int(vbs: Sequence[SnmpVarBind], base: str) -> dict[tuple[int, int], str]:
        out: dict[tuple[int, int], str] = {}
        for vb in vbs:
            suffix = oid_suffix_ints(vb.oid, base)
            if suffix is None or len(suffix) != 2:
                continue
            val = vb.value.strip()
            if val:
                out[(suffix[0], suffix[1])] = val
        return out

    names = _str_2int(dev_id_vbs, OID_CDP_CACHE_DEVICE_ID)
    ports = _str_2int(dev_port_vbs, OID_CDP_CACHE_DEVICE_PORT)
    platforms = _str_2int(platform_vbs, OID_CDP_CACHE_PLATFORM)

    all_keys = sorted(set(ips) | set(names) | set(ports) | set(platforms))
    entries: list[NeighborEntry] = []
    for key in all_keys:
        if_index, _ = key
        entries.append(
            NeighborEntry(
                local_if_index=if_index,
                local_port_name=None,
                remote_ip=ips.get(key),
                remote_mac=None,
                remote_name=names.get(key),
                remote_port=ports.get(key),
                remote_platform=platforms.get(key),
                protocol="cdp",
            )
        )
    return entries


def parse_mikrotik_neighbors(
    ip_vbs: Sequence[SnmpVarBind],
    mac_vbs: Sequence[SnmpVarBind],
    version_vbs: Sequence[SnmpVarBind],
    platform_vbs: Sequence[SnmpVarBind],
    identity_vbs: Sequence[SnmpVarBind],
    ifindex_vbs: Sequence[SnmpVarBind],
) -> list[NeighborEntry]:
    """Parse MIKROTIK-MIB mtxrNeighborTable entries."""
    raw_ips = parse_str_table(ip_vbs, OID_MTXR_NEIGHBOR_IP)
    macs = parse_mac_table(mac_vbs, OID_MTXR_NEIGHBOR_MAC)
    versions = parse_str_table(version_vbs, OID_MTXR_NEIGHBOR_VERSION)
    platforms = parse_str_table(platform_vbs, OID_MTXR_NEIGHBOR_PLATFORM)
    identities = parse_str_table(identity_vbs, OID_MTXR_NEIGHBOR_IDENTITY)
    ifindices = parse_int_table(ifindex_vbs, OID_MTXR_NEIGHBOR_IFINDEX)

    all_keys = sorted(
        set(raw_ips)
        | set(macs)
        | set(versions)
        | set(platforms)
        | set(identities)
        | set(ifindices)
    )
    entries: list[NeighborEntry] = []
    for idx in all_keys:
        remote_ip: str | None = None
        candidate_ip = raw_ips.get(idx, "").strip()
        if candidate_ip and candidate_ip != "0.0.0.0":
            try:
                ipaddress.ip_address(candidate_ip)
                remote_ip = candidate_ip
            except ValueError:
                remote_ip = None

        remote_mac = macs.get(idx)
        remote_name = identities.get(idx) or None
        if not (remote_ip or remote_mac or remote_name):
            continue

        plat = platforms.get(idx, "")
        ver = versions.get(idx, "")
        if plat and ver and ver not in plat:
            remote_platform: str | None = f"{plat} {ver}"
        else:
            remote_platform = plat or ver or None

        entries.append(
            NeighborEntry(
                local_if_index=ifindices.get(idx),
                local_port_name=None,
                remote_ip=remote_ip,
                remote_mac=remote_mac,
                remote_name=remote_name,
                remote_port=None,
                remote_platform=remote_platform,
                protocol="mndp",
            )
        )
    return entries


def parse_stp_neighbors(
    designated_bridge_vbs: Sequence[SnmpVarBind],
    bridge_port_ifindex_vbs: Sequence[SnmpVarBind],
    *,
    own_macs: set[str] | frozenset[str] = frozenset(),
) -> list[NeighborEntry]:
    """Parse BRIDGE-MIB dot1dStpPortDesignatedBridge entries into neighbor hints."""
    port_to_ifindex = parse_int_table(
        bridge_port_ifindex_vbs, OID_DOT1D_BASE_PORT_IFINDEX
    )
    entries: list[NeighborEntry] = []
    seen_pairs: set[tuple[int, str]] = set()
    for vb in designated_bridge_vbs:
        suffix = oid_suffix_ints(vb.oid, OID_DOT1D_STP_PORT_DESIGNATED_BRIDGE)
        if not suffix or len(suffix) != 1:
            continue
        bridge_port = suffix[0]
        raw_bytes = re.findall(r"[0-9a-fA-F]{2}", vb.value)
        if len(raw_bytes) < 6:
            continue
        remote_mac = normalize_mac("".join(raw_bytes[-6:]))
        if not remote_mac or remote_mac == "00:00:00:00:00:00" or remote_mac in own_macs:
            continue
        if_index = port_to_ifindex.get(bridge_port, bridge_port)
        if (if_index, remote_mac) in seen_pairs:
            continue
        seen_pairs.add((if_index, remote_mac))
        entries.append(
            NeighborEntry(
                local_if_index=if_index,
                local_port_name=None,
                remote_ip=None,
                remote_mac=remote_mac,
                remote_name=None,
                remote_port=None,
                remote_platform=None,
                protocol="stp",
            )
        )
    return entries
