"""Auto-detect SNMP port-to-MAC discovery and L2/L3 ARP correlation."""

from __future__ import annotations

import fnmatch
import re
import sys
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol, TextIO

from netmapper.config import SnmpConfig
from netmapper.mibs import (
    CISCO_ENTERPRISE_PREFIX,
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
    OID_IF_TYPE,
    OID_IP_NET_TO_MEDIA_PHYS,
    OID_IP_NET_TO_MEDIA_TYPE,
    OID_IP_NET_TO_PHYSICAL_PHYS,
    OID_IP_NET_TO_PHYSICAL_TYPE,
    OID_SYS_DESCR,
    OID_SYS_NAME,
    OID_SYS_OBJECT_ID,
    OPER_STATUS_LABELS,
    ArpEntry,
    FdbEntry,
    parse_bridge_fdb,
    parse_cisco_active_vlans,
    parse_dot1q_vlan_fdb_map,
    parse_int_table,
    parse_ip_net_to_media,
    parse_ip_net_to_physical,
    parse_mac_table,
    parse_qbridge_fdb,
    parse_str_table,
)
from netmapper.snmp import SnmpError, SnmpTimeoutError, SnmpVarBind

SUPPORTED_DISCOVERY_SOURCES = frozenset({"auto", "bridge", "arp", "all"})
_SWOS_SYS_OBJECT_ID = ".1.3.6.1.4.1.14988.2"
_NATURAL_SPLIT_RE = re.compile(r"(\d+)")
_GLOB_CHARS = frozenset({"*", "?", "["})


class SnmpClientProtocol(Protocol):
    """Minimal SNMP client interface required by discovery."""

    config: SnmpConfig

    def get(
        self, oids: Sequence[str], *, hex_strings: bool = False
    ) -> list[SnmpVarBind]: ...

    def walk(
        self,
        oid: str,
        *,
        hex_strings: bool = False,
        community_override: str | None = None,
        context_override: str | None = None,
    ) -> list[SnmpVarBind]: ...


@dataclass(frozen=True)
class DeviceInfo:
    """Target SNMP device metadata."""

    host: str
    sys_name: str | None
    sys_descr: str | None
    sys_object_id: str | None


@dataclass(frozen=True)
class InterfaceInfo:
    """Normalized IF-MIB interface metadata."""

    if_index: int
    name: str
    descr: str | None
    alias: str | None
    oper_status: str
    phys_address: str | None
    if_type: int | None = None


@dataclass(frozen=True)
class MacEntry:
    """Single MAC address observed on a port."""

    mac: str
    vlan: int | None
    ips: tuple[str, ...]
    source: str


@dataclass(frozen=True)
class PortMacs:
    """All MAC entries associated with one port/interface."""

    interface: InterfaceInfo
    entries: tuple[MacEntry, ...]

    @property
    def mac_count(self) -> int:
        """Number of unique MAC addresses observed on this port."""
        return len({entry.mac for entry in self.entries})

    @property
    def entry_count(self) -> int:
        """Total MAC entries (including multi-VLAN or multi-source entries)."""
        return len(self.entries)


@dataclass(frozen=True)
class DiscoveryResult:
    """Complete per-port MAC discovery output."""

    device: DeviceInfo
    ports: tuple[PortMacs, ...]
    sources_used: tuple[str, ...]


def natural_sort_key(text: str) -> tuple[tuple[int, int | str], ...]:
    """Return a natural sort key so ether2 sorts before ether10."""
    parts = _NATURAL_SPLIT_RE.split(text.lower())
    key: list[tuple[int, int | str]] = []
    for part in parts:
        if not part:
            continue
        if part.isdigit():
            key.append((0, int(part)))
        else:
            key.append((1, part))
    return tuple(key)


def _matches_port_filter(iface: InterfaceInfo, pattern: str) -> bool:
    needle = pattern.strip().lower()
    if not needle:
        return True
    candidates = [iface.name, iface.descr or "", iface.alias or ""]
    use_glob = any(ch in needle for ch in _GLOB_CHARS)
    for candidate in candidates:
        lowered = candidate.lower()
        if use_glob:
            if fnmatch.fnmatchcase(lowered, needle):
                return True
        elif needle in lowered:
            return True
    return False


def _debug_log(
    enabled: bool, stderr: TextIO, message: str
) -> None:
    if enabled:
        print(f"[debug] {message}", file=stderr)


def _fetch_device_info(client: SnmpClientProtocol) -> DeviceInfo:
    vbs = client.get([OID_SYS_DESCR, OID_SYS_OBJECT_ID, OID_SYS_NAME])
    by_oid = {vb.oid: vb.value.strip() for vb in vbs}
    return DeviceInfo(
        host=client.config.host,
        sys_name=by_oid.get(OID_SYS_NAME) or None,
        sys_descr=by_oid.get(OID_SYS_DESCR) or None,
        sys_object_id=by_oid.get(OID_SYS_OBJECT_ID) or None,
    )


def _fetch_interfaces(client: SnmpClientProtocol) -> dict[int, InterfaceInfo]:
    names = parse_str_table(client.walk(OID_IF_NAME), OID_IF_NAME)
    descrs = parse_str_table(client.walk(OID_IF_DESCR), OID_IF_DESCR)
    aliases = parse_str_table(client.walk(OID_IF_ALIAS), OID_IF_ALIAS)
    if_types = parse_int_table(client.walk(OID_IF_TYPE), OID_IF_TYPE)
    statuses = parse_int_table(client.walk(OID_IF_OPER_STATUS), OID_IF_OPER_STATUS)
    phys_addrs = parse_mac_table(
        client.walk(OID_IF_PHYS_ADDRESS, hex_strings=True), OID_IF_PHYS_ADDRESS
    )

    all_indices = sorted(
        set(names)
        | set(descrs)
        | set(aliases)
        | set(if_types)
        | set(statuses)
        | set(phys_addrs)
    )
    interfaces: dict[int, InterfaceInfo] = {}
    for idx in all_indices:
        name = names.get(idx) or descrs.get(idx) or f"ifIndex-{idx}"
        descr = descrs.get(idx) or None
        alias = aliases.get(idx) or None
        status_code = statuses.get(idx)
        oper_status = OPER_STATUS_LABELS.get(status_code or -1, "unknown")
        interfaces[idx] = InterfaceInfo(
            if_index=idx,
            name=name,
            descr=descr,
            alias=alias,
            oper_status=oper_status,
            phys_address=phys_addrs.get(idx),
            if_type=if_types.get(idx),
        )
    return interfaces


def _fetch_arp_entries(
    client: SnmpClientProtocol,
    *,
    include_self: bool,
    debug: bool,
    stderr: TextIO,
) -> tuple[list[ArpEntry], str | None]:
    phys_vbs = client.walk(OID_IP_NET_TO_PHYSICAL_PHYS, hex_strings=True)
    if phys_vbs:
        type_vbs = client.walk(OID_IP_NET_TO_PHYSICAL_TYPE)
        raw_entries = parse_ip_net_to_physical(phys_vbs, type_vbs)
        table_name = "ipNetToPhysical"
    else:
        media_phys = client.walk(OID_IP_NET_TO_MEDIA_PHYS, hex_strings=True)
        media_type = client.walk(OID_IP_NET_TO_MEDIA_TYPE) if media_phys else []
        raw_entries = parse_ip_net_to_media(media_phys, media_type)
        table_name = "ipNetToMedia" if media_phys else None

    filtered: list[ArpEntry] = []
    for entry in raw_entries:
        if entry.entry_type == 2:  # invalid
            continue
        if not include_self and entry.entry_type == 5:  # local
            continue
        filtered.append(entry)

    _debug_log(
        debug,
        stderr,
        f"ARP probe ({table_name or 'none'}): {len(raw_entries)} raw, {len(filtered)} usable",
    )
    return filtered, table_name


def _walk_optional_on_timeout(
    client: SnmpClientProtocol,
    oid: str,
    *,
    label: str,
    debug: bool,
    stderr: TextIO,
) -> list[SnmpVarBind]:
    try:
        return client.walk(oid)
    except SnmpTimeoutError as exc:
        _debug_log(
            debug,
            stderr,
            f"{label} walk timed out; continuing without it ({exc})",
        )
        return []


def _fetch_l2_fdb_entries(
    client: SnmpClientProtocol,
    *,
    sys_object_id: str | None,
    include_self: bool,
    debug: bool,
    stderr: TextIO,
) -> list[tuple[int, FdbEntry]]:
    base_port_map = parse_int_table(
        client.walk(OID_DOT1D_BASE_PORT_IFINDEX), OID_DOT1D_BASE_PORT_IFINDEX
    )

    q_port_vbs = _walk_optional_on_timeout(
        client,
        OID_DOT1Q_TP_FDB_PORT,
        label="Q-BRIDGE-MIB dot1qTpFdbPort",
        debug=debug,
        stderr=stderr,
    )
    if q_port_vbs:
        q_status_vbs = _walk_optional_on_timeout(
            client,
            OID_DOT1Q_TP_FDB_STATUS,
            label="Q-BRIDGE-MIB dot1qTpFdbStatus",
            debug=debug,
            stderr=stderr,
        )
        vlan_fdb_vbs = _walk_optional_on_timeout(
            client,
            OID_DOT1Q_VLAN_FDB_ID,
            label="Q-BRIDGE-MIB dot1qVlanFdbId",
            debug=debug,
            stderr=stderr,
        )
        vlan_by_fdb = parse_dot1q_vlan_fdb_map(vlan_fdb_vbs)
        raw_fdb = parse_qbridge_fdb(q_port_vbs, q_status_vbs, vlan_by_fdb)
        _debug_log(
            debug,
            stderr,
            f"Q-BRIDGE-MIB probe: {len(raw_fdb)} entries ({len(vlan_by_fdb)} VLAN FDB mappings)",
        )
        return _resolve_fdb_ifindices(raw_fdb, base_port_map, include_self=include_self)

    b_port_vbs = client.walk(OID_DOT1D_TP_FDB_PORT)
    b_status_vbs = (
        _walk_optional_on_timeout(
            client,
            OID_DOT1D_TP_FDB_STATUS,
            label="BRIDGE-MIB dot1dTpFdbStatus",
            debug=debug,
            stderr=stderr,
        )
        if b_port_vbs
        else []
    )
    bridge_entries = parse_bridge_fdb(b_port_vbs, b_status_vbs, source="bridge")
    _debug_log(debug, stderr, f"BRIDGE-MIB probe: {len(bridge_entries)} entries")

    cisco_resolved: list[tuple[int, FdbEntry]] = []
    if sys_object_id and sys_object_id.startswith(CISCO_ENTERPRISE_PREFIX):
        vlan_vbs = client.walk(OID_CISCO_VTP_VLAN_STATE)
        active_vlans = parse_cisco_active_vlans(vlan_vbs)
        _debug_log(
            debug,
            stderr,
            f"Cisco VTP probe: {len(active_vlans)} active VLAN(s)",
        )
        for vlan in active_vlans:
            comm_ovr = (
                f"{client.config.community}@{vlan}"
                if client.config.version == "2c"
                else None
            )
            ctx_ovr = f"vlan-{vlan}" if client.config.version == "3" else None
            try:
                vlan_bport_map = parse_int_table(
                    client.walk(
                        OID_DOT1D_BASE_PORT_IFINDEX,
                        community_override=comm_ovr,
                        context_override=ctx_ovr,
                    ),
                    OID_DOT1D_BASE_PORT_IFINDEX,
                )
                vlan_fdb_port = client.walk(
                    OID_DOT1D_TP_FDB_PORT,
                    community_override=comm_ovr,
                    context_override=ctx_ovr,
                )
                vlan_fdb_status = (
                    client.walk(
                        OID_DOT1D_TP_FDB_STATUS,
                        community_override=comm_ovr,
                        context_override=ctx_ovr,
                    )
                    if vlan_fdb_port
                    else []
                )
            except SnmpError as exc:
                _debug_log(
                    debug,
                    stderr,
                    f"Cisco VLAN {vlan} skipped due to SNMP error: {exc}",
                )
                continue

            merged_port_map = {**base_port_map, **vlan_bport_map}
            vlan_entries = parse_bridge_fdb(
                vlan_fdb_port, vlan_fdb_status, vlan=vlan, source="cisco-vlan"
            )
            cisco_resolved.extend(
                _resolve_fdb_ifindices(
                    vlan_entries, merged_port_map, include_self=include_self
                )
            )

    if cisco_resolved:
        return cisco_resolved
    return _resolve_fdb_ifindices(bridge_entries, base_port_map, include_self=include_self)


def _resolve_fdb_ifindices(
    entries: Sequence[FdbEntry],
    base_port_map: dict[int, int],
    *,
    include_self: bool,
) -> list[tuple[int, FdbEntry]]:
    resolved: list[tuple[int, FdbEntry]] = []
    for entry in entries:
        if entry.status == 2:  # invalid
            continue
        if not include_self and entry.status == 4:  # self
            continue
        if_index = base_port_map.get(entry.bridge_port, entry.bridge_port)
        resolved.append((if_index, entry))
    return resolved


def discover_port_macs(
    client: SnmpClientProtocol,
    *,
    source: str = "auto",
    include_empty_ports: bool = False,
    include_self: bool = False,
    port_filter: str | None = None,
    debug: bool | None = None,
    stderr: TextIO | None = None,
) -> DiscoveryResult:
    """Discover and correlate per-port MAC addresses from an SNMP device."""
    normalized_source = source.strip().lower()
    if normalized_source not in SUPPORTED_DISCOVERY_SOURCES:
        allowed = ", ".join(sorted(SUPPORTED_DISCOVERY_SOURCES))
        raise ValueError(
            f"Unsupported discovery source '{source}'; expected one of: {allowed}"
        )

    debug_enabled = bool(getattr(client, "debug", False)) if debug is None else debug
    err_stream = stderr if stderr is not None else sys.stderr

    device = _fetch_device_info(client)
    interfaces = _fetch_interfaces(client)
    _debug_log(debug_enabled, err_stream, f"IF-MIB interfaces discovered: {len(interfaces)}")

    is_swos = (device.sys_object_id or "").strip() == _SWOS_SYS_OBJECT_ID
    if normalized_source in {"auto", "bridge"} and is_swos:
        arp_entries = []
        _debug_log(
            debug_enabled,
            err_stream,
            "ARP probe skipped on L2-only SwOS device",
        )
    else:
        try:
            arp_entries, _ = _fetch_arp_entries(
                client,
                include_self=include_self,
                debug=debug_enabled,
                stderr=err_stream,
            )
        except SnmpTimeoutError as exc:
            if normalized_source in {"arp", "all"}:
                raise
            _debug_log(
                debug_enabled,
                err_stream,
                f"ARP probe timed out in {normalized_source} mode; continuing ({exc})",
            )
            arp_entries = []
    ips_by_mac_map: dict[str, set[str]] = defaultdict(set)
    arp_ips_by_if_mac: dict[tuple[int, str], set[str]] = defaultdict(set)
    for arp in arp_entries:
        ips_by_mac_map[arp.mac].add(arp.ip)
        arp_ips_by_if_mac[(arp.if_index, arp.mac)].add(arp.ip)

    l2_resolved: list[tuple[int, FdbEntry]] = []
    if normalized_source in {"auto", "bridge", "all"}:
        l2_resolved = _fetch_l2_fdb_entries(
            client,
            sys_object_id=device.sys_object_id,
            include_self=include_self,
            debug=debug_enabled,
            stderr=err_stream,
        )

    # Deduplicate L2 entries per (if_index, vlan, mac, source)
    l2_by_if: dict[int, list[MacEntry]] = defaultdict(list)
    seen_l2: set[tuple[int, int | None, str, str]] = set()
    for if_index, fdb in l2_resolved:
        key = (if_index, fdb.vlan, fdb.mac, fdb.source)
        if key in seen_l2:
            continue
        seen_l2.add(key)
        ips = tuple(sorted(ips_by_mac_map.get(fdb.mac, set())))
        l2_by_if[if_index].append(
            MacEntry(mac=fdb.mac, vlan=fdb.vlan, ips=ips, source=fdb.source)
        )

    # Deduplicate ARP entries per (if_index, mac) while merging IPv4 + IPv6 IPs
    arp_by_if: dict[int, list[MacEntry]] = defaultdict(list)
    for (if_index, mac), ips in sorted(arp_ips_by_if_mac.items()):
        arp_by_if[if_index].append(
            MacEntry(mac=mac, vlan=None, ips=tuple(sorted(ips)), source="arp")
        )

    entries_by_if: dict[int, list[MacEntry]] = defaultdict(list)
    if normalized_source == "auto":
        for if_index, entries in l2_by_if.items():
            entries_by_if[if_index].extend(entries)
        for if_index, entries in arp_by_if.items():
            if if_index not in l2_by_if:
                entries_by_if[if_index].extend(entries)
    elif normalized_source == "bridge":
        for if_index, entries in l2_by_if.items():
            entries_by_if[if_index].extend(entries)
    elif normalized_source == "arp":
        for if_index, entries in arp_by_if.items():
            entries_by_if[if_index].extend(entries)
    else:  # all
        for if_index, entries in l2_by_if.items():
            entries_by_if[if_index].extend(entries)
        for if_index, entries in arp_by_if.items():
            entries_by_if[if_index].extend(entries)

    # Synthesize placeholder InterfaceInfo if an ifIndex appeared only in FDB/ARP
    for if_index in entries_by_if:
        if if_index not in interfaces:
            interfaces[if_index] = InterfaceInfo(
                if_index=if_index,
                name=f"ifIndex-{if_index}",
                descr=None,
                alias=None,
                oper_status="unknown",
                phys_address=None,
            )

    sources_seen: list[str] = []
    port_results: list[PortMacs] = []
    for if_index, iface in interfaces.items():
        if port_filter and not _matches_port_filter(iface, port_filter):
            continue
        port_entries = entries_by_if.get(if_index, [])
        if not include_empty_ports and not port_entries:
            continue
        sorted_entries = tuple(
            sorted(
                port_entries,
                key=lambda e: (e.vlan if e.vlan is not None else 0, e.mac, e.source),
            )
        )
        for entry in sorted_entries:
            if entry.source not in sources_seen:
                sources_seen.append(entry.source)
        port_results.append(PortMacs(interface=iface, entries=sorted_entries))

    port_results.sort(
        key=lambda p: (natural_sort_key(p.interface.name), p.interface.if_index)
    )
    return DiscoveryResult(
        device=device,
        ports=tuple(port_results),
        sources_used=tuple(sources_seen),
    )
