"""Multi-device SNMP topology crawler and FDB direct-hop link inference."""

from __future__ import annotations

import ipaddress
import re
import sys
import time
from collections import defaultdict, deque
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, replace
from typing import TextIO

from netmapper.config import SnmpConfig
from netmapper.discovery import (
    DiscoveryResult,
    InterfaceInfo,
    MacEntry,
    PortMacs,
    SnmpClientProtocol,
    discover_port_macs,
    natural_sort_key,
)
from netmapper.mibs import (
    OID_CDP_CACHE_ADDRESS,
    OID_CDP_CACHE_DEVICE_ID,
    OID_CDP_CACHE_DEVICE_PORT,
    OID_CDP_CACHE_PLATFORM,
    OID_DOT1D_BASE_BRIDGE_ADDRESS,
    OID_DOT1D_BASE_PORT_IFINDEX,
    OID_DOT1D_STP_PORT_DESIGNATED_BRIDGE,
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
    OID_SYS_DESCR,
    OID_SYS_NAME,
    OID_SYS_OBJECT_ID,
    NeighborEntry,
    normalize_mac,
    parse_cdp_neighbors,
    parse_lldp_neighbors,
    parse_mikrotik_neighbors,
    parse_stp_neighbors,
)
from netmapper.snmp import NetSnmpClient, SnmpAuthError, SnmpError, SnmpTimeoutError
from netmapper.vendors import lookup_mac_vendor, resolve_device_vendor_model

ClientFactory = Callable[[SnmpConfig], SnmpClientProtocol]

_L2_SOURCES = frozenset({"qbridge", "bridge", "cisco-vlan"})
_DEFAULT_INFRA_ARP_VENDORS = (
    "mikrotik",
    "ubiquiti",
    "tplink",
    "cisco",
    "aruba",
    "hewlettpackard",
    "hpe",
    "juniper",
    "netgear",
    "dlink",
    "ruckus",
    "cambium",
    "zyxel",
    "fortinet",
    "extreme",
    "alliedtelesis",
    "huawei",
    "ruijie",
    "edgecore",
    "meraki",
)
_UNREACHABLE_ARP_VENDORS = ("tplink", "cisco", "huawei", "ubiquiti")
_SWOS_SYS_OBJECT_ID = ".1.3.6.1.4.1.14988.2"
_LOCAL_IDENTITY_IF_TYPES = frozenset({6, 117, 135, 161, 209})
_BRIDGE_SVI_IF_TYPES = frozenset({53, 135, 136, 209})
_SVI_PORT_NAME_RE = re.compile(
    r"^(?:vlan[-_ ]?interface|vlan\d|br[-_]|bridge|lo\b)", re.IGNORECASE
)


def _is_svi_interface(port_name: str, if_type: int | None) -> bool:
    return (if_type in _BRIDGE_SVI_IF_TYPES) or bool(
        _SVI_PORT_NAME_RE.match(port_name or "")
    )
_SWITCH_KEYWORDS = ("swos", "crs", "css", "catalyst", "procurve", "switch")
_AP_KEYWORDS = (
    "rbwap",
    "rb951",
    "rb952",
    "rb962",
    "hap",
    "cap",
    "uap",
    "u6-",
    "u6+",
    "u7-",
    "u7+",
    "unifi ap",
    "access point",
)
_AP_MODEL_RE = re.compile(r"\beap\d+")
_ROUTER_KEYWORDS = ("routeros", "rb1100", "ccr", "vyos", "frr", "cisco ios")
_PRINTER_KEYWORDS = (
    "jetdirect",
    "laserjet",
    "officejet",
    "deskjet",
    "designjet",
    "pagewide",
)
_JETDIRECT_OID_PREFIX = ".1.3.6.1.4.1.11.2.3.9.1"


def _is_printer_device(sys_descr: str | None, sys_object_id: str | None) -> bool:
    oid = (sys_object_id or "").strip()
    if oid.startswith(_JETDIRECT_OID_PREFIX):
        return True
    descr = (sys_descr or "").lower()
    return any(kw in descr for kw in _PRINTER_KEYWORDS)


@dataclass(frozen=True)
class CrawledDevice:
    """Single SNMP-managed device polled during topology discovery."""

    device_id: str
    mgmt_ip: str
    all_ips: tuple[str, ...]
    chassis_mac: str | None
    own_macs: frozenset[str]
    role: str
    discovery: DiscoveryResult
    neighbors: tuple[NeighborEntry, ...]
    depth: int
    vendor: str | None = None
    model: str | None = None
    snmp_community: str | None = None
    snmp_public_fallback: bool = False


@dataclass(frozen=True)
class PinnedMac:
    """User-specified MAC endpoint resolved and pinned onto the topology."""

    mac: str
    label: str | None
    vendor: str | None
    model: str | None
    ips: tuple[str, ...]
    vlan: int | None
    attached_device_id: str | None
    attached_port: str | None
    matched_device_id: str | None
    source: str | None


@dataclass(frozen=True)
class TopologyLink:
    """Inferred physical or logical link between two topology nodes."""

    src_device_id: str
    src_port: str
    dst_device_id: str
    dst_port: str
    method: str


@dataclass(frozen=True)
class UnmanagedSegment:
    """Shared L2 segment connecting 3+ managed ports via an unmanaged switch/hub."""

    segment_id: str
    members: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class UnreachableNeighbor:
    """Discovered neighbor that could not be polled over SNMP."""

    host: str | None
    name: str | None
    mac: str | None
    platform: str | None
    protocol: str
    seen_on_device_id: str
    seen_on_port: str
    error: str


@dataclass(frozen=True)
class TopologyMap:
    """Complete multi-device network topology graph."""

    seed_host: str
    seed_device_id: str
    devices: tuple[CrawledDevice, ...]
    links: tuple[TopologyLink, ...]
    unmanaged_segments: tuple[UnmanagedSegment, ...]
    unreachable: tuple[UnreachableNeighbor, ...]
    pinned_macs: tuple[PinnedMac, ...] = ()


def _is_infra_vendor_mac(
    mac: str, vendors: Sequence[str] = _DEFAULT_INFRA_ARP_VENDORS
) -> bool:
    mac_vendor = lookup_mac_vendor(mac)
    if not mac_vendor:
        return False
    norm_vendor = re.sub(r"[^a-z0-9]+", "", mac_vendor.lower())
    return any(tok in norm_vendor for tok in vendors)


def _is_pollable_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    if (
        addr.is_unspecified
        or addr.is_loopback
        or addr.is_multicast
        or addr.is_link_local
    ):
        return False
    return True


def classify_device_role(
    discovery: DiscoveryResult, *, is_seed: bool = False
) -> str:
    """Classify a device as router, switch, ap, or device from SNMP metadata."""
    sys_oid = (discovery.device.sys_object_id or "").strip()
    descr = (discovery.device.sys_descr or "").lower()
    has_arp = any(
        entry.source == "arp"
        for port in discovery.ports
        for entry in port.entries
    )
    has_l2 = any(
        entry.source in _L2_SOURCES
        for port in discovery.ports
        for entry in port.entries
    )

    if sys_oid == ".1.3.6.1.4.1.14988.2" or any(k in descr for k in _SWITCH_KEYWORDS):
        return "switch"
    if any(k in descr for k in _AP_KEYWORDS) or _AP_MODEL_RE.search(descr):
        return "ap"
    if is_seed and has_arp:
        return "router"
    if has_arp and any(k in descr for k in _ROUTER_KEYWORDS):
        return "router"
    if has_arp and not has_l2:
        return "router"
    if has_l2:
        return "switch"
    return "device"


_SLOT_PORT_RE = re.compile(r"^Slot:\s*(\d+)\s+Port:\s*(\d+)\b", re.IGNORECASE)


def _match_interface_by_port_label(
    port_name: str,
    by_name: dict[str, InterfaceInfo],
) -> InterfaceInfo | None:
    direct = by_name.get(port_name.lower())
    if direct is not None:
        return direct
    m_slot = _SLOT_PORT_RE.match(port_name.strip())
    if m_slot:
        slot_iface = by_name.get(f"{m_slot.group(1)}/{m_slot.group(2)}")
        if slot_iface is not None:
            return slot_iface
    if "/" in port_name:
        tail = port_name.rsplit("/", 1)[-1].strip().lower()
        if tail:
            return by_name.get(tail)
    return None


def _resolve_neighbor_interfaces(
    neighbors: Sequence[NeighborEntry],
    interfaces: Sequence[InterfaceInfo],
) -> tuple[NeighborEntry, ...]:
    by_idx = {iface.if_index: iface for iface in interfaces}
    by_name: dict[str, InterfaceInfo] = {}
    for iface in interfaces:
        by_name[iface.name.lower()] = iface
        if iface.descr:
            by_name.setdefault(iface.descr.lower(), iface)

    resolved: list[NeighborEntry] = []
    for nbr in neighbors:
        if_index = nbr.local_if_index
        port_name = nbr.local_port_name
        if if_index is not None and port_name is None and if_index in by_idx:
            port_name = by_idx[if_index].name
        elif port_name is not None and if_index is None:
            match = _match_interface_by_port_label(port_name, by_name)
            if match is not None:
                if_index = match.if_index
                port_name = match.name
        resolved.append(
            replace(nbr, local_if_index=if_index, local_port_name=port_name)
        )
    return tuple(resolved)


def _poll_neighbors(
    client: SnmpClientProtocol,
    *,
    sys_object_id: str | None,
    own_macs: set[str] | frozenset[str] = frozenset(),
) -> list[NeighborEntry]:
    entries: list[NeighborEntry] = []

    # LLDP-MIB: probe remChassisIdSubtype first to skip 8 walks when unsupported
    try:
        rem_chassis_subtypes = client.walk(OID_LLDP_REM_CHASSIS_SUBTYPE)
    except SnmpError:
        rem_chassis_subtypes = []
    if rem_chassis_subtypes:
        entries.extend(
            parse_lldp_neighbors(
                loc_port_id_vbs=client.walk(OID_LLDP_LOC_PORT_ID),
                loc_port_desc_vbs=client.walk(OID_LLDP_LOC_PORT_DESC),
                rem_chassis_subtype_vbs=rem_chassis_subtypes,
                rem_chassis_id_vbs=client.walk(
                    OID_LLDP_REM_CHASSIS_ID, hex_strings=True
                ),
                rem_port_id_vbs=client.walk(OID_LLDP_REM_PORT_ID),
                rem_port_desc_vbs=client.walk(OID_LLDP_REM_PORT_DESC),
                rem_sys_name_vbs=client.walk(OID_LLDP_REM_SYS_NAME),
                rem_sys_desc_vbs=client.walk(OID_LLDP_REM_SYS_DESC),
                rem_man_addr_vbs=client.walk(OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE),
            )
        )

    # CISCO-CDP-MIB: probe cdpCacheDeviceId first
    try:
        cdp_dev_ids = client.walk(OID_CDP_CACHE_DEVICE_ID)
    except SnmpError:
        cdp_dev_ids = []
    if cdp_dev_ids:
        entries.extend(
            parse_cdp_neighbors(
                addr_vbs=client.walk(OID_CDP_CACHE_ADDRESS, hex_strings=True),
                dev_id_vbs=cdp_dev_ids,
                dev_port_vbs=client.walk(OID_CDP_CACHE_DEVICE_PORT),
                platform_vbs=client.walk(OID_CDP_CACHE_PLATFORM),
            )
        )

    # MIKROTIK-MIB mtxrNeighborTable (RouterOS devices; SwOS does not implement it)
    sys_oid = (sys_object_id or "").strip()
    if sys_oid.startswith(".1.3.6.1.4.1.14988.") and sys_oid != _SWOS_SYS_OBJECT_ID:
        try:
            mtxr_macs = client.walk(OID_MTXR_NEIGHBOR_MAC, hex_strings=True)
        except SnmpError:
            mtxr_macs = []
        if mtxr_macs:
            entries.extend(
                parse_mikrotik_neighbors(
                    ip_vbs=client.walk(OID_MTXR_NEIGHBOR_IP),
                    mac_vbs=mtxr_macs,
                    version_vbs=client.walk(OID_MTXR_NEIGHBOR_VERSION),
                    platform_vbs=client.walk(OID_MTXR_NEIGHBOR_PLATFORM),
                    identity_vbs=client.walk(OID_MTXR_NEIGHBOR_IDENTITY),
                    ifindex_vbs=client.walk(OID_MTXR_NEIGHBOR_IFINDEX),
                )
            )

    # BRIDGE-MIB STP Designated Bridge (exposes root-side switch MAC on non-root switches)
    try:
        stp_bridges = client.walk(
            OID_DOT1D_STP_PORT_DESIGNATED_BRIDGE, hex_strings=True
        )
    except SnmpError:
        stp_bridges = []
    if stp_bridges:
        try:
            bp_ifindex = client.walk(OID_DOT1D_BASE_PORT_IFINDEX)
        except SnmpError:
            bp_ifindex = []
        existing_macs = {e.remote_mac for e in entries if e.remote_mac}
        for stp_nbr in parse_stp_neighbors(
            stp_bridges, bp_ifindex, own_macs=own_macs
        ):
            if stp_nbr.remote_mac not in existing_macs:
                entries.append(stp_nbr)

    return entries


def _poll_single_device(
    host: str,
    base_config: SnmpConfig,
    factory: ClientFactory,
    *,
    depth: int,
    is_seed: bool,
    include_self: bool,
) -> CrawledDevice:
    cfg = base_config.with_overrides(host=host)
    client = factory(cfg)
    discovery = discover_port_macs(
        client,
        source="auto",
        include_empty_ports=True,
        include_self=include_self,
    )

    chassis_mac: str | None = None
    try:
        bridge_vbs = client.get([OID_DOT1D_BASE_BRIDGE_ADDRESS], hex_strings=True)
        if bridge_vbs:
            chassis_mac = normalize_mac(bridge_vbs[0].value)
    except SnmpError:
        chassis_mac = None

    own_macs_set: set[str] = set()
    if chassis_mac:
        own_macs_set.add(chassis_mac)
    for port in discovery.ports:
        if port.interface.phys_address and (
            port.interface.if_type is None
            or port.interface.if_type in _LOCAL_IDENTITY_IF_TYPES
        ):
            own_macs_set.add(port.interface.phys_address)

    raw_neighbors = _poll_neighbors(
        client,
        sys_object_id=discovery.device.sys_object_id,
        own_macs=own_macs_set,
    )
    resolved_neighbors = _resolve_neighbor_interfaces(
        raw_neighbors, [p.interface for p in discovery.ports]
    )
    role = classify_device_role(discovery, is_seed=is_seed)
    base_name = discovery.device.sys_name or host
    macs_for_vendor = ([chassis_mac] if chassis_mac else []) + sorted(own_macs_set)
    vendor, model = resolve_device_vendor_model(
        sys_object_id=discovery.device.sys_object_id,
        sys_descr=discovery.device.sys_descr,
        macs=macs_for_vendor,
    )

    return CrawledDevice(
        device_id=base_name,
        mgmt_ip=host,
        all_ips=(host,),
        chassis_mac=chassis_mac,
        own_macs=frozenset(own_macs_set),
        role=role,
        discovery=discovery,
        neighbors=resolved_neighbors,
        depth=depth,
        vendor=vendor,
        model=model,
        snmp_community=cfg.community if cfg.version == "2c" else None,
    )


def _candidate_configs(
    base_config: SnmpConfig,
    *,
    host: str | None = None,
    timeout: float | None = None,
    retries: int | None = None,
) -> list[SnmpConfig]:
    """Return primary SnmpConfig followed by SNMPv2c fallback community configs."""
    primary = base_config.with_overrides(host=host, timeout=timeout, retries=retries)
    if primary.version != "2c":
        return [primary]
    extras = list(primary.fallback_communities)
    if primary.community != "public" and "public" not in extras:
        extras.append("public")
    if not extras:
        return [primary]
    return [primary] + [
        primary.with_overrides(community=comm)
        for comm in extras
    ]


def _quick_snmp_probe(
    ip: str,
    base_config: SnmpConfig,
    factory: ClientFactory,
    *,
    timeout: float = 1.5,
) -> SnmpConfig | None:
    """Probe ip with primary and fallback communities, returning the working config."""
    for candidate in _candidate_configs(
        base_config, host=ip, timeout=timeout, retries=0
    ):
        client = factory(candidate)
        try:
            vbs = client.get([OID_SYS_OBJECT_ID, OID_SYS_DESCR])
            if vbs:
                sys_oid = next(
                    (vb.value for vb in vbs if vb.oid == OID_SYS_OBJECT_ID), None
                )
                sys_descr = next(
                    (vb.value for vb in vbs if vb.oid == OID_SYS_DESCR), None
                )
                if _is_printer_device(sys_descr, sys_oid):
                    return None
                return base_config.with_overrides(host=ip, community=candidate.community)
        except (SnmpTimeoutError, SnmpAuthError):
            continue
        except SnmpError:
            return None
    return None


def _enrich_and_prune_devices(
    devices: Sequence[CrawledDevice],
) -> tuple[CrawledDevice, ...]:
    global_ips_by_mac: dict[str, set[str]] = defaultdict(set)
    for dev in devices:
        for port in dev.discovery.ports:
            for entry in port.entries:
                for ip in entry.ips:
                    global_ips_by_mac[entry.mac].add(ip)
        for mac in dev.own_macs:
            for ip in dev.all_ips:
                global_ips_by_mac[mac].add(ip)

    enriched: list[CrawledDevice] = []
    for dev in devices:
        new_ports: list[PortMacs] = []
        for port in dev.discovery.ports:
            if not port.entries:
                continue
            new_entries = tuple(
                MacEntry(
                    mac=entry.mac,
                    vlan=entry.vlan,
                    ips=tuple(
                        sorted(set(entry.ips) | global_ips_by_mac.get(entry.mac, set()))
                    ),
                    source=entry.source,
                )
                for entry in port.entries
            )
            new_ports.append(PortMacs(interface=port.interface, entries=new_entries))
        new_discovery = replace(dev.discovery, ports=tuple(new_ports))
        enriched.append(replace(dev, discovery=new_discovery))
    return tuple(enriched)


def _disambiguate_device_ids(
    devices: Sequence[CrawledDevice], seed_idx: int
) -> tuple[tuple[CrawledDevice, ...], str]:
    counts: dict[str, int] = defaultdict(int)
    for dev in devices:
        base = (dev.discovery.device.sys_name or "").strip() or dev.mgmt_ip
        counts[base] += 1

    used: set[str] = set()
    updated: list[CrawledDevice] = []
    for dev in devices:
        base = (dev.discovery.device.sys_name or "").strip() or dev.mgmt_ip
        candidate = f"{base}@{dev.mgmt_ip}" if counts[base] > 1 else base
        if candidate in used:
            candidate = f"{candidate}#{len(used)}"
        used.add(candidate)
        updated.append(replace(dev, device_id=candidate))
    return tuple(updated), updated[seed_idx].device_id


def _build_unique_mac_owner_map(
    devices: Sequence[CrawledDevice],
) -> dict[str, str]:
    owners: dict[str, set[str]] = defaultdict(set)
    for dev in devices:
        for mac in dev.own_macs:
            owners[mac].add(dev.device_id)
    return {
        mac: next(iter(devs))
        for mac, devs in owners.items()
        if len(devs) == 1
    }


def _collect_observations(
    devices: Sequence[CrawledDevice],
    mac_to_device: dict[str, str],
) -> tuple[
    dict[tuple[str, str], set[str]],
    dict[tuple[str, str], str],
    set[tuple[str, str, str]],
    dict[tuple[str, str], str],
]:
    """Build per-port observed peer device sets and LLDP/CDP evidence."""
    port_devices: dict[tuple[str, str], set[str]] = defaultdict(set)
    port_source_rank: dict[tuple[str, str], str] = {}
    lldp_cdp_evidence: set[tuple[str, str, str]] = set()
    remote_port_hint: dict[tuple[str, str], str] = {}

    ip_or_name_to_device: dict[str, str] = {}
    for dev in devices:
        ip_or_name_to_device[dev.device_id.lower()] = dev.device_id
        if dev.discovery.device.sys_name:
            ip_or_name_to_device.setdefault(
                dev.discovery.device.sys_name.lower(), dev.device_id
            )
        for ip in dev.all_ips:
            ip_or_name_to_device[ip] = dev.device_id

    for dev in devices:
        u = dev.device_id
        if_type_by_name = {
            port.interface.name: port.interface.if_type
            for port in dev.discovery.ports
        }
        l2_seen_peers: set[str] = set()
        l2_ports_for_peer: dict[str, set[str]] = defaultdict(set)
        arp_ports_for_peer: dict[str, set[str]] = defaultdict(set)
        nbr_phys_ports_for_peer: dict[str, list[tuple[str, str]]] = defaultdict(list)
        nbr_svi_ports_for_peer: dict[str, list[tuple[str, str]]] = defaultdict(list)

        for port in dev.discovery.ports:
            p_name = port.interface.name
            for entry in port.entries:
                peer = mac_to_device.get(entry.mac)
                if peer is None or peer == u:
                    continue
                if entry.source in _L2_SOURCES:
                    l2_seen_peers.add(peer)
                    l2_ports_for_peer[peer].add(p_name)
                else:
                    arp_ports_for_peer[peer].add(p_name)

        for nbr in dev.neighbors:
            peer = None
            if nbr.remote_mac:
                peer = mac_to_device.get(nbr.remote_mac)
            if peer is None and nbr.remote_ip:
                peer = ip_or_name_to_device.get(nbr.remote_ip)
            if peer is None and nbr.remote_name:
                peer = ip_or_name_to_device.get(nbr.remote_name.lower())
            if peer is None or peer == u or not nbr.local_port_name:
                continue

            if nbr.protocol in {"lldp", "cdp"}:
                lldp_cdp_evidence.add((u, nbr.local_port_name, peer))
                if nbr.remote_port:
                    remote_port_hint.setdefault((u, peer), nbr.remote_port)

            if _is_svi_interface(
                nbr.local_port_name, if_type_by_name.get(nbr.local_port_name)
            ):
                nbr_svi_ports_for_peer[peer].append((nbr.local_port_name, nbr.protocol))
            else:
                nbr_phys_ports_for_peer[peer].append((nbr.local_port_name, nbr.protocol))

        for peer, ports in l2_ports_for_peer.items():
            for p_name in ports:
                port_devices[(u, p_name)].add(peer)
                port_source_rank[(u, p_name)] = "fdb"

        for peer, items in nbr_phys_ports_for_peer.items():
            for p_name, proto in items:
                if peer in l2_seen_peers and p_name not in l2_ports_for_peer[peer]:
                    continue
                port_devices[(u, p_name)].add(peer)
                port_source_rank.setdefault((u, p_name), proto)

        non_svi_seen_peers = l2_seen_peers | set(nbr_phys_ports_for_peer)

        for peer, items in nbr_svi_ports_for_peer.items():
            if peer in non_svi_seen_peers:
                continue
            for p_name, proto in items:
                port_devices[(u, p_name)].add(peer)
                port_source_rank.setdefault((u, p_name), proto)

        for peer, ports in arp_ports_for_peer.items():
            for p_name in ports:
                if (
                    peer in non_svi_seen_peers
                    and (
                        peer in l2_seen_peers
                        or _is_svi_interface(p_name, if_type_by_name.get(p_name))
                    )
                ):
                    continue
                port_devices[(u, p_name)].add(peer)
                port_source_rank.setdefault((u, p_name), "arp")

    return port_devices, port_source_rank, lldp_cdp_evidence, remote_port_hint


def _is_strictly_between(
    w: str,
    u: str,
    v: str,
    dev_port_map: dict[str, list[tuple[str, set[str]]]],
) -> bool:
    u_ports = {p for p, peers in dev_port_map.get(w, []) if u in peers}
    v_ports = {p for p, peers in dev_port_map.get(w, []) if v in peers}
    return bool(u_ports and v_ports and u_ports.isdisjoint(v_ports))


def _pick_uplink_port(
    dev: CrawledDevice,
    target_peer: str,
    port_devices: dict[tuple[str, str], set[str]],
    remote_port_hint: dict[tuple[str, str], str],
) -> str:
    hint = remote_port_hint.get((target_peer, dev.device_id))
    if hint:
        return hint
    best_port: str | None = None
    best_count = -1
    for port in dev.discovery.ports:
        peers = port_devices.get((dev.device_id, port.interface.name), set())
        if target_peer in peers and len(port.entries) > best_count:
            best_count = len(port.entries)
            best_port = port.interface.name
    if best_port:
        return best_port
    if dev.discovery.ports:
        ranked = sorted(
            dev.discovery.ports,
            key=lambda p: (-len(p.entries), natural_sort_key(p.interface.name)),
        )
        if ranked[0].entries:
            return ranked[0].interface.name
    return "-"


def infer_topology_links(
    devices: Sequence[CrawledDevice],
    unreachable: Sequence[UnreachableNeighbor],
) -> tuple[
    tuple[TopologyLink, ...],
    tuple[UnmanagedSegment, ...],
    tuple[UnreachableNeighbor, ...],
]:
    """Infer direct physical links, unmanaged segments, and refined unreachable leaves."""
    if not devices:
        return (), (), tuple(unreachable)

    dev_by_id = {d.device_id: d for d in devices}
    mac_to_device = _build_unique_mac_owner_map(devices)
    port_devices, port_source_rank, lldp_cdp_evidence, remote_port_hint = _collect_observations(
        devices, mac_to_device
    )

    dev_port_map: dict[str, list[tuple[str, set[str]]]] = defaultdict(list)
    for (dev_id, port_name), peers in port_devices.items():
        if port_source_rank.get((dev_id, port_name)) == "arp":
            continue
        dev_port_map[dev_id].append((port_name, peers))

    all_ids = [d.device_id for d in devices]

    def _has_inline_bridge(u: str, v: str) -> bool:
        for w in all_ids:
            if w == u or w == v:
                continue
            if _is_strictly_between(w, u, v, dev_port_map):
                return True
        return False

    # 1. Mutual direct endpoint pairs ((u, p), (v, q))
    mutual_pairs: list[tuple[tuple[str, str], tuple[str, str]]] = []
    endpoints = sorted(port_devices.keys(), key=lambda ep: (ep[0], natural_sort_key(ep[1])))
    for i, (u, p) in enumerate(endpoints):
        for v, q in endpoints[i + 1 :]:
            if u == v:
                continue
            if v not in port_devices[(u, p)] or u not in port_devices[(v, q)]:
                continue
            if _has_inline_bridge(u, v):
                continue
            mutual_pairs.append(((u, p), (v, q)))

    # Connected components over mutual direct endpoints detect unmanaged shared segments
    adj: dict[tuple[str, str], set[tuple[str, str]]] = defaultdict(set)
    for ep_a, ep_b in mutual_pairs:
        adj[ep_a].add(ep_b)
        adj[ep_b].add(ep_a)

    seen_eps: set[tuple[str, str]] = set()
    links: list[TopologyLink] = []
    segments: list[UnmanagedSegment] = []
    linked_devices: set[str] = set()

    for ep in sorted(adj.keys(), key=lambda item: (item[0], natural_sort_key(item[1]))):
        if ep in seen_eps:
            continue
        comp: list[tuple[str, str]] = []
        stack = [ep]
        seen_eps.add(ep)
        while stack:
            cur = stack.pop()
            comp.append(cur)
            for nxt in adj[cur]:
                if nxt not in seen_eps:
                    seen_eps.add(nxt)
                    stack.append(nxt)
        comp.sort(key=lambda item: (item[0], natural_sort_key(item[1])))

        if len(comp) == 2:
            (u, p), (v, q) = comp
            if (u, p, v) in lldp_cdp_evidence and (v, q, u) in lldp_cdp_evidence:
                # Choose protocol name when corroborated by LLDP/CDP on both sides
                method = "lldp"
                for nbr in dev_by_id[u].neighbors:
                    if nbr.local_port_name == p and nbr.protocol == "cdp":
                        method = "cdp"
                        break
            else:
                method = "fdb"
            links.append(
                TopologyLink(
                    src_device_id=u,
                    src_port=p,
                    dst_device_id=v,
                    dst_port=q,
                    method=method,
                )
            )
            linked_devices.add(u)
            linked_devices.add(v)
        elif len(comp) >= 3:
            non_router_arp = [
                ep
                for ep in comp
                if not (
                    dev_by_id[ep[0]].role == "router"
                    and port_source_rank.get(ep) != "fdb"
                )
            ]
            if len(non_router_arp) == 2:
                (u, p), (v, q) = non_router_arp
                if (u, p, v) in lldp_cdp_evidence and (v, q, u) in lldp_cdp_evidence:
                    method = "lldp"
                    for nbr in dev_by_id[u].neighbors:
                        if nbr.local_port_name == p and nbr.protocol == "cdp":
                            method = "cdp"
                            break
                else:
                    method = "fdb"
                links.append(
                    TopologyLink(
                        src_device_id=u,
                        src_port=p,
                        dst_device_id=v,
                        dst_port=q,
                        method=method,
                    )
                )
                linked_devices.add(u)
                linked_devices.add(v)
                continue
            if len(non_router_arp) < 2:
                continue
            seg_id = f"unmanaged-{len(segments) + 1}"
            segments.append(
                UnmanagedSegment(segment_id=seg_id, members=tuple(non_router_arp))
            )
            for u, p in non_router_arp:
                links.append(
                    TopologyLink(
                        src_device_id=u,
                        src_port=p,
                        dst_device_id=seg_id,
                        dst_port="-",
                        method="unmanaged",
                    )
                )
                linked_devices.add(u)

    # 2. One-sided attachment for crawled devices with no mutual link
    for dev in devices:
        v = dev.device_id
        if v in linked_devices:
            continue
        candidates: list[tuple[int, str, str]] = []
        for (u, p), peers in port_devices.items():
            if u == v or v not in peers:
                continue
            if _has_inline_bridge(u, v):
                continue
            candidates.append((len(peers), u, p))
        if not candidates:
            continue
        candidates.sort(key=lambda item: (item[0], item[1], natural_sort_key(item[2])))
        _, u, p = candidates[0]
        dst_port = _pick_uplink_port(dev, u, port_devices, remote_port_hint)
        method = (
            "lldp"
            if (u, p, v) in lldp_cdp_evidence
            else "fdb"
        )
        links.append(
            TopologyLink(
                src_device_id=u,
                src_port=p,
                dst_device_id=v,
                dst_port=dst_port,
                method=method,
            )
        )
        linked_devices.add(u)
        linked_devices.add(v)

    # 2b. Attach any disconnected sub-tree (e.g. a switch linked only to its APs) back to the seed tree
    link_adj: dict[str, set[str]] = defaultdict(set)
    for lnk in links:
        link_adj[lnk.src_device_id].add(lnk.dst_device_id)
        link_adj[lnk.dst_device_id].add(lnk.src_device_id)

    seed_reachable: set[str] = set()
    seed_root = devices[0].device_id
    q_seed: deque[str] = deque([seed_root])
    seed_reachable.add(seed_root)
    while q_seed:
        cur = q_seed.popleft()
        for nxt in link_adj.get(cur, ()):
            if nxt not in seed_reachable:
                seed_reachable.add(nxt)
                q_seed.append(nxt)

    _role_attach_priority = {"router": 0, "switch": 1, "device": 2, "ap": 3}
    for dev in sorted(
        devices,
        key=lambda d: (_role_attach_priority.get(d.role, 2), d.depth, d.device_id),
    ):
        v = dev.device_id
        if v in seed_reachable:
            continue
        candidates_island: list[tuple[int, int, str, str]] = []
        for (u, p), peers in port_devices.items():
            if u not in seed_reachable or v not in peers:
                continue
            inline_penalty = 1 if _has_inline_bridge(u, v) else 0
            candidates_island.append((inline_penalty, len(peers), u, p))
        if not candidates_island:
            continue
        candidates_island.sort(
            key=lambda item: (item[0], item[1], item[2], natural_sort_key(item[3]))
        )
        _, _, u, p = candidates_island[0]
        dst_port = _pick_uplink_port(dev, u, port_devices, remote_port_hint)
        method = "lldp" if (u, p, v) in lldp_cdp_evidence else "fdb"
        links.append(
            TopologyLink(
                src_device_id=u,
                src_port=p,
                dst_device_id=v,
                dst_port=dst_port,
                method=method,
            )
        )
        link_adj[u].add(v)
        link_adj[v].add(u)
        q_island: deque[str] = deque([v])
        seed_reachable.add(v)
        while q_island:
            cur = q_island.popleft()
            for nxt in link_adj.get(cur, ()):
                if nxt not in seed_reachable:
                    seed_reachable.add(nxt)
                    q_island.append(nxt)

    # 3. Refine unreachable neighbor attachment to most-specific observing switch port
    mac_observers: dict[str, list[tuple[int, str, str]]] = defaultdict(list)
    for dev in devices:
        for port in dev.discovery.ports:
            port_mac_total = max(1, len(port.entries))
            for entry in port.entries:
                mac_observers[entry.mac].append(
                    (port_mac_total, dev.device_id, port.interface.name)
                )

    refined_unreachable: list[UnreachableNeighbor] = []
    for unreach in unreachable:
        if unreach.mac and unreach.mac in mac_observers:
            ranked_obs = sorted(
                mac_observers[unreach.mac],
                key=lambda item: (item[0], item[1], natural_sort_key(item[2])),
            )
            _, best_dev, best_port = ranked_obs[0]
            refined_unreachable.append(
                replace(
                    unreach,
                    seen_on_device_id=best_dev,
                    seen_on_port=best_port,
                )
            )
        elif unreach.seen_on_device_id in dev_by_id:
            refined_unreachable.append(unreach)

    links.sort(
        key=lambda lnk: (
            lnk.src_device_id,
            natural_sort_key(lnk.src_port),
            lnk.dst_device_id,
        )
    )
    return tuple(links), tuple(segments), tuple(refined_unreachable)


def _debug_log(enabled: bool, stderr: TextIO, message: str) -> None:
    if enabled:
        print(f"[debug] {message}", file=stderr)


def _progress_log(enabled: bool, stderr: TextIO, message: str) -> None:
    if enabled:
        print(message, file=stderr, flush=True)


def parse_mac_spec(raw: str) -> tuple[str, str | None]:
    """Parse ``MAC`` or ``MAC=LABEL`` into a normalized MAC and optional label."""
    if "=" in raw:
        raw_mac, raw_label = raw.split("=", 1)
        label = raw_label.strip() or None
    else:
        raw_mac = raw
        label = None
    mac = normalize_mac(raw_mac)
    if mac is None:
        raise ValueError(f"Invalid MAC address: {raw_mac.strip()!r}")
    return mac, label


def _probe_endpoint_snmp_identity(
    ips: Sequence[str],
    base_config: SnmpConfig,
    factory: ClientFactory,
) -> tuple[str | None, str | None, str | None]:
    for ip in sorted(ips, key=lambda addr: (1 if ":" in addr else 0, addr)):
        if not _is_pollable_ip(ip):
            continue
        for candidate in _candidate_configs(
            base_config, host=ip, timeout=1.0, retries=0
        ):
            client = factory(candidate)
            try:
                vbs = client.get([OID_SYS_NAME, OID_SYS_DESCR, OID_SYS_OBJECT_ID])
            except (SnmpTimeoutError, SnmpAuthError):
                continue
            except SnmpError:
                break
            by_oid = {vb.oid: vb.value.strip() for vb in vbs}
            sys_name = by_oid.get(OID_SYS_NAME) or None
            sys_descr = by_oid.get(OID_SYS_DESCR) or None
            sys_oid = by_oid.get(OID_SYS_OBJECT_ID) or None
            if sys_name or sys_descr or sys_oid:
                return sys_name, sys_descr, sys_oid
            break
    return None, None, None


def locate_pinned_macs(
    devices: Sequence[CrawledDevice],
    links: Sequence[TopologyLink],
    unmanaged_segments: Sequence[UnmanagedSegment],
    mac_specs: Sequence[tuple[str, str | None]],
    *,
    base_config: SnmpConfig | None = None,
    client_factory: ClientFactory | None = None,
) -> tuple[PinnedMac, ...]:
    """Locate target MAC endpoints at their most-specific access port or device."""
    if not mac_specs:
        return ()

    merged_specs: dict[str, str | None] = {}
    for raw_mac, label in mac_specs:
        norm = normalize_mac(raw_mac)
        if norm is None:
            continue
        cleaned_label = label.strip() if label else None
        if norm not in merged_specs:
            merged_specs[norm] = cleaned_label
        elif merged_specs[norm] is None and cleaned_label is not None:
            merged_specs[norm] = cleaned_label

    if not merged_specs:
        return ()

    mac_to_device_exact: dict[str, CrawledDevice] = {}
    for dev in devices:
        for own_mac in dev.own_macs:
            mac_to_device_exact.setdefault(own_mac, dev)
    for dev in devices:
        if dev.chassis_mac:
            mac_to_device_exact[dev.chassis_mac] = dev

    nbr_by_mac: dict[str, NeighborEntry] = {}
    for dev in devices:
        for nbr in dev.neighbors:
            if nbr.remote_mac:
                nbr_by_mac.setdefault(nbr.remote_mac, nbr)

    p2p_peer: dict[tuple[str, str], tuple[str, str]] = {}
    for lnk in links:
        if lnk.method == "unmanaged":
            continue
        p2p_peer[(lnk.src_device_id, lnk.src_port)] = (lnk.dst_device_id, lnk.dst_port)
        p2p_peer[(lnk.dst_device_id, lnk.dst_port)] = (lnk.src_device_id, lnk.src_port)

    unmanaged_port_seg: dict[tuple[str, str], str] = {}
    for seg in unmanaged_segments:
        for ep in seg.members:
            unmanaged_port_seg[ep] = seg.segment_id

    pinned: list[PinnedMac] = []
    for mac, explicit_label in merged_specs.items():
        matched_dev = mac_to_device_exact.get(mac)
        if matched_dev is not None:
            pinned.append(
                PinnedMac(
                    mac=mac,
                    label=explicit_label or matched_dev.device_id,
                    vendor=matched_dev.vendor,
                    model=matched_dev.model,
                    ips=matched_dev.all_ips,
                    vlan=None,
                    attached_device_id=matched_dev.device_id,
                    attached_port=None,
                    matched_device_id=matched_dev.device_id,
                    source="self",
                )
            )
            continue

        obs: list[tuple[CrawledDevice, PortMacs, MacEntry]] = []
        seen_ports_by_dev: dict[str, set[str]] = defaultdict(set)
        ips_set: set[str] = set()
        for dev in devices:
            for port in dev.discovery.ports:
                for entry in port.entries:
                    if entry.mac != mac:
                        continue
                    obs.append((dev, port, entry))
                    seen_ports_by_dev[dev.device_id].add(port.interface.name)
                    ips_set.update(entry.ips)

        nbr = nbr_by_mac.get(mac)
        if nbr and nbr.remote_ip and _is_pollable_ip(nbr.remote_ip):
            ips_set.add(nbr.remote_ip)
        all_ips = tuple(sorted(ips_set))

        if obs:
            best_item: tuple[
                tuple[int, int, int, str, tuple[tuple[int, int | str], ...]],
                CrawledDevice,
                PortMacs,
                MacEntry,
                int,
            ] | None = None
            for dev, port, entry in obs:
                ep = (dev.device_id, port.interface.name)
                is_svi = port.interface.if_type in _BRIDGE_SVI_IF_TYPES
                is_l2 = entry.source in _L2_SOURCES
                if ep in unmanaged_port_seg:
                    rank = 2
                elif ep in p2p_peer:
                    peer_dev, peer_port = p2p_peer[ep]
                    peer_ports = seen_ports_by_dev.get(peer_dev, set()) - {peer_port}
                    rank = 5 if peer_ports else 3
                elif is_svi:
                    rank = 4
                elif is_l2:
                    rank = 0
                else:
                    rank = 1

                score = (
                    rank,
                    port.mac_count,
                    -dev.depth,
                    dev.device_id,
                    natural_sort_key(port.interface.name),
                )
                if best_item is None or score < best_item[0]:
                    best_item = (score, dev, port, entry, rank)

            assert best_item is not None
            _, best_dev, best_port, best_entry, best_rank = best_item
            if best_rank == 2:
                attached_device_id = unmanaged_port_seg[
                    (best_dev.device_id, best_port.interface.name)
                ]
                attached_port = "-"
            else:
                attached_device_id = best_dev.device_id
                attached_port = best_port.interface.name
            vlan = best_entry.vlan
            source = best_entry.source
        else:
            attached_device_id = None
            attached_port = None
            vlan = None
            source = None

        sys_name: str | None = None
        sys_descr: str | None = None
        sys_oid: str | None = None
        if base_config is not None and client_factory is not None and all_ips:
            sys_name, sys_descr, sys_oid = _probe_endpoint_snmp_identity(
                all_ips, base_config, client_factory
            )

        if not sys_descr and nbr and nbr.remote_platform:
            sys_descr = nbr.remote_platform
        if not sys_name and nbr and nbr.remote_name:
            sys_name = nbr.remote_name

        vendor, model = resolve_device_vendor_model(
            sys_object_id=sys_oid, sys_descr=sys_descr, macs=(mac,)
        )
        effective_label = explicit_label or (
            sys_name if sys_name and sys_name.lower() != mac else None
        )
        pinned.append(
            PinnedMac(
                mac=mac,
                label=effective_label,
                vendor=vendor,
                model=model,
                ips=all_ips,
                vlan=vlan,
                attached_device_id=attached_device_id,
                attached_port=attached_port,
                matched_device_id=None,
                source=source,
            )
        )

    return tuple(pinned)


def crawl_topology(
    base_config: SnmpConfig,
    *,
    client_factory: ClientFactory | None = None,
    extra_seeds: Sequence[str] = (),
    target_macs: Sequence[tuple[str, str | None]] = (),
    max_depth: int | None = None,
    max_devices: int | None = None,
    workers: int = 4,
    probe_arp: bool = False,
    probe_arp_vendors: Sequence[str] = (),
    auto_probe_arp: bool = True,
    switches_only: bool = False,
    include_self: bool = False,
    show_progress: bool = False,
    on_snapshot: Callable[[TopologyMap], None] | None = None,
    debug: bool = False,
    stderr: TextIO | None = None,
) -> TopologyMap:
    """Crawl reachable SNMP switches/routers and infer the network topology."""
    err_stream = stderr if stderr is not None else sys.stderr
    factory: ClientFactory = client_factory or (
        lambda cfg: NetSnmpClient(cfg, debug=debug, stderr=err_stream)
    )

    seeds: list[str] = [base_config.host]
    for extra in extra_seeds:
        cleaned = extra.strip()
        if cleaned and cleaned not in seeds:
            seeds.append(cleaned)

    crawled: list[CrawledDevice] = []
    visited_hosts: set[str] = set()
    known_macs: set[str] = set()
    mac_to_idx: dict[str, int] = {}
    ip_to_idx: dict[str, int] = {}
    unreachable_by_key: dict[tuple[str | None, str | None], UnreachableNeighbor] = {}
    l2_only_neighbors: dict[str, UnreachableNeighbor] = {}

    # Track queued candidate provenance: host -> (seen_on_device_id, seen_on_port, neighbor_entry)
    mac_to_arp_ips: dict[str, list[str]] = {}
    frontier: list[tuple[str, str | None, str | None, NeighborEntry | None]] = [
        (seed, None, None, None) for seed in seeds
    ]
    for seed in seeds:
        visited_hosts.add(seed)

    def _merge_or_append(dev: CrawledDevice, is_seed_item: bool) -> CrawledDevice | None:
        if (
            base_config.version == "2c"
            and base_config.community != "public"
            and dev.snmp_community == "public"
            and not dev.snmp_public_fallback
        ):
            dev = replace(dev, snmp_public_fallback=True)
        if not is_seed_item and _is_printer_device(
            dev.discovery.device.sys_descr, dev.discovery.device.sys_object_id
        ):
            _debug_log(
                debug,
                err_stream,
                f"Skipping printer device {dev.device_id} ({dev.mgmt_ip})",
            )
            return None
        existing_idx: int | None = None
        for ip in dev.all_ips:
            if ip in ip_to_idx:
                existing_idx = ip_to_idx[ip]
                break
        if existing_idx is None:
            dev_name = (dev.discovery.device.sys_name or "").strip().lower()
            for mac in dev.own_macs:
                cand_idx = mac_to_idx.get(mac)
                if cand_idx is None:
                    continue
                prev = crawled[cand_idx]
                if dev.chassis_mac and prev.chassis_mac:
                    if dev.chassis_mac == prev.chassis_mac:
                        existing_idx = cand_idx
                        break
                    continue
                prev_name = (prev.discovery.device.sys_name or "").strip().lower()
                if not dev_name or not prev_name or dev_name == prev_name:
                    existing_idx = cand_idx
                    break

        if existing_idx is not None:
            prev = crawled[existing_idx]
            merged_ips = tuple(dict.fromkeys([*prev.all_ips, *dev.all_ips]))
            merged_macs = prev.own_macs | dev.own_macs
            crawled[existing_idx] = replace(
                prev,
                all_ips=merged_ips,
                chassis_mac=prev.chassis_mac or dev.chassis_mac,
                own_macs=merged_macs,
                vendor=prev.vendor or dev.vendor,
                model=prev.model or dev.model,
            )
            for ip in merged_ips:
                ip_to_idx[ip] = existing_idx
            for mac in merged_macs:
                mac_to_idx[mac] = existing_idx
                known_macs.add(mac)
            return None

        idx = len(crawled)
        crawled.append(dev)
        for ip in dev.all_ips:
            ip_to_idx[ip] = idx
        for mac in dev.own_macs:
            mac_to_idx[mac] = idx
            known_macs.add(mac)
        for port in dev.discovery.ports:
            for entry in port.entries:
                if entry.ips:
                    ips_list = mac_to_arp_ips.setdefault(entry.mac, [])
                    for ip in entry.ips:
                        if _is_pollable_ip(ip) and ip not in ips_list:
                            ips_list.append(ip)
        return dev

    def _enqueue_neighbors(
        dev: CrawledDevice,
        next_frontier: list[tuple[str, str | None, str | None, NeighborEntry | None]],
    ) -> None:
        for nbr in dev.neighbors:
            if nbr.remote_mac and nbr.remote_mac in known_macs:
                continue
            port_label = nbr.local_port_name or "-"
            if nbr.remote_ip and _is_pollable_ip(nbr.remote_ip):
                if nbr.remote_ip in visited_hosts:
                    continue
                visited_hosts.add(nbr.remote_ip)
                next_frontier.append((nbr.remote_ip, dev.device_id, port_label, nbr))
            elif nbr.remote_mac:
                is_named_or_infra = bool(
                    nbr.remote_name
                    or nbr.remote_platform
                    or _is_infra_vendor_mac(nbr.remote_mac)
                )
                if not is_named_or_infra:
                    continue
                arp_ip = next(
                    (
                        ip
                        for ip in mac_to_arp_ips.get(nbr.remote_mac, ())
                        if ip not in visited_hosts
                    ),
                    None,
                )
                if arp_ip is not None:
                    visited_hosts.add(arp_ip)
                    next_frontier.append((arp_ip, dev.device_id, port_label, nbr))
                    continue
                l2_only_neighbors.setdefault(
                    nbr.remote_mac,
                    UnreachableNeighbor(
                        host=None,
                        name=nbr.remote_name,
                        mac=nbr.remote_mac,
                        platform=nbr.remote_platform,
                        protocol=nbr.protocol,
                        seen_on_device_id=dev.device_id,
                        seen_on_port=port_label,
                        error="no management IP advertised",
                    ),
                )

    def _record_unreachable(
        host: str,
        seen_dev: str | None,
        seen_port: str | None,
        nbr: NeighborEntry | None,
        exc: SnmpError,
    ) -> None:
        key = (host, nbr.remote_mac if nbr else None)
        unreachable_by_key.setdefault(
            key,
            UnreachableNeighbor(
                host=host,
                name=nbr.remote_name if nbr else None,
                mac=nbr.remote_mac if nbr else None,
                platform=nbr.remote_platform if nbr else None,
                protocol=nbr.protocol if nbr else "snmp",
                seen_on_device_id=seen_dev or base_config.host,
                seen_on_port=seen_port or "-",
                error=str(exc),
            ),
        )

    def _build_topology_map(*, include_pinned: bool) -> TopologyMap:
        unreachable_macs = {
            u.mac for u in unreachable_by_key.values() if u.mac is not None
        }
        all_unreachable = list(unreachable_by_key.values())
        for mac, unreach in l2_only_neighbors.items():
            if mac not in known_macs and mac not in unreachable_macs:
                all_unreachable.append(unreach)

        enriched = _enrich_and_prune_devices(crawled)
        seed_idx = next(
            (i for i, dev in enumerate(enriched) if base_config.host in dev.all_ips),
            0,
        )
        disambiguated, seed_device_id = _disambiguate_device_ids(
            enriched, seed_idx=seed_idx
        )

        if switches_only:
            disambiguated = tuple(
                dev
                for dev in disambiguated
                if dev.device_id == seed_device_id or dev.role != "ap"
            )

        sorted_devices = tuple(
            sorted(
                disambiguated,
                key=lambda d: (
                    0 if d.device_id == seed_device_id else 1,
                    d.depth,
                    d.device_id,
                ),
            )
        )
        links, segments, refined_unreachable = infer_topology_links(
            sorted_devices, all_unreachable
        )
        pinned_macs = (
            locate_pinned_macs(
                sorted_devices,
                links,
                segments,
                target_macs,
                base_config=base_config,
                client_factory=factory,
            )
            if include_pinned and target_macs
            else ()
        )
        return TopologyMap(
            seed_host=base_config.host,
            seed_device_id=seed_device_id,
            devices=sorted_devices,
            links=links,
            unmanaged_segments=segments,
            unreachable=refined_unreachable,
            pinned_macs=pinned_macs,
        )

    last_snapshot_at = 0.0
    last_snapshot_count = 0

    def _maybe_emit_snapshot(*, force: bool = False) -> None:
        nonlocal last_snapshot_at, last_snapshot_count
        if on_snapshot is None or not crawled:
            return
        if len(crawled) == last_snapshot_count:
            return
        now = time.monotonic()
        if not force and (now - last_snapshot_at) < 2.0:
            return
        last_snapshot_at = now
        last_snapshot_count = len(crawled)
        on_snapshot(_build_topology_map(include_pinned=False))

    def _accept_polled_device(
        polled: CrawledDevice,
        cur_depth: int,
        is_seed_item: bool,
        next_frontier: list[tuple[str, str | None, str | None, NeighborEntry | None]],
        *,
        note: str = "Crawled",
    ) -> None:
        added = _merge_or_append(polled, is_seed_item)
        if added is not None:
            _debug_log(
                debug,
                err_stream,
                f"{note} {added.device_id} ({added.mgmt_ip}, role={added.role}, depth={cur_depth}, own_macs={len(added.own_macs)})",
            )
            hw = " ".join(p for p in (added.vendor, added.model) if p)
            mac_total = len({e.mac for p in added.discovery.ports for e in p.entries})
            meta_parts = [added.role]
            if hw:
                meta_parts.append(hw)
            meta_parts.append(f"{len(added.discovery.ports)} ports, {mac_total} MACs")
            _progress_log(
                show_progress and not debug,
                err_stream,
                f"Scanned {added.device_id} ({added.mgmt_ip}) [{', '.join(meta_parts)}]",
            )
            _enqueue_neighbors(added, next_frontier)
            _maybe_emit_snapshot()

    vendor_filters = tuple(
        tok
        for item in probe_arp_vendors
        for part in item.split(",")
        if (tok := re.sub(r"[^a-z0-9]+", "", part.strip().lower()))
    )
    active_arp_vendors: tuple[str, ...] = ()
    if vendor_filters:
        active_arp_vendors = vendor_filters
    elif not probe_arp and auto_probe_arp:
        active_arp_vendors = _DEFAULT_INFRA_ARP_VENDORS
    should_probe_arp = probe_arp or bool(vendor_filters) or auto_probe_arp
    arp_swept = False

    depth = 0
    while (
        frontier
        and (max_depth is None or depth <= max_depth)
        and (max_devices is None or len(crawled) < max_devices)
    ):
        batch = (
            frontier
            if max_devices is None
            else frontier[: max_devices - len(crawled)]
        )
        next_frontier: list[tuple[str, str | None, str | None, NeighborEntry | None]] = []
        timed_out_batch: list[
            tuple[str, str | None, str | None, NeighborEntry | None, SnmpError]
        ] = []

        for host, _, _, nbr in batch:
            target_label = (
                f"{nbr.remote_name} ({host})"
                if nbr and nbr.remote_name
                else host
            )
            _progress_log(
                show_progress and not debug,
                err_stream,
                f"Scanning {target_label}...",
            )

        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            future_map = {
                pool.submit(
                    _poll_single_device,
                    host,
                    base_config,
                    factory,
                    depth=depth,
                    is_seed=(depth == 0 and host == base_config.host),
                    include_self=include_self,
                ): (host, seen_dev, seen_port, nbr)
                for host, seen_dev, seen_port, nbr in batch
            }
            for fut in as_completed(future_map):
                host, seen_dev, seen_port, nbr = future_map[fut]
                try:
                    polled = fut.result()
                except SnmpError as exc:
                    if depth == 0 and host == base_config.host:
                        if (
                            isinstance(exc, (SnmpTimeoutError, SnmpAuthError))
                            and base_config.version == "2c"
                            and (
                                base_config.fallback_communities
                                or base_config.community != "public"
                            )
                        ):
                            working_cfg = _quick_snmp_probe(
                                host,
                                base_config,
                                factory,
                                timeout=min(base_config.timeout, 1.5),
                            )
                            if working_cfg is not None:
                                polled = _poll_single_device(
                                    host,
                                    working_cfg,
                                    factory,
                                    depth=depth,
                                    is_seed=True,
                                    include_self=include_self,
                                )
                                _accept_polled_device(polled, depth, True, next_frontier)
                                continue
                        raise
                    if isinstance(exc, (SnmpTimeoutError, SnmpAuthError)):
                        timed_out_batch.append((host, seen_dev, seen_port, nbr, exc))
                    else:
                        _debug_log(
                            debug,
                            err_stream,
                            f"Neighbor {host} unreachable via SNMP: {exc}",
                        )
                        _record_unreachable(host, seen_dev, seen_port, nbr, exc)
                    continue

                _accept_polled_device(polled, depth, depth == 0, next_frontier)

        if timed_out_batch:
            retry_candidates: list[
                tuple[str, str | None, str | None, NeighborEntry | None, SnmpConfig]
            ] = []
            with ThreadPoolExecutor(
                max_workers=min(4, max(1, workers))
            ) as probe_pool:
                probe_futures = {
                    probe_pool.submit(
                        _quick_snmp_probe,
                        host,
                        base_config,
                        factory,
                        timeout=1.5,
                    ): (host, seen_dev, seen_port, nbr, exc)
                    for host, seen_dev, seen_port, nbr, exc in timed_out_batch
                }
                for fut in as_completed(probe_futures):
                    host, seen_dev, seen_port, nbr, orig_exc = probe_futures[fut]
                    working_cfg = fut.result()
                    if working_cfg is not None:
                        retry_candidates.append(
                            (host, seen_dev, seen_port, nbr, working_cfg)
                        )
                    else:
                        _debug_log(
                            debug,
                            err_stream,
                            f"Neighbor {host} unreachable via SNMP: {orig_exc}",
                        )
                        _record_unreachable(host, seen_dev, seen_port, nbr, orig_exc)

            if retry_candidates:
                _debug_log(
                    debug,
                    err_stream,
                    f"Retrying {len(retry_candidates)} responsive neighbor(s) after timeout/auth probe",
                )
                _progress_log(
                    show_progress and not debug,
                    err_stream,
                    f"Retrying {len(retry_candidates)} responsive neighbor(s)...",
                )
                with ThreadPoolExecutor(
                    max_workers=min(2, max(1, workers))
                ) as retry_pool:
                    retry_futures = {
                        retry_pool.submit(
                            _poll_single_device,
                            host,
                            working_cfg.with_overrides(
                                timeout=max(base_config.timeout, 5.0),
                                retries=max(base_config.retries, 2),
                                max_repetitions=min(base_config.max_repetitions, 10),
                            ),
                            factory,
                            depth=depth,
                            is_seed=False,
                            include_self=include_self,
                        ): (host, seen_dev, seen_port, nbr)
                        for host, seen_dev, seen_port, nbr, working_cfg in retry_candidates
                    }
                    for fut in as_completed(retry_futures):
                        host, seen_dev, seen_port, nbr = retry_futures[fut]
                        try:
                            polled = fut.result()
                        except SnmpError as retry_exc:
                            _debug_log(
                                debug,
                                err_stream,
                                f"Neighbor {host} retry failed via SNMP: {retry_exc}",
                            )
                            _record_unreachable(
                                host, seen_dev, seen_port, nbr, retry_exc
                            )
                            continue
                        _accept_polled_device(
                            polled,
                            depth,
                            False,
                            next_frontier,
                            note="Crawled on retry:",
                        )

        frontier = next_frontier
        depth += 1
        _maybe_emit_snapshot(force=True)

        # ARP sweep for non-LLDP / non-MikroTik SNMP switches when BFS frontier empties;
        # newly discovered devices enqueue their neighbors back into frontier.
        if (
            not frontier
            and not arp_swept
            and should_probe_arp
            and (max_depth is None or depth <= max_depth)
            and (max_devices is None or len(crawled) < max_devices)
        ):
            arp_swept = True
            arp_candidates: list[tuple[str, str, str, str]] = []
            seen_arp_ips: set[str] = set()
            for dev in crawled:
                for port in dev.discovery.ports:
                    for entry in port.entries:
                        if entry.mac in known_macs:
                            continue
                        if active_arp_vendors and not _is_infra_vendor_mac(
                            entry.mac, active_arp_vendors
                        ):
                            continue
                        for ip in entry.ips:
                            if (
                                ip in visited_hosts
                                or ip in seen_arp_ips
                                or not _is_pollable_ip(ip)
                            ):
                                continue
                            seen_arp_ips.add(ip)
                            arp_candidates.append(
                                (ip, entry.mac, dev.device_id, port.interface.name)
                            )

            responders: list[tuple[str, SnmpConfig]] = []
            non_snmp_arp_candidates: list[tuple[str, str, str, str]] = []
            if arp_candidates:
                _debug_log(
                    debug,
                    err_stream,
                    f"Fast-probing {len(arp_candidates)} unvisited ARP IP(s)",
                )
                with ThreadPoolExecutor(
                    max_workers=max(1, max(workers, 8))
                ) as pool:
                    probe_futures = {
                        pool.submit(
                            _quick_snmp_probe,
                            item[0],
                            base_config,
                            factory,
                            timeout=1.0,
                        ): item
                        for item in arp_candidates
                    }
                    for fut in as_completed(probe_futures):
                        ip, mac, dev_id, port_name = probe_futures[fut]
                        visited_hosts.add(ip)
                        working_cfg = fut.result()
                        if working_cfg is not None:
                            responders.append((ip, working_cfg))
                        elif _is_infra_vendor_mac(mac, _UNREACHABLE_ARP_VENDORS):
                            non_snmp_arp_candidates.append(
                                (ip, mac, dev_id, port_name)
                            )

            if responders and (max_devices is None or len(crawled) < max_devices):
                selected_responders = (
                    responders
                    if max_devices is None
                    else responders[: max_devices - len(crawled)]
                )
                with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
                    poll_futures = {
                        pool.submit(
                            _poll_single_device,
                            ip,
                            working_cfg,
                            factory,
                            depth=depth,
                            is_seed=False,
                            include_self=include_self,
                        ): ip
                        for ip, working_cfg in selected_responders
                    }
                    for fut in as_completed(poll_futures):
                        try:
                            polled = fut.result()
                        except SnmpError:
                            continue
                        added = _merge_or_append(polled, False)
                        if added is not None:
                            _enqueue_neighbors(added, frontier)
                            _maybe_emit_snapshot()
                if frontier:
                    depth += 1
                _maybe_emit_snapshot(force=True)
            if non_snmp_arp_candidates:
                for ip, mac, dev_id, port_name in non_snmp_arp_candidates:
                    if mac in known_macs or ip in ip_to_idx:
                        continue
                    if any(
                        u.host == ip or (mac and u.mac == mac)
                        for u in unreachable_by_key.values()
                    ):
                        continue
                    unreachable_by_key[(ip, mac)] = UnreachableNeighbor(
                        host=ip,
                        name=None,
                        mac=mac,
                        platform=lookup_mac_vendor(mac),
                        protocol="arp",
                        seen_on_device_id=dev_id,
                        seen_on_port=port_name,
                        error="No SNMP",
                    )
                _maybe_emit_snapshot(force=True)

    return _build_topology_map(include_pinned=True)
