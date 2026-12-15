"""Output formatters (table/tree, JSON, Mermaid, Graphviz DOT) for topology maps."""

from __future__ import annotations

import json
import subprocess
from collections import defaultdict, deque
from pathlib import Path
from typing import Literal

from netmapper.discovery import natural_sort_key
from netmapper.formatters import _render_grid, _single_line
from netmapper.html_formatter import format_topology_html
from netmapper.topology import CrawledDevice, PinnedMac, TopologyMap
from netmapper.vendors import format_vendor_model, lookup_mac_vendor

SUPPORTED_GRAPHVIZ_FORMATS: frozenset[str] = frozenset({"svg", "pdf"})
SUPPORTED_DOT_LAYOUTS: tuple[str, ...] = ("dot", "twopi", "circo", "sfdp")
DEFAULT_DOT_LAYOUT = "dot"


class GraphvizError(RuntimeError):
    """Raised when Graphviz dot compilation fails."""


def _decode_process_output(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace").strip()
    return data.strip()


def _run_dot(
    extra_args: list[str],
    *,
    fmt: str,
    timeout: float,
    input_bytes: bytes | None = None,
) -> bytes:
    if fmt not in SUPPORTED_GRAPHVIZ_FORMATS:
        raise ValueError(f"Unsupported Graphviz format: {fmt}")
    cmd = ["dot", f"-T{fmt}", *extra_args]
    try:
        proc = subprocess.run(
            cmd,
            input=input_bytes,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise GraphvizError(
            "Graphviz 'dot' executable was not found in PATH"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise GraphvizError(
            f"Graphviz 'dot -T{fmt}' timed out after {timeout:g}s"
        ) from exc

    if proc.returncode != 0:
        parts = [
            text
            for text in (
                _decode_process_output(proc.stderr),
                _decode_process_output(proc.stdout),
            )
            if text
        ]
        detail = "; ".join(parts) or "unknown error"
        raise GraphvizError(
            f"Graphviz 'dot -T{fmt}' failed (exit {proc.returncode}): {detail}"
        )

    if isinstance(proc.stdout, str):
        return proc.stdout.encode("utf-8")
    return proc.stdout or b""


def compile_dot_file(
    dot_path: Path,
    output_path: Path,
    fmt: Literal["svg", "pdf"],
    *,
    timeout: float = 30.0,
) -> None:
    """Compile a Graphviz DOT file into SVG or PDF via ``dot``."""
    if fmt not in SUPPORTED_GRAPHVIZ_FORMATS:
        raise ValueError(f"Unsupported Graphviz format: {fmt}")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    _run_dot(
        [str(dot_path), "-o", str(output_path)],
        fmt=fmt,
        timeout=timeout,
    )


def compile_dot_bytes(
    dot_source: str,
    fmt: Literal["svg", "pdf"],
    *,
    timeout: float = 30.0,
) -> bytes:
    """Compile Graphviz DOT source into SVG or PDF bytes via ``dot``."""
    if fmt not in SUPPORTED_GRAPHVIZ_FORMATS:
        raise ValueError(f"Unsupported Graphviz format: {fmt}")
    return _run_dot(
        [],
        fmt=fmt,
        timeout=timeout,
        input_bytes=dot_source.encode("utf-8"),
    )


def _device_unique_macs(dev: CrawledDevice) -> int:
    return len(
        {entry.mac for port in dev.discovery.ports for entry in port.entries}
    )


def _escape_mermaid_text(text: str) -> str:
    return " ".join(text.replace('"', "'").replace("|", "/").split())


def _escape_dot_text(text: str) -> str:
    return " ".join(text.replace("\\", "\\\\").replace('"', '\\"').split())


def _group_attached_pins(topo: TopologyMap) -> dict[str, list[PinnedMac]]:
    grouped: dict[str, list[PinnedMac]] = defaultdict(list)
    for pin in topo.pinned_macs:
        if pin.attached_device_id is not None and pin.matched_device_id is None:
            grouped[pin.attached_device_id].append(pin)
    for parent_id in grouped:
        grouped[parent_id].sort(
            key=lambda p: (
                natural_sort_key(p.attached_port or "-"),
                p.label or p.mac,
                p.mac,
            )
        )
    return grouped


def _render_ascii_tree(topo: TopologyMap) -> list[str]:
    dev_by_id = {dev.device_id: dev for dev in topo.devices}
    seg_by_id = {seg.segment_id: seg for seg in topo.unmanaged_segments}
    matched_device_ids = {
        p.matched_device_id for p in topo.pinned_macs if p.matched_device_id
    }
    pins_by_parent = _group_attached_pins(topo)

    adj: dict[str, list[tuple[str, str, str, str]]] = defaultdict(list)
    for lnk in topo.links:
        adj[lnk.src_device_id].append(
            (lnk.dst_device_id, lnk.src_port, lnk.dst_port, lnk.method)
        )
        adj[lnk.dst_device_id].append(
            (lnk.src_device_id, lnk.dst_port, lnk.src_port, lnk.method)
        )

    for node_id in adj:
        adj[node_id].sort(
            key=lambda item: (natural_sort_key(item[1]), item[0])
        )

    def _node_label(node_id: str) -> str:
        if node_id in dev_by_id:
            dev = dev_by_id[node_id]
            hw = format_vendor_model(dev.vendor, dev.model)
            meta_parts = [dev.role]
            if hw:
                meta_parts.append(hw)
            meta_parts.extend([dev.mgmt_ip, f"{_device_unique_macs(dev)} MAC(s)"])
            pinned_tag = " [pinned]" if node_id in matched_device_ids else ""
            return f"{dev.device_id} [{', '.join(meta_parts)}]{pinned_tag}"
        if node_id in seg_by_id:
            seg = seg_by_id[node_id]
            return f"{seg.segment_id} [unmanaged, {len(seg.members)} port(s)]"
        return node_id

    visited: set[str] = set()
    lines: list[str] = []

    def _walk(node_id: str, prefix: str, edge_key: tuple[str, str] | None) -> None:
        visited.add(node_id)
        link_children = [
            c
            for c in adj.get(node_id, ())
            if not (edge_key is not None and (c[0], c[2]) == edge_key)
        ]
        pin_children = pins_by_parent.get(node_id, [])
        total_children = len(link_children) + len(pin_children)

        for idx, (child_id, local_port, remote_port, method) in enumerate(link_children):
            is_last = idx == total_children - 1
            connector = "└── " if is_last else "├── "
            next_prefix = prefix + ("    " if is_last else "│   ")
            port_pair = f"{local_port} <-> {remote_port}"
            if child_id in visited:
                lines.append(
                    f"{prefix}{connector}{port_pair}  {_node_label(child_id)} [loop/{method}]"
                )
            else:
                lines.append(
                    f"{prefix}{connector}{port_pair}  {_node_label(child_id)} ({method})"
                )
                _walk(child_id, next_prefix, (node_id, local_port))

        for idx, pin in enumerate(pin_children, start=len(link_children)):
            is_last = idx == total_children - 1
            connector = "└── " if is_last else "├── "
            display_name = pin.label or pin.mac
            hw = format_vendor_model(pin.vendor, pin.model)
            meta_parts = ["mac"]
            if hw:
                meta_parts.append(hw)
            if pin.label and pin.label != pin.mac:
                meta_parts.append(pin.mac)
            if pin.ips:
                meta_parts.append(", ".join(pin.ips))
            if pin.vlan is not None:
                meta_parts.append(f"vlan {pin.vlan}")
            port_label = pin.attached_port or "-"
            src_suffix = f" ({pin.source})" if pin.source else ""
            lines.append(
                f"{prefix}{connector}{port_label} -> {display_name} "
                f"[{', '.join(meta_parts)}]{src_suffix}"
            )

    roots: list[str] = []
    if topo.seed_device_id in dev_by_id:
        roots.append(topo.seed_device_id)
    for dev in topo.devices:
        if dev.device_id not in roots:
            roots.append(dev.device_id)

    for root in roots:
        if root in visited:
            continue
        lines.append(_node_label(root))
        _walk(root, "", None)

    return lines


def format_topology_table(
    topo: TopologyMap,
    *,
    show_community: bool = False,
) -> str:
    """Render topology devices, links, ASCII tree, and unreachable neighbors."""
    unique_macs = {
        entry.mac
        for dev in topo.devices
        for port in dev.discovery.ports
        for entry in port.entries
    }
    total_unique_macs = len(unique_macs)
    mac_vendors: dict[str, str] = {}
    for mac in sorted(unique_macs):
        vendor = lookup_mac_vendor(mac)
        if vendor:
            mac_vendors[mac] = vendor
    summary_lines = [
        f"Seed               : {topo.seed_host} ({topo.seed_device_id})",
        f"Devices            : {len(topo.devices)}",
        f"Links              : {len(topo.links)}",
        f"Unmanaged Segments : {len(topo.unmanaged_segments)}",
        f"Unreachable        : {len(topo.unreachable)}",
    ]
    if topo.pinned_macs:
        summary_lines.append(f"Pinned MACs        : {len(topo.pinned_macs)}")
    summary_lines.append(f"Total Unique MACs  : {total_unique_macs}")
    sections: list[str] = ["\n".join(summary_lines)]

    dev_headers = ["Device", "IP", "Role", "Vendor", "Model", "Active Ports", "MACs"]
    if show_community:
        dev_headers.append("Community")
    dev_rows = [
        [
            dev.device_id,
            dev.mgmt_ip,
            dev.role,
            dev.vendor or "-",
            dev.model or _single_line(dev.discovery.device.sys_descr, max_len=36),
            str(len(dev.discovery.ports)),
            str(_device_unique_macs(dev)),
            *([dev.snmp_community or "-"] if show_community else []),
        ]
        for dev in topo.devices
    ]
    sections.append(
        "Discovered Devices\n\n"
        + _render_grid(
            dev_headers,
            dev_rows,
        )
    )

    if topo.links:
        link_rows = [
            [
                lnk.src_device_id,
                lnk.src_port,
                "<->",
                lnk.dst_port,
                lnk.dst_device_id,
                lnk.method,
            ]
            for lnk in topo.links
        ]
        sections.append(
            "Topology Links\n\n"
            + _render_grid(
                ["From", "Port", "<->", "Port", "To", "Method"], link_rows
            )
        )
    else:
        sections.append("Topology Links\n\n(no links inferred)")

    tree_lines = _render_ascii_tree(topo)
    sections.append("Topology Tree\n\n" + "\n".join(tree_lines))

    if topo.pinned_macs:
        pin_rows = [
            [
                pin.label or "-",
                pin.mac,
                pin.vendor or "-",
                pin.model or "-",
                ", ".join(pin.ips) if pin.ips else "-",
                str(pin.vlan) if pin.vlan is not None else "-",
                pin.attached_device_id or "(not found)",
                "(device)" if pin.matched_device_id else (pin.attached_port or "-"),
                pin.source or "-",
            ]
            for pin in topo.pinned_macs
        ]
        sections.append(
            "Pinned MACs\n\n"
            + _render_grid(
                [
                    "Label",
                    "MAC",
                    "Vendor",
                    "Model",
                    "IP(s)",
                    "VLAN",
                    "Attached To",
                    "Port",
                    "Source",
                ],
                pin_rows,
            )
        )

    if topo.unreachable:
        unreach_rows = [
            [
                u.name or "-",
                u.host or "-",
                u.mac or "-",
                _single_line(u.platform, max_len=36),
                u.protocol,
                f"{u.seen_on_device_id}:{u.seen_on_port}",
                _single_line(u.error, max_len=48),
            ]
            for u in topo.unreachable
        ]
        sections.append(
            "Unreachable / Non-SNMP Neighbors\n\n"
            + _render_grid(
                ["Name", "IP", "MAC", "Platform", "Protocol", "Seen On", "Reason"],
                unreach_rows,
            )
        )

    return "\n\n".join(sections) + "\n"


def format_topology_json(
    topo: TopologyMap,
    *,
    show_community: bool = False,
) -> str:
    """Render full multi-device topology and per-port MAC tables as JSON."""
    unique_macs = {
        entry.mac
        for dev in topo.devices
        for port in dev.discovery.ports
        for entry in port.entries
    }
    total_unique_macs = len(unique_macs)
    mac_vendors: dict[str, str] = {}
    for mac in sorted(unique_macs):
        vendor = lookup_mac_vendor(mac)
        if vendor:
            mac_vendors[mac] = vendor
    payload = {
        "seed": {
            "host": topo.seed_host,
            "device_id": topo.seed_device_id,
        },
        "summary": {
            "device_count": len(topo.devices),
            "link_count": len(topo.links),
            "unmanaged_segment_count": len(topo.unmanaged_segments),
            "unreachable_count": len(topo.unreachable),
            "unique_mac_count": total_unique_macs,
        },
        "mac_vendors": mac_vendors,
        "devices": [
            {
                "device_id": dev.device_id,
                "mgmt_ip": dev.mgmt_ip,
                "all_ips": list(dev.all_ips),
                "chassis_mac": dev.chassis_mac,
                "role": dev.role,
                "vendor": dev.vendor,
                "model": dev.model,
                **(
                    {"snmp_community": dev.snmp_community}
                    if show_community
                    else {}
                ),
                **(
                    {"snmp_public_fallback": True}
                    if dev.snmp_public_fallback
                    else {}
                ),
                "depth": dev.depth,
                "sys_name": dev.discovery.device.sys_name,
                "sys_descr": dev.discovery.device.sys_descr,
                "sys_object_id": dev.discovery.device.sys_object_id,
                "mac_count": _device_unique_macs(dev),
                "ports": [
                    {
                        "if_index": port.interface.if_index,
                        "name": port.interface.name,
                        "descr": port.interface.descr,
                        "alias": port.interface.alias,
                        "oper_status": port.interface.oper_status,
                        "phys_address": port.interface.phys_address,
                        "mac_count": port.mac_count,
                        "entries": [
                            {
                                "mac": entry.mac,
                                "vlan": entry.vlan,
                                "ips": list(entry.ips),
                                "source": entry.source,
                            }
                            for entry in port.entries
                        ],
                    }
                    for port in dev.discovery.ports
                ],
            }
            for dev in topo.devices
        ],
        "links": [
            {
                "src_device_id": lnk.src_device_id,
                "src_port": lnk.src_port,
                "dst_device_id": lnk.dst_device_id,
                "dst_port": lnk.dst_port,
                "method": lnk.method,
            }
            for lnk in topo.links
        ],
        "unmanaged_segments": [
            {
                "segment_id": seg.segment_id,
                "members": [
                    {"device_id": dev_id, "port": port}
                    for dev_id, port in seg.members
                ],
            }
            for seg in topo.unmanaged_segments
        ],
        "unreachable": [
            {
                "host": u.host,
                "name": u.name,
                "mac": u.mac,
                "vendor": lookup_mac_vendor(u.mac) if u.mac else None,
                "platform": u.platform,
                "protocol": u.protocol,
                "seen_on_device_id": u.seen_on_device_id,
                "seen_on_port": u.seen_on_port,
                "error": u.error,
            }
            for u in topo.unreachable
        ],
        "pinned_macs": [
            {
                "mac": pin.mac,
                "label": pin.label,
                "vendor": pin.vendor,
                "model": pin.model,
                "ips": list(pin.ips),
                "vlan": pin.vlan,
                "attached_device_id": pin.attached_device_id,
                "attached_port": pin.attached_port,
                "matched_device_id": pin.matched_device_id,
                "source": pin.source,
            }
            for pin in topo.pinned_macs
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def _device_label_lines(dev: CrawledDevice) -> list[str]:
    lines = [dev.device_id]
    hw = format_vendor_model(dev.vendor, dev.model)
    if hw:
        lines.append(hw)
    lines.append(dev.mgmt_ip)
    lines.append(f"({_device_unique_macs(dev)} MACs)")
    return lines


def _pinned_mac_label_lines(pin: PinnedMac) -> list[str]:
    lines = [pin.label or pin.mac]
    hw = format_vendor_model(pin.vendor, pin.model)
    if hw:
        lines.append(hw)
    if pin.label and pin.label != pin.mac:
        lines.append(pin.mac)
    if pin.ips:
        lines.append(", ".join(pin.ips))
    if pin.vlan is not None:
        lines.append(f"VLAN {pin.vlan}")
    return lines


def format_topology_mermaid(topo: TopologyMap) -> str:
    """Render topology as a Mermaid flowchart LR diagram."""
    lines = ["flowchart LR"]
    node_ids: dict[str, str] = {}
    role_groups: dict[str, list[str]] = defaultdict(list)

    for idx, dev in enumerate(topo.devices):
        nid = f"n{idx}"
        node_ids[dev.device_id] = nid
        role_groups[dev.role].append(nid)
        label = "<br/>".join(
            _escape_mermaid_text(part) for part in _device_label_lines(dev)
        )
        if dev.role == "router":
            lines.append(f'    {nid}(["{label}"])')
        elif dev.role == "ap":
            lines.append(f'    {nid}{{{{"{label}"}}}}')
        else:
            lines.append(f'    {nid}["{label}"]')

    for idx, seg in enumerate(topo.unmanaged_segments):
        uid = f"u{idx}"
        node_ids[seg.segment_id] = uid
        role_groups["unmanaged"].append(uid)
        seg_title = _escape_mermaid_text(seg.segment_id)
        seg_ports = _escape_mermaid_text(f"({len(seg.members)} ports)")
        lines.append(f'    {uid}[["{seg_title}<br/>{seg_ports}"]]')

    for src_id, src_port, dst_id, dst_port in _orient_links_from_seed(topo, set(node_ids)):
        edge_label = _escape_mermaid_text(f"{src_port} <-> {dst_port}")
        lines.append(f'    {node_ids[src_id]} ---|"{edge_label}"| {node_ids[dst_id]}')

    pin_idx = 0
    for pin in topo.pinned_macs:
        if pin.matched_device_id is not None or pin.attached_device_id is None:
            continue
        parent_nid = node_ids.get(pin.attached_device_id)
        if not parent_nid:
            continue
        mid = f"m{pin_idx}"
        pin_idx += 1
        role_groups["endpoint"].append(mid)
        pin_label = "<br/>".join(
            _escape_mermaid_text(part) for part in _pinned_mac_label_lines(pin)
        )
        lines.append(f'    {mid}(["{pin_label}"])')
        port_edge = _escape_mermaid_text(pin.attached_port or "-")
        lines.append(f'    {parent_nid} -.-|"{port_edge}"| {mid}')

    lines.extend(
        [
            "    classDef router fill:#1d4ed8,stroke:#1e3a8a,color:#ffffff",
            "    classDef switch fill:#0f766e,stroke:#134e4a,color:#ffffff",
            "    classDef ap fill:#b45309,stroke:#78350f,color:#ffffff",
            "    classDef unmanaged fill:#4b5563,stroke:#1f2937,color:#ffffff",
        ]
    )
    if role_groups.get("endpoint"):
        lines.append(
            "    classDef endpoint fill:#7c3aed,stroke:#4c1d95,color:#ffffff"
        )
    for role_name in ("router", "switch", "ap", "unmanaged", "endpoint"):
        members = role_groups.get(role_name)
        if members:
            lines.append(f"    class {','.join(members)} {role_name}")

    return "\n".join(lines) + "\n"


def _orient_links_from_seed(
    topo: TopologyMap,
    valid_nodes: set[str],
) -> list[tuple[str, str, str, str]]:
    """Orient undirected topology links BFS-outward from the seed device."""
    roots: list[str] = []
    seen_roots: set[str] = set()

    def _add_root(candidate: str) -> None:
        if candidate in valid_nodes and candidate not in seen_roots:
            seen_roots.add(candidate)
            roots.append(candidate)

    _add_root(topo.seed_device_id)
    for dev in topo.devices:
        _add_root(dev.device_id)
    for seg in topo.unmanaged_segments:
        _add_root(seg.segment_id)

    adj: dict[str, list[tuple[int, str, str, str]]] = defaultdict(list)
    for link_idx, lnk in enumerate(topo.links):
        if lnk.src_device_id not in valid_nodes or lnk.dst_device_id not in valid_nodes:
            continue
        adj[lnk.src_device_id].append(
            (link_idx, lnk.dst_device_id, lnk.src_port, lnk.dst_port)
        )
        if lnk.src_device_id != lnk.dst_device_id:
            adj[lnk.dst_device_id].append(
                (link_idx, lnk.src_device_id, lnk.dst_port, lnk.src_port)
            )

    for node_id in adj:
        adj[node_id].sort(
            key=lambda item: (natural_sort_key(item[2]), item[1], item[0])
        )

    ordered: list[tuple[str, str, str, str]] = []
    visited_nodes: set[str] = set()
    emitted_links: set[int] = set()

    for root in roots:
        if root in visited_nodes:
            continue
        visited_nodes.add(root)
        queue: deque[str] = deque([root])
        while queue:
            node = queue.popleft()
            for link_idx, neighbor, local_port, remote_port in adj.get(node, ()):
                if link_idx in emitted_links:
                    continue
                emitted_links.add(link_idx)
                ordered.append((node, local_port, neighbor, remote_port))
                if neighbor not in visited_nodes:
                    visited_nodes.add(neighbor)
                    queue.append(neighbor)

    return ordered


def format_topology_dot(
    topo: TopologyMap,
    *,
    layout: str = DEFAULT_DOT_LAYOUT,
) -> str:
    """Render topology as a styled, seed-oriented Graphviz DOT undirected graph."""
    if layout not in SUPPORTED_DOT_LAYOUTS:
        raise ValueError(f"Unsupported Graphviz layout: {layout}")

    style_by_role = {
        "router": ("octagon", "#1d4ed8", "#1e3a8a", "#ffffff"),
        "switch": ("box", "#0f766e", "#134e4a", "#ffffff"),
        "ap": ("hexagon", "#b45309", "#78350f", "#ffffff"),
        "device": ("box", "#334155", "#0f172a", "#ffffff"),
    }
    node_ids: dict[str, str] = {
        dev.device_id: f"n{idx}" for idx, dev in enumerate(topo.devices)
    }
    seed_nid = node_ids.get(topo.seed_device_id)

    lines = ["graph netmapper {"]
    if layout == "dot":
        lines.extend(
            [
                "  rankdir=LR;",
                '  pad="0.3";',
                '  nodesep="0.45";',
                '  ranksep="0.9";',
                "  splines=true;",
            ]
        )
    else:
        lines.append(f'  layout="{layout}";')
        if layout == "twopi":
            if seed_nid is not None:
                lines.append(f'  root="{seed_nid}";')
            lines.append('  ranksep="1.8";')
        elif layout == "sfdp":
            lines.append('  K="1.2";')
        lines.extend(
            [
                '  pad="0.3";',
                '  overlap="false";',
                "  splines=true;",
            ]
        )

    lines.extend(
        [
            '  node [fontname="sans-serif", fontsize=9, style="filled,rounded", margin="0.12,0.06"];',
            '  edge [fontname="sans-serif", fontsize=8, color="#64748b", fontcolor="#334155"];',
        ]
    )
    matched_device_ids = {
        p.matched_device_id for p in topo.pinned_macs if p.matched_device_id
    }
    for dev in topo.devices:
        nid = node_ids[dev.device_id]
        shape, fillcolor, bordercolor, fontcolor = style_by_role.get(
            dev.role, style_by_role["device"]
        )
        label_parts = [_escape_dot_text(part) for part in _device_label_lines(dev)]
        extra = (
            ', peripheries=2, penwidth="2.2"'
            if dev.device_id in matched_device_ids
            else ""
        )
        lines.append(
            f'  {nid} [label="{"\\n".join(label_parts)}", shape="{shape}", '
            f'fillcolor="{fillcolor}", color="{bordercolor}", fontcolor="{fontcolor}"{extra}];'
        )

    for idx, seg in enumerate(topo.unmanaged_segments):
        uid = f"u{idx}"
        node_ids[seg.segment_id] = uid
        title = _escape_dot_text(seg.segment_id)
        subtitle = _escape_dot_text(f"{len(seg.members)} ports")
        lines.append(
            f'  {uid} [label="{title}\\n{subtitle}", shape="ellipse", '
            'style="filled,dashed", fillcolor="#4b5563", color="#1f2937", fontcolor="#ffffff"];'
        )

    for src_id, src_port, dst_id, dst_port in _orient_links_from_seed(topo, set(node_ids)):
        edge_label = _escape_dot_text(f"{src_port} <-> {dst_port}")
        lines.append(f'  {node_ids[src_id]} -- {node_ids[dst_id]} [label="{edge_label}"];')

    pin_idx = 0
    for pin in topo.pinned_macs:
        if pin.matched_device_id is not None or pin.attached_device_id is None:
            continue
        parent_nid = node_ids.get(pin.attached_device_id)
        if not parent_nid:
            continue
        mid = f"m{pin_idx}"
        pin_idx += 1
        dot_parts = [_escape_dot_text(part) for part in _pinned_mac_label_lines(pin)]
        lines.append(
            f'  {mid} [label="{"\\n".join(dot_parts)}", shape="note", style="filled", '
            'fillcolor="#7c3aed", color="#4c1d95", fontcolor="#ffffff"];'
        )
        port_edge = _escape_dot_text(pin.attached_port or "-")
        lines.append(
            f'  {parent_nid} -- {mid} [label="{port_edge}", '
            'style="dashed", color="#7c3aed", fontcolor="#5b21b6"];'
        )

    lines.append("}")
    return "\n".join(lines) + "\n"
