"""Output formatters (table/tree, JSON, Mermaid, Graphviz DOT) for topology maps."""

from __future__ import annotations

import json
from collections import defaultdict

from nettopo.discovery import natural_sort_key
from nettopo.formatters import _render_grid, _single_line
from nettopo.topology import CrawledDevice, TopologyMap


def _device_unique_macs(dev: CrawledDevice) -> int:
    return len(
        {entry.mac for port in dev.discovery.ports for entry in port.entries}
    )


def _escape_mermaid_text(text: str) -> str:
    return " ".join(text.replace('"', "'").replace("|", "/").split())


def _escape_dot_text(text: str) -> str:
    return " ".join(text.replace("\\", "\\\\").replace('"', '\\"').split())


def _render_ascii_tree(topo: TopologyMap) -> list[str]:
    dev_by_id = {dev.device_id: dev for dev in topo.devices}
    seg_by_id = {seg.segment_id: seg for seg in topo.unmanaged_segments}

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
            return (
                f"{dev.device_id} "
                f"[{dev.role}, {dev.mgmt_ip}, {_device_unique_macs(dev)} MAC(s)]"
            )
        if node_id in seg_by_id:
            seg = seg_by_id[node_id]
            return f"{seg.segment_id} [unmanaged, {len(seg.members)} port(s)]"
        return node_id

    visited: set[str] = set()
    lines: list[str] = []

    def _walk(node_id: str, prefix: str, edge_key: tuple[str, str] | None) -> None:
        visited.add(node_id)
        children = adj.get(node_id, [])
        for idx, (child_id, local_port, remote_port, method) in enumerate(children):
            # Avoid immediately walking back across the parent edge
            if edge_key is not None and (child_id, remote_port) == edge_key:
                continue
            is_last = idx == len(children) - 1
            # Compute remaining non-parent children accurately for connector glyph
            remaining = [
                c
                for c in children[idx + 1 :]
                if not (edge_key is not None and (c[0], c[2]) == edge_key)
            ]
            is_last = len(remaining) == 0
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


def format_topology_table(topo: TopologyMap) -> str:
    """Render topology devices, links, ASCII tree, and unreachable neighbors."""
    total_unique_macs = len(
        {
            entry.mac
            for dev in topo.devices
            for port in dev.discovery.ports
            for entry in port.entries
        }
    )
    sections: list[str] = [
        "\n".join(
            [
                f"Seed               : {topo.seed_host} ({topo.seed_device_id})",
                f"Devices            : {len(topo.devices)}",
                f"Links              : {len(topo.links)}",
                f"Unmanaged Segments : {len(topo.unmanaged_segments)}",
                f"Unreachable        : {len(topo.unreachable)}",
                f"Total Unique MACs  : {total_unique_macs}",
            ]
        )
    ]

    dev_rows = [
        [
            dev.device_id,
            dev.mgmt_ip,
            dev.role,
            _single_line(dev.discovery.device.sys_descr, max_len=48),
            str(len(dev.discovery.ports)),
            str(_device_unique_macs(dev)),
        ]
        for dev in topo.devices
    ]
    sections.append(
        "Discovered Devices\n\n"
        + _render_grid(
            ["Device", "IP", "Role", "Model / OS", "Active Ports", "MACs"],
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


def format_topology_json(topo: TopologyMap) -> str:
    """Render full multi-device topology and per-port MAC tables as JSON."""
    total_unique_macs = len(
        {
            entry.mac
            for dev in topo.devices
            for port in dev.discovery.ports
            for entry in port.entries
        }
    )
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
        "devices": [
            {
                "device_id": dev.device_id,
                "mgmt_ip": dev.mgmt_ip,
                "all_ips": list(dev.all_ips),
                "chassis_mac": dev.chassis_mac,
                "role": dev.role,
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
                "platform": u.platform,
                "protocol": u.protocol,
                "seen_on_device_id": u.seen_on_device_id,
                "seen_on_port": u.seen_on_port,
                "error": u.error,
            }
            for u in topo.unreachable
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def format_topology_mermaid(topo: TopologyMap) -> str:
    """Render topology as a Mermaid flowchart LR diagram."""
    lines = ["flowchart LR"]
    node_ids: dict[str, str] = {}
    role_groups: dict[str, list[str]] = defaultdict(list)

    for idx, dev in enumerate(topo.devices):
        nid = f"n{idx}"
        node_ids[dev.device_id] = nid
        role_groups[dev.role].append(nid)
        label = _escape_mermaid_text(
            f"{dev.device_id} ({dev.mgmt_ip}, {_device_unique_macs(dev)} MACs)"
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
        label = _escape_mermaid_text(
            f"{seg.segment_id} ({len(seg.members)} ports)"
        )
        lines.append(f'    {uid}[["{label}"]]')

    for lnk in topo.links:
        src = node_ids.get(lnk.src_device_id)
        dst = node_ids.get(lnk.dst_device_id)
        if not src or not dst:
            continue
        edge_label = _escape_mermaid_text(f"{lnk.src_port} <-> {lnk.dst_port}")
        lines.append(f'    {src} ---|"{edge_label}"| {dst}')

    lines.extend(
        [
            "    classDef router fill:#1d4ed8,stroke:#1e3a8a,color:#ffffff",
            "    classDef switch fill:#0f766e,stroke:#134e4a,color:#ffffff",
            "    classDef ap fill:#b45309,stroke:#78350f,color:#ffffff",
            "    classDef unmanaged fill:#4b5563,stroke:#1f2937,color:#ffffff",
        ]
    )
    for role_name in ("router", "switch", "ap", "unmanaged"):
        members = role_groups.get(role_name)
        if members:
            lines.append(f"    class {','.join(members)} {role_name}")

    return "\n".join(lines) + "\n"


def format_topology_dot(topo: TopologyMap) -> str:
    """Render topology as a Graphviz DOT undirected graph."""
    shape_by_role = {
        "router": "octagon",
        "switch": "box",
        "ap": "diamond",
        "device": "box",
    }
    lines = [
        "graph nettopo {",
        "  rankdir=LR;",
        '  node [fontname="sans-serif"];',
        '  edge [fontname="sans-serif"];',
    ]
    node_ids: dict[str, str] = {}
    for idx, dev in enumerate(topo.devices):
        nid = f"n{idx}"
        node_ids[dev.device_id] = nid
        shape = shape_by_role.get(dev.role, "box")
        label = _escape_dot_text(
            f"{dev.device_id} ({dev.mgmt_ip}, {_device_unique_macs(dev)} MACs)"
        )
        lines.append(f'  {nid} [label="{label}", shape="{shape}"];')

    for idx, seg in enumerate(topo.unmanaged_segments):
        uid = f"u{idx}"
        node_ids[seg.segment_id] = uid
        label = _escape_dot_text(f"{seg.segment_id} ({len(seg.members)} ports)")
        lines.append(f'  {uid} [label="{label}", shape="ellipse", style="dashed"];')

    for lnk in topo.links:
        src = node_ids.get(lnk.src_device_id)
        dst = node_ids.get(lnk.dst_device_id)
        if not src or not dst:
            continue
        edge_label = _escape_dot_text(f"{lnk.src_port} <-> {lnk.dst_port}")
        lines.append(f'  {src} -- {dst} [label="{edge_label}"];')

    lines.append("}")
    return "\n".join(lines) + "\n"
