"""Output formatters (table, summary, JSON, CSV) for port MAC discovery."""

from __future__ import annotations

import csv
import io
import json

from netmapper.discovery import DiscoveryResult, PortMacs


def _single_line(text: str | None, *, max_len: int = 120) -> str:
    if not text:
        return "-"
    collapsed = " ".join(text.split())
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 3] + "..."


def _render_grid(headers: list[str], rows: list[list[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def _fmt_row(cells: list[str]) -> str:
        return " | ".join(cell.ljust(widths[i]) for i, cell in enumerate(cells)).rstrip()

    sep = "-+-".join("-" * w for w in widths)
    lines = [_fmt_row(headers), sep]
    for row in rows:
        lines.append(_fmt_row(row))
    return "\n".join(lines)


def _sample_macs(port: PortMacs, limit: int = 3) -> str:
    unique_ordered: list[str] = []
    seen: set[str] = set()
    for entry in port.entries:
        if entry.mac not in seen:
            seen.add(entry.mac)
            unique_ordered.append(entry.mac)
    if not unique_ordered:
        return "-"
    head = unique_ordered[:limit]
    remainder = len(unique_ordered) - len(head)
    if remainder > 0:
        return ", ".join(head) + f", ... (+{remainder} more)"
    return ", ".join(head)


def format_table(result: DiscoveryResult, *, summary: bool = False) -> str:
    """Render discovery results as a human-readable ASCII table."""
    total_unique_macs = len(
        {entry.mac for port in result.ports for entry in port.entries}
    )
    header_lines = [
        f"Host        : {result.device.host}",
        f"Device      : {result.device.sys_name or '-'}",
        f"Description : {_single_line(result.device.sys_descr)}",
        f"Sources     : {', '.join(result.sources_used) if result.sources_used else 'none'}",
        f"Summary     : {len(result.ports)} port(s), {total_unique_macs} unique MAC(s)",
    ]

    if not result.ports:
        return "\n".join(header_lines) + "\n\n(no matching ports with MAC addresses found)\n"

    if summary:
        headers = ["Port", "Alias", "Status", "MAC Count", "Sample MACs"]
        rows = [
            [
                port.interface.name,
                port.interface.alias or "-",
                port.interface.oper_status,
                str(port.mac_count),
                _sample_macs(port),
            ]
            for port in result.ports
        ]
    else:
        headers = [
            "Port",
            "Alias",
            "Status",
            "MACs",
            "VLAN",
            "MAC Address",
            "IP(s)",
            "Source",
        ]
        rows = []
        for port in result.ports:
            if not port.entries:
                rows.append(
                    [
                        port.interface.name,
                        port.interface.alias or "-",
                        port.interface.oper_status,
                        "0",
                        "-",
                        "-",
                        "-",
                        "-",
                    ]
                )
                continue
            for idx, entry in enumerate(port.entries):
                rows.append(
                    [
                        port.interface.name if idx == 0 else "",
                        (port.interface.alias or "-") if idx == 0 else "",
                        port.interface.oper_status if idx == 0 else "",
                        str(port.mac_count) if idx == 0 else "",
                        str(entry.vlan) if entry.vlan is not None else "-",
                        entry.mac,
                        ", ".join(entry.ips) if entry.ips else "-",
                        entry.source,
                    ]
                )

    return "\n".join(header_lines) + "\n\n" + _render_grid(headers, rows) + "\n"


def format_json(result: DiscoveryResult) -> str:
    """Render discovery results as structured JSON."""
    unique_macs = {entry.mac for port in result.ports for entry in port.entries}
    entry_count = sum(len(port.entries) for port in result.ports)
    payload = {
        "device": {
            "host": result.device.host,
            "sys_name": result.device.sys_name,
            "sys_descr": result.device.sys_descr,
            "sys_object_id": result.device.sys_object_id,
        },
        "sources_used": list(result.sources_used),
        "summary": {
            "port_count": len(result.ports),
            "unique_mac_count": len(unique_macs),
            "entry_count": entry_count,
        },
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
            for port in result.ports
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def format_csv(result: DiscoveryResult) -> str:
    """Render discovery results as flat CSV rows."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "host",
            "if_index",
            "port",
            "alias",
            "oper_status",
            "vlan",
            "mac",
            "ips",
            "source",
        ]
    )
    for port in result.ports:
        if not port.entries:
            writer.writerow(
                [
                    result.device.host,
                    port.interface.if_index,
                    port.interface.name,
                    port.interface.alias or "",
                    port.interface.oper_status,
                    "",
                    "",
                    "",
                    "",
                ]
            )
            continue
        for entry in port.entries:
            writer.writerow(
                [
                    result.device.host,
                    port.interface.if_index,
                    port.interface.name,
                    port.interface.alias or "",
                    port.interface.oper_status,
                    "" if entry.vlan is None else str(entry.vlan),
                    entry.mac,
                    ";".join(entry.ips),
                    entry.source,
                ]
            )
    return buf.getvalue()
