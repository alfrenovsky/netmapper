"""JSON output and shared formatting helpers for port MAC discovery."""

from __future__ import annotations

import json

from netmapper.discovery import DiscoveryResult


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
