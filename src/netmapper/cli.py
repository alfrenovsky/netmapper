"""Command-line entrypoint for netmapper."""

from __future__ import annotations

import argparse
import getpass
import os
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Literal

from netmapper import __version__
from netmapper.config import ConfigError, SnmpConfig, load_snmp_config
from netmapper.formatters import format_json
from netmapper.map_formatters import (
    DEFAULT_DOT_LAYOUT,
    SUPPORTED_DOT_LAYOUTS,
    GraphvizError,
    compile_dot_bytes,
    compile_dot_file,
    format_topology_dot,
    format_topology_html,
    format_topology_json,
    format_topology_mermaid,
    format_topology_table,
)
from netmapper.mikrotik import (
    AdminCredential,
    format_community_update_report,
    load_targets_from_topology_json,
    update_mikrotik_communities,
)
from netmapper.snmp import SnmpError
from netmapper.topology import crawl_topology, parse_mac_spec

DEFAULT_DATA_DIR = "/app/data"
_MAP_TEXT_FORMATS = ("table", "json", "mermaid", "dot", "html")
_MAP_COMPILED_FORMATS: tuple[Literal["svg", "pdf"], ...] = ("svg", "pdf")
_MAP_EXTENSIONS = {
    "table": "txt",
    "json": "json",
    "mermaid": "mmd",
    "dot": "dot",
    "html": "html",
    "svg": "svg",
    "pdf": "pdf",
}
_MAP_FORMAT_ORDER = (*_MAP_TEXT_FORMATS, *_MAP_COMPILED_FORMATS)
_MAP_KNOWN_SUFFIXES = frozenset(f".{ext}" for ext in _MAP_EXTENSIONS.values())
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _sanitize_filename_component(value: str) -> str:
    sanitized = _SAFE_FILENAME_RE.sub("_", value.strip()).strip("._-")
    return sanitized or "device"


def resolve_output_path(
    output: str | None,
    *,
    data_dir: Path,
    host: str,
    fmt: str,
    no_save: bool,
    suffix: str = "macs",
    extensions: dict[str, str] | None = None,
) -> Path | None:
    """Resolve destination path in data_dir for automatic or explicit dumps."""
    if output:
        candidate = Path(output)
        return candidate if candidate.is_absolute() else data_dir / candidate
    if no_save:
        return None
    ext_map = extensions or _MACS_EXTENSIONS
    ext = ext_map[fmt]
    safe_host = _sanitize_filename_component(host)
    return data_dir / f"{safe_host}_{suffix}.{ext}"


def resolve_map_all_paths(
    output: str | None,
    *,
    data_dir: Path,
    host: str,
    no_save: bool,
) -> dict[str, Path]:
    """Resolve destination paths for all topology formats."""
    if no_save and not output:
        return {}
    if output:
        candidate = Path(output)
        base = candidate if candidate.is_absolute() else data_dir / candidate
        if base.suffix.lower() in _MAP_KNOWN_SUFFIXES:
            base = base.with_suffix("")
    else:
        base = data_dir / f"{_sanitize_filename_component(host)}_topology"
    return {
        fmt: Path(f"{base}.{_MAP_EXTENSIONS[fmt]}") for fmt in _MAP_FORMAT_ORDER
    }


def _add_snmp_args(cmd_parser: argparse.ArgumentParser) -> None:
    snmp_group = cmd_parser.add_argument_group(
        "SNMP connection overrides (default: project.env / env)"
    )
    snmp_group.add_argument("--host", help="Target hostname or IP (NETMAPPER_HOST)")
    snmp_group.add_argument("--port", type=int, help="SNMP UDP port (NETMAPPER_SNMP_PORT)")
    snmp_group.add_argument(
        "--snmp-version",
        choices=["2c", "3"],
        help="SNMP version: 2c or 3 (NETMAPPER_SNMP_VERSION)",
    )
    snmp_group.add_argument("--community", help="SNMPv2c community (NETMAPPER_SNMP_COMMUNITY)")
    snmp_group.add_argument(
        "--fallback-community",
        action="append",
        dest="fallback_communities",
        default=None,
        metavar="COMMUNITY",
        help="Fallback SNMPv2c community when the primary community fails (repeatable, NETMAPPER_SNMP_FALLBACK_COMMUNITIES)",
    )
    snmp_group.add_argument("--v3-user", help="SNMPv3 security name (NETMAPPER_SNMP_V3_USER)")
    snmp_group.add_argument(
        "--v3-level",
        choices=["noAuthNoPriv", "authNoPriv", "authPriv"],
        help="SNMPv3 security level (NETMAPPER_SNMP_V3_LEVEL)",
    )
    snmp_group.add_argument(
        "--v3-auth-proto",
        help="SNMPv3 auth protocol, e.g. SHA-256 (NETMAPPER_SNMP_V3_AUTH_PROTOCOL)",
    )
    snmp_group.add_argument(
        "--v3-auth-pass",
        help="SNMPv3 auth passphrase (NETMAPPER_SNMP_V3_AUTH_PASS)",
    )
    snmp_group.add_argument(
        "--v3-priv-proto",
        help="SNMPv3 priv protocol, e.g. AES (NETMAPPER_SNMP_V3_PRIV_PROTOCOL)",
    )
    snmp_group.add_argument(
        "--v3-priv-pass",
        help="SNMPv3 priv passphrase (NETMAPPER_SNMP_V3_PRIV_PASS)",
    )
    snmp_group.add_argument(
        "--v3-context",
        help="Optional SNMPv3 context name (NETMAPPER_SNMP_V3_CONTEXT)",
    )
    snmp_group.add_argument(
        "--timeout", type=float, help="SNMP timeout in seconds (NETMAPPER_SNMP_TIMEOUT)"
    )
    snmp_group.add_argument(
        "--retries", type=int, help="SNMP retry count (NETMAPPER_SNMP_RETRIES)"
    )
    snmp_group.add_argument(
        "--max-repetitions",
        type=int,
        help="snmpbulkwalk max-repetitions (NETMAPPER_SNMP_MAX_REPETITIONS)",
    )
    snmp_group.add_argument(
        "--walk-mode",
        choices=["bulk", "next"],
        help="SNMP walk method: bulk or next (NETMAPPER_SNMP_WALK_MODE)",
    )
    snmp_group.add_argument(
        "--env-file",
        help="Explicit KEY=VALUE env file path (container env from project.env is used by default)",
    )


def _add_storage_and_debug_args(group: argparse._ArgumentGroup) -> None:
    group.add_argument(
        "--data-dir",
        help="Output directory inside container (default: NETMAPPER_DATA_DIR or /app/data)",
    )
    group.add_argument(
        "--no-save",
        action="store_true",
        help="Print to stdout without saving a file into the data directory",
    )
    group.add_argument(
        "-o",
        "--output",
        help="Filename inside data-dir (e.g. macs.json) or absolute file path",
    )
    group.add_argument(
        "--debug",
        action="store_true",
        help="Print MIB probe diagnostics to stderr (credentials are redacted)",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI parser for netmapper."""
    parser = argparse.ArgumentParser(
        prog="netmapper",
        description="SNMP network topology and per-port MAC address discovery CLI",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)
    map_cmd = subparsers.add_parser(
        "map",
        help="Crawl neighbors and build a multi-switch network topology map",
    )
    _add_snmp_args(map_cmd)

    map_group = map_cmd.add_argument_group("Topology discovery and output options")
    map_group.add_argument(
        "--format",
        choices=["table", "json", "mermaid", "dot", "html", "svg", "pdf", "all"],
        default="all",
        help="Output format (default: all — writes txt, json, mmd, dot, html, svg, and pdf)",
    )
    map_group.add_argument(
        "--layout",
        choices=[*SUPPORTED_DOT_LAYOUTS, "all"],
        default=DEFAULT_DOT_LAYOUT,
        help=f"Graphviz diagram layout engine for dot/svg/pdf/all (default: {DEFAULT_DOT_LAYOUT})",
    )
    map_group.add_argument(
        "--max-depth",
        type=int,
        default=None,
        help="Maximum neighbor crawl hop depth from seed (default: unlimited)",
    )
    map_group.add_argument(
        "--max-devices",
        type=int,
        default=None,
        help="Maximum SNMP devices to crawl (default: unlimited)",
    )
    map_group.add_argument(
        "--workers",
        type=int,
        default=4,
        help="Concurrent SNMP polling workers (default: 4)",
    )
    map_group.add_argument(
        "--seed",
        action="append",
        dest="seeds",
        default=[],
        help="Additional seed IP/hostname to include in crawl (repeatable)",
    )
    map_group.add_argument(
        "--mac",
        action="append",
        dest="target_macs",
        default=[],
        metavar="MAC[=LABEL]",
        help="Pin a specific MAC address (with optional =Label) onto the topology map (repeatable)",
    )
    map_group.add_argument(
        "--probe-arp",
        action="store_true",
        help="Fast-probe ALL unvisited ARP IPs (not just network-vendor OUIs)",
    )
    map_group.add_argument(
        "--no-probe-arp",
        action="store_true",
        help="Disable automatic network-vendor OUI ARP probing (LLDP/CDP/MikroTik neighbors only)",
    )
    map_group.add_argument(
        "--probe-arp-vendor",
        action="append",
        dest="probe_arp_vendors",
        default=[],
        metavar="VENDOR",
        help="Override the default network-vendor OUI filter for ARP probing (repeatable or comma-separated)",
    )
    map_group.add_argument(
        "--switches-only",
        action="store_true",
        help="Exclude wireless APs from the resulting topology map",
    )
    map_group.add_argument(
        "--show-community",
        action="store_true",
        help="Include the matched SNMPv2c community per device in table and JSON outputs",
    )
    map_group.add_argument(
        "--include-self",
        action="store_true",
        help="Include each device's own local/self MAC addresses",
    )
    map_group.add_argument(
        "--save-per-device",
        action="store_true",
        help="Also save individual per-device MAC JSON files under data-dir/devices/",
    )
    map_group.add_argument(
        "--live-html",
        action="store_true",
        help="Periodically rewrite the HTML topology file during crawl",
    )
    _add_storage_and_debug_args(map_group)

    set_comm = subparsers.add_parser(
        "set-community",
        help="Bulk-update SNMPv2c community on MikroTik RouterOS (SSH) and SwOS (HTTP) devices",
    )
    set_comm.add_argument(
        "--topology-json",
        help="Path to topology JSON from 'netmapper map --format json' (defaults to <data-dir>/<NETMAPPER_HOST>_topology.json)",
    )
    set_comm.add_argument(
        "--host",
        action="append",
        dest="hosts",
        default=[],
        help="Filter to specific device IP or device_id (repeatable)",
    )
    set_comm.add_argument(
        "--os",
        choices=["routeros", "swos"],
        dest="os_filter",
        help="Only target RouterOS or SwOS devices",
    )
    set_comm.add_argument(
        "--from-community",
        help="Only target devices whose recorded snmp_community in topology JSON matches this value",
    )
    set_comm.add_argument(
        "--include-unreachable",
        action="store_true",
        help="Also target unreachable MikroTik neighbors recorded in topology JSON",
    )
    set_comm.add_argument(
        "--unreachable-only",
        action="store_true",
        help="Only target unreachable MikroTik neighbors recorded in topology JSON",
    )
    set_comm.add_argument(
        "--old-community",
        default="",
        help="Only replace/remove this specific existing community (default: unset, updates any mismatching community)",
    )
    set_comm.add_argument(
        "--new-community",
        default=None,
        help="New SNMPv2c community name to set (default: NETMAPPER_SNMP_COMMUNITY from project.env)",
    )
    set_comm.add_argument(
        "--username",
        default=None,
        help="MikroTik admin username (default: NETMAPPER_ADMIN_USER or 'admin')",
    )
    set_comm.add_argument(
        "--password",
        default=None,
        help="MikroTik admin password (default: NETMAPPER_ADMIN_PASSWORD or interactive prompt)",
    )
    set_comm.add_argument(
        "--fallback-password",
        action="append",
        dest="fallback_passwords",
        default=[],
        help="Fallback admin password to try if primary fails (repeatable)",
    )
    set_comm.add_argument(
        "--workers",
        type=int,
        default=4,
        help="Concurrent device workers (default: 4)",
    )
    set_comm.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Process at most N matching devices (useful for canary testing)",
    )
    set_comm.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Per-device SSH/HTTP timeout in seconds (default: 5.0)",
    )
    set_comm.add_argument(
        "--ssh-port",
        type=int,
        default=22,
        help="SSH port for RouterOS devices (default: 22)",
    )
    set_comm.add_argument(
        "--snmp-port",
        type=int,
        default=161,
        help="SNMP port for post-update verification (default: 161)",
    )
    set_comm.add_argument(
        "--apply",
        action="store_true",
        help="Apply changes to devices (without --apply, runs in dry-run mode)",
    )
    set_comm.add_argument(
        "--skip-verify",
        action="store_true",
        help="Skip post-update SNMPv2c verification probe",
    )
    set_comm.add_argument(
        "--data-dir",
        help="Data directory inside container (default: NETMAPPER_DATA_DIR or /app/data)",
    )

    web_cmd = subparsers.add_parser(
        "web",
        help="Run the Flask web UI for launching scans and viewing live results",
    )
    web_cmd.add_argument(
        "--host",
        default=None,
        help="Bind host (default: NETMAPPER_WEB_HOST or 0.0.0.0)",
    )
    web_cmd.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port (default: NETMAPPER_WEB_PORT or 5000)",
    )
    web_cmd.add_argument(
        "--data-dir",
        help="Data directory inside container (default: NETMAPPER_DATA_DIR or /app/data)",
    )
    web_cmd.add_argument(
        "--env-file",
        help="Path to project.env file (default: NETMAPPER_ENV_FILE or /app/project.env)",
    )

    return parser


def _load_config_from_args(args: argparse.Namespace) -> SnmpConfig:
    overrides = {
        "host": args.host,
        "port": args.port,
        "version": args.snmp_version,
        "community": args.community,
        "fallback_communities": args.fallback_communities,
        "v3_user": args.v3_user,
        "v3_level": args.v3_level,
        "v3_auth_protocol": args.v3_auth_proto,
        "v3_auth_pass": args.v3_auth_pass,
        "v3_priv_protocol": args.v3_priv_proto,
        "v3_priv_pass": args.v3_priv_pass,
        "v3_context": args.v3_context,
        "timeout": args.timeout,
        "retries": args.retries,
        "max_repetitions": args.max_repetitions,
        "walk_mode": args.walk_mode,
    }
    return load_snmp_config(overrides=overrides, env_file=args.env_file)


def _resolve_data_dir(args: argparse.Namespace) -> Path:
    return Path(
        args.data_dir or os.environ.get("NETMAPPER_DATA_DIR") or DEFAULT_DATA_DIR
    )


def _write_output_bytes(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    print(f"Saved output to {path}", file=sys.stderr)


def _write_output_file(path: Path, content: str) -> None:
    _write_output_bytes(path, content.encode("utf-8"))


def _with_layout_suffix(path: Path, layout: str) -> Path:
    return path.with_name(f"{path.stem}_{layout}{path.suffix}")


def _render_map_format(
    topo,
    fmt: str,
    *,
    dot_layout: str = DEFAULT_DOT_LAYOUT,
    show_community: bool = False,
) -> str:  # type: ignore[no-untyped-def]
    if fmt == "json":
        return format_topology_json(topo, show_community=show_community)
    if fmt == "mermaid":
        return format_topology_mermaid(topo)
    if fmt == "dot":
        return format_topology_dot(topo, layout=dot_layout)
    if fmt == "html":
        return format_topology_html(topo)
    return format_topology_table(topo, show_community=show_community)


def _run_map(args: argparse.Namespace) -> int:
    if args.max_depth is not None and args.max_depth < 0:
        print("Configuration error: --max-depth must be >= 0", file=sys.stderr)
        return 2
    if args.max_devices is not None and args.max_devices < 1:
        print("Configuration error: --max-devices must be >= 1", file=sys.stderr)
        return 2
    if args.workers < 1:
        print("Configuration error: --workers must be >= 1", file=sys.stderr)
        return 2
    if args.format == "pdf" and args.no_save and not args.output:
        print(
            "Configuration error: --format pdf cannot be used with --no-save without -o/--output",
            file=sys.stderr,
        )
        return 2
    if (
        args.layout == "all"
        and args.format in _MAP_COMPILED_FORMATS
        and args.no_save
        and not args.output
    ):
        print(
            f"Configuration error: --layout all with --format {args.format} cannot be used with --no-save without -o/--output",
            file=sys.stderr,
        )
        return 2

    try:
        parsed_macs = [parse_mac_spec(spec) for spec in args.target_macs]
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    try:
        config = _load_config_from_args(args)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    if args.debug:
        print(f"[debug] config: {config!r}", file=sys.stderr)

    data_dir = _resolve_data_dir(args)
    live_html_path: Path | None = None
    if args.live_html and not args.no_save:
        if args.format == "all":
            live_html_path = resolve_map_all_paths(
                args.output,
                data_dir=data_dir,
                host=config.host,
                no_save=args.no_save,
            ).get("html")
        elif args.format == "html":
            live_html_path = resolve_output_path(
                args.output,
                data_dir=data_dir,
                host=config.host,
                fmt="html",
                no_save=args.no_save,
                suffix="topology",
                extensions=_MAP_EXTENSIONS,
            )

    def _on_live_snapshot(partial_topo) -> None:  # type: ignore[no-untyped-def]
        if live_html_path is None:
            return
        try:
            live_html_path.parent.mkdir(parents=True, exist_ok=True)
            live_json_path = live_html_path.with_suffix(".json")
            tmp_json = live_json_path.with_name(f".{live_json_path.name}.tmp")
            tmp_json.write_text(
                format_topology_json(partial_topo, show_community=args.show_community),
                encoding="utf-8",
            )
            os.replace(tmp_json, live_json_path)

            tmp_path = live_html_path.with_name(f".{live_html_path.name}.tmp")
            tmp_path.write_text(
                format_topology_html(partial_topo), encoding="utf-8"
            )
            os.replace(tmp_path, live_html_path)
            print(f"Saved output to {live_html_path}", file=sys.stderr, flush=True)
        except OSError:
            pass

    try:
        topo = crawl_topology(
            config,
            extra_seeds=args.seeds,
            target_macs=parsed_macs,
            max_depth=args.max_depth,
            max_devices=args.max_devices,
            workers=args.workers,
            probe_arp=args.probe_arp or bool(args.probe_arp_vendors),
            probe_arp_vendors=args.probe_arp_vendors,
            auto_probe_arp=not args.no_probe_arp,
            switches_only=args.switches_only,
            include_self=args.include_self,
            show_progress=not args.debug,
            on_snapshot=_on_live_snapshot if live_html_path is not None else None,
            debug=args.debug,
        )
    except SnmpError as exc:
        print(f"SNMP error: {exc}", file=sys.stderr)
        return 1

    stdout_payload: str | None
    if args.format == "all":
        paths = resolve_map_all_paths(
            args.output,
            data_dir=data_dir,
            host=config.host,
            no_save=args.no_save,
        )
        for fmt in _MAP_TEXT_FORMATS:
            if args.layout == "all" and fmt == "dot":
                continue
            path = paths.get(fmt)
            if path is None:
                continue
            try:
                _write_output_file(
                    path,
                    _render_map_format(
                        topo,
                        fmt,
                        dot_layout=args.layout,
                        show_community=args.show_community,
                    ),
                )
            except OSError as exc:
                print(f"Output write error: {exc}", file=sys.stderr)
                return 1
        dot_path = paths.get("dot")
        if dot_path is not None:
            if args.layout == "all":
                for layout in SUPPORTED_DOT_LAYOUTS:
                    layout_dot_path = _with_layout_suffix(dot_path, layout)
                    try:
                        _write_output_file(
                            layout_dot_path,
                            format_topology_dot(topo, layout=layout),
                        )
                    except OSError as exc:
                        print(f"Output write error: {exc}", file=sys.stderr)
                        return 1
                    for compiled_fmt in _MAP_COMPILED_FORMATS:
                        out_path = paths.get(compiled_fmt)
                        if out_path is None:
                            continue
                        layout_out_path = _with_layout_suffix(out_path, layout)
                        try:
                            compile_dot_file(
                                layout_dot_path, layout_out_path, compiled_fmt
                            )
                        except GraphvizError as exc:
                            print(f"Graphviz error: {exc}", file=sys.stderr)
                            return 1
                        except OSError as exc:
                            print(f"Output write error: {exc}", file=sys.stderr)
                            return 1
                        print(f"Saved output to {layout_out_path}", file=sys.stderr)
            else:
                for compiled_fmt in _MAP_COMPILED_FORMATS:
                    out_path = paths.get(compiled_fmt)
                    if out_path is None:
                        continue
                    try:
                        compile_dot_file(dot_path, out_path, compiled_fmt)
                    except GraphvizError as exc:
                        print(f"Graphviz error: {exc}", file=sys.stderr)
                        return 1
                    except OSError as exc:
                        print(f"Output write error: {exc}", file=sys.stderr)
                        return 1
                    print(f"Saved output to {out_path}", file=sys.stderr)
        stdout_payload = format_topology_table(
            topo, show_community=args.show_community
        )
    elif args.format in _MAP_COMPILED_FORMATS:
        target_path = resolve_output_path(
            args.output,
            data_dir=data_dir,
            host=config.host,
            fmt=args.format,
            no_save=args.no_save,
            suffix="topology",
            extensions=_MAP_EXTENSIONS,
        )
        if args.layout == "all":
            assert target_path is not None
            for layout in SUPPORTED_DOT_LAYOUTS:
                dot_source = format_topology_dot(topo, layout=layout)
                try:
                    rendered_bytes = compile_dot_bytes(dot_source, args.format)
                except GraphvizError as exc:
                    print(f"Graphviz error: {exc}", file=sys.stderr)
                    return 1
                try:
                    _write_output_bytes(
                        _with_layout_suffix(target_path, layout), rendered_bytes
                    )
                except OSError as exc:
                    print(f"Output write error: {exc}", file=sys.stderr)
                    return 1
            stdout_payload = None
        else:
            dot_source = format_topology_dot(topo, layout=args.layout)
            try:
                rendered_bytes = compile_dot_bytes(dot_source, args.format)
            except GraphvizError as exc:
                print(f"Graphviz error: {exc}", file=sys.stderr)
                return 1
            if target_path is not None:
                try:
                    _write_output_bytes(target_path, rendered_bytes)
                except OSError as exc:
                    print(f"Output write error: {exc}", file=sys.stderr)
                    return 1
            stdout_payload = (
                rendered_bytes.decode("utf-8")
                if args.format == "svg" and target_path is None
                else None
            )
    elif args.format == "dot" and args.layout == "all":
        target_path = resolve_output_path(
            args.output,
            data_dir=data_dir,
            host=config.host,
            fmt=args.format,
            no_save=args.no_save,
            suffix="topology",
            extensions=_MAP_EXTENSIONS,
        )
        blocks: list[str] = []
        for layout in SUPPORTED_DOT_LAYOUTS:
            dot_text = format_topology_dot(topo, layout=layout)
            blocks.append(f"// layout: {layout}\n{dot_text}")
            if target_path is not None:
                try:
                    _write_output_file(
                        _with_layout_suffix(target_path, layout), dot_text
                    )
                except OSError as exc:
                    print(f"Output write error: {exc}", file=sys.stderr)
                    return 1
        stdout_payload = "\n".join(blocks)
    else:
        rendered_text = _render_map_format(
            topo,
            args.format,
            dot_layout=args.layout,
            show_community=args.show_community,
        )
        target_path = resolve_output_path(
            args.output,
            data_dir=data_dir,
            host=config.host,
            fmt=args.format,
            no_save=args.no_save,
            suffix="topology",
            extensions=_MAP_EXTENSIONS,
        )
        if target_path is not None:
            try:
                _write_output_file(target_path, rendered_text)
            except OSError as exc:
                print(f"Output write error: {exc}", file=sys.stderr)
                return 1
        stdout_payload = (
            None
            if args.format == "html" and target_path is not None
            else rendered_text
        )

    if args.save_per_device:
        devices_dir = data_dir / "devices"
        for dev in topo.devices:
            dev_file = (
                devices_dir
                / f"{_sanitize_filename_component(dev.device_id)}_macs.json"
            )
            try:
                _write_output_file(dev_file, format_json(dev.discovery))
            except OSError as exc:
                print(f"Output write error: {exc}", file=sys.stderr)
                return 1

    if not args.output and stdout_payload is not None:
        sys.stdout.write(stdout_payload)

    return 0


def _run_set_community(args: argparse.Namespace) -> int:
    if args.workers < 1:
        print("Configuration error: --workers must be >= 1", file=sys.stderr)
        return 2
    if args.limit is not None and args.limit < 1:
        print("Configuration error: --limit must be >= 1", file=sys.stderr)
        return 2

    data_dir = _resolve_data_dir(args)
    if args.topology_json:
        topo_path = Path(args.topology_json)
        if not topo_path.is_absolute():
            topo_path = data_dir / topo_path
    else:
        default_host = (os.environ.get("NETMAPPER_HOST") or "").strip()
        if not default_host:
            print(
                "Configuration error: --topology-json is required when NETMAPPER_HOST is unset",
                file=sys.stderr,
            )
            return 2
        topo_path = (
            data_dir / f"{_sanitize_filename_component(default_host)}_topology.json"
        )

    if not topo_path.is_file():
        print(f"Configuration error: topology JSON not found: {topo_path}", file=sys.stderr)
        return 2

    new_community = args.new_community or (
        os.environ.get("NETMAPPER_SNMP_COMMUNITY") or ""
    ).strip()
    if not new_community:
        print(
            "Configuration error: --new-community or NETMAPPER_SNMP_COMMUNITY is required",
            file=sys.stderr,
        )
        return 2

    targets = load_targets_from_topology_json(
        topo_path,
        only_community=args.from_community,
        hosts=args.hosts,
        os_filter=args.os_filter,
        include_unreachable=args.include_unreachable,
        unreachable_only=args.unreachable_only,
    )
    if args.limit is not None:
        targets = targets[: args.limit]
    if not targets:
        print("No matching MikroTik targets found.", file=sys.stderr)
        return 0

    username = args.username or os.environ.get("NETMAPPER_ADMIN_USER") or "admin"
    password = args.password
    if password is None:
        password = os.environ.get("NETMAPPER_ADMIN_PASSWORD")
    if password is None:
        if not sys.stdin.isatty():
            print(
                "Configuration error: --password or NETMAPPER_ADMIN_PASSWORD is required in non-interactive mode",
                file=sys.stderr,
            )
            return 2
        password = getpass.getpass(f"Password for MikroTik user '{username}': ")

    credentials = [AdminCredential(username=username, password=password)]
    for fb_pass in args.fallback_passwords:
        if fb_pass != password:
            credentials.append(AdminCredential(username=username, password=fb_pass))

    results = update_mikrotik_communities(
        targets,
        credentials,
        old_community=args.old_community,
        new_community=new_community,
        apply=args.apply,
        verify=not args.skip_verify,
        workers=args.workers,
        timeout=args.timeout,
        ssh_port=args.ssh_port,
        snmp_port=args.snmp_port,
    )
    sys.stdout.write(format_community_update_report(results, apply=args.apply))
    return 1 if any(r.status == "failed" for r in results) else 0


def _run_web(args: argparse.Namespace) -> int:
    from netmapper.web import create_app

    host = args.host or os.environ.get("NETMAPPER_WEB_HOST") or "0.0.0.0"
    port_raw = (
        args.port
        if args.port is not None
        else int(os.environ.get("NETMAPPER_WEB_PORT") or "5000")
    )
    data_dir = _resolve_data_dir(args)
    env_file = (
        Path(args.env_file)
        if args.env_file
        else Path(os.environ.get("NETMAPPER_ENV_FILE") or "/app/project.env")
    )
    app = create_app(data_dir=data_dir, env_file=env_file)
    app.run(host=host, port=port_raw, threaded=True)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "map":
        return _run_map(args)
    if args.command == "set-community":
        return _run_set_community(args)
    if args.command == "web":
        return _run_web(args)
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
