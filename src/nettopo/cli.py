"""Command-line entrypoint for nettopo."""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from nettopo import __version__
from nettopo.config import ConfigError, load_snmp_config
from nettopo.discovery import SUPPORTED_DISCOVERY_SOURCES, discover_port_macs
from nettopo.formatters import format_csv, format_json, format_table
from nettopo.snmp import NetSnmpClient, SnmpError

DEFAULT_DATA_DIR = "/app/data"
_FORMAT_EXTENSIONS = {"table": "txt", "json": "json", "csv": "csv"}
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
) -> Path | None:
    """Resolve destination path in data_dir for automatic or explicit dumps."""
    if output:
        candidate = Path(output)
        return candidate if candidate.is_absolute() else data_dir / candidate
    if no_save:
        return None
    ext = _FORMAT_EXTENSIONS[fmt]
    safe_host = _sanitize_filename_component(host)
    return data_dir / f"{safe_host}_macs.{ext}"


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI parser for nettopo."""
    parser = argparse.ArgumentParser(
        prog="nettopo",
        description="SNMP network topology and per-port MAC address discovery CLI",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)
    macs = subparsers.add_parser(
        "macs",
        help="Discover MAC addresses per port on a router or switch via SNMP",
    )

    snmp_group = macs.add_argument_group("SNMP connection overrides (default: project.env / env)")
    snmp_group.add_argument("--host", help="Target hostname or IP (NETTOPO_HOST)")
    snmp_group.add_argument("--port", type=int, help="SNMP UDP port (NETTOPO_SNMP_PORT)")
    snmp_group.add_argument(
        "--snmp-version",
        choices=["2c", "3"],
        help="SNMP version: 2c or 3 (NETTOPO_SNMP_VERSION)",
    )
    snmp_group.add_argument("--community", help="SNMPv2c community (NETTOPO_SNMP_COMMUNITY)")
    snmp_group.add_argument("--v3-user", help="SNMPv3 security name (NETTOPO_SNMP_V3_USER)")
    snmp_group.add_argument(
        "--v3-level",
        choices=["noAuthNoPriv", "authNoPriv", "authPriv"],
        help="SNMPv3 security level (NETTOPO_SNMP_V3_LEVEL)",
    )
    snmp_group.add_argument(
        "--v3-auth-proto",
        help="SNMPv3 auth protocol, e.g. SHA-256 (NETTOPO_SNMP_V3_AUTH_PROTOCOL)",
    )
    snmp_group.add_argument(
        "--v3-auth-pass",
        help="SNMPv3 auth passphrase (NETTOPO_SNMP_V3_AUTH_PASS)",
    )
    snmp_group.add_argument(
        "--v3-priv-proto",
        help="SNMPv3 priv protocol, e.g. AES (NETTOPO_SNMP_V3_PRIV_PROTOCOL)",
    )
    snmp_group.add_argument(
        "--v3-priv-pass",
        help="SNMPv3 priv passphrase (NETTOPO_SNMP_V3_PRIV_PASS)",
    )
    snmp_group.add_argument(
        "--v3-context",
        help="Optional SNMPv3 context name (NETTOPO_SNMP_V3_CONTEXT)",
    )
    snmp_group.add_argument(
        "--timeout", type=float, help="SNMP timeout in seconds (NETTOPO_SNMP_TIMEOUT)"
    )
    snmp_group.add_argument(
        "--retries", type=int, help="SNMP retry count (NETTOPO_SNMP_RETRIES)"
    )
    snmp_group.add_argument(
        "--max-repetitions",
        type=int,
        help="snmpbulkwalk max-repetitions (NETTOPO_SNMP_MAX_REPETITIONS)",
    )
    snmp_group.add_argument(
        "--walk-mode",
        choices=["bulk", "next"],
        help="SNMP walk method: bulk or next (NETTOPO_SNMP_WALK_MODE)",
    )
    snmp_group.add_argument(
        "--env-file",
        help="Explicit KEY=VALUE env file path (container env from project.env is used by default)",
    )

    disc_group = macs.add_argument_group("Discovery and output options")
    disc_group.add_argument(
        "--source",
        choices=sorted(SUPPORTED_DISCOVERY_SOURCES),
        default="auto",
        help="Discovery source correlation mode (default: auto)",
    )
    disc_group.add_argument(
        "--format",
        choices=["table", "json", "csv"],
        default="table",
        help="Output format (default: table)",
    )
    disc_group.add_argument(
        "--summary",
        action="store_true",
        help="Show one compact summary row per port with MAC count (table format)",
    )
    disc_group.add_argument(
        "--port-filter",
        help="Filter ports by substring or glob pattern against name, descr, or alias",
    )
    disc_group.add_argument(
        "--include-empty-ports",
        action="store_true",
        help="Include ports with zero observed MAC addresses",
    )
    disc_group.add_argument(
        "--include-self",
        action="store_true",
        help="Include the device's own local/self MAC addresses",
    )
    disc_group.add_argument(
        "--data-dir",
        help="Output directory inside container (default: NETTOPO_DATA_DIR or /app/data)",
    )
    disc_group.add_argument(
        "--no-save",
        action="store_true",
        help="Print to stdout without saving a file into the data directory",
    )
    disc_group.add_argument(
        "-o",
        "--output",
        help="Filename inside data-dir (e.g. macs.json) or absolute file path",
    )
    disc_group.add_argument(
        "--debug",
        action="store_true",
        help="Print MIB probe diagnostics to stderr (credentials are redacted)",
    )

    return parser


def _run_macs(args: argparse.Namespace) -> int:
    overrides = {
        "host": args.host,
        "port": args.port,
        "version": args.snmp_version,
        "community": args.community,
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
    try:
        config = load_snmp_config(overrides=overrides, env_file=args.env_file)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    if args.debug:
        print(f"[debug] config: {config!r}", file=sys.stderr)

    client = NetSnmpClient(config, debug=args.debug)
    try:
        result = discover_port_macs(
            client,
            source=args.source,
            include_empty_ports=args.include_empty_ports,
            include_self=args.include_self,
            port_filter=args.port_filter,
            debug=args.debug,
        )
    except SnmpError as exc:
        print(f"SNMP error: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        rendered = format_json(result)
    elif args.format == "csv":
        rendered = format_csv(result)
    else:
        rendered = format_table(result, summary=args.summary)

    data_dir = Path(
        args.data_dir or os.environ.get("NETTOPO_DATA_DIR") or DEFAULT_DATA_DIR
    )
    target_path = resolve_output_path(
        args.output,
        data_dir=data_dir,
        host=config.host,
        fmt=args.format,
        no_save=args.no_save,
    )
    if target_path is not None:
        try:
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"Output write error: {exc}", file=sys.stderr)
            return 1
        print(f"Saved output to {target_path}", file=sys.stderr)

    if not args.output:
        sys.stdout.write(rendered)

    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "macs":
        return _run_macs(args)
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
