"""Tests for formatters and CLI entrypoint."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from nettopo.cli import build_parser, main
from nettopo.discovery import DeviceInfo, DiscoveryResult, InterfaceInfo, MacEntry, PortMacs
from nettopo.formatters import format_csv, format_json, format_table
from nettopo.snmp import SnmpTimeoutError


def _sample_result() -> DiscoveryResult:
    device = DeviceInfo(
        host="router.example.com",
        sys_name="core-rtr",
        sys_descr="RouterOS 7.16\nMikroTik",
        sys_object_id=".1.3.6.1.4.1.14988.1",
    )
    port1 = PortMacs(
        interface=InterfaceInfo(
            if_index=2,
            name="ether2",
            descr="ether2",
            alias="Lab-Switch",
            oper_status="up",
            phys_address="00:0c:42:00:00:02",
        ),
        entries=(
            MacEntry(
                mac="00:11:22:33:44:55",
                vlan=10,
                ips=("192.168.10.20", "fe80::1"),
                source="qbridge",
            ),
            MacEntry(
                mac="00:11:22:33:44:66",
                vlan=10,
                ips=(),
                source="qbridge",
            ),
            MacEntry(
                mac="00:11:22:33:44:77",
                vlan=20,
                ips=("192.168.20.30",),
                source="qbridge",
            ),
            MacEntry(
                mac="00:11:22:33:44:88",
                vlan=20,
                ips=(),
                source="qbridge",
            ),
        ),
    )
    port2 = PortMacs(
        interface=InterfaceInfo(
            if_index=10,
            name="ether10",
            descr="ether10",
            alias=None,
            oper_status="down",
            phys_address=None,
        ),
        entries=(),
    )
    return DiscoveryResult(
        device=device,
        ports=(port1, port2),
        sources_used=("qbridge",),
    )


def test_format_table_detailed_and_summary() -> None:
    res = _sample_result()
    detailed = format_table(res, summary=False)
    assert "Host        : router.example.com" in detailed
    assert "Device      : core-rtr" in detailed
    assert "Description : RouterOS 7.16 MikroTik" in detailed
    assert "Summary     : 2 port(s), 4 unique MAC(s)" in detailed
    assert "ether2" in detailed
    assert "Lab-Switch" in detailed
    assert "192.168.10.20, fe80::1" in detailed
    assert "ether10" in detailed

    summary = format_table(res, summary=True)
    assert "MAC Count" in summary
    assert "Sample MACs" in summary
    assert "+1 more" in summary
    assert "ether10" in summary

    empty = DiscoveryResult(
        device=res.device, ports=(), sources_used=()
    )
    assert "no matching ports" in format_table(empty)


def test_format_json_roundtrip() -> None:
    res = _sample_result()
    data = json.loads(format_json(res))
    assert data["device"]["host"] == "router.example.com"
    assert data["device"]["sys_name"] == "core-rtr"
    assert data["sources_used"] == ["qbridge"]
    assert data["summary"] == {
        "port_count": 2,
        "unique_mac_count": 4,
        "entry_count": 4,
    }
    assert len(data["ports"]) == 2
    assert data["ports"][0]["name"] == "ether2"
    assert data["ports"][0]["mac_count"] == 4
    assert data["ports"][0]["entries"][0]["ips"] == ["192.168.10.20", "fe80::1"]
    assert data["ports"][1]["entries"] == []


def test_format_csv_rows() -> None:
    res = _sample_result()
    rendered = format_csv(res)
    rows = list(csv.reader(io.StringIO(rendered)))
    assert rows[0] == [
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
    assert len(rows) == 6  # header + 4 entries on ether2 + 1 empty row on ether10
    assert rows[1] == [
        "router.example.com",
        "2",
        "ether2",
        "Lab-Switch",
        "up",
        "10",
        "00:11:22:33:44:55",
        "192.168.10.20;fe80::1",
        "qbridge",
    ]
    assert rows[5] == [
        "router.example.com",
        "10",
        "ether10",
        "",
        "down",
        "",
        "",
        "",
        "",
    ]


def test_cli_parser_and_exit_codes(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    parser = build_parser()
    args = parser.parse_args(
        ["macs", "--host", "rtr.example.com", "--community", "pub", "--summary"]
    )
    assert args.command == "macs"
    assert args.host == "rtr.example.com"
    assert args.summary is True

    # Missing host -> exit 2
    monkeypatch.delenv("NETTOPO_HOST", raising=False)
    monkeypatch.delenv("NETTOPO_SNMP_COMMUNITY", raising=False)
    rc = main(["macs"])
    assert rc == 2
    assert "Configuration error" in capsys.readouterr().err

    # SNMP error -> exit 1
    with patch("nettopo.cli.discover_port_macs", side_effect=SnmpTimeoutError("timed out")):
        rc_snmp = main(["macs", "--host", "rtr.example.com", "--community", "pub"])
    assert rc_snmp == 1
    assert "SNMP error: timed out" in capsys.readouterr().err

    # Success with JSON output file and --debug secret redaction
    out_file = tmp_path / "macs.json"
    with patch("nettopo.cli.discover_port_macs", return_value=_sample_result()):
        rc_ok = main(
            [
                "macs",
                "--host",
                "rtr.example.com",
                "--community",
                "VerySecretComm",
                "--format",
                "json",
                "--output",
                str(out_file),
                "--debug",
            ]
        )
    assert rc_ok == 0
    err_out = capsys.readouterr().err
    assert "VerySecretComm" not in err_out
    assert "***" in err_out
    assert json.loads(out_file.read_text(encoding="utf-8"))["summary"]["unique_mac_count"] == 4
