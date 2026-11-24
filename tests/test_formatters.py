"""Tests for formatters and CLI entrypoint."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from netmapper.cli import build_parser, main
from netmapper.discovery import DeviceInfo, DiscoveryResult, InterfaceInfo, MacEntry, PortMacs
from netmapper.formatters import format_csv, format_json, format_table
from netmapper.map_formatters import GraphvizError
from netmapper.snmp import SnmpTimeoutError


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
    monkeypatch.delenv("NETMAPPER_HOST", raising=False)
    monkeypatch.delenv("NETMAPPER_SNMP_COMMUNITY", raising=False)
    rc = main(["macs"])
    assert rc == 2
    assert "Configuration error" in capsys.readouterr().err

    # SNMP error -> exit 1
    with patch("netmapper.cli.discover_port_macs", side_effect=SnmpTimeoutError("timed out")):
        rc_snmp = main(["macs", "--host", "rtr.example.com", "--community", "pub"])
    assert rc_snmp == 1
    assert "SNMP error: timed out" in capsys.readouterr().err

    # Success with absolute --output file and --debug secret redaction
    monkeypatch.setenv("NETMAPPER_DATA_DIR", str(tmp_path))
    out_file = tmp_path / "macs.json"
    with patch("netmapper.cli.discover_port_macs", return_value=_sample_result()):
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
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "VerySecretComm" not in captured.err
    assert "***" in captured.err
    assert f"Saved output to {out_file}" in captured.err
    assert json.loads(out_file.read_text(encoding="utf-8"))["summary"]["unique_mac_count"] == 4


def test_cli_auto_dump_relative_output_no_save_and_ipv6_sanitization(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    data_dir = tmp_path / "data"
    monkeypatch.setenv("NETMAPPER_DATA_DIR", str(data_dir))

    # 1. Default auto-dump across table, json, and csv formats
    for fmt, ext in (("table", "txt"), ("json", "json"), ("csv", "csv")):
        with patch("netmapper.cli.discover_port_macs", return_value=_sample_result()):
            rc = main(
                [
                    "macs",
                    "--host",
                    "rtr.example.com",
                    "--community",
                    "pub",
                    "--format",
                    fmt,
                ]
            )
        assert rc == 0
        captured = capsys.readouterr()
        expected = data_dir / f"rtr.example.com_macs.{ext}"
        assert expected.is_file()
        assert captured.out == expected.read_text(encoding="utf-8")
        assert f"Saved output to {expected}" in captured.err

    # 2. Relative -o resolves inside data_dir without printing to stdout
    with patch("netmapper.cli.discover_port_macs", return_value=_sample_result()):
        rc_rel = main(
            [
                "macs",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--format",
                "json",
                "-o",
                "sub/custom.json",
            ]
        )
    assert rc_rel == 0
    captured_rel = capsys.readouterr()
    rel_file = data_dir / "sub" / "custom.json"
    assert rel_file.is_file()
    assert captured_rel.out == ""
    assert f"Saved output to {rel_file}" in captured_rel.err

    # 3. --no-save writes only to stdout and creates no files
    no_save_dir = tmp_path / "nosave"
    with patch("netmapper.cli.discover_port_macs", return_value=_sample_result()):
        rc_ns = main(
            [
                "macs",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--data-dir",
                str(no_save_dir),
                "--no-save",
            ]
        )
    assert rc_ns == 0
    captured_ns = capsys.readouterr()
    assert "core-rtr" in captured_ns.out
    assert "Saved output" not in captured_ns.err
    assert not no_save_dir.exists()

    # 4. IPv6 host sanitizes colons out of generated filename
    ipv6_dir = tmp_path / "ipv6"
    with patch("netmapper.cli.discover_port_macs", return_value=_sample_result()):
        rc_v6 = main(
            [
                "macs",
                "--host",
                "2001:db8::1",
                "--community",
                "pub",
                "--format",
                "json",
                "--data-dir",
                str(ipv6_dir),
            ]
        )
    assert rc_v6 == 0
    capsys.readouterr()
    files = list(ipv6_dir.iterdir())
    assert len(files) == 1
    assert ":" not in files[0].name
    assert files[0].name == "2001_db8_1_macs.json"


def test_cli_map_formats_per_device_and_validation(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    from netmapper.topology import CrawledDevice, TopologyLink, TopologyMap

    sample_res = _sample_result()
    sample_topo = TopologyMap(
        seed_host="rtr.example.com",
        seed_device_id="core-rtr",
        devices=(
            CrawledDevice(
                device_id="core-rtr",
                mgmt_ip="rtr.example.com",
                all_ips=("rtr.example.com",),
                chassis_mac="00:0c:42:00:00:02",
                own_macs=frozenset({"00:0c:42:00:00:02"}),
                role="router",
                discovery=sample_res,
                neighbors=(),
                depth=0,
            ),
        ),
        links=(TopologyLink("core-rtr", "ether2", "sw1", "SFP1", "fdb"),),
        unmanaged_segments=(),
        unreachable=(),
    )

    # Missing host -> exit 2
    monkeypatch.delenv("NETMAPPER_HOST", raising=False)
    monkeypatch.delenv("NETMAPPER_SNMP_COMMUNITY", raising=False)
    assert main(["map"]) == 2
    assert "Configuration error" in capsys.readouterr().err

    # Invalid --max-devices or negative --max-depth -> exit 2
    assert main(["map", "--host", "rtr.example.com", "--community", "pub", "--max-devices", "0"]) == 2
    assert "Configuration error" in capsys.readouterr().err
    assert main(["map", "--host", "rtr.example.com", "--community", "pub", "--max-depth", "-1"]) == 2
    assert "Configuration error" in capsys.readouterr().err

    # --format all + --save-per-device writes 6 topology files (including svg/pdf) + devices/*.json
    data_dir = tmp_path / "mapdata"
    monkeypatch.setenv("NETMAPPER_DATA_DIR", str(data_dir))
    with patch("netmapper.cli.crawl_topology", return_value=sample_topo):
        rc = main(
            [
                "map",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--format",
                "all",
                "--save-per-device",
            ]
        )
    assert rc == 0
    captured = capsys.readouterr()
    assert "Topology Tree" in captured.out
    for ext in ("txt", "json", "mmd", "dot", "html", "svg", "pdf"):
        assert (data_dir / f"rtr.example.com_topology.{ext}").is_file()
    assert "<!DOCTYPE html>" in (data_dir / "rtr.example.com_topology.html").read_text(encoding="utf-8")
    assert "<svg" in (data_dir / "rtr.example.com_topology.svg").read_text(encoding="utf-8")
    assert (data_dir / "rtr.example.com_topology.pdf").read_bytes().startswith(b"%PDF-")
    assert f"Saved output to {data_dir / 'rtr.example.com_topology.svg'}" in captured.err
    assert f"Saved output to {data_dir / 'rtr.example.com_topology.pdf'}" in captured.err
    assert (data_dir / "devices" / "core-rtr_macs.json").is_file()

    # Relative -o with --format all uses custom stem (stripping known suffixes) and suppresses stdout
    with patch("netmapper.cli.crawl_topology", return_value=sample_topo):
        rc_stem = main(
            [
                "map",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--format",
                "all",
                "-o",
                "campus",
            ]
        )
    assert rc_stem == 0
    assert capsys.readouterr().out == ""
    for ext in ("txt", "json", "mmd", "dot", "html", "svg", "pdf"):
        assert (data_dir / f"campus.{ext}").is_file()

    with patch("netmapper.cli.crawl_topology", return_value=sample_topo):
        rc_pdf_suffix = main(
            [
                "map",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--format",
                "all",
                "-o",
                "sub/campus.pdf",
            ]
        )
    assert rc_pdf_suffix == 0
    assert capsys.readouterr().out == ""
    for ext in ("txt", "json", "mmd", "dot", "html", "svg", "pdf"):
        assert (data_dir / "sub" / f"campus.{ext}").is_file()

    # Standalone --format svg saves file with empty stdout; --no-save prints SVG to stdout
    svg_dir = tmp_path / "map_svg"
    with patch("netmapper.cli.crawl_topology", return_value=sample_topo):
        rc_svg = main(
            [
                "map",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--format",
                "svg",
                "--data-dir",
                str(svg_dir),
            ]
        )
    assert rc_svg == 0
    captured_svg = capsys.readouterr()
    assert captured_svg.out == ""
    assert "<svg" in (svg_dir / "rtr.example.com_topology.svg").read_text(encoding="utf-8")
    assert f"Saved output to {svg_dir / 'rtr.example.com_topology.svg'}" in captured_svg.err

    svg_nosave_dir = tmp_path / "map_svg_nosave"
    with patch("netmapper.cli.crawl_topology", return_value=sample_topo):
        rc_svg_ns = main(
            [
                "map",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--format",
                "svg",
                "--data-dir",
                str(svg_nosave_dir),
                "--no-save",
            ]
        )
    assert rc_svg_ns == 0
    assert "<svg" in capsys.readouterr().out
    assert not svg_nosave_dir.exists()

    # Standalone --format pdf saves valid PDF with empty stdout; --no-save without -o fails with 2
    pdf_dir = tmp_path / "map_pdf"
    with patch("netmapper.cli.crawl_topology", return_value=sample_topo):
        rc_pdf = main(
            [
                "map",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--format",
                "pdf",
                "--data-dir",
                str(pdf_dir),
            ]
        )
    assert rc_pdf == 0
    captured_pdf = capsys.readouterr()
    assert captured_pdf.out == ""
    assert (pdf_dir / "rtr.example.com_topology.pdf").read_bytes().startswith(b"%PDF-")
    assert f"Saved output to {pdf_dir / 'rtr.example.com_topology.pdf'}" in captured_pdf.err

    assert (
        main(
            [
                "map",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--format",
                "pdf",
                "--no-save",
            ]
        )
        == 2
    )
    assert "Configuration error" in capsys.readouterr().err

    # Graphviz failure in --format all or standalone --format svg exits with 1
    with (
        patch("netmapper.cli.crawl_topology", return_value=sample_topo),
        patch("netmapper.cli.compile_dot_file", side_effect=GraphvizError("dot failed")),
    ):
        rc_gv_all = main(
            [
                "map",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--format",
                "all",
                "--data-dir",
                str(tmp_path / "gv_err_all"),
            ]
        )
    assert rc_gv_all == 1
    assert "Graphviz error: dot failed" in capsys.readouterr().err

    with (
        patch("netmapper.cli.crawl_topology", return_value=sample_topo),
        patch("netmapper.cli.compile_dot_bytes", side_effect=GraphvizError("dot crashed")),
    ):
        rc_gv_single = main(
            [
                "map",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--format",
                "svg",
                "--data-dir",
                str(tmp_path / "gv_err_svg"),
            ]
        )
    assert rc_gv_single == 1
    assert "Graphviz error: dot crashed" in capsys.readouterr().err

    # --no-save writes only stdout; non-debug progress prints to stderr
    no_save_dir = tmp_path / "map_nosave"
    with patch("netmapper.cli.crawl_topology", return_value=sample_topo) as mock_ns_crawl:
        rc_ns = main(
            [
                "map",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--format",
                "mermaid",
                "--data-dir",
                str(no_save_dir),
                "--no-save",
            ]
        )
    assert rc_ns == 0
    captured_ns = capsys.readouterr()
    assert captured_ns.out.startswith("flowchart LR\n")
    assert mock_ns_crawl.call_args.kwargs["show_progress"] is True
    assert not no_save_dir.exists()

    # Repeatable --mac forwards normalized (mac, label) pairs and rejects invalid MACs upfront
    with patch("netmapper.cli.crawl_topology", return_value=sample_topo) as mock_crawl:
        rc_mac = main(
            [
                "map",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--no-save",
                "--mac",
                "00:80:91:00:00:01=Toshiba",
                "--mac",
                "0080.9100.0001",
            ]
        )
    assert rc_mac == 0
    capsys.readouterr()
    assert mock_crawl.call_args.kwargs["target_macs"] == [
        ("00:80:91:00:00:01", "Toshiba"),
        ("00:80:91:00:00:01", None),
    ]

    with patch("netmapper.cli.crawl_topology") as mock_bad_crawl:
        rc_bad_mac = main(
            [
                "map",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--mac",
                "bad-mac",
            ]
        )
    assert rc_bad_mac == 2
    assert "Configuration error" in capsys.readouterr().err
    mock_bad_crawl.assert_not_called()

    # --layout twopi switches Graphviz DOT output from default rankdir=LR to concentric twopi
    with patch("netmapper.cli.crawl_topology", return_value=sample_topo):
        rc_layout = main(
            [
                "map",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--format",
                "dot",
                "--layout",
                "twopi",
                "--no-save",
            ]
        )
    assert rc_layout == 0
    assert 'layout="twopi";' in capsys.readouterr().out

    # Standalone --format html saves file quietly; --no-save writes HTML to stdout
    html_dir = tmp_path / "map_html"
    with patch("netmapper.cli.crawl_topology", return_value=sample_topo):
        rc_html = main(
            [
                "map",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--format",
                "html",
                "--data-dir",
                str(html_dir),
            ]
        )
    assert rc_html == 0
    captured_html = capsys.readouterr()
    assert captured_html.out == ""
    assert "<!DOCTYPE html>" in (html_dir / "rtr.example.com_topology.html").read_text(encoding="utf-8")

    with patch("netmapper.cli.crawl_topology", return_value=sample_topo):
        rc_html_ns = main(
            [
                "map",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--format",
                "html",
                "--no-save",
            ]
        )
    assert rc_html_ns == 0
    assert capsys.readouterr().out.startswith("<!DOCTYPE html>\n")


def test_cli_macs_fallback_community_retries_on_timeout(capsys) -> None:
    from netmapper.snmp import SnmpTimeoutError

    seen_communities: list[str | None] = []

    def _fake_discover(client, **kwargs):
        seen_communities.append(client.config.community)
        if client.config.community == "public":
            raise SnmpTimeoutError("Timed out")
        return _sample_result()

    with patch("netmapper.cli.discover_port_macs", side_effect=_fake_discover):
        rc = main(
            [
                "macs",
                "--host",
                "10.0.0.2",
                "--community",
                "public",
                "--fallback-community",
                "alt-comm",
                "--no-save",
            ]
        )
    assert rc == 0
    assert seen_communities == ["public", "alt-comm"]
    assert "core-rtr" in capsys.readouterr().out


def test_cli_map_probe_arp_vendor_implies_probe_arp(tmp_path: Path) -> None:
    from netmapper.topology import TopologyMap

    empty_topo = TopologyMap(
        seed_host="rtr.example.com",
        seed_device_id="rtr.example.com",
        devices=(),
        links=(),
        unmanaged_segments=(),
        unreachable=(),
    )
    with patch("netmapper.cli.crawl_topology", return_value=empty_topo) as mock_crawl:
        rc = main(
            [
                "map",
                "--host",
                "rtr.example.com",
                "--community",
                "pub",
                "--probe-arp-vendor",
                "mikrotik,ubiquiti",
                "--probe-arp-vendor",
                "tp-link",
                "--no-save",
            ]
        )
    assert rc == 0
    assert mock_crawl.call_args.kwargs["probe_arp"] is True
    assert mock_crawl.call_args.kwargs["probe_arp_vendors"] == [
        "mikrotik,ubiquiti",
        "tp-link",
    ]
