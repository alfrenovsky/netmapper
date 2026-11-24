"""Tests for bulk MikroTik community updater (RouterOS SSH & SwOS HTTP)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import paramiko
import pytest

from netmapper.cli import main
from netmapper.mikrotik import (
    AdminCredential,
    MikroTikTarget,
    decode_swos_string,
    detect_mikrotik_os,
    format_community_update_report,
    load_targets_from_topology_json,
    parse_and_update_swos_snmp_payload,
    update_mikrotik_communities,
)
from netmapper.snmp import SnmpVarBind


def test_detect_mikrotik_os_and_load_targets(tmp_path: Path) -> None:
    assert detect_mikrotik_os(sys_object_id=".1.3.6.1.4.1.14988.2") == "swos"
    assert detect_mikrotik_os(model="CSS326-24G-2S+") == "swos"
    assert detect_mikrotik_os(sys_object_id=".1.3.6.1.4.1.14988.1", model="RB1100x4") == "routeros"

    topo_file = tmp_path / "topo.json"
    topo_file.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "device_id": "CORE",
                        "mgmt_ip": "10.0.1.1",
                        "vendor": "MikroTik",
                        "model": "CSS326-24G-2S+",
                        "sys_object_id": ".1.3.6.1.4.1.14988.2",
                        "sys_descr": "SwOS",
                        "snmp_community": "public",
                    },
                    {
                        "device_id": "MainRouter",
                        "mgmt_ip": "10.0.0.1",
                        "vendor": "MikroTik",
                        "model": "RB1100x4",
                        "sys_object_id": ".1.3.6.1.4.1.14988.1",
                        "sys_descr": "RouterOS RB1100x4",
                        "snmp_community": "newcomm",
                    },
                    {
                        "device_id": "CiscoSW",
                        "mgmt_ip": "10.0.0.99",
                        "vendor": "Cisco",
                        "model": "WS-C2960",
                        "sys_object_id": ".1.3.6.1.4.1.9.1",
                        "snmp_community": "public",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    all_mt = load_targets_from_topology_json(topo_file)
    assert [(t.device_id, t.os_kind) for t in all_mt] == [
        ("CORE", "swos"),
        ("MainRouter", "routeros"),
    ]

    only_pub = load_targets_from_topology_json(topo_file, only_community="public")
    assert [t.device_id for t in only_pub] == ["CORE"]

    only_ros = load_targets_from_topology_json(topo_file, os_filter="routeros")
    assert [t.device_id for t in only_ros] == ["MainRouter"]


def test_swos_payload_decode_and_update() -> None:
    # "public" in hex = 7075626c6963, "newcomm" in hex = 6e6577636f6d6d
    assert decode_swos_string("7075626c6963") == "public"
    body = "{en:0x01,com:'7075626c6963',ci:'737570706f7274'}"
    current, updated, mode = parse_and_update_swos_snmp_payload(body, "newcomm")
    assert current == "public"
    assert mode == "hex"
    assert updated == "{en:0x01,com:'6e6577636f6d6d',ci:'737570706f7274'}"


def test_update_swos_and_routeros_dry_run_and_apply() -> None:
    targets = [
        MikroTikTarget("CORE", "10.0.1.1", "swos", "CSS326-24G-2S+", "public"),
        MikroTikTarget("RTR", "10.0.0.1", "routeros", "RB1100x4", "public"),
    ]
    creds = [AdminCredential("admin", "secret")]

    # Fake SwOS HTTP session
    swos_state = {"body": "{en:0x01,com:'7075626c6963',ci:''}", "posts": []}

    class FakeResp:
        def __init__(self, status_code: int, text: str = "") -> None:
            self.status_code = status_code
            self.ok = 200 <= status_code < 300
            self.text = text

    class FakeSession:
        def get(self, url: str, auth=None, timeout=None):  # type: ignore[no-untyped-def]
            return FakeResp(200, swos_state["body"])

        def post(self, url: str, data=None, auth=None, timeout=None):  # type: ignore[no-untyped-def]
            text = data.decode("utf-8") if isinstance(data, bytes) else str(data)
            swos_state["posts"].append(text)
            swos_state["body"] = text
            return FakeResp(200, "")

    # Fake RouterOS SSH client
    ssh_commands: list[str] = []

    class FakeChannel:
        def recv_exit_status(self) -> int:
            return 0

    class FakeStream:
        def __init__(self, data: bytes) -> None:
            self._data = data
            self.channel = FakeChannel()

        def read(self) -> bytes:
            return self._data

    class FakeSSHClient:
        def set_missing_host_key_policy(self, policy) -> None:  # type: ignore[no-untyped-def]
            pass

        def connect(self, **kwargs) -> None:  # type: ignore[no-untyped-def]
            pass

        def exec_command(self, cmd: str, timeout=None):  # type: ignore[no-untyped-def]
            ssh_commands.append(cmd)
            if cmd == "/snmp print":
                out = b"          enabled: yes\n"
            elif "print" in cmd:
                out = b' 0 * name="public" addresses=::/0 security=none\n'
            else:
                out = b""
            return (MagicMock(), FakeStream(out), FakeStream(b""))

        def close(self) -> None:
            pass

    class FakeSnmpClient:
        def __init__(self, cfg) -> None:  # type: ignore[no-untyped-def]
            self.cfg = cfg

        def get(self, oids):  # type: ignore[no-untyped-def]
            if self.cfg.community == "newcomm":
                return [SnmpVarBind(oids[0], "OID", ".1.3.6.1.4.1.14988.1")]
            return []

    # 1. Dry-run makes no writes
    dry_results = update_mikrotik_communities(
        targets,
        creds,
        old_community="public",
        new_community="newcomm",
        apply=False,
        session_factory=FakeSession,
        ssh_client_factory=FakeSSHClient,
        snmp_client_factory=FakeSnmpClient,
    )
    assert [r.status for r in dry_results] == ["dry_run", "dry_run"]
    assert swos_state["posts"] == []
    assert ssh_commands == ["/snmp print", "/snmp community print terse"]

    # 2. Apply updates both and verifies via SNMP
    ssh_commands.clear()
    apply_results = update_mikrotik_communities(
        targets,
        creds,
        old_community="public",
        new_community="newcomm",
        apply=True,
        verify=True,
        session_factory=FakeSession,
        ssh_client_factory=FakeSSHClient,
        snmp_client_factory=FakeSnmpClient,
    )
    assert [r.status for r in apply_results] == ["updated", "updated"]
    assert [r.verified for r in apply_results] == [True, True]
    assert len(swos_state["posts"]) == 1
    assert "6e6577636f6d6d" in swos_state["posts"][0]
    assert ssh_commands == [
        "/snmp print",
        "/snmp community print terse",
        '/snmp community set [find name="public"] name="newcomm"',
    ]

    report = format_community_update_report(apply_results, apply=True)
    assert "Mode    : APPLY" in report
    assert "updated: 2" in report


def test_cli_set_community_missing_topology_returns_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("NETMAPPER_HOST", raising=False)
    rc = main(
        [
            "set-community",
            "--topology-json",
            str(tmp_path / "missing.json"),
            "--new-community",
            "newcomm",
            "--password",
            "secret",
        ]
    )
    assert rc == 2


def test_unreachable_mikrotiks_enable_snmp_and_env_default_community(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    topo_file = tmp_path / "topo.json"
    topo_file.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "device_id": "MainRouter",
                        "mgmt_ip": "10.0.0.1",
                        "vendor": "MikroTik",
                        "model": "RB1100x4",
                        "sys_object_id": ".1.3.6.1.4.1.14988.1",
                        "snmp_community": "newcomm",
                    }
                ],
                "unreachable": [
                    {
                        "name": "SW-DTICS",
                        "host": "10.65.0.4",
                        "platform": "MikroTik 2.18",
                        "protocol": "mndp",
                    },
                    {
                        "name": "AP-FLOOR-1",
                        "host": "10.0.1.3",
                        "platform": "MikroTik 7.20.2 (stable)",
                        "protocol": "mndp",
                    },
                    {
                        "name": "Printer",
                        "host": "10.0.1.99",
                        "platform": "Toshiba",
                        "protocol": "lldp",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    unreach = load_targets_from_topology_json(topo_file, unreachable_only=True)
    assert [(t.device_id, t.mgmt_ip, t.os_kind) for t in unreach] == [
        ("SW-DTICS", "10.65.0.4", "swos"),
        ("AP-FLOOR-1", "10.0.1.3", "routeros"),
    ]

    swos_posts: list[str] = []

    class FakeResp:
        def __init__(self, status_code: int, text: str = "") -> None:
            self.status_code = status_code
            self.ok = 200 <= status_code < 300
            self.text = text

    class FakeSession:
        def get(self, url: str, auth=None, timeout=None):  # type: ignore[no-untyped-def]
            return FakeResp(200, "{en:0x00,com:'',ci:''}")

        def post(self, url: str, data=None, auth=None, timeout=None):  # type: ignore[no-untyped-def]
            swos_posts.append(data.decode("utf-8"))
            return FakeResp(200, "")

    ssh_cmds: list[str] = []

    class FakeChannel:
        def recv_exit_status(self) -> int:
            return 0

    class FakeStream:
        def __init__(self, data: bytes) -> None:
            self._data = data
            self.channel = FakeChannel()

        def read(self) -> bytes:
            return self._data

    class FakeSSHClient:
        def set_missing_host_key_policy(self, policy) -> None:  # type: ignore[no-untyped-def]
            pass

        def connect(self, **kwargs) -> None:  # type: ignore[no-untyped-def]
            pass

        def exec_command(self, cmd: str, timeout=None):  # type: ignore[no-untyped-def]
            ssh_cmds.append(cmd)
            if cmd == "/snmp print":
                return (MagicMock(), FakeStream(b"  enabled: no\n"), FakeStream(b""))
            return (MagicMock(), FakeStream(b""), FakeStream(b""))

        def close(self) -> None:
            pass

    results = update_mikrotik_communities(
        unreach,
        [AdminCredential("admin", "secret")],
        new_community="newcomm",
        apply=True,
        verify=False,
        session_factory=FakeSession,
        ssh_client_factory=FakeSSHClient,
    )
    assert [r.status for r in results] == ["updated", "updated"]
    assert swos_posts == ["{en:0x01,com:'6e6577636f6d6d',ci:''}"]
    assert "/snmp set enabled=yes" in ssh_cmds
    assert '/snmp community add name="newcomm"' in ssh_cmds

    # Unconditional SwOS update even when current com is an arbitrary other string
    class OtherComSession:
        def get(self, url: str, auth=None, timeout=None):  # type: ignore[no-untyped-def]
            return FakeResp(200, "{en:0x01,com:'6f74686572',ci:''}")  # 'other'

        def post(self, url: str, data=None, auth=None, timeout=None):  # type: ignore[no-untyped-def]
            return FakeResp(200, "")

    uncond = update_mikrotik_communities(
        [MikroTikTarget("SW-OTHER", "10.65.0.99", "swos")],
        [AdminCredential("admin", "secret")],
        new_community="newcomm",
        apply=True,
        verify=False,
        session_factory=OtherComSession,
    )
    assert uncond[0].status == "updated"

    # CLI defaults --new-community from NETMAPPER_SNMP_COMMUNITY
    monkeypatch.setenv("NETMAPPER_SNMP_COMMUNITY", "newcomm")
    monkeypatch.setenv("NETMAPPER_HOST", "router.example.com")
    rc = main(
        [
            "set-community",
            "--topology-json",
            str(topo_file),
            "--unreachable-only",
            "--host",
            "10.99.99.99",
            "--password",
            "secret",
        ]
    )
    assert rc == 0
