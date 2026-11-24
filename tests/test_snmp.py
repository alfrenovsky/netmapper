"""Tests for net-snmp client wrapper and output parsing."""

from __future__ import annotations

import stat
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from netmapper.config import SnmpConfig
from netmapper.snmp import (
    NetSnmpClient,
    SnmpAuthError,
    SnmpError,
    SnmpTimeoutError,
    SnmpToolMissingError,
    SnmpVarBind,
    build_snmp_conf,
    format_agent_target,
    parse_snmp_output,
)


def test_parse_snmp_output_single_and_multiline_and_sentinels() -> None:
    raw = "\n".join(
        [
            '.1.3.6.1.2.1.1.1.0 = STRING: "Cisco IOS Software, C2960',
            "Technical Support: http://www.cisco.com/techsupport",
            'Copyright (c) 1986-2017"',
            ".1.3.6.1.2.1.1.2.0 = OID: .1.3.6.1.4.1.9.1.716",
            '.1.3.6.1.2.1.1.5.0 = STRING: "core-gw-01"',
            ".1.3.6.1.2.1.2.2.1.8.1 = INTEGER: 1",
            ".1.3.6.1.2.1.2.2.1.6.1 = Hex-STRING: 00 11 22 33 44 55 ",
            ".1.3.6.1.2.1.17.7.1.2.2.1.2 = No Such Object available on this agent at this OID",
            ".1.3.6.1.2.1.17.7.1.2.2.1.3 = No Such Instance currently exists at this OID",
            ".1.3.6.1.2.1.99.0 = No more variables left in this MIB View (It is past the end of the MIB tree)",
        ]
    )
    vbs = parse_snmp_output(raw)
    assert vbs == [
        SnmpVarBind(
            oid=".1.3.6.1.2.1.1.1.0",
            value_type="STRING",
            value=(
                "Cisco IOS Software, C2960\n"
                "Technical Support: http://www.cisco.com/techsupport\n"
                "Copyright (c) 1986-2017"
            ),
        ),
        SnmpVarBind(
            oid=".1.3.6.1.2.1.1.2.0",
            value_type="OID",
            value=".1.3.6.1.4.1.9.1.716",
        ),
        SnmpVarBind(
            oid=".1.3.6.1.2.1.1.5.0",
            value_type="STRING",
            value="core-gw-01",
        ),
        SnmpVarBind(
            oid=".1.3.6.1.2.1.2.2.1.8.1",
            value_type="INTEGER",
            value="1",
        ),
        SnmpVarBind(
            oid=".1.3.6.1.2.1.2.2.1.6.1",
            value_type="Hex-STRING",
            value="00 11 22 33 44 55",
        ),
    ]


def test_parse_snmp_output_empty_unquoted_string_literal() -> None:
    vbs = parse_snmp_output('.1.3.6.1.2.1.31.1.1.1.18.1 = ""\n')
    assert vbs == [
        SnmpVarBind(oid=".1.3.6.1.2.1.31.1.1.1.18.1", value_type="", value="")
    ]


def test_build_snmp_conf_v2c_v3_and_injection_guard() -> None:
    v2 = SnmpConfig(host="router.example.com", version="2c", community="ro-comm")
    assert build_snmp_conf(v2) == "defVersion 2c\ndefCommunity ro-comm\n"
    assert (
        build_snmp_conf(v2, community_override="ro-comm@100")
        == "defVersion 2c\ndefCommunity ro-comm@100\n"
    )

    v3_priv = SnmpConfig(
        host="router.example.com",
        version="3",
        v3_user="netmon",
        v3_level="authPriv",
        v3_auth_protocol="SHA-256",
        v3_auth_pass="authpass",
        v3_priv_protocol="AES",
        v3_priv_pass="privpass",
        v3_context="default",
    )
    conf_priv = build_snmp_conf(v3_priv, context_override="vlan-100")
    assert conf_priv == (
        "defVersion 3\n"
        "defSecurityLevel authPriv\n"
        "defSecurityName netmon\n"
        "defAuthType SHA-256\n"
        "defAuthPassphrase authpass\n"
        "defPrivType AES\n"
        "defPrivPassphrase privpass\n"
        "defContext vlan-100\n"
    )

    v3_none = SnmpConfig(
        host="router.example.com",
        version="3",
        v3_user="guest",
        v3_level="noAuthNoPriv",
    )
    assert build_snmp_conf(v3_none) == (
        "defVersion 3\ndefSecurityLevel noAuthNoPriv\ndefSecurityName guest\n"
    )

    bad_v2 = SnmpConfig(host="router.example.com", version="2c", community="bad\nline")
    with pytest.raises(SnmpError, match="control character"):
        build_snmp_conf(bad_v2)


def test_format_agent_target() -> None:
    assert format_agent_target("router.example.com", 161) == "udp:router.example.com:161"
    assert format_agent_target("192.0.2.1", 1161) == "udp:192.0.2.1:1161"
    assert format_agent_target("2001:db8::1", 161) == "udp6:[2001:db8::1]:161"
    assert format_agent_target("[2001:db8::1]", 1161) == "udp6:[2001:db8::1]:1161"


def test_client_uses_0600_temp_conf_and_hides_credentials_from_argv() -> None:
    cfg = SnmpConfig(
        host="router.example.com",
        version="3",
        v3_user="netmon",
        v3_level="authPriv",
        v3_auth_protocol="SHA-256",
        v3_auth_pass="SuperSecretAuth!",
        v3_priv_protocol="AES",
        v3_priv_pass="SuperSecretPriv!",
        max_repetitions=30,
    )
    client = NetSnmpClient(cfg)
    observed: dict[str, object] = {}

    def fake_run(cmd, env, **kwargs):
        conf_dir = Path(env["SNMPCONFPATH"])
        conf_file = conf_dir / "snmp.conf"
        observed["cmd"] = cmd
        observed["mode"] = stat.S_IMODE(conf_file.stat().st_mode)
        observed["dir_mode"] = stat.S_IMODE(conf_dir.stat().st_mode)
        observed["conf_text"] = conf_file.read_text(encoding="utf-8")
        observed["mibs"] = env["MIBS"]
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=0,
            stdout=".1.3.6.1.2.1.4.35.1.4.1.1.4.10.0.0.2 = Hex-STRING: AA BB CC DD EE FF \n",
            stderr="",
        )

    with patch("netmapper.snmp.subprocess.run", side_effect=fake_run):
        vbs = client.walk(".1.3.6.1.2.1.4.35.1.4", hex_strings=True)

    cmd = observed["cmd"]
    assert isinstance(cmd, list)
    assert cmd[0] == "snmpbulkwalk"
    assert "-O0entx" in cmd
    assert "-Cr30" in cmd
    assert "SuperSecretAuth!" not in " ".join(cmd)
    assert "SuperSecretPriv!" not in " ".join(cmd)
    assert observed["mode"] == 0o600
    assert observed["dir_mode"] == 0o700
    assert observed["mibs"] == ""
    assert "defAuthPassphrase SuperSecretAuth!" in str(observed["conf_text"])
    assert len(vbs) == 1
    assert vbs[0].value == "AA BB CC DD EE FF"


def test_client_get_and_walk_mode_next_and_error_classification() -> None:
    cfg = SnmpConfig(
        host="router.example.com",
        version="2c",
        community="secret-ro",
        walk_mode="next",
    )
    client = NetSnmpClient(cfg)

    def fake_ok(cmd, **kwargs):
        assert cmd[0] in {"snmpget", "snmpwalk"}
        assert "secret-ro" not in " ".join(cmd)
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=0,
            stdout='.1.3.6.1.2.1.1.5.0 = STRING: "gw"\n',
            stderr="",
        )

    with patch("netmapper.snmp.subprocess.run", side_effect=fake_ok):
        assert client.get([".1.3.6.1.2.1.1.5.0"])[0].value == "gw"
        assert client.walk(".1.3.6.1.2.1.1.5")[0].value == "gw"

    def fake_timeout(cmd, **kwargs):
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=1,
            stdout="",
            stderr="Timeout: No Response from udp:router.example.com:161.",
        )

    with patch("netmapper.snmp.subprocess.run", side_effect=fake_timeout):
        with pytest.raises(SnmpTimeoutError):
            client.get([".1.3.6.1.2.1.1.5.0"])

    def fake_auth(cmd, **kwargs):
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=1,
            stdout="",
            stderr="snmpget: Authentication failure (incorrect password, community or key)",
        )

    with patch("netmapper.snmp.subprocess.run", side_effect=fake_auth):
        with pytest.raises(SnmpAuthError):
            client.get([".1.3.6.1.2.1.1.5.0"])

    with patch("netmapper.snmp.subprocess.run", side_effect=FileNotFoundError("snmpget")):
        with pytest.raises(SnmpToolMissingError):
            client.get([".1.3.6.1.2.1.1.5.0"])
