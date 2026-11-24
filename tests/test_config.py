"""Tests for SNMP configuration loading and validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from netmapper.config import ConfigError, SnmpConfig, load_snmp_config, parse_env_file


def test_load_v2c_from_env() -> None:
    cfg = load_snmp_config(
        env={
            "NETMAPPER_HOST": "router.example.com",
            "NETMAPPER_SNMP_VERSION": "2c",
            "NETMAPPER_SNMP_COMMUNITY": "read-only",
            "NETMAPPER_SNMP_PORT": "1161",
            "NETMAPPER_SNMP_TIMEOUT": "5.5",
            "NETMAPPER_SNMP_RETRIES": "3",
            "NETMAPPER_SNMP_MAX_REPETITIONS": "40",
            "NETMAPPER_SNMP_WALK_MODE": "next",
        }
    )
    assert cfg.host == "router.example.com"
    assert cfg.port == 1161
    assert cfg.version == "2c"
    assert cfg.community == "read-only"
    assert cfg.timeout == 5.5
    assert cfg.retries == 3
    assert cfg.max_repetitions == 40
    assert cfg.walk_mode == "next"


def test_load_v3_from_env_normalizes_protocols() -> None:
    cfg = load_snmp_config(
        env={
            "NETMAPPER_HOST": "10.0.0.1",
            "NETMAPPER_SNMP_VERSION": "3",
            "NETMAPPER_SNMP_V3_USER": "netmon",
            "NETMAPPER_SNMP_V3_LEVEL": "authPriv",
            "NETMAPPER_SNMP_V3_AUTH_PROTOCOL": "sha-256",
            "NETMAPPER_SNMP_V3_AUTH_PASS": "auth#secret",
            "NETMAPPER_SNMP_V3_PRIV_PROTOCOL": "aes-128",
            "NETMAPPER_SNMP_V3_PRIV_PASS": "priv#secret",
            "NETMAPPER_SNMP_V3_CONTEXT": "vrf-mgmt",
        }
    )
    assert cfg.version == "3"
    assert cfg.v3_user == "netmon"
    assert cfg.v3_level == "authPriv"
    assert cfg.v3_auth_protocol == "SHA-256"
    assert cfg.v3_priv_protocol == "AES-128"
    assert cfg.v3_context == "vrf-mgmt"


def test_precedence_overrides_over_env_over_env_file(tmp_path: Path) -> None:
    env_file = tmp_path / "custom.env"
    env_file.write_text(
        "\n".join(
            [
                "# comment line",
                "",
                "export NETMAPPER_HOST='from-file.example.com'",
                'NETMAPPER_SNMP_COMMUNITY="file-secret"',
                "NETMAPPER_SNMP_PORT=161",
            ]
        ),
        encoding="utf-8",
    )

    cfg = load_snmp_config(
        env={
            "NETMAPPER_HOST": "from-env.example.com",
            "NETMAPPER_SNMP_COMMUNITY": "env-secret",
        },
        overrides={
            "host": "from-cli.example.com",
            "port": 2161,
            "community": None,
        },
        env_file=env_file,
    )
    assert cfg.host == "from-cli.example.com"
    assert cfg.port == 2161
    assert cfg.community == "env-secret"


def test_parse_env_file_handles_quotes_comments_and_export(tmp_path: Path) -> None:
    env_file = tmp_path / "project.env"
    env_file.write_text(
        """
        # Leading comment
        export NETMAPPER_HOST="router.example.org"
        NETMAPPER_SNMP_COMMUNITY='my#quoted!comm'
        NETMAPPER_SNMP_V3_CONTEXT=
        """,
        encoding="utf-8",
    )
    parsed = parse_env_file(env_file)
    assert parsed == {
        "NETMAPPER_HOST": "router.example.org",
        "NETMAPPER_SNMP_COMMUNITY": "my#quoted!comm",
        "NETMAPPER_SNMP_V3_CONTEXT": "",
    }


def test_parse_env_file_errors_on_missing_or_malformed(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        parse_env_file(tmp_path / "missing.env")

    bad_file = tmp_path / "bad.env"
    bad_file.write_text("NOT_A_KEY_VALUE_LINE\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        parse_env_file(bad_file)


def test_validation_errors() -> None:
    with pytest.raises(ConfigError, match="host"):
        load_snmp_config(env={"NETMAPPER_SNMP_COMMUNITY": "public"})

    with pytest.raises(ConfigError, match="community"):
        load_snmp_config(env={"NETMAPPER_HOST": "router.example.com", "NETMAPPER_SNMP_VERSION": "2c"})

    with pytest.raises(ConfigError, match="port"):
        load_snmp_config(
            env={
                "NETMAPPER_HOST": "router.example.com",
                "NETMAPPER_SNMP_COMMUNITY": "public",
                "NETMAPPER_SNMP_PORT": "70000",
            }
        )

    with pytest.raises(ConfigError, match="version"):
        load_snmp_config(
            env={
                "NETMAPPER_HOST": "router.example.com",
                "NETMAPPER_SNMP_VERSION": "1",
                "NETMAPPER_SNMP_COMMUNITY": "public",
            }
        )

    with pytest.raises(ConfigError, match="user"):
        load_snmp_config(env={"NETMAPPER_HOST": "router.example.com", "NETMAPPER_SNMP_VERSION": "3"})

    with pytest.raises(ConfigError, match="auth"):
        load_snmp_config(
            env={
                "NETMAPPER_HOST": "router.example.com",
                "NETMAPPER_SNMP_VERSION": "3",
                "NETMAPPER_SNMP_V3_USER": "mon",
                "NETMAPPER_SNMP_V3_LEVEL": "authNoPriv",
                "NETMAPPER_SNMP_V3_AUTH_PROTOCOL": "SHA",
            }
        )

    with pytest.raises(ConfigError, match="priv"):
        load_snmp_config(
            env={
                "NETMAPPER_HOST": "router.example.com",
                "NETMAPPER_SNMP_VERSION": "3",
                "NETMAPPER_SNMP_V3_USER": "mon",
                "NETMAPPER_SNMP_V3_LEVEL": "authPriv",
                "NETMAPPER_SNMP_V3_AUTH_PROTOCOL": "SHA",
                "NETMAPPER_SNMP_V3_AUTH_PASS": "secret123",
                "NETMAPPER_SNMP_V3_PRIV_PROTOCOL": "AES",
            }
        )

    with pytest.raises(ConfigError, match="auth protocol"):
        load_snmp_config(
            env={
                "NETMAPPER_HOST": "router.example.com",
                "NETMAPPER_SNMP_VERSION": "3",
                "NETMAPPER_SNMP_V3_USER": "mon",
                "NETMAPPER_SNMP_V3_LEVEL": "authNoPriv",
                "NETMAPPER_SNMP_V3_AUTH_PROTOCOL": "BLAKE2",
                "NETMAPPER_SNMP_V3_AUTH_PASS": "secret123",
            }
        )


def test_v3_no_auth_no_priv_allows_empty_secrets() -> None:
    cfg = load_snmp_config(
        env={
            "NETMAPPER_HOST": "router.example.com",
            "NETMAPPER_SNMP_VERSION": "3",
            "NETMAPPER_SNMP_V3_USER": "guest",
            "NETMAPPER_SNMP_V3_LEVEL": "noAuthNoPriv",
        }
    )
    assert cfg.v3_level == "noAuthNoPriv"
    assert cfg.v3_user == "guest"


def test_with_overrides_and_secret_redaction_in_repr() -> None:
    cfg = SnmpConfig(
        host="router.example.com",
        version="3",
        community="secret-comm",
        v3_user="netmon",
        v3_level="authPriv",
        v3_auth_protocol="SHA-256",
        v3_auth_pass="super-auth-pass",
        v3_priv_protocol="AES",
        v3_priv_pass="super-priv-pass",
    )
    rendered = repr(cfg)
    assert "secret-comm" not in rendered
    assert "super-auth-pass" not in rendered
    assert "super-priv-pass" not in rendered
    assert "***" in rendered

    updated = cfg.with_overrides(port=1161, walk_mode="next", v3_context="vlan-10")
    assert updated.port == 1161
    assert updated.walk_mode == "next"
    assert updated.v3_context == "vlan-10"
    assert cfg.port == 161

    with pytest.raises(ConfigError):
        cfg.with_overrides(port=0)


def test_fallback_communities_parsed_deduped_and_redacted() -> None:
    cfg = load_snmp_config(
        env={
            "NETMAPPER_HOST": "router.example.com",
            "NETMAPPER_SNMP_VERSION": "2c",
            "NETMAPPER_SNMP_COMMUNITY": "public",
            "NETMAPPER_SNMP_FALLBACK_COMMUNITIES": " public , alt-comm, backup-comm , alt-comm ",
        }
    )
    assert cfg.fallback_communities == ("alt-comm", "backup-comm")
    rendered = repr(cfg)
    assert "alt-comm" not in rendered
    assert "backup-comm" not in rendered
    assert "***" in rendered

    overridden = load_snmp_config(
        env={
            "NETMAPPER_HOST": "router.example.com",
            "NETMAPPER_SNMP_COMMUNITY": "public",
            "NETMAPPER_SNMP_FALLBACK_COMMUNITIES": "env-fallback",
        },
        overrides={"fallback_communities": ["cli-one", "cli-two"]},
    )
    assert overridden.fallback_communities == ("cli-one", "cli-two")
