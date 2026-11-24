"""Environment and CLI SNMP configuration loader for netmapper."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

SUPPORTED_SNMP_VERSIONS = frozenset({"2c", "3"})
SUPPORTED_V3_LEVELS = frozenset({"noAuthNoPriv", "authNoPriv", "authPriv"})
SUPPORTED_AUTH_PROTOCOLS = frozenset(
    {"MD5", "SHA", "SHA-224", "SHA-256", "SHA-384", "SHA-512"}
)
SUPPORTED_PRIV_PROTOCOLS = frozenset({"DES", "AES", "AES-128", "AES-192", "AES-256"})
SUPPORTED_WALK_MODES = frozenset({"bulk", "next"})


class ConfigError(ValueError):
    """Raised when SNMP configuration is missing or invalid."""


def parse_env_file(path: Path | str) -> dict[str, str]:
    """Parse an explicit KEY=VALUE env file without mutating os.environ."""
    env_path = Path(path)
    try:
        raw_text = env_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Unable to read env file '{env_path}': {exc}") from exc

    parsed: dict[str, str] = {}
    for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        if "=" not in line:
            raise ConfigError(
                f"Malformed line {line_no} in env file '{env_path}': expected KEY=VALUE"
            )
        key, raw_value = line.split("=", 1)
        key = key.strip()
        if not key:
            raise ConfigError(
                f"Malformed line {line_no} in env file '{env_path}': empty variable name"
            )
        value = raw_value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        parsed[key] = value
    return parsed


def _clean_opt_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def _parse_int(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise ConfigError(f"Invalid integer for {name}: {value!r}")
    if isinstance(value, int):
        return value
    text = str(value).strip()
    try:
        return int(text)
    except ValueError as exc:
        raise ConfigError(f"Invalid integer for {name}: {value!r}") from exc


def _parse_float(value: Any, name: str) -> float:
    if isinstance(value, bool):
        raise ConfigError(f"Invalid number for {name}: {value!r}")
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    try:
        return float(text)
    except ValueError as exc:
        raise ConfigError(f"Invalid number for {name}: {value!r}") from exc


def _normalize_optional_protocol(
    value: str | None, supported: frozenset[str], label: str
) -> str | None:
    cleaned = _clean_opt_str(value)
    if cleaned is None:
        return None
    upper = cleaned.upper()
    if upper not in supported:
        allowed = ", ".join(sorted(supported))
        raise ConfigError(f"Unsupported {label} '{cleaned}'; expected one of: {allowed}")
    return upper


def _parse_community_list(
    raw: Any,
    *,
    exclude: str | None = None,
) -> tuple[str, ...]:
    """Normalize a comma-separated string or iterable of community strings."""
    if raw is None:
        return ()
    if isinstance(raw, str):
        items = raw.split(",")
    else:
        items = list(raw)
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        cleaned = _clean_opt_str(str(item)) if item is not None else None
        if not cleaned or cleaned == exclude or cleaned in seen:
            continue
        seen.add(cleaned)
        result.append(cleaned)
    return tuple(result)


@dataclass(frozen=True)
class SnmpConfig:
    """Validated SNMP connection and transport configuration."""

    host: str
    port: int = 161
    version: str = "2c"
    community: str | None = None
    fallback_communities: tuple[str, ...] = ()
    v3_user: str | None = None
    v3_level: str = "authPriv"
    v3_auth_protocol: str | None = None
    v3_auth_pass: str | None = None
    v3_priv_protocol: str | None = None
    v3_priv_pass: str | None = None
    v3_context: str | None = None
    timeout: float = 3.0
    retries: int = 2
    max_repetitions: int = 25
    walk_mode: str = "bulk"

    def __post_init__(self) -> None:
        host = str(self.host).strip() if self.host is not None else ""
        if not host:
            raise ConfigError("Target host (NETMAPPER_HOST / --host) is required")
        object.__setattr__(self, "host", host)

        if not (1 <= self.port <= 65535):
            raise ConfigError(f"SNMP port must be between 1 and 65535, got {self.port}")

        version = str(self.version).strip()
        if version not in SUPPORTED_SNMP_VERSIONS:
            raise ConfigError(
                f"Unsupported SNMP version '{version}'; expected '2c' or '3'"
            )
        object.__setattr__(self, "version", version)

        if self.timeout <= 0:
            raise ConfigError(f"SNMP timeout must be > 0, got {self.timeout}")
        if self.retries < 0:
            raise ConfigError(f"SNMP retries must be >= 0, got {self.retries}")
        if self.max_repetitions < 1:
            raise ConfigError(
                f"SNMP max_repetitions must be >= 1, got {self.max_repetitions}"
            )

        walk_mode = str(self.walk_mode).strip().lower()
        if walk_mode not in SUPPORTED_WALK_MODES:
            raise ConfigError(
                f"Unsupported walk_mode '{self.walk_mode}'; expected 'bulk' or 'next'"
            )
        object.__setattr__(self, "walk_mode", walk_mode)

        community = _clean_opt_str(self.community)
        fallback_communities = _parse_community_list(
            self.fallback_communities, exclude=community
        )
        v3_user = _clean_opt_str(self.v3_user)
        v3_auth_pass = _clean_opt_str(self.v3_auth_pass)
        v3_priv_pass = _clean_opt_str(self.v3_priv_pass)
        v3_context = _clean_opt_str(self.v3_context)

        object.__setattr__(self, "community", community)
        object.__setattr__(self, "fallback_communities", fallback_communities)
        object.__setattr__(self, "v3_user", v3_user)
        object.__setattr__(self, "v3_auth_pass", v3_auth_pass)
        object.__setattr__(self, "v3_priv_pass", v3_priv_pass)
        object.__setattr__(self, "v3_context", v3_context)

        auth_proto = _normalize_optional_protocol(
            self.v3_auth_protocol, SUPPORTED_AUTH_PROTOCOLS, "SNMPv3 auth protocol"
        )
        priv_proto = _normalize_optional_protocol(
            self.v3_priv_protocol, SUPPORTED_PRIV_PROTOCOLS, "SNMPv3 priv protocol"
        )
        object.__setattr__(self, "v3_auth_protocol", auth_proto)
        object.__setattr__(self, "v3_priv_protocol", priv_proto)

        if version == "2c":
            if not community:
                raise ConfigError(
                    "SNMPv2c community (NETMAPPER_SNMP_COMMUNITY / --community) is required"
                )
        else:
            if not v3_user:
                raise ConfigError(
                    "SNMPv3 user (NETMAPPER_SNMP_V3_USER / --v3-user) is required"
                )
            v3_level = str(self.v3_level).strip()
            if v3_level not in SUPPORTED_V3_LEVELS:
                allowed_levels = ", ".join(sorted(SUPPORTED_V3_LEVELS))
                raise ConfigError(
                    f"Unsupported SNMPv3 level '{v3_level}'; expected one of: {allowed_levels}"
                )
            object.__setattr__(self, "v3_level", v3_level)

            if v3_level in {"authNoPriv", "authPriv"}:
                if not auth_proto:
                    raise ConfigError(
                        "SNMPv3 auth protocol is required for authNoPriv/authPriv"
                    )
                if not v3_auth_pass:
                    raise ConfigError(
                        "SNMPv3 auth passphrase is required for authNoPriv/authPriv"
                    )
            if v3_level == "authPriv":
                if not priv_proto:
                    raise ConfigError(
                        "SNMPv3 priv protocol is required for authPriv"
                    )
                if not v3_priv_pass:
                    raise ConfigError(
                        "SNMPv3 priv passphrase is required for authPriv"
                    )

    def __repr__(self) -> str:
        def _redact(val: str | None) -> str | None:
            return "***" if val is not None else None

        redacted_fallbacks = tuple("***" for _ in self.fallback_communities)
        return (
            "SnmpConfig("
            f"host={self.host!r}, port={self.port!r}, version={self.version!r}, "
            f"community={_redact(self.community)!r}, "
            f"fallback_communities={redacted_fallbacks!r}, "
            f"v3_user={self.v3_user!r}, "
            f"v3_level={self.v3_level!r}, v3_auth_protocol={self.v3_auth_protocol!r}, "
            f"v3_auth_pass={_redact(self.v3_auth_pass)!r}, "
            f"v3_priv_protocol={self.v3_priv_protocol!r}, "
            f"v3_priv_pass={_redact(self.v3_priv_pass)!r}, "
            f"v3_context={self.v3_context!r}, timeout={self.timeout!r}, "
            f"retries={self.retries!r}, max_repetitions={self.max_repetitions!r}, "
            f"walk_mode={self.walk_mode!r})"
        )

    def with_overrides(self, **kwargs: Any) -> SnmpConfig:
        """Return a new validated SnmpConfig with non-None overrides applied."""
        filtered = {k: v for k, v in kwargs.items() if v is not None}
        return replace(self, **filtered)


def load_snmp_config(
    env: Mapping[str, str] | None = None,
    overrides: Mapping[str, Any] | None = None,
    env_file: Path | str | None = None,
) -> SnmpConfig:
    """Load SNMP config with precedence: overrides > env > explicit env_file > defaults."""
    merged_env: dict[str, str] = {}
    if env_file is not None:
        merged_env.update(parse_env_file(env_file))

    source_env = os.environ if env is None else env
    for key, value in source_env.items():
        merged_env[key] = value

    ovr = {k: v for k, v in (overrides or {}).items() if v is not None}

    def _pick_str(override_key: str, env_key: str, default: str | None = None) -> str | None:
        if override_key in ovr:
            return _clean_opt_str(ovr[override_key])
        raw = merged_env.get(env_key)
        cleaned = _clean_opt_str(raw)
        return cleaned if cleaned is not None else default

    def _pick_int(override_key: str, env_key: str, default: int) -> int:
        if override_key in ovr:
            return _parse_int(ovr[override_key], override_key)
        raw = _clean_opt_str(merged_env.get(env_key))
        return _parse_int(raw, env_key) if raw is not None else default

    def _pick_float(override_key: str, env_key: str, default: float) -> float:
        if override_key in ovr:
            return _parse_float(ovr[override_key], override_key)
        raw = _clean_opt_str(merged_env.get(env_key))
        return _parse_float(raw, env_key) if raw is not None else default

    def _pick_communities(override_key: str, env_key: str) -> tuple[str, ...]:
        if override_key in ovr:
            return _parse_community_list(ovr[override_key])
        return _parse_community_list(merged_env.get(env_key))

    host = _pick_str("host", "NETMAPPER_HOST") or ""
    return SnmpConfig(
        host=host,
        port=_pick_int("port", "NETMAPPER_SNMP_PORT", 161),
        version=_pick_str("version", "NETMAPPER_SNMP_VERSION", "2c") or "2c",
        community=_pick_str("community", "NETMAPPER_SNMP_COMMUNITY"),
        fallback_communities=_pick_communities(
            "fallback_communities", "NETMAPPER_SNMP_FALLBACK_COMMUNITIES"
        ),
        v3_user=_pick_str("v3_user", "NETMAPPER_SNMP_V3_USER"),
        v3_level=_pick_str("v3_level", "NETMAPPER_SNMP_V3_LEVEL", "authPriv") or "authPriv",
        v3_auth_protocol=_pick_str("v3_auth_protocol", "NETMAPPER_SNMP_V3_AUTH_PROTOCOL"),
        v3_auth_pass=_pick_str("v3_auth_pass", "NETMAPPER_SNMP_V3_AUTH_PASS"),
        v3_priv_protocol=_pick_str("v3_priv_protocol", "NETMAPPER_SNMP_V3_PRIV_PROTOCOL"),
        v3_priv_pass=_pick_str("v3_priv_pass", "NETMAPPER_SNMP_V3_PRIV_PASS"),
        v3_context=_pick_str("v3_context", "NETMAPPER_SNMP_V3_CONTEXT"),
        timeout=_pick_float("timeout", "NETMAPPER_SNMP_TIMEOUT", 3.0),
        retries=_pick_int("retries", "NETMAPPER_SNMP_RETRIES", 2),
        max_repetitions=_pick_int("max_repetitions", "NETMAPPER_SNMP_MAX_REPETITIONS", 25),
        walk_mode=_pick_str("walk_mode", "NETMAPPER_SNMP_WALK_MODE", "bulk") or "bulk",
    )
