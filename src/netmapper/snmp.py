"""net-snmp subprocess wrapper with secure ephemeral configuration."""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from netmapper.config import SnmpConfig

_OID_LINE_RE = re.compile(r"^(\.\d+(?:\.\d+)*)\s*=\s*(.*)$")

_SENTINEL_MESSAGES = (
    "no such object available on this agent at this oid",
    "no such instance currently exists at this oid",
    "no more variables left in this mib view",
)

_TIMEOUT_MARKERS = (
    "timeout:",
    "no response from",
    "timed out",
)

_AUTH_MARKERS = (
    "authentication failure",
    "unknown user name",
    "decryption error",
    "wrong digest",
    "authorization error",
    "authorizationerror",
    "unsupported security level",
    "not in time window",
    "unknown security name",
    "usm",
)


class SnmpError(RuntimeError):
    """Base exception for net-snmp execution or protocol errors."""


class SnmpTimeoutError(SnmpError):
    """Raised when an SNMP target times out or does not respond."""


class SnmpAuthError(SnmpError):
    """Raised on SNMP authentication, decryption, or authorization failures."""


class SnmpToolMissingError(SnmpError):
    """Raised when required net-snmp binaries are missing from PATH."""


@dataclass(frozen=True)
class SnmpVarBind:
    """Single parsed SNMP varbind."""

    oid: str
    value_type: str
    value: str


def _is_sentinel_value(raw_rest: str) -> bool:
    lowered = raw_rest.strip().lower()
    return any(marker in lowered for marker in _SENTINEL_MESSAGES)


def _finalize_varbind(oid: str, raw_chunks: list[str]) -> SnmpVarBind | None:
    raw_rest = "\n".join(raw_chunks).strip()
    if not raw_rest or _is_sentinel_value(raw_rest):
        return None

    if ":" in raw_rest:
        value_type, raw_val = raw_rest.split(":", 1)
        value_type = value_type.strip()
        value = raw_val.strip()
    else:
        value_type = ""
        value = raw_rest

    if _is_sentinel_value(value):
        return None

    if (
        value_type in {"STRING", ""}
        and len(value) >= 2
        and value[0] == '"'
        and value[-1] == '"'
    ):
        value = value[1:-1]

    return SnmpVarBind(oid=oid, value_type=value_type, value=value)


def parse_snmp_output(stdout: str) -> list[SnmpVarBind]:
    """Parse numeric `-m "" -O0ent` / `-O0entx` output into SnmpVarBind records."""
    varbinds: list[SnmpVarBind] = []
    current_oid: str | None = None
    current_chunks: list[str] = []

    for line in stdout.splitlines():
        match = _OID_LINE_RE.match(line)
        if match:
            if current_oid is not None:
                vb = _finalize_varbind(current_oid, current_chunks)
                if vb is not None:
                    varbinds.append(vb)
            current_oid = match.group(1)
            current_chunks = [match.group(2)]
        elif current_oid is not None:
            current_chunks.append(line)

    if current_oid is not None:
        vb = _finalize_varbind(current_oid, current_chunks)
        if vb is not None:
            varbinds.append(vb)

    return varbinds


def _assert_safe_conf_value(value: str, label: str) -> str:
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise SnmpError(f"Invalid control character in {label}")
    return value


def build_snmp_conf(
    config: SnmpConfig,
    *,
    community_override: str | None = None,
    context_override: str | None = None,
) -> str:
    """Render an ephemeral snmp.conf without exposing secrets on the CLI."""
    lines = [f"defVersion {config.version}"]

    if config.version == "2c":
        community = community_override if community_override is not None else config.community
        if not community:
            raise SnmpError("Missing SNMPv2c community string")
        lines.append(f"defCommunity {_assert_safe_conf_value(community, 'community')}")
    else:
        if not config.v3_user:
            raise SnmpError("Missing SNMPv3 security name")
        lines.append(f"defSecurityLevel {config.v3_level}")
        lines.append(
            f"defSecurityName {_assert_safe_conf_value(config.v3_user, 'v3_user')}"
        )
        if config.v3_level in {"authNoPriv", "authPriv"}:
            if not config.v3_auth_protocol or not config.v3_auth_pass:
                raise SnmpError("Missing SNMPv3 auth protocol or passphrase")
            lines.append(f"defAuthType {config.v3_auth_protocol}")
            lines.append(
                f"defAuthPassphrase {_assert_safe_conf_value(config.v3_auth_pass, 'v3_auth_pass')}"
            )
        if config.v3_level == "authPriv":
            if not config.v3_priv_protocol or not config.v3_priv_pass:
                raise SnmpError("Missing SNMPv3 priv protocol or passphrase")
            lines.append(f"defPrivType {config.v3_priv_protocol}")
            lines.append(
                f"defPrivPassphrase {_assert_safe_conf_value(config.v3_priv_pass, 'v3_priv_pass')}"
            )
        context = context_override if context_override is not None else config.v3_context
        if context:
            lines.append(f"defContext {_assert_safe_conf_value(context, 'v3_context')}")

    return "\n".join(lines) + "\n"


def format_agent_target(host: str, port: int) -> str:
    """Format host and port into a net-snmp agent target specifier."""
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        addr = ipaddress.ip_address(cleaned)
        if isinstance(addr, ipaddress.IPv6Address):
            return f"udp6:[{cleaned}]:{port}"
    except ValueError:
        if ":" in cleaned:
            return f"udp6:[{cleaned}]:{port}"
    return f"udp:{cleaned}:{port}"


def _classify_snmp_failure(stderr: str, returncode: int, cmd_name: str) -> SnmpError:
    detail = stderr.strip() or f"{cmd_name} exited with status {returncode}"
    lowered = detail.lower()
    if any(marker in lowered for marker in _TIMEOUT_MARKERS):
        return SnmpTimeoutError(detail)
    if any(marker in lowered for marker in _AUTH_MARKERS):
        return SnmpAuthError(detail)
    return SnmpError(detail)


class NetSnmpClient:
    """SNMP client backed by net-snmp CLI binaries and 0600 temporary snmp.conf."""

    def __init__(
        self,
        config: SnmpConfig,
        *,
        debug: bool = False,
        stderr: TextIO | None = None,
    ) -> None:
        self.config = config
        self.debug = debug
        self._stderr = stderr if stderr is not None else sys.stderr

    def _run(
        self,
        cmd: list[str],
        *,
        community_override: str | None = None,
        context_override: str | None = None,
    ) -> list[SnmpVarBind]:
        conf_text = build_snmp_conf(
            self.config,
            community_override=community_override,
            context_override=context_override,
        )
        timeout_budget = max(
            60.0, self.config.timeout * (self.config.retries + 1) * 20.0
        )

        with tempfile.TemporaryDirectory(prefix="netmapper-snmp-") as tmpdir:
            os.chmod(tmpdir, 0o700)
            conf_path = Path(tmpdir) / "snmp.conf"
            fd = os.open(conf_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(conf_text)
            except BaseException:
                # os.fdopen takes ownership only after succeeding
                raise

            env = os.environ.copy()
            env["SNMPCONFPATH"] = tmpdir
            env["MIBS"] = ""

            if self.debug:
                print(f"[debug] exec: {' '.join(cmd)}", file=self._stderr)

            try:
                proc = subprocess.run(
                    cmd,
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                    timeout=timeout_budget,
                )
            except FileNotFoundError as exc:
                raise SnmpToolMissingError(
                    f"Required net-snmp binary '{cmd[0]}' not found in PATH"
                ) from exc
            except subprocess.TimeoutExpired as exc:
                raise SnmpTimeoutError(
                    f"{cmd[0]} exceeded subprocess timeout ({timeout_budget:.0f}s) for {self.config.host}"
                ) from exc

        if proc.returncode != 0:
            raise _classify_snmp_failure(proc.stderr, proc.returncode, cmd[0])

        parsed = parse_snmp_output(proc.stdout)
        if self.debug:
            print(f"[debug] {cmd[0]} returned {len(parsed)} varbinds", file=self._stderr)
        return parsed

    def get(
        self, oids: Sequence[str], *, hex_strings: bool = False
    ) -> list[SnmpVarBind]:
        """Fetch one or more scalar/instance OIDs via snmpget."""
        if not oids:
            return []
        out_opts = "-O0entx" if hex_strings else "-O0ent"
        target = format_agent_target(self.config.host, self.config.port)
        cmd = [
            "snmpget",
            "-m",
            "",
            out_opts,
            "-t",
            str(self.config.timeout),
            "-r",
            str(self.config.retries),
            target,
            *oids,
        ]
        return self._run(cmd)

    def walk(
        self,
        oid: str,
        *,
        hex_strings: bool = False,
        community_override: str | None = None,
        context_override: str | None = None,
    ) -> list[SnmpVarBind]:
        """Walk an OID subtree via snmpbulkwalk or snmpwalk."""
        out_opts = "-O0entx" if hex_strings else "-O0ent"
        target = format_agent_target(self.config.host, self.config.port)
        if self.config.walk_mode == "bulk":
            cmd = [
                "snmpbulkwalk",
                "-m",
                "",
                out_opts,
                "-t",
                str(self.config.timeout),
                "-r",
                str(self.config.retries),
                f"-Cr{self.config.max_repetitions}",
                target,
                oid,
            ]
        else:
            cmd = [
                "snmpwalk",
                "-m",
                "",
                out_opts,
                "-t",
                str(self.config.timeout),
                "-r",
                str(self.config.retries),
                target,
                oid,
            ]
        return self._run(
            cmd,
            community_override=community_override,
            context_override=context_override,
        )
