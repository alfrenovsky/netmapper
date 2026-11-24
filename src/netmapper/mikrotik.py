"""Bulk SNMP community updater for MikroTik RouterOS (SSH) and SwOS (HTTP)."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import paramiko
import requests
from requests.auth import HTTPDigestAuth

from netmapper.config import SnmpConfig
from netmapper.mibs import OID_SYS_OBJECT_ID
from netmapper.snmp import NetSnmpClient, SnmpError

_SWOS_SYS_OBJECT_ID = ".1.3.6.1.4.1.14988.2"
_MIKROTIK_PEN_PREFIX = ".1.3.6.1.4.1.14988."
_SWOS_COM_RE = re.compile(r"(\bcom\s*:\s*)(['\"])([^'\"]*)\2")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


class MikroTikAdminError(RuntimeError):
    """Raised when a RouterOS SSH or SwOS HTTP operation fails."""


@dataclass(frozen=True)
class MikroTikTarget:
    """Single MikroTik device targeted for community update."""

    device_id: str
    mgmt_ip: str
    os_kind: str  # "routeros" or "swos"
    model: str | None = None
    current_community: str | None = None


@dataclass(frozen=True)
class AdminCredential:
    """Username/password pair for RouterOS SSH or SwOS HTTP Digest auth."""

    username: str
    password: str


@dataclass(frozen=True)
class CommunityUpdateResult:
    """Outcome of inspecting or updating a single MikroTik device."""

    device_id: str
    mgmt_ip: str
    os_kind: str
    status: str  # "dry_run" | "updated" | "already_set" | "skipped" | "failed"
    detail: str
    verified: bool | None = None


def detect_mikrotik_os(
    *,
    sys_object_id: str | None = None,
    sys_descr: str | None = None,
    model: str | None = None,
) -> str:
    """Classify a MikroTik device as 'swos' or 'routeros'."""
    oid = (sys_object_id or "").strip()
    descr = (sys_descr or "").lower()
    mdl = (model or "").upper()
    if oid == _SWOS_SYS_OBJECT_ID or "swos" in descr or mdl.startswith("CSS"):
        return "swos"
    return "routeros"


def load_targets_from_topology_json(
    path: Path,
    *,
    only_community: str | None = None,
    hosts: Sequence[str] = (),
    os_filter: str | None = None,
) -> list[MikroTikTarget]:
    """Load MikroTik targets from a `netmapper map --format json` file."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    devices = payload.get("devices", [])
    host_set = {h.strip() for h in hosts if h.strip()}

    targets: list[MikroTikTarget] = []
    for dev in devices:
        vendor = (dev.get("vendor") or "").strip().lower()
        sys_oid = (dev.get("sys_object_id") or "").strip()
        if vendor != "mikrotik" and not sys_oid.startswith(_MIKROTIK_PEN_PREFIX):
            continue

        device_id = str(dev.get("device_id") or dev.get("mgmt_ip") or "")
        mgmt_ip = str(dev.get("mgmt_ip") or "")
        if not mgmt_ip:
            continue

        if host_set and mgmt_ip not in host_set and device_id not in host_set:
            continue

        recorded_comm = dev.get("snmp_community")
        if only_community is not None and recorded_comm != only_community:
            continue

        os_kind = detect_mikrotik_os(
            sys_object_id=sys_oid,
            sys_descr=dev.get("sys_descr"),
            model=dev.get("model"),
        )
        if os_filter and os_kind != os_filter:
            continue

        targets.append(
            MikroTikTarget(
                device_id=device_id,
                mgmt_ip=mgmt_ip,
                os_kind=os_kind,
                model=dev.get("model"),
                current_community=recorded_comm,
            )
        )
    return targets


def decode_swos_string(raw: str) -> str:
    """Decode a SwOS .b hex-encoded ASCII string, or return raw if plain text."""
    if raw and len(raw) % 2 == 0 and _HEX_RE.match(raw):
        try:
            decoded = bytes.fromhex(raw).decode("utf-8")
            if all(32 <= ord(ch) < 127 for ch in decoded):
                return decoded
        except ValueError:
            pass
    return raw


def encode_swos_string(value: str, *, use_hex: bool = True) -> str:
    """Encode a string for SwOS .b POST payloads (hex-encoded ASCII by default)."""
    if use_hex:
        return value.encode("utf-8").hex()
    return value


def parse_and_update_swos_snmp_payload(
    body: str,
    new_community: str,
) -> tuple[str, str, str]:
    """Return (current_community, updated_body, encoding_mode) for SwOS /snmp.b."""
    match = _SWOS_COM_RE.search(body)
    if match is None:
        raise MikroTikAdminError(
            "Unexpected SwOS /snmp.b format: missing 'com' field"
        )
    raw_val = match.group(3)
    current = decode_swos_string(raw_val)
    use_hex = (not raw_val) or (
        len(raw_val) % 2 == 0 and bool(_HEX_RE.match(raw_val)) and current != raw_val
    )
    encoded_new = encode_swos_string(new_community, use_hex=use_hex)
    updated_body = (
        body[: match.start(3)] + encoded_new + body[match.end(3) :]
    )
    return current, updated_body, ("hex" if use_hex else "plain")


def _ros_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _parse_routeros_communities(output: str) -> list[str]:
    names: list[str] = []
    for line in output.splitlines():
        m = re.search(r'\bname=(?:"([^"]+)"|(\S+))', line)
        if m:
            names.append(m.group(1) if m.group(1) is not None else m.group(2))
    return names


def _update_swos_device(
    target: MikroTikTarget,
    credentials: Sequence[AdminCredential],
    *,
    old_community: str,
    new_community: str,
    apply: bool,
    timeout: float,
    session_factory: Callable[[], requests.Session] = requests.Session,
) -> tuple[str, str]:
    url = f"http://{target.mgmt_ip}/snmp.b"
    last_err: str = "No credentials provided"
    for cred in credentials:
        session = session_factory()
        auth = HTTPDigestAuth(cred.username, cred.password)
        try:
            resp = session.get(url, auth=auth, timeout=timeout)
        except requests.RequestException as exc:
            last_err = f"HTTP connection failed: {exc}"
            continue

        if resp.status_code == 401:
            last_err = f"HTTP 401 Unauthorized (user={cred.username})"
            continue
        if not resp.ok:
            raise MikroTikAdminError(
                f"HTTP {resp.status_code} reading {url}"
            )

        current, updated_body, enc_mode = parse_and_update_swos_snmp_payload(
            resp.text, new_community
        )
        if current == new_community:
            return "already_set", f"SwOS com already '{new_community}'"
        if old_community and current != old_community:
            return (
                "skipped",
                f"SwOS com is '{current}' (expected '{old_community}')",
            )
        if not apply:
            return (
                "dry_run",
                f"Would set SwOS com '{current}' -> '{new_community}' ({enc_mode})",
            )

        try:
            post_resp = session.post(
                url,
                data=updated_body.encode("utf-8"),
                auth=auth,
                timeout=timeout,
            )
        except requests.RequestException as exc:
            raise MikroTikAdminError(f"HTTP POST failed: {exc}") from exc

        if not post_resp.ok:
            raise MikroTikAdminError(
                f"HTTP {post_resp.status_code} updating {url}"
            )
        return "updated", f"SwOS com '{current}' -> '{new_community}'"

    raise MikroTikAdminError(last_err)


def _exec_ssh_command(client: paramiko.SSHClient, cmd: str, timeout: float) -> str:
    _, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace").strip()
    exit_code = stdout.channel.recv_exit_status()
    if exit_code != 0:
        raise MikroTikAdminError(
            f"RouterOS command failed ({exit_code}): {err or out.strip()}"
        )
    return out


def _update_routeros_device(
    target: MikroTikTarget,
    credentials: Sequence[AdminCredential],
    *,
    old_community: str,
    new_community: str,
    apply: bool,
    timeout: float,
    ssh_port: int = 22,
    ssh_client_factory: Callable[[], paramiko.SSHClient] = paramiko.SSHClient,
) -> tuple[str, str]:
    last_err: str = "No credentials provided"
    for cred in credentials:
        client = ssh_client_factory()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=target.mgmt_ip,
                port=ssh_port,
                username=cred.username,
                password=cred.password,
                timeout=timeout,
                look_for_keys=False,
                allow_agent=False,
            )
        except paramiko.AuthenticationException:
            last_err = f"SSH authentication failed (user={cred.username})"
            client.close()
            continue
        except (paramiko.SSHException, OSError) as exc:
            client.close()
            raise MikroTikAdminError(f"SSH connection failed: {exc}") from exc

        try:
            out = _exec_ssh_command(client, "/snmp community print terse", timeout)
            existing = _parse_routeros_communities(out)
            has_old = old_community in existing if old_community else False
            has_new = new_community in existing

            if has_new and not has_old:
                return "already_set", f"RouterOS already has '{new_community}'"

            if has_old and not has_new:
                cmd = (
                    f"/snmp community set [find name={_ros_quote(old_community)}] "
                    f"name={_ros_quote(new_community)}"
                )
                desc = f"rename '{old_community}' -> '{new_community}'"
            elif has_old and has_new:
                cmd = f"/snmp community remove [find name={_ros_quote(old_community)}]"
                desc = f"remove '{old_community}' ('{new_community}' already exists)"
            else:
                cmd = f"/snmp community add name={_ros_quote(new_community)}"
                desc = f"add '{new_community}' ('{old_community}' not present)"

            if not apply:
                return "dry_run", f"Would run: {cmd}"

            _exec_ssh_command(client, cmd, timeout)
            return "updated", f"RouterOS {desc}"
        finally:
            client.close()

    raise MikroTikAdminError(last_err)


def verify_snmp_community(
    ip: str,
    community: str,
    *,
    snmp_port: int = 161,
    timeout: float = 2.0,
    client_factory: Callable[[SnmpConfig], Any] = NetSnmpClient,
) -> bool:
    """Verify that a device responds to SNMPv2c GET with the given community."""
    cfg = SnmpConfig(
        host=ip,
        port=snmp_port,
        version="2c",
        community=community,
        timeout=timeout,
        retries=1,
    )
    try:
        vbs = client_factory(cfg).get([OID_SYS_OBJECT_ID])
        return bool(vbs)
    except SnmpError:
        return False


def update_mikrotik_communities(
    targets: Sequence[MikroTikTarget],
    credentials: Sequence[AdminCredential],
    *,
    old_community: str = "public",
    new_community: str,
    apply: bool = False,
    verify: bool = True,
    workers: int = 4,
    timeout: float = 5.0,
    ssh_port: int = 22,
    snmp_port: int = 161,
    session_factory: Callable[[], requests.Session] = requests.Session,
    ssh_client_factory: Callable[[], paramiko.SSHClient] = paramiko.SSHClient,
    snmp_client_factory: Callable[[SnmpConfig], Any] = NetSnmpClient,
) -> list[CommunityUpdateResult]:
    """Inspect or update SNMP community across MikroTik RouterOS and SwOS targets."""
    if not targets:
        return []

    def _process(target: MikroTikTarget) -> CommunityUpdateResult:
        try:
            if target.os_kind == "swos":
                status, detail = _update_swos_device(
                    target,
                    credentials,
                    old_community=old_community,
                    new_community=new_community,
                    apply=apply,
                    timeout=timeout,
                    session_factory=session_factory,
                )
            else:
                status, detail = _update_routeros_device(
                    target,
                    credentials,
                    old_community=old_community,
                    new_community=new_community,
                    apply=apply,
                    timeout=timeout,
                    ssh_port=ssh_port,
                    ssh_client_factory=ssh_client_factory,
                )
        except MikroTikAdminError as exc:
            return CommunityUpdateResult(
                device_id=target.device_id,
                mgmt_ip=target.mgmt_ip,
                os_kind=target.os_kind,
                status="failed",
                detail=str(exc),
                verified=None,
            )

        verified: bool | None = None
        if apply and verify and status in {"updated", "already_set"}:
            verified = verify_snmp_community(
                target.mgmt_ip,
                new_community,
                snmp_port=snmp_port,
                timeout=min(timeout, 2.5),
                client_factory=snmp_client_factory,
            )
            if not verified:
                status = "failed"
                detail = f"{detail}; SNMP verification with '{new_community}' failed"

        return CommunityUpdateResult(
            device_id=target.device_id,
            mgmt_ip=target.mgmt_ip,
            os_kind=target.os_kind,
            status=status,
            detail=detail,
            verified=verified,
        )

    results: list[CommunityUpdateResult] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(_process, t) for t in targets]
        for fut in as_completed(futures):
            results.append(fut.result())

    order = {(t.device_id, t.mgmt_ip): idx for idx, t in enumerate(targets)}
    results.sort(key=lambda r: order.get((r.device_id, r.mgmt_ip), 0))
    return results


def format_community_update_report(
    results: Sequence[CommunityUpdateResult],
    *,
    apply: bool,
) -> str:
    """Format a human-readable summary table of MikroTik community update results."""
    mode = "APPLY" if apply else "DRY-RUN"
    counts: dict[str, int] = {}
    for res in results:
        counts[res.status] = counts.get(res.status, 0) + 1
    summary = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) or "no targets"

    headers = ["Device", "IP", "OS", "Status", "Verified", "Detail"]
    rows = [
        [
            r.device_id,
            r.mgmt_ip,
            r.os_kind,
            r.status,
            "yes" if r.verified is True else ("no" if r.verified is False else "-"),
            r.detail,
        ]
        for r in results
    ]
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def _fmt_row(cols: Sequence[str]) -> str:
        return " | ".join(col.ljust(widths[i]) for i, col in enumerate(cols))

    lines = [
        f"Mode    : {mode}",
        f"Targets : {len(results)} ({summary})",
        "",
        _fmt_row(headers),
        "-+-".join("-" * w for w in widths),
        *(_fmt_row(r) for r in rows),
    ]
    return "\n".join(lines) + "\n"
