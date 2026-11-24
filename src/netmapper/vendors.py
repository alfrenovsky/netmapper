"""Offline IEEE OUI vendor lookup and SNMP model extraction."""

from __future__ import annotations

import csv
import functools
import re
from collections.abc import Sequence
from pathlib import Path

from netmapper.mibs import normalize_mac

DEFAULT_IEEE_DATA_DIR = Path("/usr/share/ieee-data")

_ENTERPRISE_VENDORS: dict[int, str] = {
    9: "Cisco",
    11: "HP",
    43: "3Com",
    171: "D-Link",
    311: "Microsoft",
    367: "Ricoh",
    674: "Dell",
    1129: "Toshiba",
    1916: "Extreme",
    1991: "Brocade",
    2011: "Huawei",
    2435: "Brother",
    2620: "Check Point",
    2636: "Juniper",
    3955: "Linksys",
    4526: "Netgear",
    6527: "Nokia",
    6876: "VMware",
    10002: "Ubiquiti",
    11863: "TP-Link",
    12356: "Fortinet",
    14823: "Aruba",
    14988: "MikroTik",
    16445: "Ruckus",
    25053: "Ruckus",
    25461: "Palo Alto",
    25506: "HPE",
    30065: "Arista",
    41112: "Ubiquiti",
}

_GENERIC_ENTERPRISE_VENDORS: dict[int, str] = {
    2021: "UCD-SNMP",
    4413: "Broadcom",
    8072: "Net-SNMP",
}

_ENTERPRISE_OID_RE = re.compile(r"^\.?1\.3\.6\.1\.4\.1\.(\d+)(?:\.|$)")
_TXT_BASE16_RE = re.compile(r"^([0-9A-Fa-f]{6,9})\s+\(base 16\)\s+(.+)$")
_TXT_HEX_RE = re.compile(r"^([0-9A-Fa-f-]{8,})\s+\(hex\)\s+(.+)$")

_DESCR_VENDOR_KEYWORDS: tuple[tuple[tuple[str, ...], str], ...] = (
    (("routeros", "swos", "mikrotik"), "MikroTik"),
    (("aruba",), "Aruba"),
    (("procurve", "hewlett-packard", "hpe"), "HPE"),
    (("laserjet", "hp "), "HP"),
    (("cisco",), "Cisco"),
    (("ubiquiti", "unifi", "usw-", "us-24", "us-48", "us-16", "us-8", "edgeos", "airmax"), "Ubiquiti"),
    (("tp-link", "omada"), "TP-Link"),
    (("juniper", "junos"), "Juniper"),
    (("arista",), "Arista"),
    (("fortinet", "fortigate"), "Fortinet"),
    (("huawei",), "Huawei"),
    (("dell",), "Dell"),
    (("netgear",), "Netgear"),
    (("d-link",), "D-Link"),
    (("ricoh", "aficio"), "Ricoh"),
    (("toshiba", "e-studio"), "Toshiba"),
    (("brother",), "Brother"),
)

_SWOS_MODEL_RE = re.compile(r"^([A-Za-z0-9._+-]+)\s+SwOS\b", re.IGNORECASE)
_ROUTEROS_MODEL_RE = re.compile(r"^RouterOS\s+(.+)$", re.IGNORECASE)
_CISCO_WS_RE = re.compile(r"\b(WS-C[A-Za-z0-9-]+|N\d+K-[A-Za-z0-9-]+)\b")
_CISCO_IOS_MODEL_RE = re.compile(
    r"Cisco IOS Software,\s+([A-Za-z0-9_-]+)\s+Software", re.IGNORECASE
)
_CISCO_C_MODEL_RE = re.compile(r"\b(C\d{4}[A-Za-z0-9-]*)\b")
_VERSION_SUFFIX_RE = re.compile(r"\s+v?\d+\.\d+(?:\.\d+)*$", re.IGNORECASE)
_BARE_VERSION_RE = re.compile(r"^v?\d+(?:\.\d+)*$", re.IGNORECASE)
_GENERIC_OS_PREFIXES = (
    "linux",
    "freebsd",
    "openbsd",
    "netbsd",
    "darwin",
    "windows",
    "routeros",
    "swos",
    "cisco ios",
    "mikrotik",
)


def _clean_org_name(raw: str) -> str:
    return " ".join(raw.split()).strip()


def _parse_oui_file(
    data_dir: Path,
    stems: Sequence[str],
    expected_len: int,
) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for stem in stems:
        csv_path = data_dir / f"{stem}.csv"
        if csv_path.is_file():
            try:
                with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
                    reader = csv.DictReader(fh)
                    for row in reader:
                        assign = (row.get("Assignment") or "").strip().upper()
                        org = _clean_org_name(row.get("Organization Name") or "")
                        if len(assign) == expected_len and org:
                            mapping.setdefault(assign, org)
            except OSError:
                continue
            continue

        txt_path = data_dir / f"{stem}.txt"
        if txt_path.is_file():
            try:
                with txt_path.open("r", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        stripped = line.strip()
                        m16 = _TXT_BASE16_RE.match(stripped)
                        if m16:
                            assign = m16.group(1).upper()
                            org = _clean_org_name(m16.group(2))
                            if len(assign) == expected_len and org:
                                mapping.setdefault(assign, org)
                            continue
                        mhex = _TXT_HEX_RE.match(stripped)
                        if mhex:
                            assign = mhex.group(1).replace("-", "").upper()
                            org = _clean_org_name(mhex.group(2))
                            if len(assign) == expected_len and org:
                                mapping.setdefault(assign, org)
            except OSError:
                continue
    return mapping


@functools.lru_cache(maxsize=4)
def load_oui_tables(
    data_dir: Path = DEFAULT_IEEE_DATA_DIR,
) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    """Load offline IEEE MA-S (36-bit), MA-M (28-bit), and MA-L (24-bit) tables."""
    if not data_dir.is_dir():
        return {}, {}, {}
    oui36 = _parse_oui_file(data_dir, ("oui36", "iab"), 9)
    mam = _parse_oui_file(data_dir, ("mam",), 7)
    oui24 = _parse_oui_file(data_dir, ("oui",), 6)
    return oui36, mam, oui24


def vendor_from_sys_object_id(
    sys_object_id: str | None, *, include_generic: bool = False
) -> str | None:
    """Resolve vendor name from an SNMP sysObjectID IANA enterprise number."""
    if not sys_object_id:
        return None
    match = _ENTERPRISE_OID_RE.match(sys_object_id.strip())
    if not match:
        return None
    pen = int(match.group(1))
    vendor = _ENTERPRISE_VENDORS.get(pen)
    if vendor is not None:
        return vendor
    if include_generic:
        return _GENERIC_ENTERPRISE_VENDORS.get(pen)
    return None


def vendor_from_sys_descr(sys_descr: str | None) -> str | None:
    """Infer vendor name from sysDescr keywords."""
    if not sys_descr:
        return None
    lowered = f" {' '.join(sys_descr.lower().split())} "
    for keywords, vendor in _DESCR_VENDOR_KEYWORDS:
        if any(kw in lowered for kw in keywords):
            return vendor
    return None


def lookup_mac_vendor(
    mac: str | None, *, data_dir: Path = DEFAULT_IEEE_DATA_DIR
) -> str | None:
    """Look up IEEE OUI vendor name for a MAC address from offline ieee-data."""
    if not mac:
        return None
    normalized = normalize_mac(mac)
    if normalized is None:
        return None
    hex12 = normalized.replace(":", "").upper()
    oui36, mam, oui24 = load_oui_tables(data_dir)
    vendor = (
        oui36.get(hex12[:9])
        or mam.get(hex12[:7])
        or oui24.get(hex12[:6])
    )
    if vendor:
        return vendor
    if int(hex12[:2], 16) & 0x02:
        return "Locally Administered"
    return None


def _trim_model(value: str, max_len: int = 40) -> str:
    if len(value) <= max_len:
        return value
    return value[: max_len - 3].rstrip() + "..."


def extract_model_from_sys_descr(
    sys_descr: str | None, *, vendor: str | None = None
) -> str | None:
    """Extract a concise hardware model string from sysDescr when present."""
    if not sys_descr:
        return None
    text = " ".join(sys_descr.split()).strip()
    if not text:
        return None

    m_swos = _SWOS_MODEL_RE.match(text)
    if m_swos:
        return _trim_model(m_swos.group(1))

    m_ros = _ROUTEROS_MODEL_RE.match(text)
    if m_ros:
        rest = re.sub(r"\s+\([^)]*\).*$", "", m_ros.group(1)).strip()
        rest = _VERSION_SUFFIX_RE.sub("", rest).strip()
        if (
            not rest
            or _BARE_VERSION_RE.match(rest)
            or re.match(r"^v?\d+\.\d+", rest, re.IGNORECASE)
            or rest.lower() == "mikrotik"
        ):
            return None
        return _trim_model(rest)

    m_ws = _CISCO_WS_RE.search(text)
    if m_ws:
        return _trim_model(m_ws.group(1))

    m_ios = _CISCO_IOS_MODEL_RE.search(text)
    if m_ios and m_ios.group(1).lower() not in {"catalyst", "ios", "linux", "c"}:
        return _trim_model(m_ios.group(1))

    m_c = _CISCO_C_MODEL_RE.search(text)
    if m_c and "-UNIVERSAL" not in m_c.group(1).upper():
        return _trim_model(m_c.group(1))

    clause = re.split(r"\s+/\s+|[,;]", text, maxsplit=1)[0].strip()
    clause = _VERSION_SUFFIX_RE.sub("", clause).strip()
    if vendor and clause.lower().startswith(vendor.lower() + " "):
        clause = clause[len(vendor) + 1 :].strip()

    lowered = clause.lower()
    if (
        not clause
        or _BARE_VERSION_RE.match(clause)
        or (vendor and lowered == vendor.lower())
        or any(
            lowered == prefix or lowered.startswith(prefix + " ")
            for prefix in _GENERIC_OS_PREFIXES
        )
    ):
        return None

    return _trim_model(clause)


def resolve_device_vendor_model(
    sys_object_id: str | None = None,
    sys_descr: str | None = None,
    macs: Sequence[str] = (),
    *,
    data_dir: Path = DEFAULT_IEEE_DATA_DIR,
) -> tuple[str | None, str | None]:
    """Resolve (vendor, model) from SNMP metadata and fallback IEEE OUI lookup."""
    vendor = vendor_from_sys_object_id(sys_object_id, include_generic=False)
    if vendor is None:
        vendor = vendor_from_sys_descr(sys_descr)
    if vendor is None:
        local_admin_seen = False
        for mac in macs:
            cand = lookup_mac_vendor(mac, data_dir=data_dir)
            if cand is None:
                continue
            if cand == "Locally Administered":
                local_admin_seen = True
                continue
            vendor = cand
            break
        if vendor is None and local_admin_seen:
            vendor = "Locally Administered"
    if vendor is None:
        vendor = vendor_from_sys_object_id(sys_object_id, include_generic=True)

    model = extract_model_from_sys_descr(sys_descr, vendor=vendor)
    return vendor, model


def format_vendor_model(vendor: str | None, model: str | None) -> str | None:
    """Format vendor and model without duplicating a matching vendor prefix."""
    if vendor and model:
        if model.lower().startswith(vendor.lower()):
            return model
        return f"{vendor} {model}"
    return vendor or model or None
