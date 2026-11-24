"""Tests for offline IEEE OUI vendor resolution and SNMP model extraction."""

from __future__ import annotations

from pathlib import Path

from netmapper.vendors import (
    DEFAULT_IEEE_DATA_DIR,
    extract_model_from_sys_descr,
    format_vendor_model,
    load_oui_tables,
    lookup_mac_vendor,
    resolve_device_vendor_model,
    vendor_from_sys_descr,
    vendor_from_sys_object_id,
)


def test_real_ieee_data_oui_lookups() -> None:
    assert DEFAULT_IEEE_DATA_DIR.is_dir()

    mikrotik = lookup_mac_vendor("74:4d:28:c1:57:72")
    assert mikrotik is not None
    assert "routerboard" in mikrotik.lower() or "mikrotik" in mikrotik.lower()

    toshiba = lookup_mac_vendor("00:80:91:00:00:01")
    assert toshiba is not None
    assert "tokyo electric" in toshiba.lower() or "toshiba" in toshiba.lower()

    ricoh = lookup_mac_vendor("00:00:74:00:00:02")
    assert ricoh is not None
    assert "ricoh" in ricoh.lower()

    assert lookup_mac_vendor("invalid-mac") is None


def test_custom_oui_csv_precedence_and_txt_fallback(tmp_path: Path) -> None:
    csv_dir = tmp_path / "csv_db"
    csv_dir.mkdir()
    (csv_dir / "oui.csv").write_text(
        "Registry,Assignment,Organization Name,Organization Address\n"
        "MA-L,AABBCC,Vendor-24,\n",
        encoding="utf-8",
    )
    (csv_dir / "mam.csv").write_text(
        "Registry,Assignment,Organization Name,Organization Address\n"
        "MA-M,AABBCCD,Vendor-28,\n",
        encoding="utf-8",
    )
    (csv_dir / "oui36.csv").write_text(
        "Registry,Assignment,Organization Name,Organization Address\n"
        "MA-S,AABBCCDDE,Vendor-36,\n",
        encoding="utf-8",
    )

    load_oui_tables.cache_clear()
    # 36-bit overrides 28-bit and 24-bit
    assert lookup_mac_vendor("aa:bb:cc:dd:ee:01", data_dir=csv_dir) == "Vendor-36"
    # Non-matching 28-bit prefix falls back to 24-bit
    assert lookup_mac_vendor("aa:bb:cc:ef:11:22", data_dir=csv_dir) == "Vendor-24"
    # 28-bit overrides 24-bit
    assert lookup_mac_vendor("aa:bb:cc:dd:ff:22", data_dir=csv_dir) == "Vendor-28"
    # 24-bit fallback
    assert lookup_mac_vendor("aa:bb:cc:11:22:33", data_dir=csv_dir) == "Vendor-24"
    # Locally administered MAC when unassigned in IEEE tables
    assert lookup_mac_vendor("02:aa:bb:cc:dd:ee", data_dir=csv_dir) == "Locally Administered"
    # Universally administered unknown MAC
    assert lookup_mac_vendor("00:aa:bb:cc:dd:ee", data_dir=csv_dir) is None

    txt_dir = tmp_path / "txt_db"
    txt_dir.mkdir()
    (txt_dir / "oui.txt").write_text(
        "00-11-22   (hex)\t\tHyphen Org\n"
        "003344     (base 16)\t\tBase16 Org\n",
        encoding="utf-8",
    )
    assert lookup_mac_vendor("00:11:22:00:00:01", data_dir=txt_dir) == "Hyphen Org"
    assert lookup_mac_vendor("00:33:44:00:00:01", data_dir=txt_dir) == "Base16 Org"
    assert lookup_mac_vendor("00:11:22:00:00:01", data_dir=tmp_path / "missing") is None


def test_pen_descr_and_model_extraction() -> None:
    assert vendor_from_sys_object_id(".1.3.6.1.4.1.14988.1") == "MikroTik"
    assert vendor_from_sys_object_id("1.3.6.1.4.1.9.1.1208") == "Cisco"
    assert vendor_from_sys_object_id(".1.3.6.1.4.1.8072.3.2.10") is None
    assert (
        vendor_from_sys_object_id(".1.3.6.1.4.1.8072.3.2.10", include_generic=True)
        == "Net-SNMP"
    )

    assert vendor_from_sys_descr("RouterOS RB1100x4") == "MikroTik"
    assert vendor_from_sys_descr("Ubiquiti UniFi Switch") == "Ubiquiti"

    assert extract_model_from_sys_descr("RouterOS RB1100x4", vendor="MikroTik") == "RB1100x4"
    assert (
        extract_model_from_sys_descr("RouterOS RBwAPG-5HacT2HnD", vendor="MikroTik")
        == "RBwAPG-5HacT2HnD"
    )
    assert extract_model_from_sys_descr("RouterOS 7.16 MikroTik", vendor="MikroTik") is None
    assert (
        extract_model_from_sys_descr("CSS326-24G-2S+ SwOS v2.19", vendor="MikroTik")
        == "CSS326-24G-2S+"
    )
    assert (
        extract_model_from_sys_descr(
            "Cisco IOS Software, C2960S Software (C2960S-UNIVERSALK9-M), Version 15.2",
            vendor="Cisco",
        )
        == "C2960S"
    )
    assert (
        extract_model_from_sys_descr(
            "Cisco IOS Software, Catalyst L3 Switch Software (CAT3K_CAA), WS-C3750X-48PF",
            vendor="Cisco",
        )
        == "WS-C3750X-48PF"
    )
    assert (
        extract_model_from_sys_descr("TOSHIBA e-STUDIO2822AM", vendor="Toshiba")
        == "e-STUDIO2822AM"
    )
    assert (
        extract_model_from_sys_descr(
            "RICOH Aficio MP 2510 1.06 / RICOH Network Printer C model", vendor="Ricoh"
        )
        == "Aficio MP 2510"
    )
    assert extract_model_from_sys_descr("Linux srv01 6.1.0-amd64 #1 SMP") is None

    # Resolution precedence: specific PEN > sysDescr > OUI > generic PEN
    v1, m1 = resolve_device_vendor_model(
        sys_object_id=".1.3.6.1.4.1.14988.1",
        sys_descr="RouterOS RB1100x4",
        macs=("74:4d:28:c1:57:72",),
    )
    assert (v1, m1) == ("MikroTik", "RB1100x4")

    # Generic Net-SNMP PEN yields to OUI
    v2, m2 = resolve_device_vendor_model(
        sys_object_id=".1.3.6.1.4.1.8072.3.2.10",
        sys_descr="Linux ap01 5.10",
        macs=("00:80:91:00:00:01",),
    )
    assert v2 is not None and ("tokyo electric" in v2.lower() or "toshiba" in v2.lower())
    assert m2 is None

    # Locally administered MAC yields to real OUI MAC when multiple MACs exist
    v3, _ = resolve_device_vendor_model(macs=("02:00:00:00:00:01", "00:00:74:00:00:02"))
    assert v3 is not None and "ricoh" in v3.lower()

    v_unifi, m_unifi = resolve_device_vendor_model(
        sys_object_id=".1.3.6.1.4.1.4413",
        sys_descr="USW-Pro-24, 7.6.11.17272, Linux 3.6.5",
        macs=("f4:e2:c6:d0:88:5b",),
    )
    assert (v_unifi, m_unifi) == ("Ubiquiti", "USW-Pro-24")

    assert format_vendor_model("MikroTik", "RB1100x4") == "MikroTik RB1100x4"
    assert format_vendor_model("Ricoh", "Ricoh Aficio MP 2510") == "Ricoh Aficio MP 2510"
    assert format_vendor_model("Toshiba", None) == "Toshiba"
    assert format_vendor_model(None, None) is None
