"""Tests for the Flask web UI (`netmapper web`)."""

from __future__ import annotations

import io
import json
import threading
from pathlib import Path

from netmapper.web import create_app


def test_web_config_read_write_preserves_comments(
    tmp_path: Path,
) -> None:
    env_file = tmp_path / "project.env"
    env_file.write_text(
        "# Keep this comment\n"
        "NETMAPPER_HOST=old.example.com\n"
        "NETMAPPER_SNMP_COMMUNITY=supersecret\n"
        "NETMAPPER_ADMIN_USER=admin\n",
        encoding="utf-8",
    )
    app = create_app(data_dir=tmp_path / "data", env_file=env_file)
    client = app.test_client()

    res = client.get("/api/config")
    assert res.status_code == 200
    data = res.get_json()
    assert data["NETMAPPER_HOST"] == "old.example.com"
    assert data["NETMAPPER_SNMP_COMMUNITY"] == "supersecret"

    # Blank community preserves existing value; host updates
    post_res = client.post(
        "/api/config",
        json={
            "NETMAPPER_HOST": "new.example.com",
            "NETMAPPER_SNMP_COMMUNITY": "",
            "NETMAPPER_SNMP_TIMEOUT": "5",
        },
    )
    assert post_res.status_code == 200
    assert post_res.get_json()["NETMAPPER_HOST"] == "new.example.com"
    text = env_file.read_text(encoding="utf-8")
    assert "# Keep this comment" in text
    assert "NETMAPPER_HOST=new.example.com" in text
    assert "NETMAPPER_SNMP_COMMUNITY=supersecret" in text
    assert "NETMAPPER_ADMIN_USER=admin" in text
    assert "NETMAPPER_SNMP_TIMEOUT=5" in text


def test_web_scan_stream_concurrency_and_file_serving(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    env_file = tmp_path / "project.env"
    env_file.write_text("NETMAPPER_HOST=rtr.example.com\n", encoding="utf-8")

    gate = threading.Event()
    started = threading.Event()

    class FakeProc:
        def __init__(self, cmd, **kwargs):  # type: ignore[no-untyped-def]
            self.cmd = cmd
            out_html = data_dir / "rtr.example.com_topology.html"
            out_html.write_text("<!DOCTYPE html><h1>ok</h1>", encoding="utf-8")
            self.stderr = io.StringIO(
                "Scanning rtr.example.com...\n"
                "Scanned CoreRouter (10.0.0.1)\n"
                f"Saved output to {out_html}\n"
            )

        def wait(self) -> int:
            started.set()
            gate.wait(timeout=2.0)
            return 0

    app = create_app(
        data_dir=data_dir,
        env_file=env_file,
        popen_factory=FakeProc,
    )
    client = app.test_client()

    home = client.get("/")
    assert home.status_code == 200
    home_html = home.get_data(as_text=True)
    assert "Launch Scan" in home_html
    assert "netmapper-update" in home_html
    assert "netmapper-highlight" in home_html
    assert "netmapper-rescan-state" in home_html
    assert "addScanningName" in home_html
    assert "pending-box" in home_html
    assert "mergeTopologySnapshots" in home_html

    r1 = client.post("/api/scan", json={"workers": 4})
    assert r1.status_code == 202
    job_id = r1.get_json()["job_id"]
    assert started.wait(timeout=2.0)
    assert "--live-html" in app.config["SCAN_MANAGER"].get_job(job_id).cmd

    # Concurrent scan rejected with 409
    r2 = client.post("/api/scan", json={})
    assert r2.status_code == 409

    # Release scan and read SSE stream
    gate.set()
    stream_res = client.get(f"/api/scan/{job_id}/stream")
    assert stream_res.status_code == 200
    body = stream_res.get_data(as_text=True)
    assert "event: device" in body
    assert '"device_id": "CoreRouter"' in body
    assert "event: done" in body
    assert "rtr.example.com_topology.html" in body

    files_res = client.get("/api/files")
    assert files_res.status_code == 200
    assert [f["name"] for f in files_res.get_json()["files"]] == [
        "rtr.example.com_topology.html"
    ]

    html_res = client.get("/data/rtr.example.com_topology.html")
    assert html_res.status_code == 200
    assert "<h1>ok</h1>" in html_res.get_data(as_text=True)

    # Path traversal rejected
    assert client.get("/data/../../etc/passwd").status_code == 404

    # Delete all data clears files and subdirectories
    sub_dir = data_dir / "devices"
    sub_dir.mkdir()
    (sub_dir / "sw_macs.json").write_text("{}", encoding="utf-8")
    del_res = client.delete("/api/files")
    assert del_res.status_code == 200
    assert del_res.get_json()["deleted"] == 2
    assert data_dir.is_dir()
    assert list(data_dir.iterdir()) == []


def test_web_scan_stop_terminates_running_job(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    env_file = tmp_path / "project.env"
    env_file.write_text("NETMAPPER_HOST=rtr.example.com\n", encoding="utf-8")

    started = threading.Event()
    terminated = threading.Event()

    class FakeProc:
        def __init__(self, _cmd: list[str]) -> None:
            self.stderr = io.StringIO("Scanning rtr.example.com...\n")

        def terminate(self) -> None:
            terminated.set()

        def wait(self) -> int:
            started.set()
            terminated.wait(timeout=2.0)
            return -15

    app = create_app(
        data_dir=data_dir,
        env_file=env_file,
        popen_factory=FakeProc,
    )
    client = app.test_client()

    # Stopping when idle returns 409
    assert client.post("/api/scan/stop").status_code == 409

    start_res = client.post("/api/scan", json={})
    assert start_res.status_code == 202
    job_id = start_res.get_json()["job_id"]
    assert started.wait(timeout=2.0)

    stop_res = client.post("/api/scan/stop")
    assert stop_res.status_code == 200
    assert stop_res.get_json()["status"] == "stopping"
    assert terminated.is_set()

    stream_res = client.get(f"/api/scan/{job_id}/stream")
    assert stream_res.status_code == 200
    body = stream_res.get_data(as_text=True)
    assert '"status": "stopped"' in body


def test_web_retry_unreachable_recovers_device(tmp_path: Path) -> None:
    from netmapper.discovery import DeviceInfo, DiscoveryResult, InterfaceInfo, PortMacs
    from netmapper.topology import CrawledDevice, TopologyMap

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    env_file = tmp_path / "project.env"
    env_file.write_text(
        "NETMAPPER_HOST=rtr.example.com\nNETMAPPER_SNMP_COMMUNITY=public\n",
        encoding="utf-8",
    )
    topo_json = {
        "seed": {"host": "rtr.example.com", "device_id": "CoreRouter"},
        "summary": {
            "device_count": 1,
            "link_count": 0,
            "unmanaged_segment_count": 0,
            "unreachable_count": 1,
            "unique_mac_count": 0,
        },
        "devices": [
            {
                "device_id": "CoreRouter",
                "mgmt_ip": "10.0.0.1",
                "all_ips": ["10.0.0.1"],
                "chassis_mac": "00:11:22:33:44:55",
                "role": "router",
                "vendor": "MikroTik",
                "model": "CCR",
                "depth": 0,
                "sys_name": "CoreRouter",
                "sys_descr": "RouterOS",
                "sys_object_id": ".1.3.6.1.4.1.14988.1",
                "mac_count": 0,
                "ports": [],
            }
        ],
        "links": [],
        "unmanaged_segments": [],
        "unreachable": [
            {
                "name": "SW-Edge",
                "host": "10.0.0.2",
                "mac": "aa:bb:cc:dd:ee:02",
                "platform": "MikroTik",
                "protocol": "lldp",
                "seen_on_device_id": "CoreRouter",
                "seen_on_port": "ether2",
                "error": "SNMP timeout",
            }
        ],
        "pinned_macs": [],
    }
    (data_dir / "rtr.example.com_topology.json").write_text(
        json.dumps(topo_json), encoding="utf-8"
    )
    (data_dir / "rtr.example.com_topology.html").write_text(
        "old", encoding="utf-8"
    )

    def fake_crawl(cfg, **_kwargs):  # type: ignore[no-untyped-def]
        assert cfg.host == "10.0.0.2"
        dev = CrawledDevice(
            device_id="SW-Edge",
            mgmt_ip="10.0.0.2",
            all_ips=("10.0.0.2",),
            chassis_mac="aa:bb:cc:dd:ee:02",
            own_macs=("aa:bb:cc:dd:ee:02",),
            role="switch",
            vendor="MikroTik",
            model="CSS326",
            depth=0,
            discovery=DiscoveryResult(
                device=DeviceInfo(
                    host="10.0.0.2",
                    sys_name="SW-Edge",
                    sys_descr="CSS326 SwOS",
                    sys_object_id=".1.3.6.1.4.1.14988.2",
                ),
                ports=(PortMacs(InterfaceInfo(1, "Port1", "Port1", None, "up", None), ()),),
                sources_used=("bridge",),
            ),
            neighbors=(),
            snmp_community="public",
        )
        return TopologyMap(
            seed_host="10.0.0.2",
            seed_device_id="SW-Edge",
            devices=(dev,),
            links=(),
            unmanaged_segments=(),
            unreachable=(),
        )

    app = create_app(
        data_dir=data_dir,
        env_file=env_file,
        retry_crawl_fn=fake_crawl,
    )
    client = app.test_client()

    res = client.post(
        "/api/unreachable/retry",
        json={
            "file": "rtr.example.com_topology.html",
            "targets": [
                {
                    "host": "10.0.0.2",
                    "seen_on_device_id": "CoreRouter",
                    "seen_on_port": "ether2",
                }
            ],
        },
    )
    assert res.status_code == 200
    payload = res.get_json()
    assert payload["results"] == [{"host": "10.0.0.2", "ok": True, "device_id": "SW-Edge"}]
    topo = payload["topology"]
    assert len(topo["devices"]) == 2
    assert topo["devices"][1]["depth"] == 1
    assert len(topo["links"]) == 1
    assert topo["unreachable"] == []
    assert "SW-Edge" in (data_dir / "rtr.example.com_topology.html").read_text(encoding="utf-8")

    # Refresh an existing device in place, preserving depth and device_id
    res_refresh = client.post(
        "/api/unreachable/retry",
        json={
            "file": "rtr.example.com_topology.html",
            "targets": [{"host": "10.0.0.2", "device_id": "SW-Edge"}],
        },
    )
    assert res_refresh.status_code == 200
    refreshed_topo = res_refresh.get_json()["topology"]
    assert len(refreshed_topo["devices"]) == 2
    assert refreshed_topo["devices"][1]["device_id"] == "SW-Edge"
    assert refreshed_topo["devices"][1]["depth"] == 1


def test_web_rdns_lookup(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import socket

    data_dir = tmp_path / "data"
    env_file = tmp_path / "project.env"
    app = create_app(data_dir=data_dir, env_file=env_file)
    client = app.test_client()

    assert client.get("/api/rdns?ip=not-an-ip").status_code == 400

    calls = 0

    def fake_gethostbyaddr(ip: str):
        nonlocal calls
        calls += 1
        return ("pc-lab.example.com", [], [ip])

    monkeypatch.setattr(socket, "gethostbyaddr", fake_gethostbyaddr)
    r1 = client.get("/api/rdns?ip=10.0.0.50")
    assert r1.status_code == 200
    assert r1.get_json() == {"ip": "10.0.0.50", "hostname": "pc-lab.example.com"}

    # Cached on second call
    r2 = client.get("/api/rdns?ip=10.0.0.50")
    assert r2.status_code == 200
    assert r2.get_json() == {"ip": "10.0.0.50", "hostname": "pc-lab.example.com"}
    assert calls == 1


def test_web_check_http_port80(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import socket

    data_dir = tmp_path / "data"
    env_file = tmp_path / "project.env"
    app = create_app(data_dir=data_dir, env_file=env_file)
    client = app.test_client()

    assert client.get("/api/check-http").status_code == 400

    class FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    calls = 0

    def fake_create_connection(addr, timeout=1.0):  # type: ignore[no-untyped-def]
        nonlocal calls
        calls += 1
        if addr == ("10.0.0.10", 80):
            return FakeConn()
        if addr == ("10.0.0.12", 443):
            return FakeConn()
        raise OSError("connection refused")

    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    ok = client.get("/api/check-http?host=10.0.0.10")
    assert ok.status_code == 200
    assert ok.get_json() == {
        "host": "10.0.0.10",
        "port": 80,
        "open": True,
        "http": True,
        "https": False,
    }
    # Cached (both 80 and 443 were checked once)
    ok2 = client.get("/api/check-http?host=10.0.0.10")
    assert ok2.get_json()["open"] is True
    assert calls == 2

    https_only = client.get("/api/check-http?host=10.0.0.12")
    assert https_only.status_code == 200
    assert https_only.get_json() == {
        "host": "10.0.0.12",
        "port": 443,
        "open": True,
        "http": False,
        "https": True,
    }

    closed = client.get("/api/check-http?host=10.0.0.11")
    assert closed.status_code == 200
    assert closed.get_json() == {
        "host": "10.0.0.11",
        "port": 80,
        "open": False,
        "http": False,
        "https": False,
    }
