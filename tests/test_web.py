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
