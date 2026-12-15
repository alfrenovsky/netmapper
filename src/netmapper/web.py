"""Lightweight Flask web UI for launching netmapper scans and streaming results."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    Response,
    jsonify,
    render_template_string,
    request,
    send_from_directory,
)

from netmapper.config import ConfigError, load_snmp_config, parse_env_file

ALLOWED_ENV_KEYS: tuple[str, ...] = (
    "NETMAPPER_HOST",
    "NETMAPPER_SNMP_PORT",
    "NETMAPPER_SNMP_VERSION",
    "NETMAPPER_SNMP_COMMUNITY",
    "NETMAPPER_SNMP_TIMEOUT",
    "NETMAPPER_SNMP_RETRIES",
    "NETMAPPER_SNMP_WALK_MODE",
)
_SECRET_ENV_KEYS = frozenset({"NETMAPPER_SNMP_COMMUNITY"})
_SCANNED_RE = re.compile(r"^Scanned\s+(.+?)\s+\(([^)]+)\)(?:\s+\[(.*)\])?\s*$")
_SAVED_RE = re.compile(r"^Saved output to\s+(.+?)\s*$")
_ASSIGN_RE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")

PopenFactory = Callable[..., subprocess.Popen[str]]


def _default_popen(cmd: Sequence[str], **kwargs: Any) -> subprocess.Popen[str]:
    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    return subprocess.Popen(
        list(cmd),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        env=env,
        **kwargs,
    )


def _sanitize_env_value(value: Any) -> str:
    return str(value or "").replace("\r", "").replace("\n", "").strip()


def _format_env_value(value: str) -> str:
    if any(ch in value for ch in (" ", "#", '"', "'")):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return value


def load_basic_env_settings(env_path: Path) -> dict[str, Any]:
    """Read whitelisted basic settings from project.env."""
    raw = parse_env_file(env_path) if env_path.is_file() else {}
    return {
        key: raw.get(key, os.environ.get(key, ""))
        for key in ALLOWED_ENV_KEYS
    }


def save_basic_env_settings(env_path: Path, updates: dict[str, Any]) -> None:
    """Persist whitelisted settings to project.env while preserving comments and other keys."""
    cleaned: dict[str, str] = {}
    for key in ALLOWED_ENV_KEYS:
        if key not in updates:
            continue
        val = _sanitize_env_value(updates[key])
        if key in _SECRET_ENV_KEYS and not val:
            continue
        cleaned[key] = val

    existing_lines = (
        env_path.read_text(encoding="utf-8").splitlines()
        if env_path.is_file()
        else []
    )
    remaining = dict(cleaned)
    new_lines: list[str] = []
    for line in existing_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            new_lines.append(line)
            continue
        match = _ASSIGN_RE.match(stripped)
        if match and match.group(1) in remaining:
            key = match.group(1)
            new_lines.append(f"{key}={_format_env_value(remaining.pop(key))}")
        else:
            new_lines.append(line)

    for key, val in remaining.items():
        new_lines.append(f"{key}={_format_env_value(val)}")

    env_path.parent.mkdir(parents=True, exist_ok=True)
    env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")


@dataclass
class ScanJob:
    """Live state and SSE event buffer for a background netmapper map run."""

    job_id: str
    cmd: list[str]
    started_at: float = field(default_factory=time.time)
    status: str = "running"  # "running" | "done" | "error" | "stopped"
    exit_code: int | None = None
    stop_requested: bool = False
    proc: Any = field(default=None, repr=False)
    events: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    devices: list[dict[str, str]] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)
    cond: threading.Condition = field(default_factory=threading.Condition)

    def push(self, event_name: str, payload: dict[str, Any]) -> None:
        with self.cond:
            self.events.append((event_name, payload))
            self.cond.notify_all()


class ScanManager:
    """Coordinates background netmapper map scans (at most one active)."""

    def __init__(
        self,
        *,
        data_dir: Path,
        env_file: Path,
        popen_factory: PopenFactory = _default_popen,
    ) -> None:
        self.data_dir = data_dir
        self.env_file = env_file
        self._popen_factory = popen_factory
        self._lock = threading.Lock()
        self._jobs: dict[str, ScanJob] = {}
        self._active_job_id: str | None = None

    def get_job(self, job_id: str) -> ScanJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def active_job(self) -> ScanJob | None:
        with self._lock:
            if self._active_job_id is None:
                return None
            return self._jobs.get(self._active_job_id)

    def start_scan(self, params: dict[str, Any]) -> ScanJob:
        cmd = [
            "netmapper",
            "map",
            "--format",
            "all",
            "--show-community",
            "--live-html",
            "--data-dir",
            str(self.data_dir),
        ]
        if self.env_file.is_file():
            cmd.extend(["--env-file", str(self.env_file)])

        host = _sanitize_env_value(params.get("host"))
        if host:
            cmd.extend(["--host", host])
        if params.get("workers"):
            cmd.extend(["--workers", str(int(params["workers"]))])
        if params.get("max_depth") not in (None, ""):
            cmd.extend(["--max-depth", str(int(params["max_depth"]))])
        if params.get("switches_only"):
            cmd.append("--switches-only")
        if params.get("no_probe_arp"):
            cmd.append("--no-probe-arp")

        with self._lock:
            if self._active_job_id is not None:
                active = self._jobs.get(self._active_job_id)
                if active is not None and active.status == "running":
                    raise RuntimeError("A scan is already running")
            job = ScanJob(job_id=uuid.uuid4().hex[:12], cmd=cmd)
            self._jobs[job.job_id] = job
            self._active_job_id = job.job_id

        thread = threading.Thread(target=self._run_job, args=(job,), daemon=True)
        thread.start()
        return job

    def stop_scan(self) -> ScanJob | None:
        job = self.active_job()
        if job is None or job.status != "running":
            return None
        with job.cond:
            job.stop_requested = True
            proc = job.proc
        if proc is not None:
            terminate = getattr(proc, "terminate", None)
            if callable(terminate):
                try:
                    terminate()
                except OSError:
                    pass
        return job

    def _run_job(self, job: ScanJob) -> None:
        try:
            proc = self._popen_factory(job.cmd)
        except OSError as exc:
            job.status = "error"
            job.exit_code = 1
            job.push("log", {"line": f"Failed to start netmapper: {exc}"})
            job.push("done", {"status": "error", "exit_code": 1, "outputs": []})
            return

        with job.cond:
            job.proc = proc
            should_stop = job.stop_requested
        if should_stop:
            terminate = getattr(proc, "terminate", None)
            if callable(terminate):
                try:
                    terminate()
                except OSError:
                    pass

        if proc.stderr is not None:
            for raw_line in proc.stderr:
                line = raw_line.rstrip("\r\n")
                if not line:
                    continue
                m_scan = _SCANNED_RE.match(line)
                if m_scan:
                    dev = {
                        "device_id": m_scan.group(1),
                        "mgmt_ip": m_scan.group(2),
                        "info": m_scan.group(3) or "",
                    }
                    with job.cond:
                        job.devices.append(dev)
                    job.push("device", dev)
                    continue
                m_saved = _SAVED_RE.match(line)
                if m_saved:
                    saved_name = Path(m_saved.group(1)).name
                    with job.cond:
                        if saved_name not in job.outputs:
                            job.outputs.append(saved_name)
                    job.push("file", {"name": saved_name})
                    continue
                job.push("log", {"line": line})

        rc = proc.wait()
        with job.cond:
            job.proc = None
            stopped = job.stop_requested
        job.exit_code = rc
        job.status = "stopped" if stopped else ("done" if rc == 0 else "error")
        job.push(
            "done",
            {
                "status": job.status,
                "exit_code": rc,
                "outputs": list(job.outputs),
            },
        )


def _list_output_files(data_dir: Path) -> list[dict[str, Any]]:
    if not data_dir.is_dir():
        return []
    files: list[dict[str, Any]] = []
    for path in sorted(data_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if not path.is_file():
            continue
        stat = path.stat()
        files.append(
            {
                "name": path.name,
                "size": stat.st_size,
                "mtime": int(stat.st_mtime),
            }
        )
    return files


_INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>netmapper — Web Scanner</title>
<link rel="icon" href="data:," />
<style>
  :root {
    --bg: #0f172a;
    --panel: #1e293b;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --ok: #22c55e;
    --err: #ef4444;
  }
  * { box-sizing: border-box; }
  html, body {
    height: 100%;
    margin: 0;
    overflow: hidden;
  }
  body {
    height: 100dvh;
    display: flex;
    flex-direction: column;
    font-family: system-ui, -apple-system, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.45;
  }
  header {
    flex: 0 0 auto;
    padding: 8px 16px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    background: #0b1220;
  }
  .header-left, .header-right {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  header h1 { margin: 0; font-size: 18px; letter-spacing: 0.3px; }
  #btn-scan.running {
    background: #0f172a;
    color: var(--accent);
    border-color: var(--accent);
    opacity: 1;
  }
  #btn-scan.done {
    border-color: var(--ok);
  }
  #btn-scan.error {
    border-color: var(--err);
  }
  main {
    flex: 1 1 auto;
    min-height: 0;
    width: 100%;
    padding: 12px;
    display: grid;
    grid-template-columns: 320px 1fr;
    gap: 12px;
    overflow: hidden;
  }
  @media (max-width: 960px) {
    html, body { height: auto; overflow: auto; }
    main { grid-template-columns: 1fr; overflow: visible; }
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 11px 13px;
  }
  .card h2 { margin: 0 0 8px; font-size: 14px; color: #f8fafc; }
  .snmp-sub {
    margin-top: 8px;
    padding-top: 8px;
    border-top: 1px solid var(--border);
  }
  .snmp-sub summary {
    cursor: pointer;
    font-size: 12.5px;
    font-weight: 600;
    color: var(--muted);
    list-style: none;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .snmp-sub summary::after { content: "▸"; font-size: 11px; }
  .snmp-sub[open] summary { margin-bottom: 8px; color: var(--text); }
  .snmp-sub[open] summary::after { content: "▾"; }
  .field {
    display: grid;
    grid-template-columns: auto 1fr;
    align-items: center;
    gap: 7px;
    margin-bottom: 6px;
  }
  .field label { font-size: 12px; color: var(--muted); white-space: nowrap; }
  .field input, .field select, .field textarea {
    width: 100%;
    padding: 4px 7px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: #0f172a;
    color: var(--text);
    font-size: 12px;
  }
  input[type="number"]::-webkit-outer-spin-button,
  input[type="number"]::-webkit-inner-spin-button {
    -webkit-appearance: none;
    margin: 0;
  }
  input[type="number"] {
    -moz-appearance: textfield;
    appearance: textfield;
  }
  .inline-nums {
    display: flex;
    align-items: center;
    gap: 14px;
    margin-bottom: 8px;
  }
  .inline-nums .num-pair {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .inline-nums label { font-size: 12px; color: var(--muted); white-space: nowrap; }
  .inline-nums input {
    padding: 4px 5px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: #0f172a;
    color: var(--text);
    font-size: 12px;
    text-align: center;
  }
  #scan-workers { width: 34px; }
  #scan-depth { width: 42px; }
  #cfg-version { width: 48px; }
  #cfg-port { width: 56px; text-align: center; }
  #cfg-timeout { width: 42px; text-align: center; }
  #cfg-walk { width: 62px; }
  .snmp-row1 {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    margin-bottom: 6px;
  }
  .snmp-row1 .num-pair {
    display: flex;
    align-items: center;
    gap: 4px;
  }
  .snmp-row1 label { font-size: 12px; color: var(--muted); white-space: nowrap; }
  .snmp-row1 input, .snmp-row1 select {
    padding: 4px 5px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: #0f172a;
    color: var(--text);
    font-size: 12px;
  }
  .snmp-row2 {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 8px;
  }
  .snmp-row2 .comm-pair {
    display: flex;
    align-items: center;
    gap: 6px;
    flex: 1 1 auto;
    min-width: 0;
  }
  .snmp-row2 .walk-pair {
    display: flex;
    align-items: center;
    gap: 5px;
    flex: 0 0 auto;
  }
  .snmp-row2 label { font-size: 12px; color: var(--muted); white-space: nowrap; }
  .snmp-row2 input, .snmp-row2 select {
    padding: 4px 7px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: #0f172a;
    color: var(--text);
    font-size: 12px;
  }
  .snmp-row2 input { width: 100%; min-width: 0; }
  .row-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
  .row-2 .field { grid-template-columns: auto 1fr; }
  .switches-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin: 6px 0 10px;
    font-size: 12px;
  }
  .switch-label {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    cursor: pointer;
    color: var(--text);
    user-select: none;
  }
  .switch-input {
    appearance: none;
    -webkit-appearance: none;
    position: relative;
    width: 32px;
    height: 18px;
    border-radius: 999px;
    background: #334155;
    border: 1px solid var(--border);
    cursor: pointer;
    transition: background 0.15s ease;
    flex: 0 0 auto;
    margin: 0;
  }
  .switch-input::after {
    content: "";
    position: absolute;
    top: 2px;
    left: 2px;
    width: 12px;
    height: 12px;
    border-radius: 50%;
    background: #e2e8f0;
    transition: transform 0.15s ease;
  }
  .switch-input:checked { background: var(--accent); border-color: var(--accent); }
  .switch-input:checked::after { transform: translateX(14px); background: #082f49; }
  .actions { display: flex; align-items: center; gap: 10px; }
  button {
    padding: 7px 12px;
    border-radius: 7px;
    border: 1px solid var(--border);
    background: var(--accent);
    color: #082f49;
    font-weight: 600;
    cursor: pointer;
    font-size: 12.5px;
  }
  button.secondary { background: transparent; color: var(--text); }
  button.danger {
    background: transparent;
    color: var(--err);
    border-color: var(--err);
    padding: 5px 10px;
    font-size: 12px;
  }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  .card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 10px;
  }
  .card-head h2 { margin: 0; }
  .msg { font-size: 12px; margin-top: 8px; color: var(--muted); min-height: 16px; }
  .sidebar-col {
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-height: 0;
    overflow: hidden;
  }
  .sidebar-col > section:first-child {
    flex: 0 0 auto;
  }
  .content-col {
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-height: 0;
    overflow: hidden;
  }
  .progress-card {
    flex: 1 1 auto;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }
  .progress-card .log-box {
    flex: 1 1 auto;
    height: auto;
    min-height: 70px;
  }
  .pending-section {
    flex: 0 0 auto;
    margin-top: 8px;
    display: flex;
    flex-direction: column;
  }
  .pending-section[hidden] { display: none; }
  .pending-box {
    flex: 0 0 auto;
    max-height: 120px;
    height: auto;
  }
  .results-card {
    flex: 1 1 auto;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }
  .devices-grid {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    max-height: 84px;
    overflow-y: auto;
    margin-bottom: 8px;
  }
  .chip {
    font-size: 12px;
    padding: 3px 8px;
    border-radius: 6px;
    background: #0f172a;
    border: 1px solid var(--border);
  }
  .log-box {
    background: #020617;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 6px 8px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 11px;
    line-height: 1.3;
    height: 140px;
    overflow: auto;
    white-space: pre;
  }
  .log-entry {
    padding: 4px 0;
    border-bottom: 1px solid #1e293b;
  }
  .log-entry:last-child { border-bottom: none; }
  .log-entry.stale { opacity: 0.45; }
  .log-entry.scanning-entry { color: #38bdf8; font-weight: 600; }
  .log-sub { color: var(--muted); }
  .files-list {
    flex: 0 0 auto;
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    max-height: 68px;
    overflow-y: auto;
    margin-bottom: 10px;
  }
  .file-link {
    display: inline-block;
    padding: 5px 10px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: #0f172a;
    color: var(--accent);
    text-decoration: none;
    font-size: 12px;
  }
  iframe {
    flex: 1 1 auto;
    min-height: 0;
    width: 100%;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: #ffffff;
  }
</style>
</head>
<body>
<header>
  <div class="header-left">
    <h1>netmapper</h1>
    <span id="scan-msg" class="msg" style="margin-top:0;"></span>
  </div>
  <div class="header-right">
    <button id="btn-clear-data" class="danger" type="button" title="Delete all generated topology and device files">RESET</button>
    <button id="btn-scan" type="button">Start Scan</button>
  </div>
</header>
<main>
  <div class="sidebar-col">
    <section class="card">
      <h2>Launch Scan</h2>
      <div class="field" title="Seed router or switch hostname/IP to start discovery from">
        <label for="scan-host">Target Host:</label>
        <input id="scan-host" type="text" placeholder="router.example.com" />
      </div>
      <div class="inline-nums">
        <div class="num-pair" title="Number of concurrent SNMP polling workers (1-9)">
          <label for="scan-workers">Workers:</label>
          <input id="scan-workers" type="number" min="1" max="9" value="4" />
        </div>
        <div class="num-pair" title="Maximum hop depth from seed (leave blank for unlimited)">
          <label for="scan-depth">Max Depth:</label>
          <input id="scan-depth" type="number" min="0" max="99" placeholder="∞" />
        </div>
      </div>
      <div class="switches-row">
        <label class="switch-label" title="Exclude wireless access points (APs) from the resulting topology map">
          <input id="opt-switches" class="switch-input" type="checkbox" />
          <span>Switches only</span>
        </label>
        <label class="switch-label" title="Automatically fast-probe unvisited network-vendor ARP IPs for non-LLDP switches/APs">
          <input id="opt-arp" class="switch-input" type="checkbox" checked />
          <span>ARP probe</span>
        </label>
      </div>
      <details class="snmp-sub">
        <summary><span>SNMP Config</span><span id="cfg-msg" class="msg" style="margin:0; font-weight:400;"></span></summary>
        <div class="snmp-row1">
          <div class="num-pair">
            <label for="cfg-version">Ver:</label>
            <select id="cfg-version">
              <option value="2c">2c</option>
              <option value="3">3</option>
            </select>
          </div>
          <div class="num-pair">
            <label for="cfg-port">Port:</label>
            <input id="cfg-port" type="number" min="1" max="65535" />
          </div>
          <div class="num-pair">
            <label for="cfg-timeout">Timeout:</label>
            <input id="cfg-timeout" type="number" min="1" step="0.5" />
          </div>
        </div>
        <div class="snmp-row2">
          <div class="comm-pair">
            <label for="cfg-community">Community:</label>
            <input id="cfg-community" type="text" placeholder="public" autocomplete="off" />
          </div>
          <div class="walk-pair">
            <label for="cfg-walk">Walk:</label>
            <select id="cfg-walk">
              <option value="bulk">bulk</option>
              <option value="next">next</option>
            </select>
          </div>
        </div>
      </details>
    </section>

    <section class="card progress-card">
      <h2>Live Scan (<span id="dev-count">0</span> devices)</h2>
      <div id="log-box" class="log-box">Ready.</div>
      <div id="pending-section" class="pending-section" hidden>
        <h2>Pending (<span id="pending-count">0</span>)</h2>
        <div id="pending-box" class="log-box pending-box">
          <div id="pending-list"></div>
        </div>
      </div>
    </section>
  </div>

  <div class="content-col">
    <section class="card results-card">
      <div class="card-head">
        <h2>Topology Results</h2>
      </div>
      <iframe id="topo-frame" title="Topology preview" hidden></iframe>
    </section>
  </div>
</main>
<script>
const btnScan = document.getElementById("btn-scan");
const btnClearData = document.getElementById("btn-clear-data");
const scanMsg = document.getElementById("scan-msg");
const devCountEl = document.getElementById("dev-count");
const logBox = document.getElementById("log-box");
const pendingSection = document.getElementById("pending-section");
const pendingBox = document.getElementById("pending-box");
const pendingList = document.getElementById("pending-list");
const pendingCountEl = document.getElementById("pending-count");
const topoFrame = document.getElementById("topo-frame");

let activeSource = null;
let scanStartMs = 0;
let devCount = 0;
let isScanning = false;
let loadedHtmlFile = null;
let frameLoaded = false;
let previousTopoJson = null;
let scanningTargets = [];

function sendHighlight(targets) {
  scanningTargets = targets || [];
  if (!topoFrame.hidden && frameLoaded && topoFrame.contentWindow) {
    topoFrame.contentWindow.postMessage(
      { type: "netmapper-highlight", targets: scanningTargets },
      "*"
    );
  }
}

topoFrame.addEventListener("load", () => {
  frameLoaded = !topoFrame.hidden && topoFrame.src !== "about:blank";
});

function setStatus(state, text) {
  btnScan.className = state || "";
  if (state === "running") {
    isScanning = true;
    btnClearData.textContent = "STOP";
    btnClearData.title = "Stop the running scan";
    btnClearData.disabled = false;
    btnScan.disabled = true;
    btnScan.textContent = text || "Scanning...";
  } else {
    isScanning = false;
    btnClearData.textContent = "RESET";
    btnClearData.title = "Delete all generated topology and device files";
    btnClearData.disabled = false;
    btnScan.disabled = false;
    btnScan.textContent = "Start Scan";
  }
}

function fillEntryEl(row, title, lines) {
  row.textContent = "";
  const l1 = document.createElement("div");
  l1.textContent = title;
  row.appendChild(l1);
  for (const sub of lines || []) {
    if (!sub) continue;
    const el = document.createElement("div");
    el.className = "log-sub";
    el.textContent = "   " + sub;
    row.appendChild(el);
  }
}

function appendEntry(title, lines) {
  const row = document.createElement("div");
  row.className = "log-entry";
  fillEntryEl(row, title, lines);
  logBox.appendChild(row);
  logBox.scrollTop = logBox.scrollHeight;
  return row;
}

function syncPendingBox() {
  const count = pendingList.children.length;
  pendingCountEl.textContent = String(count);
  pendingSection.hidden = count === 0;
  if (count > 0) pendingBox.scrollTop = pendingBox.scrollHeight;
}

function clearPending() {
  pendingList.textContent = "";
  syncPendingBox();
}

function addScanningName(rawLabel) {
  const openIdx = rawLabel.lastIndexOf(" (");
  const hasParen = openIdx > 0 && rawLabel.endsWith(")");
  const nameOnly = (hasParen ? rawLabel.slice(0, openIdx) : rawLabel).trim();
  const hostIp = (hasParen ? rawLabel.slice(openIdx + 2, -1) : rawLabel).trim();
  if (!nameOnly) return;
  const existing = Array.from(pendingList.children).find(
    (el) => el.dataset.scanIp === hostIp || el.dataset.scanName === nameOnly
  );
  if (existing) {
    pendingList.appendChild(existing);
    syncPendingBox();
    return;
  }
  const row = document.createElement("div");
  row.className = "log-entry scanning-entry";
  row.dataset.scanName = nameOnly;
  row.dataset.scanIp = hostIp;
  row.textContent = nameOnly;
  pendingList.appendChild(row);
  syncPendingBox();
}

function renderSavedDevicesList(topoJson, markStale) {
  logBox.textContent = "";
  const devs = (topoJson && topoJson.devices) || [];
  for (const d of devs) {
    const row = document.createElement("div");
    row.className = "log-entry" + (markStale ? " stale" : "");
    row.dataset.deviceId = d.device_id;
    row.dataset.mgmtIp = d.mgmt_ip || "";
    const hw = [d.role, [d.vendor, d.model].filter(Boolean).join(" ")].filter(Boolean).join(" · ");
    const portsCount = (d.ports || []).length;
    const macCount = d.mac_count || 0;
    fillEntryEl(row, d.device_id, [
      d.mgmt_ip || "-",
      hw,
      portsCount + " ports, " + macCount + " MACs",
    ]);
    logBox.appendChild(row);
  }
  if (!devs.length && !markStale) {
    logBox.textContent = "Ready.";
  }
}

function addDeviceLine(dev) {
  devCount += 1;
  devCountEl.textContent = String(devCount);
  Array.from(pendingList.children).forEach((el) => {
    if (
      el.dataset.scanName === dev.device_id ||
      el.dataset.scanIp === dev.mgmt_ip ||
      el.dataset.scanName === dev.mgmt_ip
    ) {
      el.remove();
    }
  });
  syncPendingBox();
  const elapsed = ((Date.now() - scanStartMs) / 1000).toFixed(1) + "s";
  const parts = (dev.info || "").split(",").map((s) => s.trim()).filter(Boolean);
  const hwLine = parts.slice(0, 2).join(" · ");
  const countsLine = parts.slice(2).join(", ");
  const lines = [dev.mgmt_ip + " · " + elapsed, hwLine, countsLine];
  const existing = Array.from(logBox.querySelectorAll(".log-entry")).find(
    (el) => el.dataset.deviceId === dev.device_id
  );
  if (existing) {
    existing.classList.remove("stale");
    existing.dataset.mgmtIp = dev.mgmt_ip || "";
    fillEntryEl(existing, dev.device_id, lines);
    logBox.scrollTop = logBox.scrollHeight;
  } else {
    const row = appendEntry(dev.device_id, lines);
    row.dataset.deviceId = dev.device_id;
    row.dataset.mgmtIp = dev.mgmt_ip || "";
  }
}

async function loadConfig() {
  const res = await fetch("/api/config");
  const cfg = await res.json();
  document.getElementById("cfg-version").value = cfg.NETMAPPER_SNMP_VERSION || "2c";
  document.getElementById("cfg-port").value = cfg.NETMAPPER_SNMP_PORT || "161";
  document.getElementById("cfg-timeout").value = cfg.NETMAPPER_SNMP_TIMEOUT || "3";
  document.getElementById("cfg-walk").value = cfg.NETMAPPER_SNMP_WALK_MODE || "bulk";
  document.getElementById("cfg-community").value = cfg.NETMAPPER_SNMP_COMMUNITY || "";
  if (!document.getElementById("scan-host").value) {
    document.getElementById("scan-host").value = cfg.NETMAPPER_HOST || "";
  }
}

function mergeTopologySnapshots(prev, next) {
  if (!prev || !Array.isArray(prev.devices) || prev.devices.length === 0) return next;
  if (!next || !Array.isArray(next.devices)) return prev;

  const devMap = new Map();
  for (const d of prev.devices) devMap.set(d.device_id, d);
  for (const d of next.devices) devMap.set(d.device_id, d);
  const devices = Array.from(devMap.values());

  const linkMap = new Map();
  const linkKey = (l) => {
    const pair = l.src_device_id <= l.dst_device_id
      ? [l.src_device_id, l.src_port, l.dst_device_id, l.dst_port]
      : [l.dst_device_id, l.dst_port, l.src_device_id, l.src_port];
    return pair.join("|");
  };
  for (const l of prev.links || []) linkMap.set(linkKey(l), l);
  for (const l of next.links || []) linkMap.set(linkKey(l), l);
  const links = Array.from(linkMap.values());

  const macSet = new Set();
  for (const d of devices) {
    for (const p of d.ports || []) {
      for (const e of p.entries || []) {
        if (e.mac) macSet.add(e.mac);
      }
    }
  }

  return {
    ...prev,
    ...next,
    devices,
    links,
    unmanaged_segments: (next.unmanaged_segments && next.unmanaged_segments.length) ? next.unmanaged_segments : (prev.unmanaged_segments || []),
    unreachable: (next.unreachable && next.unreachable.length) ? next.unreachable : (prev.unreachable || []),
    pinned_macs: (next.pinned_macs && next.pinned_macs.length) ? next.pinned_macs : (prev.pinned_macs || []),
    summary: {
      ...(next.summary || {}),
      device_count: devices.length,
      link_count: links.length,
      unique_mac_count: macSet.size,
    },
  };
}

async function loadFiles(preferredHtml, opts) {
  const isFinal = !!(opts && opts.final);
  const res = await fetch("/api/files");
  const data = await res.json();
  let htmlFile = preferredHtml || null;
  if (!htmlFile) {
    const found = (data.files || []).find((f) => f.name.endsWith("_topology.html"));
    if (found) htmlFile = found.name;
  }
  if (!htmlFile) {
    loadedHtmlFile = null;
    frameLoaded = false;
    previousTopoJson = null;
    topoFrame.hidden = true;
    topoFrame.src = "about:blank";
    return;
  }
  const jsonFile = htmlFile.endsWith(".html") ? htmlFile.slice(0, -5) + ".json" : htmlFile + ".json";
  const hasJson = (data.files || []).some((f) => f.name === jsonFile);
  if (
    !topoFrame.hidden &&
    frameLoaded &&
    loadedHtmlFile === htmlFile &&
    hasJson &&
    topoFrame.contentWindow
  ) {
    try {
      const jRes = await fetch("/data/" + encodeURIComponent(jsonFile) + "?t=" + Date.now());
      if (jRes.ok) {
        const topoJson = await jRes.json();
        const payload = (isScanning && !isFinal)
          ? mergeTopologySnapshots(previousTopoJson, topoJson)
          : topoJson;
        const freshDeviceIds = (isScanning && !isFinal && previousTopoJson)
          ? (topoJson.devices || []).map((d) => d.device_id)
          : null;
        if (!isScanning || isFinal) {
          previousTopoJson = payload;
        }
        topoFrame.contentWindow.postMessage(
          { type: "netmapper-update", data: payload, scanningTargets, freshDeviceIds },
          "*"
        );
        return;
      }
    } catch (_err) {
      // Fall through to full iframe reload
    }
  }
  loadedHtmlFile = htmlFile;
  frameLoaded = false;
  topoFrame.hidden = false;
  topoFrame.src = "/data/" + encodeURIComponent(htmlFile) + "?t=" + Date.now();
  if (hasJson) {
    fetch("/data/" + encodeURIComponent(jsonFile) + "?t=" + Date.now())
      .then((r) => (r.ok ? r.json() : null))
      .then((j) => {
        if (!j) return;
        previousTopoJson = j;
        if (!isScanning && logBox.textContent.trim() === "Ready.") {
          renderSavedDevicesList(j, false);
          devCountEl.textContent = String((j.devices || []).length);
        }
      })
      .catch(() => {});
  }
}

btnClearData.addEventListener("click", async () => {
  if (isScanning) {
    btnClearData.disabled = true;
    scanMsg.textContent = "Stopping scan...";
    const res = await fetch("/api/scan/stop", { method: "POST" });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      btnClearData.disabled = false;
      scanMsg.textContent = data.error || "Could not stop scan.";
    }
    return;
  }
  if (!confirm("Delete all generated topology and device files?")) return;
  const res = await fetch("/api/files", { method: "DELETE" });
  const data = await res.json();
  if (!res.ok) {
    scanMsg.textContent = data.error || "Could not delete data.";
    return;
  }
  devCount = 0;
  devCountEl.textContent = "0";
  logBox.textContent = "Ready.";
  clearPending();
  setStatus("", "idle");
  scanMsg.textContent = "Deleted " + data.deleted + " item(s).";
  loadFiles();
});

function connectStream(jobId) {
  if (activeSource) activeSource.close();
  activeSource = new EventSource("/api/scan/" + jobId + "/stream");
  activeSource.addEventListener("log", (ev) => {
    const d = JSON.parse(ev.data);
    let line = d.line || "";
    if (line.startsWith("Scanning ")) {
      line = line.slice(9);
      if (line.endsWith("...")) line = line.slice(0, -3);
      addScanningName(line);
      sendHighlight([line]);
    } else {
      appendEntry(line, []);
    }
  });
  activeSource.addEventListener("device", (ev) => {
    const dev = JSON.parse(ev.data);
    addDeviceLine(dev);
    sendHighlight([dev.device_id, dev.mgmt_ip].filter(Boolean));
  });
  activeSource.addEventListener("file", (ev) => {
    const d = JSON.parse(ev.data);
    loadFiles(d.name && d.name.endsWith(".html") ? d.name : undefined);
  });
  activeSource.addEventListener("done", (ev) => {
    const d = JSON.parse(ev.data);
    activeSource.close();
    activeSource = null;
    clearPending();
    logBox.querySelectorAll(".log-entry.stale").forEach((el) => el.classList.remove("stale"));
    if (d.status === "done") {
      setStatus("done", "done");
    } else if (d.status === "stopped") {
      setStatus("", "idle");
      scanMsg.textContent = "Scan stopped.";
    } else {
      setStatus("error", "error (" + d.exit_code + ")");
    }
    const htmlOut = (d.outputs || []).find((n) => n.endsWith(".html"));
    sendHighlight([]);
    if (!topoFrame.hidden && frameLoaded && topoFrame.contentWindow) {
      topoFrame.contentWindow.postMessage({ type: "netmapper-rescan-state", freshDeviceIds: null }, "*");
    }
    loadFiles(htmlOut, { final: d.status === "done" });
  });
}

let saveTimer = null;
async function saveConfigNow() {
  const msgEl = document.getElementById("cfg-msg");
  const payload = {
    NETMAPPER_HOST: document.getElementById("scan-host").value,
    NETMAPPER_SNMP_VERSION: document.getElementById("cfg-version").value,
    NETMAPPER_SNMP_PORT: document.getElementById("cfg-port").value,
    NETMAPPER_SNMP_COMMUNITY: document.getElementById("cfg-community").value,
    NETMAPPER_SNMP_TIMEOUT: document.getElementById("cfg-timeout").value,
    NETMAPPER_SNMP_WALK_MODE: document.getElementById("cfg-walk").value,
  };
  const res = await fetch("/api/config", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  msgEl.textContent = res.ok ? "Saved" : "Save failed";
  if (res.ok) setTimeout(() => { if (msgEl.textContent === "Saved") msgEl.textContent = ""; }, 1800);
}

for (const id of ["scan-host", "cfg-version", "cfg-port", "cfg-community", "cfg-timeout", "cfg-walk"]) {
  const el = document.getElementById(id);
  el.addEventListener("change", saveConfigNow);
  if (el.tagName === "INPUT") {
    el.addEventListener("input", () => {
      clearTimeout(saveTimer);
      saveTimer = setTimeout(saveConfigNow, 450);
    });
  }
}

btnScan.addEventListener("click", async () => {
  clearTimeout(saveTimer);
  await saveConfigNow();
  scanMsg.textContent = "";
  devCount = 0;
  devCountEl.textContent = "0";
  scanStartMs = Date.now();
  logBox.textContent = "";
  clearPending();
  btnScan.disabled = true;
  setStatus("running", "scanning...");
  if (!topoFrame.hidden && frameLoaded && previousTopoJson && topoFrame.contentWindow) {
    topoFrame.contentWindow.postMessage({ type: "netmapper-rescan-state", freshDeviceIds: [] }, "*");
  }
  const payload = {
    host: document.getElementById("scan-host").value,
    workers: document.getElementById("scan-workers").value,
    max_depth: document.getElementById("scan-depth").value,
    switches_only: document.getElementById("opt-switches").checked,
    no_probe_arp: !document.getElementById("opt-arp").checked,
  };
  const res = await fetch("/api/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (!res.ok) {
    btnScan.disabled = false;
    setStatus("error", "error");
    scanMsg.textContent = data.error || "Could not start scan.";
    return;
  }
  connectStream(data.job_id);
});

loadConfig();
loadFiles();

window.addEventListener("message", async (ev) => {
  if (!ev.data) return;
    if (ev.data.type === "netmapper-check-http") {
    const host = (ev.data.host || "").trim();
    if (!host) return;
    fetch("/api/check-http?host=" + encodeURIComponent(host))
      .then((r) => (r.ok ? r.json() : { host, open: false, http: false, https: false }))
      .then((d) => {
        if (topoFrame.contentWindow) {
          topoFrame.contentWindow.postMessage(
            {
              type: "netmapper-check-http-result",
              host,
              open: !!d.open,
              http: !!d.http,
              https: !!d.https
            },
            "*"
          );
        }
      })
      .catch(() => {
        if (topoFrame.contentWindow) {
          topoFrame.contentWindow.postMessage(
            { type: "netmapper-check-http-result", host, open: false, http: false, https: false },
            "*"
          );
        }
      });
    return;
  }
  if (ev.data.type === "netmapper-rdns-request") {
    const ips = (ev.data.ips || []).filter(Boolean);
    if (!ips.length) return;
    const hostnames = {};
    await Promise.all(ips.map(async (ip) => {
      try {
        const res = await fetch("/api/rdns?ip=" + encodeURIComponent(ip));
        if (res.ok) {
          const d = await res.json();
          if (d.hostname) hostnames[ip] = d.hostname;
        }
      } catch (_err) {}
    }));
    if (topoFrame.contentWindow) {
      topoFrame.contentWindow.postMessage({ type: "netmapper-rdns-response", hostnames }, "*");
    }
    return;
  }
  if (ev.data.type !== "netmapper-retry-unreachable") return;
  if (isScanning) {
    scanMsg.textContent = "Wait for active scan to finish before retrying.";
    return;
  }
  const targets = ev.data.targets || [];
  if (!targets.length) return;
  const isSingleRefresh = targets.length === 1 && !!targets[0].device_id;
  scanMsg.textContent = isSingleRefresh
    ? "Refreshing SNMP for " + targets[0].device_id + "..."
    : "Retrying " + targets.length + " unreachable target(s)...";
  try {
    const res = await fetch("/api/unreachable/retry", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ targets, file: loadedHtmlFile }),
    });
    const data = await res.json();
    if (!res.ok) {
      scanMsg.textContent = data.error || "Retry failed.";
    } else {
      const okCount = (data.results || []).filter((r) => r.ok).length;
      if (isSingleRefresh) {
        scanMsg.textContent = okCount
          ? "Refreshed " + targets[0].device_id + "."
          : "SNMP refresh failed for " + targets[0].device_id + ".";
      } else {
        scanMsg.textContent = okCount
          ? "Recovered " + okCount + " of " + targets.length + " target(s)."
          : "Still unreachable (" + targets.length + ").";
      }
      if (data.topology) {
        previousTopoJson = data.topology;
        if (topoFrame.contentWindow) {
          topoFrame.contentWindow.postMessage(
            { type: "netmapper-update", data: data.topology, scanningTargets },
            "*"
          );
        }
      }
    }
    if (topoFrame.contentWindow) {
      topoFrame.contentWindow.postMessage(
        { type: "netmapper-retry-result", results: data.results || [] },
        "*"
      );
    }
  } catch (err) {
    scanMsg.textContent = "Retry error: " + err;
    if (topoFrame.contentWindow) {
      topoFrame.contentWindow.postMessage({ type: "netmapper-retry-result", results: [] }, "*");
    }
  }
});
</script>
</body>
</html>
"""


def create_app(
    *,
    data_dir: Path | None = None,
    env_file: Path | None = None,
    popen_factory: PopenFactory = _default_popen,
    retry_crawl_fn: Callable[..., Any] | None = None,
) -> Flask:
    """Create the Flask web application for netmapper."""
    resolved_data_dir = data_dir or Path(
        os.environ.get("NETMAPPER_DATA_DIR") or "/app/data"
    )
    resolved_env_file = env_file or Path(
        os.environ.get("NETMAPPER_ENV_FILE") or "/app/project.env"
    )
    manager = ScanManager(
        data_dir=resolved_data_dir,
        env_file=resolved_env_file,
        popen_factory=popen_factory,
    )

    app = Flask(__name__)
    app.config["SCAN_MANAGER"] = manager
    rdns_lock = threading.Lock()
    rdns_cache: dict[str, str | None] = {}
    http_check_lock = threading.Lock()
    http_check_cache: dict[str, dict[str, bool]] = {}

    @app.get("/")
    def index() -> str:
        return render_template_string(_INDEX_HTML)

    @app.get("/api/config")
    def get_config() -> Response:
        return jsonify(load_basic_env_settings(resolved_env_file))

    @app.post("/api/config")
    def post_config() -> tuple[Response, int] | Response:
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify({"error": "Invalid JSON body"}), 400
        save_basic_env_settings(resolved_env_file, body)
        return jsonify(load_basic_env_settings(resolved_env_file))

    @app.post("/api/scan")
    def post_scan() -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        if not isinstance(body, dict):
            return jsonify({"error": "Invalid JSON body"}), 400
        try:
            job = manager.start_scan(body)
        except ValueError as exc:
            return jsonify({"error": f"Invalid parameter: {exc}"}), 400
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 409
        return jsonify({"job_id": job.job_id}), 202

    @app.get("/api/rdns")
    def rdns_lookup() -> tuple[Response, int] | Response:
        raw_ip = (request.args.get("ip") or "").strip()
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            return jsonify({"error": "Invalid IP address"}), 400
        ip_str = str(ip_obj)
        with rdns_lock:
            if ip_str in rdns_cache:
                return jsonify({"ip": ip_str, "hostname": rdns_cache[ip_str]})
        try:
            hostname, _, _ = socket.gethostbyaddr(ip_str)
        except OSError:
            hostname = None
        with rdns_lock:
            rdns_cache[ip_str] = hostname
        return jsonify({"ip": ip_str, "hostname": hostname})

    @app.get("/api/check-http")
    def check_http_port80() -> tuple[Response, int] | Response:
        host = _sanitize_env_value(request.args.get("host"))
        if not host or any(ch.isspace() for ch in host):
            return jsonify({"error": "Invalid host"}), 400
        with http_check_lock:
            cached = http_check_cache.get(host)
            if cached is not None:
                return jsonify({
                    "host": host,
                    "port": 80 if cached["http"] else (443 if cached["https"] else 80),
                    "open": cached["http"] or cached["https"],
                    "http": cached["http"],
                    "https": cached["https"],
                })
        http_open = False
        https_open = False
        for port in (80, 443):
            try:
                with socket.create_connection((host, port), timeout=1.0):
                    if port == 80:
                        http_open = True
                    else:
                        https_open = True
            except OSError:
                pass
        result = {"http": http_open, "https": https_open}
        with http_check_lock:
            http_check_cache[host] = result
        return jsonify({
            "host": host,
            "port": 80 if http_open else (443 if https_open else 80),
            "open": http_open or https_open,
            "http": http_open,
            "https": https_open,
        })

    @app.post("/api/scan/stop")
    def stop_scan() -> tuple[Response, int] | Response:
        job = manager.stop_scan()
        if job is None:
            return jsonify({"error": "No scan is currently running"}), 409
        return jsonify({"status": "stopping", "job_id": job.job_id})

    @app.post("/api/unreachable/retry")
    def retry_unreachable() -> tuple[Response, int] | Response:
        active = manager.active_job()
        if active is not None and active.status == "running":
            return jsonify({"error": "Cannot retry while a scan is running"}), 409
        body = request.get_json(silent=True) or {}
        targets = body.get("targets") if isinstance(body, dict) else None
        if not isinstance(targets, list) or not targets:
            return jsonify({"error": "No unreachable targets provided"}), 400

        req_file = body.get("file") if isinstance(body, dict) else None
        json_path: Path | None = None
        if isinstance(req_file, str) and req_file.endswith(".html"):
            candidate = (resolved_data_dir / Path(req_file).name).with_suffix(".json")
            if candidate.is_file():
                json_path = candidate
        if json_path is None and resolved_data_dir.is_dir():
            for item in sorted(resolved_data_dir.iterdir()):
                if item.is_file() and item.name.endswith("_topology.json"):
                    json_path = item
                    break
        if json_path is None or not json_path.is_file():
            return jsonify({"error": "No topology JSON file found"}), 404

        try:
            topo_data = json.loads(json_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return jsonify({"error": f"Could not read topology JSON: {exc}"}), 500

        try:
            base_cfg = load_snmp_config(
                env_file=resolved_env_file if resolved_env_file.is_file() else None
            )
        except ConfigError as exc:
            return jsonify({"error": f"Invalid config: {exc}"}), 400

        from netmapper.html_formatter import _HTML_TEMPLATE
        from netmapper.map_formatters import format_topology_json
        from netmapper.snmp import SnmpError
        from netmapper.topology import crawl_topology

        crawler = retry_crawl_fn or crawl_topology
        devices_list: list[dict[str, Any]] = list(topo_data.get("devices") or [])
        links_list: list[dict[str, Any]] = list(topo_data.get("links") or [])
        unreach_list: list[dict[str, Any]] = list(topo_data.get("unreachable") or [])
        dev_by_id = {d["device_id"]: d for d in devices_list}

        results: list[dict[str, Any]] = []
        for item in targets:
            if not isinstance(item, dict):
                continue
            host = _sanitize_env_value(item.get("host"))
            if not host:
                continue
            seen_dev = _sanitize_env_value(item.get("seen_on_device_id"))
            seen_port = _sanitize_env_value(item.get("seen_on_port")) or "-"
            req_dev_id = _sanitize_env_value(item.get("device_id"))
            try:
                single_topo = crawler(
                    base_cfg.with_overrides(host=host),
                    max_depth=0,
                    auto_probe_arp=False,
                    include_self=True,
                    show_progress=False,
                )
            except SnmpError as exc:
                err_msg = str(exc)
                for u in unreach_list:
                    if u.get("host") == host:
                        u["error"] = err_msg
                results.append({"host": host, "ok": False, "error": err_msg})
                continue

            if single_topo.devices:
                single_json = json.loads(
                    format_topology_json(single_topo, show_community=True)
                )
                new_dev = single_json["devices"][0]
                existing_idx = next(
                    (
                        i
                        for i, d in enumerate(devices_list)
                        if (req_dev_id and d["device_id"] == req_dev_id)
                        or d["device_id"] == new_dev["device_id"]
                        or d.get("mgmt_ip") == host
                    ),
                    None,
                )
                if existing_idx is not None:
                    new_dev["device_id"] = devices_list[existing_idx]["device_id"]
                    new_dev["depth"] = devices_list[existing_idx].get("depth", 0)
                    devices_list[existing_idx] = new_dev
                else:
                    if seen_dev and seen_dev in dev_by_id:
                        new_dev["depth"] = int(dev_by_id[seen_dev].get("depth", 0)) + 1
                    devices_list.append(new_dev)
                dev_by_id[new_dev["device_id"]] = new_dev

                if seen_dev and seen_dev in dev_by_id:
                    pair_exists = any(
                        {lnk.get("src_device_id"), lnk.get("dst_device_id")}
                        == {seen_dev, new_dev["device_id"]}
                        for lnk in links_list
                    )
                    if not pair_exists:
                        links_list.append(
                            {
                                "src_device_id": seen_dev,
                                "src_port": seen_port,
                                "dst_device_id": new_dev["device_id"],
                                "dst_port": "-",
                                "method": "retry",
                            }
                        )
                unreach_list = [u for u in unreach_list if u.get("host") != host]
                results.append(
                    {"host": host, "ok": True, "device_id": new_dev["device_id"]}
                )
            else:
                err_msg = (
                    single_topo.unreachable[0].error
                    if single_topo.unreachable
                    else "No SNMP response"
                )
                for u in unreach_list:
                    if u.get("host") == host:
                        u["error"] = err_msg
                results.append({"host": host, "ok": False, "error": err_msg})

        unique_macs = {
            e["mac"]
            for d in devices_list
            for p in d.get("ports") or []
            for e in p.get("entries") or []
            if e.get("mac")
        }
        topo_data["devices"] = devices_list
        topo_data["links"] = links_list
        topo_data["unreachable"] = unreach_list
        summary = dict(topo_data.get("summary") or {})
        summary["device_count"] = len(devices_list)
        summary["link_count"] = len(links_list)
        summary["unreachable_count"] = len(unreach_list)
        summary["unique_mac_count"] = len(unique_macs)
        topo_data["summary"] = summary

        raw_json = json.dumps(topo_data, indent=2)
        tmp_json = json_path.with_name(f".{json_path.name}.tmp")
        tmp_json.write_text(raw_json, encoding="utf-8")
        os.replace(tmp_json, json_path)

        html_path = json_path.with_suffix(".html")
        if html_path.is_file():
            import html as html_mod

            title = html_mod.escape(
                (topo_data.get("seed") or {}).get("device_id") or json_path.stem
            )
            safe_json = raw_json.replace("<", "\\u003c")
            tmp_html = html_path.with_name(f".{html_path.name}.tmp")
            tmp_html.write_text(
                _HTML_TEMPLATE.replace("__TITLE__", title).replace(
                    "__TOPOLOGY_JSON__", safe_json
                ),
                encoding="utf-8",
            )
            os.replace(tmp_html, html_path)

        return jsonify({"results": results, "topology": topo_data})

    @app.get("/api/scan/<job_id>/stream")
    def stream_scan(job_id: str) -> Response | tuple[Response, int]:
        job = manager.get_job(job_id)
        if job is None:
            return jsonify({"error": "Scan job not found"}), 404

        def _generate():
            idx = 0
            while True:
                with job.cond:
                    while idx >= len(job.events) and job.status == "running":
                        job.cond.wait(timeout=15.0)
                        if idx >= len(job.events) and job.status == "running":
                            yield ": keepalive\n\n"
                    batch = job.events[idx:]
                    idx = len(job.events)
                    finished = job.status != "running"
                for event_name, payload in batch:
                    yield f"event: {event_name}\ndata: {json.dumps(payload)}\n\n"
                if finished and idx >= len(job.events):
                    break

        return Response(_generate(), mimetype="text/event-stream")

    @app.get("/api/files")
    def list_files() -> Response:
        return jsonify({"files": _list_output_files(resolved_data_dir)})

    @app.delete("/api/files")
    def clear_files() -> tuple[Response, int] | Response:
        active = manager.active_job()
        if active is not None and active.status == "running":
            return jsonify({"error": "Cannot delete data while a scan is running"}), 409
        deleted = 0
        if resolved_data_dir.is_dir():
            for item in list(resolved_data_dir.iterdir()):
                if item.is_dir():
                    shutil.rmtree(item)
                else:
                    item.unlink()
                deleted += 1
        return jsonify({"deleted": deleted})

    @app.get("/data/<path:filename>")
    def serve_data(filename: str) -> Response:
        return send_from_directory(resolved_data_dir, filename)

    return app
