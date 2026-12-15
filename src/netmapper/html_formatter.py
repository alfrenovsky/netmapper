"""Self-contained, offline, collapsible dynamic HTML topology map formatter."""

from __future__ import annotations

import html
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from netmapper.topology import TopologyMap

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>netmapper — __TITLE__</title>
<style>
  :root {
    --bg: #f1f5f9;
    --surface: #ffffff;
    --border: #cbd5e1;
    --text: #0f172a;
    --muted: #475569;
    --accent: #2563eb;
    --router: #1d4ed8;
    --router-stroke: #1e3a8a;
    --switch: #0f766e;
    --switch-stroke: #134e4a;
    --ap: #b45309;
    --ap-stroke: #78350f;
    --unmanaged: #4b5563;
    --unmanaged-stroke: #1f2937;
    --endpoint: #7c3aed;
    --endpoint-stroke: #4c1d95;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    height: 100%;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    overflow: hidden;
  }
  .app {
    display: flex;
    flex-direction: column;
    height: 100vh;
  }
  header.toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 12px;
    padding: 8px 14px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    z-index: 10;
  }
  .brand {
    display: flex;
    align-items: baseline;
    gap: 8px;
    margin-right: 6px;
  }
  .brand h1 {
    margin: 0;
    font-size: 15px;
    font-weight: 700;
  }
  .stats {
    font-size: 12px;
    color: var(--muted);
  }
  .btn-group {
    display: inline-flex;
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: hidden;
    background: var(--surface);
  }
  button {
    appearance: none;
    border: none;
    background: transparent;
    color: var(--text);
    padding: 5px 10px;
    font-size: 12px;
    font-weight: 500;
    cursor: pointer;
    border-right: 1px solid var(--border);
  }
  button:last-child { border-right: none; }
  button:hover { background: #e2e8f0; }
  button.active {
    background: var(--accent);
    color: #ffffff;
  }
  .btn-single {
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--surface);
  }
  .search-box {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-left: auto;
  }
  .search-box input {
    width: 240px;
    padding: 5px 9px;
    font-size: 12px;
    border: 1px solid var(--border);
    border-radius: 6px;
    outline: none;
  }
  .search-box input:focus { border-color: var(--accent); }
  .search-count {
    font-size: 11px;
    color: var(--muted);
    min-width: 58px;
  }
  .pinned-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    padding: 5px 14px;
    background: #f8fafc;
    border-bottom: 1px solid var(--border);
    font-size: 12px;
  }
  .pinned-bar.hidden { display: none; }
  .pin-chip {
    border: 1px solid #c4b5fd;
    background: #ede9fe;
    color: #4c1d95;
    border-radius: 999px;
    padding: 2px 10px;
    font-size: 11px;
    font-weight: 600;
  }
  .pin-chip:hover { background: #ddd6fe; }
  .workspace {
    position: relative;
    flex: 1;
    display: flex;
    min-height: 0;
  }
  #canvas {
    flex: 1;
    width: 100%;
    height: 100%;
    cursor: grab;
    user-select: none;
    background:
      radial-gradient(#cbd5e1 1px, transparent 1px) 0 0 / 22px 22px,
      var(--bg);
  }
  #canvas:active { cursor: grabbing; }
  .edge-line {
    fill: none;
    stroke: #64748b;
    stroke-width: 1.6;
  }
  .edge-line.dashed {
    stroke: #7c3aed;
    stroke-dasharray: 5 4;
  }
  .edge-line.loop {
    stroke: #94a3b8;
    stroke-dasharray: 3 3;
  }
  .edge-label {
    font-size: 9px;
    fill: #334155;
    paint-order: stroke;
    stroke: var(--bg);
    stroke-width: 3px;
    stroke-linejoin: round;
    pointer-events: none;
  }
  .node-group { cursor: pointer; }
  .node-box {
    stroke-width: 1.8;
    rx: 8;
    ry: 8;
  }
  .node-group.selected .node-box {
    stroke: #facc15 !important;
    stroke-width: 3.5;
  }
  .node-group.search-hit .node-box {
    stroke: #ec4899 !important;
    stroke-width: 3.5;
  }
  @keyframes scanPulse {
    0%, 100% { stroke-width: 4; filter: drop-shadow(0 0 6px #22d3ee); }
    50% { stroke-width: 2.5; filter: drop-shadow(0 0 2px #22d3ee); }
  }
  .node-group.scanning .node-box {
    stroke: #22d3ee !important;
    animation: scanPulse 1.1s ease-in-out infinite;
  }
  .node-group.dimmed { opacity: 0.25; }
  .node-group.stale { opacity: 0.38; filter: grayscale(85%); }
  .node-text {
    fill: #ffffff;
    font-size: 10px;
    text-anchor: middle;
    pointer-events: none;
  }
  .node-title {
    font-weight: 700;
    font-size: 11px;
  }
  .toggle-pill {
    cursor: pointer;
  }
  .toggle-pill circle, .toggle-pill rect {
    fill: #ffffff;
    stroke: #334155;
    stroke-width: 1.4;
  }
  .toggle-pill:hover circle, .toggle-pill:hover rect {
    fill: #fef08a;
  }
  .toggle-pill text {
    fill: #0f172a;
    font-size: 10px;
    font-weight: 700;
    text-anchor: middle;
    dominant-baseline: central;
    pointer-events: none;
  }
  .legend {
    position: absolute;
    left: 12px;
    bottom: 12px;
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    padding: 6px 10px;
    background: rgba(255, 255, 255, 0.92);
    border: 1px solid var(--border);
    border-radius: 8px;
    font-size: 11px;
    pointer-events: none;
  }
  .legend-item {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }
  .swatch {
    width: 10px;
    height: 10px;
    border-radius: 3px;
  }
  aside.inspector {
    width: 380px;
    max-width: 45vw;
    background: var(--surface);
    border-left: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    min-height: 0;
  }
  aside.inspector.hidden { display: none; }
  .inspector-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
  }
  .inspector-head h2 {
    margin: 0;
    font-size: 14px;
    word-break: break-word;
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }
  .inspector-icon {
    width: 22px;
    height: 22px;
    flex: 0 0 auto;
    display: inline-block;
  }
  .vendor-inline-icon {
    width: 15px;
    height: 15px;
    vertical-align: -3px;
    margin-right: 5px;
    flex-shrink: 0;
  }
  .snmp-public-badge {
    display: inline-block;
    background: #c026d3;
    color: #fff;
    font-weight: 700;
    font-size: 11px;
    padding: 2px 7px;
    border-radius: 5px;
    border: 1px solid #e879f9;
  }
  .inspector-body {
    flex: 1;
    overflow-y: auto;
    padding: 12px 14px;
    font-size: 12px;
  }
  .retry-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 10px;
  }
  .retry-btn {
    border: 1px solid #0284c7;
    background: #e0f2fe;
    color: #0369a1;
    border-radius: 5px;
    padding: 3px 9px;
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
  }
  .retry-btn:hover:not(:disabled) { background: #bae6fd; }
  .retry-btn:disabled { opacity: 0.55; cursor: wait; }
  .meta-grid {
    display: grid;
    grid-template-columns: 92px 1fr;
    gap: 4px 8px;
    margin-bottom: 12px;
  }
  .meta-key { color: var(--muted); font-weight: 600; }
  .meta-val { word-break: break-word; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; }
  .meta-link { color: var(--accent); text-decoration: none; font-weight: 600; }
  .meta-link:hover { text-decoration: underline; }
  .section-title {
    font-size: 12px;
    font-weight: 700;
    margin: 12px 0 6px;
    padding-bottom: 3px;
    border-bottom: 1px solid #e2e8f0;
  }
  .port-card {
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    margin-bottom: 6px;
    overflow: hidden;
  }
  .port-summary {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 6px 8px;
    background: #f8fafc;
    cursor: pointer;
    font-weight: 600;
    font-size: 11px;
  }
  .port-entries {
    padding: 6px 8px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 11px;
    border-top: 1px solid #e2e8f0;
    display: none;
  }
  .port-card.open .port-entries { display: block; }
  .mac-row {
    display: flex;
    justify-content: space-between;
    gap: 8px;
    padding: 3px 4px;
    border-bottom: 1px dashed #f1f5f9;
    cursor: pointer;
    border-radius: 3px;
  }
  .mac-row:hover { background: #f1f5f9; }
  .mac-row:last-child { border-bottom: none; }
  .mac-detail {
    margin: 2px 0 6px;
    padding: 6px 8px;
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-radius: 5px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 11px;
  }
  .mac-detail-grid {
    display: grid;
    grid-template-columns: 70px 1fr;
    gap: 2px 8px;
  }
  .mac-detail-k { color: var(--muted); font-weight: 600; }
  .mac-detail-v { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; }
  .mac-jump-btn {
    margin-top: 6px;
    border: 1px solid var(--accent);
    background: #eff6ff;
    color: var(--accent);
    border-radius: 4px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
  }
  .mac-jump-btn:hover { background: #dbeafe; }
</style>
</head>
<body>
<div class="app">
  <header class="toolbar">
    <div class="brand">
      <h1>netmapper</h1>
      <span class="stats" id="stats-label"></span>
    </div>
    <div class="btn-group" role="group" aria-label="Layout">
      <button id="btn-layout-tree" class="active" type="button">Tree (LR)</button>
      <button id="btn-layout-tb" type="button">Tree (TB)</button>
      <button id="btn-layout-radial" type="button">Radial</button>
    </div>
    <div class="btn-group" role="group" aria-label="Collapse controls">
      <button id="btn-collapse-aps" type="button">Collapse APs</button>
      <button id="btn-expand-all" type="button">Expand All</button>
    </div>
    <div class="btn-group" role="group" aria-label="Zoom">
      <button id="btn-zoom-in" type="button">+</button>
      <button id="btn-zoom-out" type="button">&minus;</button>
      <button id="btn-fit" type="button">Fit</button>
    </div>
    <button id="btn-unreach" class="btn-single" type="button"></button>
    <div class="search-box">
      <input id="search-input" type="search" placeholder="Search host, IP, model, port, MAC..." />
      <span id="search-count" class="search-count"></span>
    </div>
  </header>
  <div id="pinned-bar" class="pinned-bar hidden"></div>
  <div class="workspace">
    <svg id="canvas" xmlns="http://www.w3.org/2000/svg">
      <g id="viewport">
        <g id="edges-layer"></g>
        <g id="nodes-layer"></g>
      </g>
    </svg>
    <div class="legend">
      <span class="legend-item"><span class="swatch" style="background:var(--router)"></span>Router</span>
      <span class="legend-item"><span class="swatch" style="background:var(--switch)"></span>Switch</span>
      <span class="legend-item"><span class="swatch" style="background:var(--ap)"></span>AP</span>
      <span class="legend-item"><span class="swatch" style="background:var(--unmanaged)"></span>Unmanaged</span>
      <span class="legend-item"><span class="swatch" style="background:var(--endpoint)"></span>Pinned MAC</span>
    </div>
    <aside id="inspector" class="inspector hidden">
      <div class="inspector-head">
        <h2 id="inspector-title">Details</h2>
        <button id="btn-close-inspector" class="btn-single" type="button">&times;</button>
      </div>
      <div id="inspector-body" class="inspector-body"></div>
    </aside>
  </div>
</div>

<script id="netmapper-data" type="application/json">__TOPOLOGY_JSON__</script>
<script>
(function () {
  let data = JSON.parse(document.getElementById("netmapper-data").textContent);

  const ROLE_COLORS = {
    router: ["#1d4ed8", "#1e3a8a"],
    switch: ["#0f766e", "#134e4a"],
    ap: ["#b45309", "#78350f"],
    device: ["#334155", "#0f172a"],
    unmanaged: ["#4b5563", "#1f2937"],
    endpoint: ["#7c3aed", "#4c1d95"],
    unreachable: ["#dc2626", "#991b1b"],
    public_fallback: ["#c026d3", "#86198f"]
  };

  const nodesById = new Map();
  const rootIds = [];
  const extraEdges = [];
  const linkPortsByDev = new Map();
  const macInfoByMac = new Map();
  const ipToHostname = new Map();
  const rdnsCache = new Map();
  const rdnsPending = new Set();
  const http80Cache = new Map();
  const http80Pending = new Set();

  // State
  let layoutMode = "tree";
  const collapsed = new Set();
  let collapseApsActive = false;
  const scanningTargets = new Set();
  let rescanFreshIds = null;
  let selectedId = null;
  let searchQuery = "";
  let searchHits = new Set();
  let autoExpandedForSearch = new Set();
  let view = { x: 40, y: 40, scale: 1 };

  const svg = document.getElementById("canvas");
  const viewport = document.getElementById("viewport");
  const edgesLayer = document.getElementById("edges-layer");
  const nodesLayer = document.getElementById("nodes-layer");
  const statsEl = document.getElementById("stats-label");
  const searchInput = document.getElementById("search-input");
  const searchCountEl = document.getElementById("search-count");
  const inspectorEl = document.getElementById("inspector");
  const inspectorTitle = document.getElementById("inspector-title");
  const inspectorBody = document.getElementById("inspector-body");
  const pinnedBar = document.getElementById("pinned-bar");
  const unreachBtn = document.getElementById("btn-unreach");

  function rebuildGraph(newData) {
    data = newData || {};
    nodesById.clear();
    rootIds.length = 0;
    extraEdges.length = 0;
    linkPortsByDev.clear();
    macInfoByMac.clear();
    ipToHostname.clear();

    for (const dev of data.devices || []) {
      if (dev.chassis_mac) {
        macInfoByMac.set(dev.chassis_mac, { hostname: dev.device_id, vendor: dev.vendor, model: dev.model, nodeId: dev.device_id });
      }
      for (const p of dev.ports || []) {
        if (p.phys_address && !macInfoByMac.has(p.phys_address)) {
          macInfoByMac.set(p.phys_address, { hostname: dev.device_id, vendor: dev.vendor, model: dev.model, nodeId: dev.device_id });
        }
      }
      for (const ip of dev.all_ips || []) {
        if (!ipToHostname.has(ip)) ipToHostname.set(ip, { hostname: dev.device_id, nodeId: dev.device_id });
      }
      const hw = dev.vendor && dev.model
        ? (dev.model.toLowerCase().startsWith(dev.vendor.toLowerCase()) ? dev.model : dev.vendor + " " + dev.model)
        : (dev.vendor || dev.model || "");
      const lines = [dev.device_id];
      if (hw) lines.push(hw);
      lines.push(dev.mgmt_ip + " (" + dev.mac_count + " MACs)");
      nodesById.set(dev.device_id, {
        id: dev.device_id,
        kind: "device",
        role: dev.role || "device",
        depth: dev.depth || 0,
        lines,
        raw: dev,
        children: [],
        parent: null,
        parentEdgeLabel: ""
      });
    }

    for (const seg of data.unmanaged_segments || []) {
      nodesById.set(seg.segment_id, {
        id: seg.segment_id,
        kind: "unmanaged",
        role: "unmanaged",
        depth: 0,
        lines: [seg.segment_id, "(" + seg.members.length + " ports)"],
        raw: seg,
        children: [],
        parent: null,
        parentEdgeLabel: ""
      });
    }

    // Build adjacency and orient BFS tree from seed
    const adj = new Map();
    for (const id of nodesById.keys()) adj.set(id, []);
    for (const lnk of data.links || []) {
      if (!nodesById.has(lnk.src_device_id) || !nodesById.has(lnk.dst_device_id)) continue;
      if (!linkPortsByDev.has(lnk.src_device_id)) linkPortsByDev.set(lnk.src_device_id, new Set());
      if (!linkPortsByDev.has(lnk.dst_device_id)) linkPortsByDev.set(lnk.dst_device_id, new Set());
      if (lnk.src_port) linkPortsByDev.get(lnk.src_device_id).add(lnk.src_port);
      if (lnk.dst_port) linkPortsByDev.get(lnk.dst_device_id).add(lnk.dst_port);
      const canonKey = [lnk.src_device_id + ":" + lnk.src_port, lnk.dst_device_id + ":" + lnk.dst_port].sort().join("::");
      adj.get(lnk.src_device_id).push({
        peer: lnk.dst_device_id,
        label: lnk.src_port + " <-> " + lnk.dst_port,
        canonKey,
        method: lnk.method
      });
      if (lnk.src_device_id !== lnk.dst_device_id) {
        adj.get(lnk.dst_device_id).push({
          peer: lnk.src_device_id,
          label: lnk.dst_port + " <-> " + lnk.src_port,
          canonKey,
          method: lnk.method
        });
      }
    }

    const visited = new Set();
    const treeEdgeSet = new Set();
    const seedId = data.seed && data.seed.device_id;
    const candidateRoots = [];
    if (seedId && nodesById.has(seedId)) candidateRoots.push(seedId);
    for (const id of nodesById.keys()) {
      if (!candidateRoots.includes(id)) candidateRoots.push(id);
    }

    for (const r of candidateRoots) {
      if (visited.has(r)) continue;
      rootIds.push(r);
      visited.add(r);
      nodesById.get(r).depth = 0;
      const q = [r];
      while (q.length) {
        const cur = q.shift();
        const curNode = nodesById.get(cur);
        for (const edge of adj.get(cur) || []) {
          const edgeKey = edge.canonKey;
          if (!visited.has(edge.peer)) {
            visited.add(edge.peer);
            treeEdgeSet.add(edgeKey);
            const child = nodesById.get(edge.peer);
            child.parent = cur;
            child.parentEdgeLabel = edge.label;
            child.depth = curNode.depth + 1;
            curNode.children.push(edge.peer);
            q.push(edge.peer);
          } else if (!treeEdgeSet.has(edgeKey) && cur < edge.peer) {
            treeEdgeSet.add(edgeKey);
            extraEdges.push({ src: cur, dst: edge.peer, label: edge.label, kind: "loop" });
          }
        }
      }
    }

    // Attach pinned MAC leaf endpoints
    const pinnedList = data.pinned_macs || [];
    pinnedList.forEach((pin, idx) => {
      if (pin.matched_device_id || !pin.attached_device_id || !nodesById.has(pin.attached_device_id)) return;
      const pid = "__pin_" + idx;
      const hw = pin.vendor && pin.model
        ? (pin.model.toLowerCase().startsWith(pin.vendor.toLowerCase()) ? pin.model : pin.vendor + " " + pin.model)
        : (pin.vendor || pin.model || "");
      const lines = [pin.label || pin.mac];
      if (hw) lines.push(hw);
      if (pin.label && pin.label !== pin.mac) lines.push(pin.mac);
      if (pin.ips && pin.ips.length) lines.push(pin.ips.join(", "));
      if (pin.vlan !== null && pin.vlan !== undefined) lines.push("VLAN " + pin.vlan);
      const parent = nodesById.get(pin.attached_device_id);
      nodesById.set(pid, {
        id: pid,
        kind: "endpoint",
        role: "endpoint",
        depth: parent.depth + 1,
        lines,
        raw: pin,
        children: [],
        parent: pin.attached_device_id,
        parentEdgeLabel: pin.attached_port || "-"
      });
      parent.children.push(pid);
    });

    (data.unreachable || []).forEach((u, idx) => {
      if (u.mac && u.name && !macInfoByMac.has(u.mac)) {
        macInfoByMac.set(u.mac, { hostname: u.name, vendor: u.vendor || u.platform || null, model: null, nodeId: null });
      }
      if (u.host && u.name && !ipToHostname.has(u.host)) {
        ipToHostname.set(u.host, { hostname: u.name, nodeId: null });
      }
      const uid = "__unreach_" + idx;
      const title = u.name || u.host || u.mac || "Unreachable";
      const vendorLine = u.vendor || u.platform || "";
      const statusLine = u.host ? (u.host + " · No SNMP") : "No SNMP";
      const lines = [title];
      if (vendorLine) lines.push(vendorLine);
      lines.push(statusLine);
      const parent = (u.seen_on_device_id && nodesById.has(u.seen_on_device_id))
        ? nodesById.get(u.seen_on_device_id)
        : null;
      nodesById.set(uid, {
        id: uid,
        kind: "unreachable",
        role: "unreachable",
        depth: parent ? parent.depth + 1 : 0,
        lines,
        raw: u,
        children: [],
        parent: parent ? parent.id : null,
        parentEdgeLabel: u.seen_on_port || "-"
      });
      if (parent) {
        parent.children.push(uid);
      } else {
        rootIds.push(uid);
      }
    });

    const s = data.summary || {};
    statsEl.textContent =
      (s.device_count || 0) + " devices · " +
      (s.link_count || 0) + " links · " +
      (s.unique_mac_count || 0) + " unique MACs";
    unreachBtn.textContent = "Unreachable (" + ((data.unreachable || []).length) + ")";

    pinnedBar.textContent = "";
    if (pinnedList.length) {
      pinnedBar.classList.remove("hidden");
      const label = document.createElement("span");
      label.textContent = "Pinned MACs:";
      label.style.fontWeight = "600";
      pinnedBar.appendChild(label);
      pinnedList.forEach((pin, idx) => {
        const chip = document.createElement("button");
        chip.type = "button";
        chip.className = "pin-chip";
        chip.textContent = (pin.label || pin.mac) + (pin.attached_device_id ? " (" + pin.attached_device_id + ")" : " (not found)");
        chip.addEventListener("click", () => {
          const targetId = pin.matched_device_id || (pin.attached_device_id ? "__pin_" + idx : null);
          if (targetId && nodesById.has(targetId)) {
            revealNode(targetId);
            selectNode(targetId);
            centerOnNode(targetId);
          } else {
            showPinnedInspector(pin);
          }
        });
        pinnedBar.appendChild(chip);
      });
    } else {
      pinnedBar.classList.add("hidden");
    }

    for (const id of Array.from(collapsed)) {
      if (!nodesById.has(id)) collapsed.delete(id);
    }
    if (collapseApsActive) {
      applyCollapseAps();
    }
    if (selectedId && !nodesById.has(selectedId)) {
      selectedId = null;
      inspectorEl.classList.add("hidden");
    }
  }

  function countAllDescendants(id) {
    const n = nodesById.get(id);
    if (!n) return 0;
    let total = 0;
    for (const c of n.children) total += 1 + countAllDescendants(c);
    return total;
  }

  function isCollapsedEffective(id) {
    return collapsed.has(id) && !autoExpandedForSearch.has(id);
  }

  function getVisibleSubtree() {
    const visible = new Set();
    const edges = [];
    const hiddenCount = new Map();

    function walk(id) {
      visible.add(id);
      const node = nodesById.get(id);
      if (isCollapsedEffective(id)) {
        const hidden = countAllDescendants(id);
        if (hidden > 0) hiddenCount.set(id, hidden);
        return;
      }
      for (const cid of node.children) {
        const child = nodesById.get(cid);
        edges.push({
          src: id,
          dst: cid,
          label: child.parentEdgeLabel,
          kind: (child.kind === "endpoint" || child.kind === "unreachable") ? "dashed" : "tree"
        });
        walk(cid);
      }
    }
    for (const r of rootIds) walk(r);
    for (const ex of extraEdges) {
      if (visible.has(ex.src) && visible.has(ex.dst)) edges.push(ex);
    }
    return { visible, edges, hiddenCount };
  }

  function nodeVendorName(node) {
    return (node && node.raw && (node.raw.vendor || node.raw.platform)) || "";
  }

  function vendorIconSpec(vendor) {
    const raw = String(vendor || "").trim();
    if (!raw || raw === "-") return null;
    const v = raw.toLowerCase();
    if (v.includes("mikrotik")) return { bg: "#ffffff", fg: "#d9232e", kind: "mikrotik" };
    if (v.includes("ubiquiti") || v.includes("unifi")) return { bg: "#006fff", fg: "#ffffff", kind: "ubnt" };
    if (v.includes("tp-link") || v.includes("tplink")) return { bg: "#00b4c5", fg: "#ffffff", kind: "tplink" };
    if (v.includes("cisco")) return { bg: "#049fd9", fg: "#ffffff", kind: "cisco" };
    if (v.includes("huawei")) return { bg: "#cf0a2c", fg: "#ffffff", kind: "huawei" };
    if (v.includes("aruba")) return { bg: "#ff8300", fg: "#ffffff", kind: "aruba" };
    if (v === "hpe" || v.includes("hewlett")) return { bg: "#01a982", fg: "#ffffff", kind: "hpe" };
    if (v === "hp") return { bg: "#0096d6", fg: "#ffffff", kind: "hp" };
    if (v.includes("juniper")) return { bg: "#84bd00", fg: "#0f172a", kind: "juniper" };
    if (v.includes("fortinet")) return { bg: "#ee3124", fg: "#ffffff", kind: "fortinet" };
    if (v.includes("arista")) return { bg: "#1d4ed8", fg: "#ffffff", kind: "arista" };
    if (v.includes("dell")) return { bg: "#007db8", fg: "#ffffff", kind: "dell" };
    if (v.includes("netgear")) return { bg: "#5b21b6", fg: "#ffffff", kind: "text", text: "N" };
    if (v.includes("d-link") || v.includes("dlink")) return { bg: "#0085ca", fg: "#ffffff", kind: "text", text: "DL" };
    if (v.includes("ruckus")) return { bg: "#f97316", fg: "#ffffff", kind: "text", text: "R" };
    const letters = raw.replace(/[^a-zA-Z0-9]/g, "").slice(0, 2).toUpperCase() || "?";
    return { bg: "#475569", fg: "#ffffff", kind: "text", text: letters };
  }

  function vendorInnerSvg(spec) {
    const bg = '<rect x="0.5" y="0.5" width="15" height="15" rx="3.5" fill="' + spec.bg + '" stroke="rgba(255,255,255,0.55)" stroke-width="1"/>';
    if (spec.kind === "mikrotik") {
      return bg +
        '<polygon points="8,1.7 13.5,4.85 13.5,11.15 8,14.3 2.5,11.15 2.5,4.85" fill="none" stroke="' + spec.fg + '" stroke-width="1.35" stroke-linejoin="round"/>' +
        '<path d="M4.3 7.6v2.7" stroke="' + spec.fg + '" stroke-width="1.45" stroke-linecap="round"/>' +
        '<path d="M4.3 5.9L8 8l3.7-2.1M8 4.1l3.7 1.8v4.4M8 8v4.1" fill="none" stroke="' + spec.fg + '" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round"/>';
    }
    if (spec.kind === "cisco") {
      return bg +
        '<path d="M2.4 9.8V7.8M3.9 10.6V6.2M5.4 11.4V4.4M6.9 10.6V6.2M8.4 9.8V7.8M9.9 10.6V6.2M11.4 11.4V4.4M12.9 10.6V6.2M14.1 9.8V7.8" stroke="' + spec.fg + '" stroke-width="1.05" stroke-linecap="round"/>';
    }
    if (spec.kind === "ubnt") {
      return bg +
        '<path d="M5.1 4.2v4.3a2.9 2.9 0 0 0 5.8 0V4.2h-1.7v4.2a1.2 1.2 0 0 1-2.4 0V4.2z" fill="' + spec.fg + '"/>' +
        '<path d="M4.3 11.4a5.2 5.2 0 0 0 7.4 0" fill="none" stroke="' + spec.fg + '" stroke-width="1.25" stroke-linecap="round"/>';
    }
    if (spec.kind === "tplink") {
      return bg +
        '<path d="M4.2 8.6a3.8 3.8 0 1 1 3.8 3.8V9.9a1.4 1.4 0 1 0-1.4-1.3z" fill="' + spec.fg + '"/>' +
        '<path d="M8.8 3.6a4.4 4.4 0 0 1 3.6 3.6h-2.1A2.3 2.3 0 0 0 8.8 5.7z" fill="' + spec.fg + '"/>';
    }
    if (spec.kind === "huawei") {
      return bg +
        '<g fill="' + spec.fg + '">' +
        '<ellipse cx="8" cy="5" rx="1.05" ry="2.6" transform="rotate(-48 8 9.2)"/>' +
        '<ellipse cx="8" cy="4.7" rx="1.05" ry="2.8" transform="rotate(-18 8 9.2)"/>' +
        '<ellipse cx="8" cy="4.7" rx="1.05" ry="2.8" transform="rotate(18 8 9.2)"/>' +
        '<ellipse cx="8" cy="5" rx="1.05" ry="2.6" transform="rotate(48 8 9.2)"/>' +
        '<ellipse cx="8" cy="5.8" rx="0.95" ry="2.2" transform="rotate(-76 8 9.2)"/>' +
        '<ellipse cx="8" cy="5.8" rx="0.95" ry="2.2" transform="rotate(76 8 9.2)"/>' +
        '</g>';
    }
    if (spec.kind === "aruba") {
      return bg +
        '<path d="M8 3.2L3.5 12.4h2.1l2.4-5.1 2.4 5.1h2.1z" fill="' + spec.fg + '"/>' +
        '<path d="M5.7 10.1h4.6" stroke="' + spec.fg + '" stroke-width="1.4" stroke-linecap="round"/>';
    }
    if (spec.kind === "hpe") {
      return bg +
        '<rect x="3.2" y="5.6" width="9.6" height="4.8" rx="0.8" fill="none" stroke="' + spec.fg + '" stroke-width="2"/>';
    }
    if (spec.kind === "hp") {
      return bg +
        '<circle cx="8" cy="8" r="5.3" fill="none" stroke="' + spec.fg + '" stroke-width="1.2"/>' +
        '<path d="M5.7 11.4l1.3-6.8h1.3l-.5 2.5h1.2c.7 0 1 .4.9 1.1l-.6 3.2H8l.5-2.7c.1-.3 0-.5-.4-.5H7.6l-.6 3.2z" fill="' + spec.fg + '"/>';
    }
    if (spec.kind === "fortinet") {
      return bg +
        '<rect x="3.5" y="4" width="2.4" height="2" rx="0.3" fill="' + spec.fg + '"/>' +
        '<rect x="6.8" y="4" width="2.4" height="2" rx="0.3" fill="' + spec.fg + '"/>' +
        '<rect x="10.1" y="4" width="2.4" height="2" rx="0.3" fill="' + spec.fg + '"/>' +
        '<rect x="3.5" y="7" width="2.4" height="2" rx="0.3" fill="' + spec.fg + '"/>' +
        '<rect x="10.1" y="7" width="2.4" height="2" rx="0.3" fill="' + spec.fg + '"/>' +
        '<rect x="3.5" y="10" width="2.4" height="2" rx="0.3" fill="' + spec.fg + '"/>' +
        '<rect x="6.8" y="10" width="2.4" height="2" rx="0.3" fill="' + spec.fg + '"/>' +
        '<rect x="10.1" y="10" width="2.4" height="2" rx="0.3" fill="' + spec.fg + '"/>';
    }
    if (spec.kind === "juniper") {
      return bg +
        '<path d="M8 3.2v9.6M3.2 8h9.6M4.7 4.7l6.6 6.6M11.3 4.7l-6.6 6.6" stroke="' + spec.fg + '" stroke-width="1.45" stroke-linecap="round"/>';
    }
    if (spec.kind === "arista") {
      return bg +
        '<path d="M3.4 11.6L8 3.8l4.6 7.8h-2l-2.6-4.5-2.6 4.5z" fill="' + spec.fg + '"/>';
    }
    if (spec.kind === "dell") {
      return bg +
        '<circle cx="8" cy="8" r="5.2" fill="none" stroke="' + spec.fg + '" stroke-width="1.25"/>' +
        '<path d="M5.4 6.2h2.2a1.8 1.8 0 0 1 0 3.6H5.4z" fill="none" stroke="' + spec.fg + '" stroke-width="1.3"/>';
    }
    const fs = (spec.text && spec.text.length > 1) ? "7.2" : "9.2";
    return bg +
      '<text x="8" y="8.4" text-anchor="middle" dominant-baseline="central" fill="' + spec.fg + '" font-family="system-ui,-apple-system,sans-serif" font-size="' + fs + '" font-weight="800">' + escHtml(spec.text) + '</text>';
  }

  function vendorIconHtml(vendor) {
    const spec = vendorIconSpec(vendor);
    if (!spec) return "";
    return '<svg class="vendor-inline-icon" viewBox="0 0 16 16" aria-hidden="true">' + vendorInnerSvg(spec) + '</svg>';
  }

  function nodeSize(node) {
    const maxChars = Math.max(...node.lines.map((l) => l.length), 10);
    const hasBadge = !!vendorIconSpec(nodeVendorName(node));
    const w = Math.min(285, Math.max(115, maxChars * 6.7 + 24 + (hasBadge ? 22 : 0)));
    const h = Math.max(40, node.lines.length * 13.5 + 14);
    return { w, h };
  }

  function computePositions(visible) {
    const pos = new Map();
    if (layoutMode === "tree" || layoutMode === "tree-tb") {
      let nextSlot = 0;
      const ROW_GAP = layoutMode === "tree" ? 86 : 155;
      const COL_GAP = layoutMode === "tree" ? 320 : 290;

      function place(id, depth) {
        const n = nodesById.get(id);
        const visChildren = isCollapsedEffective(id) ? [] : n.children.filter((c) => visible.has(c));
        if (visChildren.length === 0) {
          const slot = nextSlot;
          nextSlot += 1;
          const coords = layoutMode === "tree"
            ? { x: depth * COL_GAP, y: slot * ROW_GAP }
            : { x: slot * COL_GAP, y: depth * ROW_GAP };
          pos.set(id, coords);
          return layoutMode === "tree" ? coords.y : coords.x;
        }
        const childCenters = visChildren.map((c) => place(c, depth + 1));
        const mid = (childCenters[0] + childCenters[childCenters.length - 1]) / 2;
        const coords = layoutMode === "tree"
          ? { x: depth * COL_GAP, y: mid }
          : { x: mid, y: depth * ROW_GAP };
        pos.set(id, coords);
        return mid;
      }
      for (const r of rootIds) {
        place(r, 0);
        nextSlot += 1;
      }
    } else {
      function leafWeight(id) {
        const n = nodesById.get(id);
        if (isCollapsedEffective(id) || n.children.length === 0) return 1;
        return n.children.reduce((acc, c) => acc + (visible.has(c) ? leafWeight(c) : 0), 0) || 1;
      }
      const totalLeaves = rootIds.reduce((a, r) => a + leafWeight(r), 0) || 1;
      const RING_STEP = Math.max(240, (totalLeaves * 28) / (2 * Math.PI));

      function placeRadial(id, depth, aStart, aEnd) {
        const mid = (aStart + aEnd) / 2;
        const r = depth * RING_STEP;
        pos.set(id, {
          x: depth === 0 && rootIds.length === 1 ? 0 : Math.cos(mid) * r,
          y: depth === 0 && rootIds.length === 1 ? 0 : Math.sin(mid) * r
        });
        const n = nodesById.get(id);
        if (isCollapsedEffective(id)) return;
        const visChildren = n.children.filter((c) => visible.has(c));
        const totalW = visChildren.reduce((acc, c) => acc + leafWeight(c), 0) || 1;
        let curAngle = aStart;
        for (const cid of visChildren) {
          const span = ((aEnd - aStart) * leafWeight(cid)) / totalW;
          placeRadial(cid, depth + 1, curAngle, curAngle + span);
          curAngle += span;
        }
      }
      let curA = 0;
      for (const r of rootIds) {
        const span = (Math.PI * 2 * leafWeight(r)) / totalLeaves;
        placeRadial(r, rootIds.length > 1 ? 1 : 0, curA, curA + span);
        curA += span;
      }
    }
    return pos;
  }

  let lastPositions = new Map();

  function render() {
    const { visible, edges, hiddenCount } = getVisibleSubtree();
    const pos = computePositions(visible);
    lastPositions = pos;

    edgesLayer.innerHTML = "";
    nodesLayer.innerHTML = "";

    for (const e of edges) {
      const p1 = pos.get(e.src);
      const p2 = pos.get(e.dst);
      if (!p1 || !p2) continue;

      const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
      let d;
      if (layoutMode === "tree") {
        const mx = (p1.x + p2.x) / 2;
        d = "M " + p1.x + " " + p1.y + " C " + mx + " " + p1.y + ", " + mx + " " + p2.y + ", " + p2.x + " " + p2.y;
      } else if (layoutMode === "tree-tb") {
        const my = (p1.y + p2.y) / 2;
        d = "M " + p1.x + " " + p1.y + " C " + p1.x + " " + my + ", " + p2.x + " " + my + ", " + p2.x + " " + p2.y;
      } else {
        d = "M " + p1.x + " " + p1.y + " L " + p2.x + " " + p2.y;
      }
      path.setAttribute("d", d);
      path.setAttribute("class", "edge-line" + (e.kind === "dashed" ? " dashed" : e.kind === "loop" ? " loop" : ""));
      edgesLayer.appendChild(path);

      if (e.label) {
        const lbl = document.createElementNS("http://www.w3.org/2000/svg", "text");
        const lx = ((p1.x + p2.x) / 2).toFixed(1);
        const ly = ((p1.y + p2.y) / 2 - 4).toFixed(1);
        lbl.setAttribute("x", lx);
        lbl.setAttribute("y", ly);
        lbl.setAttribute("text-anchor", "middle");
        lbl.setAttribute("class", "edge-label");
        const parts = e.label.split(" <-> ");
        if (parts.length === 2) {
          const arrows = layoutMode === "tree"
            ? ["\u25c0 ", "\u25b6 "]
            : layoutMode === "tree-tb"
              ? ["\u25b2 ", "\u25bc "]
              : ["\u2191 ", "\u2193 "];
          const t1 = document.createElementNS("http://www.w3.org/2000/svg", "tspan");
          t1.setAttribute("x", lx);
          t1.setAttribute("dy", "-0.35em");
          t1.textContent = arrows[0] + parts[0];
          const t2 = document.createElementNS("http://www.w3.org/2000/svg", "tspan");
          t2.setAttribute("x", lx);
          t2.setAttribute("dy", "1.15em");
          t2.textContent = arrows[1] + parts[1];
          lbl.appendChild(t1);
          lbl.appendChild(t2);
        } else {
          lbl.textContent = e.label;
        }
        edgesLayer.appendChild(lbl);
      }
    }

    for (const id of visible) {
      const node = nodesById.get(id);
      const p = pos.get(id);
      const { w, h } = nodeSize(node);
      const [fill, stroke] = (node.kind === "device" && node.raw && node.raw.snmp_public_fallback)
        ? ROLE_COLORS.public_fallback
        : (ROLE_COLORS[node.role] || ROLE_COLORS.device);

      const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
      let cls = "node-group";
      if (id === selectedId) cls += " selected";
      if (isNodeScanning(node)) cls += " scanning";
      if (rescanFreshIds !== null && node.kind === "device" && !rescanFreshIds.has(id)) cls += " stale";
      if (searchHits.has(id)) cls += " search-hit";
      else if (searchQuery && !searchHits.has(id)) cls += " dimmed";
      g.setAttribute("class", cls);
      g.setAttribute("transform", "translate(" + p.x + "," + p.y + ")");

      const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
      rect.setAttribute("x", -w / 2);
      rect.setAttribute("y", -h / 2);
      rect.setAttribute("width", w);
      rect.setAttribute("height", h);
      rect.setAttribute("fill", fill);
      rect.setAttribute("stroke", stroke);
      rect.setAttribute("class", "node-box");
      if (node.kind === "unmanaged") rect.setAttribute("stroke-dasharray", "5 3");
      g.appendChild(rect);

      const startY = -((node.lines.length - 1) * 13.5) / 2 + 3.5;
      node.lines.forEach((line, idx) => {
        const t = document.createElementNS("http://www.w3.org/2000/svg", "text");
        t.setAttribute("x", 0);
        t.setAttribute("y", startY + idx * 13.5);
        t.setAttribute("class", "node-text" + (idx === 0 ? " node-title" : ""));
        t.textContent = line;
        g.appendChild(t);
      });

      const vSpec = vendorIconSpec(nodeVendorName(node));
      if (vSpec) {
        const vSvg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
        vSvg.setAttribute("x", -w / 2 + 5);
        vSvg.setAttribute("y", -h / 2 + 5);
        vSvg.setAttribute("width", "14");
        vSvg.setAttribute("height", "14");
        vSvg.setAttribute("viewBox", "0 0 16 16");
        vSvg.innerHTML = vendorInnerSvg(vSpec);
        g.appendChild(vSvg);
      }

      g.addEventListener("click", (ev) => {
        ev.stopPropagation();
        selectNode(id);
      });
      g.addEventListener("dblclick", (ev) => {
        ev.stopPropagation();
        toggleCollapse(id);
      });

      if (node.children.length > 0) {
        const hidden = hiddenCount.get(id) || 0;
        const isCol = isCollapsedEffective(id);
        const pill = document.createElementNS("http://www.w3.org/2000/svg", "g");
        pill.setAttribute("class", "toggle-pill");
        pill.setAttribute("transform", "translate(" + (w / 2 + 2) + ",0)");
        const badgeText = isCol ? "+" + hidden : "−";
        const pw = Math.max(20, badgeText.length * 7 + 10);
        const pr = document.createElementNS("http://www.w3.org/2000/svg", "rect");
        pr.setAttribute("x", -pw / 2);
        pr.setAttribute("y", -10);
        pr.setAttribute("width", pw);
        pr.setAttribute("height", 20);
        pr.setAttribute("rx", 10);
        pill.appendChild(pr);
        const pt = document.createElementNS("http://www.w3.org/2000/svg", "text");
        pt.setAttribute("x", 0);
        pt.setAttribute("y", 0);
        pt.textContent = badgeText;
        pill.appendChild(pt);
        pill.addEventListener("click", (ev) => {
          ev.stopPropagation();
          toggleCollapse(id);
        });
        g.appendChild(pill);
      }

      nodesLayer.appendChild(g);
    }
    applyTransform();
  }

  function applyTransform() {
    viewport.setAttribute(
      "transform",
      "translate(" + view.x + "," + view.y + ") scale(" + view.scale + ")"
    );
  }

  function fitToView() {
    if (lastPositions.size === 0) return;
    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    for (const [id, p] of lastPositions.entries()) {
      const sz = nodeSize(nodesById.get(id));
      minX = Math.min(minX, p.x - sz.w / 2 - 40);
      maxX = Math.max(maxX, p.x + sz.w / 2 + 40);
      minY = Math.min(minY, p.y - sz.h / 2 - 40);
      maxY = Math.max(maxY, p.y + sz.h / 2 + 40);
    }
    const rect = svg.getBoundingClientRect();
    const gw = Math.max(100, maxX - minX);
    const gh = Math.max(100, maxY - minY);
    const scale = Math.min(1.15, Math.min(rect.width / gw, rect.height / gh) * 0.92);
    view.scale = scale;
    view.x = rect.width / 2 - ((minX + maxX) / 2) * scale;
    view.y = rect.height / 2 - ((minY + maxY) / 2) * scale;
    applyTransform();
  }

  function centerOnNode(id) {
    const p = lastPositions.get(id);
    if (!p) return;
    const rect = svg.getBoundingClientRect();
    view.scale = Math.max(view.scale, 0.85);
    view.x = rect.width / 2 - p.x * view.scale;
    view.y = rect.height / 2 - p.y * view.scale;
    applyTransform();
  }

  function toggleCollapse(id) {
    const node = nodesById.get(id);
    if (!node || node.children.length === 0) return;
    autoExpandedForSearch.delete(id);
    if (collapsed.has(id)) collapsed.delete(id);
    else collapsed.add(id);
    render();
  }

  function revealNode(id) {
    let cur = nodesById.get(id);
    while (cur && cur.parent) {
      collapsed.delete(cur.parent);
      autoExpandedForSearch.add(cur.parent);
      cur = nodesById.get(cur.parent);
    }
    render();
  }

  function escHtml(text) {
    return String(text)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function roleIconSvg(role) {
    const bg = (ROLE_COLORS[role] || ROLE_COLORS.device)[0];
    let inner = '<rect x="5" y="7" width="14" height="10" rx="2" fill="none" stroke="#fff" stroke-width="1.8"/>';
    if (role === "router") {
      inner = '<circle cx="12" cy="12" r="6" fill="none" stroke="#fff" stroke-width="1.8"/><path d="M12 6v12M6 12h12" stroke="#fff" stroke-width="1.5"/>';
    } else if (role === "switch") {
      inner = '<path d="M6 9h10M14 6l3 3-3 3M18 15H8M10 12l-3 3 3 3" fill="none" stroke="#fff" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>';
    } else if (role === "ap") {
      inner = '<path d="M6.5 10.5a8 8 0 0 1 11 0M9 13.5a4.5 4.5 0 0 1 6 0" fill="none" stroke="#fff" stroke-width="1.8" stroke-linecap="round"/><circle cx="12" cy="17" r="1.4" fill="#fff"/>';
    } else if (role === "unmanaged") {
      inner = '<rect x="5" y="8" width="14" height="8" rx="1.5" fill="none" stroke="#fff" stroke-width="1.7"/><circle cx="8.5" cy="12" r="1" fill="#fff"/><circle cx="12" cy="12" r="1" fill="#fff"/><circle cx="15.5" cy="12" r="1" fill="#fff"/>';
    } else if (role === "endpoint") {
      inner = '<rect x="6" y="6" width="12" height="8.5" rx="1.5" fill="none" stroke="#fff" stroke-width="1.7"/><path d="M9 17.5h6M12 14.5v3" stroke="#fff" stroke-width="1.7" stroke-linecap="round"/>';
    } else if (role === "unreachable") {
      inner = '<path d="M12 6.5L18.5 17.5h-13z" fill="none" stroke="#fff" stroke-width="1.7" stroke-linejoin="round"/><path d="M12 10.5v3.5" stroke="#fff" stroke-width="1.7" stroke-linecap="round"/><circle cx="12" cy="15.8" r=".9" fill="#fff"/>';
    }
    const fill = role === "unreachable" ? "#dc2626" : bg;
    return '<svg class="inspector-icon" viewBox="0 0 24 24" aria-hidden="true"><rect width="24" height="24" rx="6" fill="' + fill + '"/>' + inner + '</svg>';
  }

  function setInspectorTitle(text, role) {
    inspectorTitle.innerHTML = roleIconSvg(role || "device") + '<span>' + escHtml(text) + '</span>';
  }

  function showPinnedInspector(pin) {
    setInspectorTitle(pin.label || pin.mac, "endpoint");
    inspectorBody.innerHTML =
      '<div class="meta-grid">' +
      '<div class="meta-key">MAC</div><div class="meta-val">' + escHtml(pin.mac) + '</div>' +
      '<div class="meta-key">Vendor</div><div class="meta-val">' + vendorIconHtml(pin.vendor) + escHtml(pin.vendor || "-") + '</div>' +
      '<div class="meta-key">Model</div><div class="meta-val">' + escHtml(pin.model || "-") + '</div>' +
      '<div class="meta-key">IP(s)</div><div class="meta-val">' + escHtml((pin.ips || []).join(", ") || "-") + '</div>' +
      '<div class="meta-key">Attached</div><div class="meta-val">' + escHtml(pin.attached_device_id ? pin.attached_device_id + " : " + (pin.attached_port || "-") : "(not found)") + '</div>' +
      '<div class="meta-key">Source</div><div class="meta-val">' + escHtml(pin.source || "-") + '</div>' +
      '</div>';
    inspectorEl.classList.remove("hidden");
  }

  function requestHttpCheck(host) {
    if (host && window.parent !== window && !http80Cache.has(host) && !http80Pending.has(host)) {
      http80Pending.add(host);
      window.parent.postMessage({ type: "netmapper-check-http", host }, "*");
    }
  }

  function renderWebUiRow(host) {
    const info = host ? http80Cache.get(host) : null;
    if (!info || (!info.http && !info.https && !info.open)) return "";
    const links = [];
    if (info.https) {
      const url = "https://" + escHtml(host) + "/";
      links.push('<a class="meta-link" href="' + url + '" target="_blank" rel="noopener noreferrer">' + url + ' &#8599;</a>');
    }
    if (info.http || (!info.https && info.open)) {
      const url = "http://" + escHtml(host) + "/";
      links.push('<a class="meta-link" href="' + url + '" target="_blank" rel="noopener noreferrer">' + url + ' &#8599;</a>');
    }
    return '<div class="meta-key">Web UI</div><div class="meta-val">' + links.join(" ") + '</div>';
  }

  function selectNode(id) {
    viewingUnreachable = false;
    selectedId = id;
    const node = nodesById.get(id);
    if (!node) return;
    render();

    if (node.kind === "endpoint") {
      showPinnedInspector(node.raw);
      return;
    }
    if (node.kind === "unreachable") {
      const u = node.raw;
      setInspectorTitle(u.name || u.host || u.mac || "Unreachable", "unreachable");
      requestHttpCheck(u.host);
      const webUiRow = renderWebUiRow(u.host);
      const inIframe = window.parent !== window;
      const retryBar = (inIframe && u.host)
        ? '<div class="retry-bar"><span style="color:var(--muted);">No SNMP</span>' +
          '<button type="button" class="retry-btn" id="btn-retry-single-unreach">Retry SNMP</button></div>'
        : "";
      inspectorBody.innerHTML =
        retryBar +
        '<div class="meta-grid">' +
        '<div class="meta-key">Status</div><div class="meta-val">No SNMP</div>' +
        '<div class="meta-key">Vendor</div><div class="meta-val">' + vendorIconHtml(u.vendor || u.platform) + escHtml(u.vendor || u.platform || "-") + '</div>' +
        '<div class="meta-key">IP</div><div class="meta-val">' + escHtml(u.host || "-") + '</div>' +
        webUiRow +
        '<div class="meta-key">MAC</div><div class="meta-val">' + escHtml(u.mac || "-") + '</div>' +
        '<div class="meta-key">Protocol</div><div class="meta-val">' + escHtml(u.protocol || "-") + '</div>' +
        '<div class="meta-key">Seen on</div><div class="meta-val">' + escHtml((u.seen_on_device_id || "-") + " : " + (u.seen_on_port || "-")) + '</div>' +
        '<div class="meta-key">Reason</div><div class="meta-val">' + escHtml(u.error || "No SNMP") + '</div>' +
        '</div>';
      const retryBtn = document.getElementById("btn-retry-single-unreach");
      if (retryBtn) {
        retryBtn.addEventListener("click", () => {
          retryBtn.disabled = true;
          retryBtn.textContent = "Retrying...";
          window.parent.postMessage({
            type: "netmapper-retry-unreachable",
            targets: [{
              host: u.host,
              name: u.name,
              mac: u.mac,
              seen_on_device_id: u.seen_on_device_id,
              seen_on_port: u.seen_on_port
            }]
          }, "*");
        });
      }
      inspectorEl.classList.remove("hidden");
      return;
    }
    if (node.kind === "unmanaged") {
      setInspectorTitle(node.id + " (Unmanaged Segment)", "unmanaged");
      const rows = (node.raw.members || []).map((m) => "<li>" + escHtml(m.device_id + " : " + m.port) + "</li>").join("");
      inspectorBody.innerHTML = '<div class="section-title">Connected Ports</div><ul>' + rows + '</ul>';
      inspectorEl.classList.remove("hidden");
      return;
    }

    const dev = node.raw;
    setInspectorTitle(dev.device_id, dev.role || "device");
    requestHttpCheck(dev.mgmt_ip);
    const webUiRow = renderWebUiRow(dev.mgmt_ip);
    const snmpRow = dev.snmp_public_fallback
      ? '<div class="meta-key">SNMP</div><div class="meta-val"><span class="snmp-public-badge">SNMP: public</span></div>'
      : "";
    const inIframe = window.parent !== window;
    const refreshBar = (inIframe && dev.mgmt_ip)
      ? '<div class="retry-bar"><span style="color:var(--muted);">' + escHtml(dev.mgmt_ip) + '</span>' +
        '<button type="button" class="retry-btn" id="btn-refresh-device-snmp">Refresh SNMP</button></div>'
      : "";
    let htmlStr =
      refreshBar +
      '<div class="meta-grid">' +
      '<div class="meta-key">Role</div><div class="meta-val">' + escHtml(dev.role) + '</div>' +
      snmpRow +
      '<div class="meta-key">Vendor</div><div class="meta-val">' + vendorIconHtml(dev.vendor) + escHtml(dev.vendor || "-") + '</div>' +
      '<div class="meta-key">Model</div><div class="meta-val">' + escHtml(dev.model || "-") + '</div>' +
      '<div class="meta-key">IP</div><div class="meta-val">' + escHtml(dev.mgmt_ip) + '</div>' +
      webUiRow +
      '<div class="meta-key">Chassis MAC</div><div class="meta-val">' + escHtml(dev.chassis_mac || "-") + '</div>' +
      '<div class="meta-key">sysDescr</div><div class="meta-val">' + escHtml(dev.sys_descr || "-") + '</div>' +
      '</div>';

    if (node.parent) {
      htmlStr += '<div class="section-title">Uplink</div><div class="meta-val">' + escHtml(node.parent + " (" + node.parentEdgeLabel + ")") + '</div>';
    }

    const ports = dev.ports || [];
    htmlStr += '<div class="section-title">Ports (' + ports.length + ')</div>';
    for (const port of ports) {
      const alias = port.alias ? " · " + port.alias : "";
      const entriesHtml = (port.entries || []).slice(0, 200).map((e) => {
        const ipsStr = (e.ips || []).join(",");
        return '<div class="mac-row" data-mac="' + escHtml(e.mac) + '" data-ips="' + escHtml(ipsStr) +
          '" data-vlan="' + escHtml(e.vlan !== null && e.vlan !== undefined ? String(e.vlan) : "") +
          '" data-source="' + escHtml(e.source || "") + '"><span>' + escHtml(e.mac) + '</span><span>' +
          escHtml((e.ips || []).join(", ") || (e.vlan ? "VLAN " + e.vlan : "")) + '</span></div>';
      }).join("");
      const more = (port.entries || []).length > 200 ? '<div class="mac-row"><span>... +' + (port.entries.length - 200) + ' more</span></div>' : "";
      htmlStr +=
        '<div class="port-card">' +
        '<div class="port-summary"><span>' + escHtml(port.name + alias) + '</span><span>' + port.mac_count + ' MAC(s)</span></div>' +
        '<div class="port-entries">' + entriesHtml + more + '</div>' +
        '</div>';
    }
    inspectorBody.innerHTML = htmlStr;
    const refreshBtn = document.getElementById("btn-refresh-device-snmp");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", () => {
        refreshBtn.disabled = true;
        refreshBtn.textContent = "Refreshing...";
        window.parent.postMessage({
          type: "netmapper-retry-unreachable",
          targets: [{
            host: dev.mgmt_ip,
            device_id: dev.device_id,
            name: dev.device_id
          }]
        }, "*");
      });
    }
    inspectorBody.querySelectorAll(".port-summary").forEach((el) => {
      el.addEventListener("click", () => el.parentElement.classList.toggle("open"));
    });
    inspectorBody.querySelectorAll(".mac-row[data-mac]").forEach((row) => {
      row.addEventListener("click", (ev) => {
        ev.stopPropagation();
        requestRdnsForRow(row);
        const next = row.nextElementSibling;
        if (next && next.classList.contains("mac-detail")) {
          next.remove();
          return;
        }
        const detail = document.createElement("div");
        detail.className = "mac-detail";
        detail.dataset.mac = row.dataset.mac;
        detail.dataset.ips = row.dataset.ips;
        detail.dataset.vlan = row.dataset.vlan;
        detail.dataset.source = row.dataset.source;
        populateMacDetailEl(detail, true);
        row.insertAdjacentElement("afterend", detail);
      });
    });
    inspectorEl.classList.remove("hidden");
  }

  function resolveMacInfo(mac, ipsCsv) {
    const ips = ipsCsv ? ipsCsv.split(",").filter(Boolean) : [];
    const macInfo = macInfoByMac.get(mac) || {};
    const vendor = (data.mac_vendors || {})[mac] || macInfo.vendor || "-";
    let hostname = macInfo.hostname || null;
    let nodeId = macInfo.nodeId || null;
    for (const ip of ips) {
      const ipInfo = ipToHostname.get(ip);
      if (ipInfo) {
        if (!hostname && ipInfo.hostname) hostname = ipInfo.hostname;
        if (!nodeId && ipInfo.nodeId) nodeId = ipInfo.nodeId;
      }
      if (!hostname && rdnsCache.has(ip) && rdnsCache.get(ip)) {
        hostname = rdnsCache.get(ip);
      }
    }
    return { mac, ips, vendor, hostname: hostname || "-", nodeId };
  }

  function requestRdnsForRow(row) {
    if (window.parent === window) return;
    const ips = (row.dataset.ips || "").split(",").filter(Boolean);
    const missing = ips.filter((ip) => !ipToHostname.has(ip) && !rdnsCache.has(ip) && !rdnsPending.has(ip));
    if (!missing.length) return;
    for (const ip of missing) rdnsPending.add(ip);
    window.parent.postMessage({ type: "netmapper-rdns-request", ips: missing }, "*");
  }

  function populateMacDetailEl(el, includeJump) {
    const info = resolveMacInfo(el.dataset.mac || "", el.dataset.ips || "");
    const vlan = el.dataset.vlan;
    const source = el.dataset.source;
    let htmlStr =
      '<div class="mac-detail-grid">' +
      '<div class="mac-detail-k">MAC</div><div class="mac-detail-v">' + escHtml(info.mac) + '</div>' +
      '<div class="mac-detail-k">Vendor</div><div class="mac-detail-v">' + escHtml(info.vendor) + '</div>' +
      '<div class="mac-detail-k">IP(s)</div><div class="mac-detail-v">' + escHtml(info.ips.join(", ") || "-") + '</div>' +
      '<div class="mac-detail-k">Hostname</div><div class="mac-detail-v">' + escHtml(info.hostname) + '</div>';
    if (vlan) htmlStr += '<div class="mac-detail-k">VLAN</div><div class="mac-detail-v">' + escHtml(vlan) + '</div>';
    if (source) htmlStr += '<div class="mac-detail-k">Source</div><div class="mac-detail-v">' + escHtml(source) + '</div>';
    htmlStr += '</div>';
    if (includeJump && info.nodeId && nodesById.has(info.nodeId)) {
      htmlStr += '<button type="button" class="mac-jump-btn">Jump to ' + escHtml(info.nodeId) + '</button>';
    }
    el.innerHTML = htmlStr;
    if (includeJump && info.nodeId && nodesById.has(info.nodeId)) {
      const btn = el.querySelector(".mac-jump-btn");
      if (btn) {
        btn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          revealNode(info.nodeId);
          selectNode(info.nodeId);
          centerOnNode(info.nodeId);
        });
      }
    }
  }

  // Toolbar bindings
  function setLayoutButton(activeId, mode) {
    layoutMode = mode;
    for (const id of ["btn-layout-tree", "btn-layout-tb", "btn-layout-radial"]) {
      document.getElementById(id).classList.toggle("active", id === activeId);
    }
    render();
    fitToView();
  }
  document.getElementById("btn-layout-tree").addEventListener("click", () => setLayoutButton("btn-layout-tree", "tree"));
  document.getElementById("btn-layout-tb").addEventListener("click", () => setLayoutButton("btn-layout-tb", "tree-tb"));
  document.getElementById("btn-layout-radial").addEventListener("click", () => setLayoutButton("btn-layout-radial", "radial"));
  function applyCollapseAps() {
    for (const [id, n] of nodesById.entries()) {
      if (n.children.some((c) => nodesById.get(c) && nodesById.get(c).role === "ap")) {
        collapsed.add(id);
      }
    }
  }
  function isNodeScanning(node) {
    if (!scanningTargets.size) return false;
    if (scanningTargets.has(node.id)) return true;
    if (node.kind === "device" && node.raw) {
      if (node.raw.mgmt_ip && scanningTargets.has(node.raw.mgmt_ip)) return true;
      if ((node.raw.all_ips || []).some((ip) => scanningTargets.has(ip))) return true;
    }
    return false;
  }
  document.getElementById("btn-collapse-aps").addEventListener("click", (ev) => {
    collapseApsActive = true;
    ev.currentTarget.classList.add("active");
    autoExpandedForSearch.clear();
    collapsed.clear();
    applyCollapseAps();
    render();
    fitToView();
  });
  document.getElementById("btn-expand-all").addEventListener("click", () => {
    collapseApsActive = false;
    document.getElementById("btn-collapse-aps").classList.remove("active");
    autoExpandedForSearch.clear();
    collapsed.clear();
    render();
    fitToView();
  });
  document.getElementById("btn-zoom-in").addEventListener("click", () => {
    view.scale = Math.min(3, view.scale * 1.25);
    applyTransform();
  });
  document.getElementById("btn-zoom-out").addEventListener("click", () => {
    view.scale = Math.max(0.1, view.scale / 1.25);
    applyTransform();
  });
  document.getElementById("btn-fit").addEventListener("click", fitToView);
  document.getElementById("btn-close-inspector").addEventListener("click", () => {
    inspectorEl.classList.add("hidden");
    selectedId = null;
    render();
  });
  let viewingUnreachable = false;

  function renderUnreachableInspector() {
    viewingUnreachable = true;
    selectedId = null;
    const list = data.unreachable || [];
    const inIframe = window.parent !== window;
    const pollable = list.filter((u) => !!u.host);
    setInspectorTitle("Unreachable Neighbors (" + list.length + ")", "unreachable");
    let htmlStr = "";
    if (inIframe && pollable.length > 0) {
      htmlStr += '<div class="retry-bar"><span style="color:var(--muted);">' + pollable.length + ' with IP</span>' +
        '<button type="button" class="retry-btn" id="btn-retry-all-unreach">Retry All</button></div>';
    }
    htmlStr += list.length
      ? list.map((u, idx) => {
          const retryBtn = (inIframe && u.host)
            ? '<button type="button" class="retry-btn" data-unreach-idx="' + idx + '">Retry</button>'
            : "";
          return '<div class="port-card open"><div class="port-summary"><span>' + escHtml(u.name || u.host || u.mac || "-") + '</span>' +
            '<span style="display:inline-flex;align-items:center;gap:6px;">' + escHtml(u.protocol) + retryBtn + '</span></div>' +
            '<div class="port-entries"><div>IP: ' + escHtml(u.host || "-") + ' · MAC: ' + escHtml(u.mac || "-") + '</div>' +
            '<div>Seen on: ' + escHtml(u.seen_on_device_id + ":" + u.seen_on_port) + '</div>' +
            '<div>Reason: ' + escHtml(u.error) + '</div></div></div>';
        }).join("")
      : "<div>None</div>";
    inspectorBody.innerHTML = htmlStr;
    if (inIframe) {
      const retryAllBtn = document.getElementById("btn-retry-all-unreach");
      if (retryAllBtn) {
        retryAllBtn.addEventListener("click", () => {
          retryAllBtn.disabled = true;
          retryAllBtn.textContent = "Retrying...";
          window.parent.postMessage({
            type: "netmapper-retry-unreachable",
            targets: pollable.map((u) => ({
              host: u.host,
              name: u.name,
              mac: u.mac,
              seen_on_device_id: u.seen_on_device_id,
              seen_on_port: u.seen_on_port
            }))
          }, "*");
        });
      }
      inspectorBody.querySelectorAll("button[data-unreach-idx]").forEach((btn) => {
        btn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          const u = list[Number(btn.getAttribute("data-unreach-idx"))];
          if (!u || !u.host) return;
          btn.disabled = true;
          btn.textContent = "Retrying...";
          window.parent.postMessage({
            type: "netmapper-retry-unreachable",
            targets: [{
              host: u.host,
              name: u.name,
              mac: u.mac,
              seen_on_device_id: u.seen_on_device_id,
              seen_on_port: u.seen_on_port
            }]
          }, "*");
        });
      });
    }
    inspectorEl.classList.remove("hidden");
  }

  unreachBtn.addEventListener("click", () => {
    renderUnreachableInspector();
    render();
  });

  // Search (Pass 1: device/node identity; Pass 2: learned port MACs/IPs if Pass 1 had no hits)
  function applySearch() {
    searchQuery = searchInput.value.trim().toLowerCase();
    searchHits.clear();
    autoExpandedForSearch.clear();
    if (searchQuery) {
      const identityHits = [];
      for (const [id, node] of nodesById.entries()) {
        let matched = node.lines.some((l) => l.toLowerCase().includes(searchQuery));
        if (!matched && node.kind === "device") {
          const d = node.raw;
          if (
            (d.mgmt_ip || "").toLowerCase().includes(searchQuery) ||
            (d.all_ips || []).some((ip) => ip.toLowerCase().includes(searchQuery)) ||
            (d.sys_descr || "").toLowerCase().includes(searchQuery) ||
            (d.chassis_mac || "").toLowerCase().includes(searchQuery) ||
            (d.ports || []).some(
              (p) =>
                (p.name || "").toLowerCase().includes(searchQuery) ||
                (p.alias || "").toLowerCase().includes(searchQuery)
            )
          ) {
            matched = true;
          }
        }
        if (matched) identityHits.push(id);
      }

      const matchedIds = identityHits.slice();
      if (matchedIds.length === 0) {
        const isBridgePort = (name) => /^(br[_-]|bridge|vlan|lo\b)/i.test(name || "");
        const accessHits = [];
        const fallbackHits = [];
        for (const [id, node] of nodesById.entries()) {
          if (node.kind !== "device") continue;
          const d = node.raw;
          const linkPorts = linkPortsByDev.get(id) || new Set();
          let hasAccessHit = false;
          let hasAnyHit = false;
          for (const p of d.ports || []) {
            const portMatches = (p.entries || []).some(
              (e) =>
                e.mac.toLowerCase().includes(searchQuery) ||
                (e.ips || []).some((ip) => ip.toLowerCase().includes(searchQuery))
            );
            if (!portMatches) continue;
            hasAnyHit = true;
            if (!linkPorts.has(p.name) && !isBridgePort(p.name)) {
              hasAccessHit = true;
              break;
            }
          }
          if (hasAccessHit) accessHits.push(id);
          else if (hasAnyHit) fallbackHits.push(id);
        }
        matchedIds.push(...(accessHits.length ? accessHits : fallbackHits));
      }

      for (const id of matchedIds) {
        searchHits.add(id);
        let cur = nodesById.get(id);
        while (cur && cur.parent) {
          autoExpandedForSearch.add(cur.parent);
          cur = nodesById.get(cur.parent);
        }
      }
      searchCountEl.textContent = searchHits.size + " match(es)";
    } else {
      searchCountEl.textContent = "";
    }
  }

  searchInput.addEventListener("input", () => {
    applySearch();
    render();
  });

  // Pan & wheel zoom
  let dragging = false;
  let dragStart = { x: 0, y: 0 };
  svg.addEventListener("mousedown", (ev) => {
    if (ev.button !== 0) return;
    dragging = true;
    dragStart = { x: ev.clientX - view.x, y: ev.clientY - view.y };
  });
  window.addEventListener("mousemove", (ev) => {
    if (!dragging) return;
    view.x = ev.clientX - dragStart.x;
    view.y = ev.clientY - dragStart.y;
    applyTransform();
  });
  window.addEventListener("mouseup", () => { dragging = false; });
  svg.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    const rect = svg.getBoundingClientRect();
    const mx = ev.clientX - rect.left;
    const my = ev.clientY - rect.top;
    const factor = ev.deltaY < 0 ? 1.12 : 1 / 1.12;
    const nextScale = Math.min(3.5, Math.max(0.08, view.scale * factor));
    view.x = mx - ((mx - view.x) * nextScale) / view.scale;
    view.y = my - ((my - view.y) * nextScale) / view.scale;
    view.scale = nextScale;
    applyTransform();
  }, { passive: false });

  window.addEventListener("message", (ev) => {
    if (!ev.data) return;
    if (ev.data.type === "netmapper-highlight") {
      scanningTargets.clear();
      for (const t of ev.data.targets || []) scanningTargets.add(t);
      render();
      applyTransform();
      return;
    }
    if (ev.data.type === "netmapper-rescan-state") {
      rescanFreshIds = Array.isArray(ev.data.freshDeviceIds) ? new Set(ev.data.freshDeviceIds) : null;
      render();
      applyTransform();
      return;
    }
    if (ev.data.type === "netmapper-check-http-result") {
      const host = ev.data.host;
      if (host) {
        http80Pending.delete(host);
        http80Cache.set(host, {
          open: !!ev.data.open,
          http: !!ev.data.http,
          https: !!ev.data.https
        });
        const selRaw = (selectedId && nodesById.has(selectedId)) ? nodesById.get(selectedId).raw : null;
        if (
          ev.data.open &&
          !inspectorEl.classList.contains("hidden") &&
          selRaw &&
          (selRaw.mgmt_ip === host || selRaw.host === host)
        ) {
          selectNode(selectedId);
        }
      }
      return;
    }
    if (ev.data.type === "netmapper-rdns-response") {
      const map = ev.data.hostnames || {};
      for (const [ip, host] of Object.entries(map)) {
        rdnsPending.delete(ip);
        rdnsCache.set(ip, host || null);
      }
      inspectorBody.querySelectorAll(".mac-detail").forEach((el) => populateMacDetailEl(el, true));
      return;
    }
    if (ev.data.type === "netmapper-retry-result") {
      if (viewingUnreachable && !inspectorEl.classList.contains("hidden")) {
        renderUnreachableInspector();
      } else if (selectedId && nodesById.has(selectedId) && !inspectorEl.classList.contains("hidden")) {
        selectNode(selectedId);
      }
      return;
    }
    if (ev.data.type !== "netmapper-update" || !ev.data.data) return;
    if (Array.isArray(ev.data.scanningTargets)) {
      scanningTargets.clear();
      for (const t of ev.data.scanningTargets) scanningTargets.add(t);
    }
    if ("freshDeviceIds" in ev.data) {
      rescanFreshIds = Array.isArray(ev.data.freshDeviceIds) ? new Set(ev.data.freshDeviceIds) : null;
    }
    rebuildGraph(ev.data.data);
    applySearch();
    if (viewingUnreachable && !inspectorEl.classList.contains("hidden")) {
      renderUnreachableInspector();
      render();
    } else if (selectedId && nodesById.has(selectedId) && !inspectorEl.classList.contains("hidden")) {
      selectNode(selectedId);
    } else {
      render();
    }
    applyTransform();
  });

  rebuildGraph(data);
  render();
  fitToView();
})();
</script>
</body>
</html>
"""


def format_topology_html(topo: TopologyMap) -> str:
    """Render an offline, collapsible, interactive HTML topology map."""
    from netmapper.map_formatters import format_topology_json

    raw_json = format_topology_json(topo).strip()
    safe_json = raw_json.replace("<", "\\u003c")
    title = html.escape(topo.seed_device_id or topo.seed_host)
    return _HTML_TEMPLATE.replace("__TITLE__", title).replace("__TOPOLOGY_JSON__", safe_json)
