# Agent Guidelines for netmapper

Containerized SNMP network topology and per-port MAC address discovery CLI running inside Docker Compose containers.

---

## 1. Project Architecture & Components

### `netmapper` Service (`docker-compose.yml`, `build/netmapper/Dockerfile`)
- **Containerized Execution**: All builds, runtime SNMP discovery, Graphviz compilation, and test execution run strictly inside Docker Compose containers (`netmapper:local`), requiring no host Python, host `net-snmp`, or host Graphviz tooling.
- **Base & Runtime**: Built on `python:3.13-slim` with `uv` (copied from `ghcr.io/astral-sh/uv:latest`), Debian `snmp` (`net-snmp` CLI utilities: `snmpbulkwalk`, `snmpwalk`, `snmpget`), `graphviz` (`dot`) + `fonts-liberation`, and `ieee-data` (offline IEEE MA-L/MA-M/MA-S OUI tables).
- **BuildKit Caching**: Uses Docker BuildKit cache mounts for apt (`/var/cache/apt`, `/var/lib/apt`) and `uv` (`/root/.cache/uv`), running as unprivileged user `netmapper` (default UID/GID `1000:1000`, overridden at runtime via `--user "$(id -u):$(id -g)"` in `netmapper.sh` so files dumped to `/app/data` match host ownership).
- **Volumes & Environment**: Mounts `./data/netmapper:/app/data` (following the `./data/<service>` convention, `NETMAPPER_DATA_DIR=/app/data`) for direct in-container output dumps, bind-mounts `./src:/app/src:ro`, `./tests:/app/tests:ro`, and `./pyproject.toml:/app/pyproject.toml:ro` with `PYTHONDONTWRITEBYTECODE=1` so code/test edits apply without rebuilding `netmapper:local`, and loads optional `./project.env` (`required: false`) via `env_file`.

### SNMP Transport & Security (`src/netmapper/snmp.py`)
- **Credentials Isolation**: Writes SNMPv2c/v3 credentials to an ephemeral `0o600` `snmp.conf` inside a `0o700` `TemporaryDirectory` passed via `SNMPCONFPATH` so secrets never appear in `argv` or `ps` output.
- **Deterministic Numeric Parsing**: Invokes `snmpbulkwalk` / `snmpwalk` / `snmpget` with `-m "" -O0ent` (and `-O0entx` on MAC-valued OIDs so printable-ASCII 6-byte MACs parse unambiguously as hex).

### Auto-Detect MIB Discovery & Correlation (`src/netmapper/mibs.py`, `src/netmapper/discovery.py`)
- **System & Interface Inventory**: Queries `SNMPv2-MIB` (`sysDescr`, `sysObjectID`, `sysName`) and `IF-MIB` (`ifName`, `ifDescr`, `ifAlias`, `ifOperStatus`, `ifPhysAddress`).
- **L2 Forwarding Tables**: Resolves `BRIDGE-MIB::dot1dBasePortIfIndex` (`bridgePort -> ifIndex`) and probes:
  1. `Q-BRIDGE-MIB` (`dot1qTpFdbPort`, `dot1qTpFdbStatus`, `dot1qVlanFdbId`)
  2. `BRIDGE-MIB` (`dot1dTpFdbPort`, `dot1dTpFdbStatus`)
  3. Cisco per-VLAN fallback via `CISCO-VTP-MIB::vtpVlanState` (using `community@vlan` for v2c or context `vlan-<vlan>` for v3 when `sysObjectID` is under `.1.3.6.1.4.1.9.` and Q-BRIDGE is empty).
- **L3 ARP / Neighbor Cache**: Queries `IP-MIB::ipNetToPhysicalPhysAddress` (IPv4 & IPv6) with fallback to `ipNetToMediaPhysAddress` (IPv4) to enrich L2 MACs with IPs and discover neighbor MACs on routed interfaces.
- **Correlation Modes (`--source`)**: `auto` (L2 FDB where present + ARP on interfaces without L2 FDB), `bridge`, `arp`, and `all`.

### Multi-Switch Topology Mapping (`src/netmapper/topology.py`, `src/netmapper/map_formatters.py`)
- **Concurrent Neighbor Crawler**: Starts from `NETMAPPER_HOST` (plus `--seed`), polls `LLDP-MIB`, `CISCO-CDP-MIB`, and `MIKROTIK-MIB::mtxrNeighborTable` (skipped on SwOS `.1.3.6.1.4.1.14988.2`), automatically probes unvisited network-vendor OUI ARP IPs (disable with `--no-probe-arp`, or probe all ARP IPs with `--probe-arp`), and feeds ARP-discovered devices back into the crawl frontier via `ThreadPoolExecutor` (default `--workers 4`), automatically re-probes timed-out neighbors and retries responsive ones at reduced concurrency (`min(2, workers)`) and smaller bulk-walk `max_repetitions`, deduplicates multi-homed devices by MAC/IP, and globally enriches L2-only switches with ARP IPs.
- **Link Inference & Vendor/MAC Pinning**: Infers physical point-to-point links via LLDP/CDP and FDB direct-hop analysis (`_is_strictly_between` removes transitive shortcuts when an inline switch sits between two endpoints), detects 3+ port shared unmanaged switch segments, attributes unreachable neighbors to the most-specific downstream switch port, resolves vendor/model via `src/netmapper/vendors.py` (SNMP `sysObjectID` PEN, `sysDescr` model parsing, offline `ieee-data` OUI tables), and places repeatable `--mac MAC[=LABEL]` endpoints onto their most-specific leaf access port or unmanaged segment (`locate_pinned_macs`).

### Output Formatters & CLI (`src/netmapper/formatters.py`, `src/netmapper/map_formatters.py`, `src/netmapper/cli.py`, `src/netmapper/web.py`)
- Entrypoint `netmapper map` supports `--format {table,json,mermaid,dot,html,svg,pdf,all}`, `--layout {dot,twopi,circo,sfdp,all}` (default `dot` hierarchical `rankdir=LR`), repeatable `--mac MAC[=LABEL]`, `--max-depth` (default unlimited), `--max-devices`, `--workers`, `--seed`, `--probe-arp`, `--no-probe-arp`, `--probe-arp-vendor`, `--switches-only`, `--show-community`, `--include-self`, `--save-per-device`, `--data-dir`, `--no-save`, `-o/--output`, and `--debug`, dumping `<host>_topology.{txt,json,mmd,dot,html,svg,pdf}` (with `--format all` compiling `<stem>.dot` via Graphviz `dot` into `.svg` and `.pdf`, plus optional `devices/<device>_macs.json` via `formatters.format_json`) inside `/app/data`.
- Entrypoint `netmapper set-community` bulk-updates SNMPv2c communities on MikroTik RouterOS (SSH) and SwOS (HTTP Digest) devices discovered in `topology.json`.
- Entrypoint `netmapper web` (and `docker compose up web`) runs a Flask web UI on port `5000` (`NETMAPPER_WEB_HOST` / `NETMAPPER_WEB_PORT`) to edit basic `project.env` settings, launch scans, stream live SSE device progress, and preview/download topology outputs.

---

## 2. Directory Structure

```text
.
├── .dockerignore              # Excludes .git, *.env, data/, caches from Docker build context
├── .gitignore                 # Excludes *.env, data/, Python caches (preserves *.env.sample & build/)
├── AGENTS.md                  # Architecture, workflows, and agent contribution guidelines
├── README.md                  # Setup, configuration, and usage documentation
├── docker-compose.yml         # Primary Compose service definition (loads project.env)
├── docker-compose.override.yml.sample # Committed Compose override template (ports)
├── netmapper.sh                 # Docker Compose launcher script (host UID/GID mapping, auto-build, --test)
├── project.env                # Active target & SNMP credentials (git-ignored, never committed)
├── project.env.sample         # Committed environment template with generic placeholders
├── pyproject.toml             # uv / hatchling package metadata & pytest configuration
├── build/
│   └── netmapper/
│       └── Dockerfile         # Multi-layer Python 3.13 + uv + net-snmp + Graphviz container image
├── src/
│   └── netmapper/
│       ├── __init__.py        # Package version
│       ├── config.py          # Environment, explicit --env-file, and CLI override loader
│       ├── snmp.py            # net-snmp subprocess wrapper with 0600 temporary config
│       ├── mibs.py            # OID constants and MIB / neighbor parsers
│       ├── discovery.py       # Auto-detect port-to-MAC discovery and ARP correlation
│       ├── topology.py        # Multi-device SNMP crawler, FDB link-inference & MAC pinning
│       ├── vendors.py         # Offline IEEE OUI vendor lookup & SNMP model extractor
│       ├── formatters.py      # Per-device JSON formatter (used by --save-per-device)
│       ├── html_formatter.py  # Self-contained offline collapsible dynamic HTML topology map
│       ├── map_formatters.py  # Topology table/tree, JSON, Mermaid, DOT & SVG/PDF compiler
│       ├── mikrotik.py        # Bulk MikroTik RouterOS (SSH) & SwOS (HTTP) community updater
│       ├── web.py             # Flask web UI (project.env config, SSE live scan stream, viewer)
│       └── cli.py             # argparse CLI (`netmapper map`, `netmapper set-community`, `netmapper web`)
├── tests/                     # pytest unit test suite (executed inside the container)
│   ├── __init__.py
│   ├── test_config.py
│   ├── test_snmp.py
│   ├── test_mibs.py
│   ├── test_discovery.py
│   ├── test_topology.py
│   ├── test_vendors.py
│   ├── test_formatters.py
│   ├── test_map_formatters.py
│   ├── test_mikrotik.py
│   └── test_web.py
└── data/
    └── netmapper/               # Git-ignored host bind mount mapped to /app/data
```

---

## 3. Configuration (`project.env`)

Configuration uses **`project.env`** (never `.env`). Copy `project.env.sample` to `project.env` before running against a live device.

- **Target & Transport**:
  - `NETMAPPER_HOST`: Target router/switch hostname or IP.
  - `NETMAPPER_SNMP_PORT`: UDP port (default: `161`).
  - `NETMAPPER_SNMP_VERSION`: `2c` or `3` (default: `2c`).
  - `NETMAPPER_SNMP_TIMEOUT`, `NETMAPPER_SNMP_RETRIES`, `NETMAPPER_SNMP_MAX_REPETITIONS`, `NETMAPPER_SNMP_WALK_MODE` (`bulk` or `next`).
- **SNMPv2c**: `NETMAPPER_SNMP_COMMUNITY`, optional comma-separated `NETMAPPER_SNMP_FALLBACK_COMMUNITIES` (also via repeatable `--fallback-community` CLI flag).
- **SNMPv3**: `NETMAPPER_SNMP_V3_USER`, `NETMAPPER_SNMP_V3_LEVEL` (`noAuthNoPriv`, `authNoPriv`, `authPriv`), `NETMAPPER_SNMP_V3_AUTH_PROTOCOL`, `NETMAPPER_SNMP_V3_AUTH_PASS`, `NETMAPPER_SNMP_V3_PRIV_PROTOCOL`, `NETMAPPER_SNMP_V3_PRIV_PASS`, `NETMAPPER_SNMP_V3_CONTEXT`.
- **Storage**: `NETMAPPER_DATA_DIR` (default: `/app/data`).
- **Precedence**: CLI flags > container environment (`project.env`) > explicit `--env-file` > defaults.

---

## 4. Key Commands & Operational Workflows

```bash
# 1. Create local configuration (git-ignored)
cp project.env.sample project.env

# 2. Build container image (via launcher or directly)
./netmapper.sh --build
docker compose build

# 3. Crawl connected switches and build the full topology map inside /app/data
./netmapper.sh map
./netmapper.sh map --format all --save-per-device --show-community --debug
./netmapper.sh map --format all --mac 00:80:91:00:00:01=Toshiba-Printer
./netmapper.sh map --switches-only --probe-arp
docker compose run --rm netmapper map --format all

# 4. Run test suite inside the container
./netmapper.sh --test
docker compose run --rm --entrypoint pytest netmapper -o cache_dir=/tmp/pytest_cache -v
```

---

## 5. Development & Contribution Guidelines for AI Agents

1. **Plan Mode First (Only Execute When Ordered)**: Always operate in planning mode first. Present a structured plan, design, or proposed changes for user review. Do NOT execute changes, edit files, or apply configuration modifications until explicitly confirmed or ordered by the user.
2. **ALWAYS Make Atomic Commits**: Strictly **one feature or fix per commit**. Whenever a feature or fix is implemented and verified, commit it immediately rather than bundling multiple features or fixes into a single commit.
3. **Docker Compose Only**: Everything (builds, execution, linting, and tests) MUST run inside Docker Compose containers using BuildKit cache mounts. Do NOT install project dependencies or run project tooling directly on the host.
4. **Per-Service Bind Mounts (`./data/<service>`)**: All container data bind mounts MUST live under `./data/<service>` (for example, `./data/netmapper:/app/data`), with `data/` excluded in both `.gitignore` and `.dockerignore`.
5. **Preserve Environment Flexibility & Secret Hygiene**: Do not hardcode credentials, tokens, hosts, or environment-specific settings. Use **`project.env`** with committed **`project.env.sample`** templates (never `.env`), and ensure `*.env` and `data/` remain excluded in both `.gitignore` and `.dockerignore`.
6. **Linting & Code Integrity**: Preserve all comments, configuration templates, and licensing headers when modifying files. Verify changes inside the container before committing.
7. **Keep Documentation in Sync**: Update this `AGENTS.md` and `README.md` as project architecture, configuration, and workflows are added or changed.
