# netmapper

Containerized SNMP network topology and per-port MAC address discovery CLI running inside Docker Compose containers.

---

## Features

- **100% Containerized Execution**: Runs Python 3.13, `uv`, `net-snmp` (`snmpbulkwalk`, `snmpwalk`, `snmpget`), Graphviz (`dot` with `fonts-liberation`), and the offline IEEE OUI database (`ieee-data`) inside Docker Compose (`netmapper:local`) — no host Python, `net-snmp`, or Graphviz installation required. `./src`, `./tests`, and `./pyproject.toml` are bind-mounted read-only (`PYTHONDONTWRITEBYTECODE=1`), so code and test changes apply immediately without rebuilding the image.
- **Auto-Detect MIB Discovery & L2/L3 Correlation**:
  - `SNMPv2-MIB`: `sysName`, `sysDescr`, `sysObjectID`
  - `IF-MIB`: `ifName`, `ifDescr`, `ifAlias`, `ifOperStatus`, `ifPhysAddress`
  - `Q-BRIDGE-MIB` (`dot1qTpFdbPort`, `dot1qTpFdbStatus`, `dot1qVlanFdbId`) + `BRIDGE-MIB::dot1dBasePortIfIndex`
  - `BRIDGE-MIB` (`dot1dTpFdbPort`, `dot1dTpFdbStatus`)
  - Cisco per-VLAN fallback (`CISCO-VTP-MIB::vtpVlanState`, `community@vlan` for v2c / `vlan-<vlan>` context for v3)
  - `IP-MIB` / RFC 1213 neighbor cache (`ipNetToPhysicalPhysAddress` IPv4 & IPv6, fallback `ipNetToMediaPhysAddress` IPv4) to enrich L2 MACs with IPs and discover neighbor MACs on routed interfaces
- **Multi-Switch Topology Mapping (`netmapper map`)**:
  - Crawls neighboring switches concurrently (default `--workers 4`) via `LLDP-MIB`, `CISCO-CDP-MIB`, `MIKROTIK-MIB::mtxrNeighborTable` (skipped on L2-only SwOS), and optional `--probe-arp` sweep, with an automatic timeout retry pass at reduced concurrency and smaller `max-repetitions`.
  - Infers direct port-to-port physical links via LLDP/CDP and FDB direct-hop analysis (eliminating transitive shortcuts across multi-hop SwOS/L2 chains and detecting shared unmanaged switch segments).
  - Resolves vendor and hardware model on switches/APs and pinned endpoints using SNMP `sysObjectID` PENs, `sysDescr` parsing, and offline `ieee-data` OUI lookups.
  - Supports repeatable `--mac MAC[=LABEL]` flags to pin specific MAC endpoints directly onto their leaf switch/access port across all topology outputs.
  - Enriches L2-only switches globally with ARP IPs from upstream routers.
- **SNMPv2c & SNMPv3 Support**: Full support for `noAuthNoPriv`, `authNoPriv`, and `authPriv` (MD5/SHA/SHA-224/SHA-256/SHA-384/SHA-512 and DES/AES/AES-128/AES-192/AES-256).
- **Credential Safety**: Writes credentials to an ephemeral `0600` `snmp.conf` inside a `0700` temporary directory via `SNMPCONFPATH`, so community strings and passphrases never appear in process arguments or `ps`.
- **Flexible Outputs**: Human-readable `table`/ASCII topology tree, compact `--summary`, `json`, `csv`, `mermaid`, `dot`, interactive collapsible `html`, Graphviz-compiled `svg`/`pdf`, and `--format all` (`txt`, `json`, `mmd`, `dot`, `html`, `svg`, and `pdf`), dumped directly inside `/app/data` (`./data/netmapper`).

---

## Prerequisites

- Docker Engine with Docker Compose v2+ (`docker compose`)

---

## Quick Start

1. **Create `project.env`** from the sample template (never commit `project.env`):
   ```bash
   cp project.env.sample project.env
   ```
   Edit `project.env` with your target hostname (`NETMAPPER_HOST`) and SNMP credentials.

2. **Build and run via the launcher script**:
   ```bash
   ./netmapper.sh macs
   ```
   *(The launcher builds `netmapper:local` automatically on first run if the image does not exist yet.)*

---

## Configuration (`project.env`)

`netmapper` uses **`project.env`** (not `.env`), loaded automatically by Docker Compose (`env_file` with `required: false`).

### SNMPv2c Example (`project.env`)

```dotenv
NETMAPPER_HOST=router.example.com
NETMAPPER_SNMP_PORT=161
NETMAPPER_SNMP_VERSION=2c
NETMAPPER_SNMP_COMMUNITY=public
```

### SNMPv3 Example (`project.env`)

```dotenv
NETMAPPER_HOST=router.example.com
NETMAPPER_SNMP_PORT=161
NETMAPPER_SNMP_VERSION=3
NETMAPPER_SNMP_V3_USER=netmon
NETMAPPER_SNMP_V3_LEVEL=authPriv
NETMAPPER_SNMP_V3_AUTH_PROTOCOL=SHA-256
NETMAPPER_SNMP_V3_AUTH_PASS=your-auth-passphrase
NETMAPPER_SNMP_V3_PRIV_PROTOCOL=AES
NETMAPPER_SNMP_V3_PRIV_PASS=your-priv-passphrase
# Optional context
NETMAPPER_SNMP_V3_CONTEXT=
```

### All Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `NETMAPPER_HOST` | *(required)* | Target router or switch hostname/IP |
| `NETMAPPER_SNMP_PORT` | `161` | Target SNMP UDP port |
| `NETMAPPER_SNMP_VERSION` | `2c` | SNMP version (`2c` or `3`) |
| `NETMAPPER_SNMP_COMMUNITY` | *(v2c required)* | SNMPv2c community string |
| `NETMAPPER_SNMP_FALLBACK_COMMUNITIES` | *(empty)* | Optional comma-separated fallback SNMPv2c communities when the primary fails (also via repeatable `--fallback-community`) |
| `NETMAPPER_SNMP_V3_USER` | *(v3 required)* | SNMPv3 security username |
| `NETMAPPER_SNMP_V3_LEVEL` | `authPriv` | `noAuthNoPriv`, `authNoPriv`, or `authPriv` |
| `NETMAPPER_SNMP_V3_AUTH_PROTOCOL` | `SHA-256` | `MD5`, `SHA`, `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512` |
| `NETMAPPER_SNMP_V3_AUTH_PASS` | — | SNMPv3 authentication passphrase |
| `NETMAPPER_SNMP_V3_PRIV_PROTOCOL` | `AES` | `DES`, `AES`, `AES-128`, `AES-192`, `AES-256` |
| `NETMAPPER_SNMP_V3_PRIV_PASS` | — | SNMPv3 privacy passphrase |
| `NETMAPPER_SNMP_V3_CONTEXT` | — | Optional SNMPv3 context name |
| `NETMAPPER_SNMP_TIMEOUT` | `3` | Request timeout in seconds |
| `NETMAPPER_SNMP_RETRIES` | `2` | Number of SNMP retries |
| `NETMAPPER_SNMP_MAX_REPETITIONS` | `25` | `snmpbulkwalk` max-repetitions |
| `NETMAPPER_SNMP_WALK_MODE` | `bulk` | `bulk` (`snmpbulkwalk`) or `next` (`snmpwalk`) |
| `NETMAPPER_DATA_DIR` | `/app/data` | In-container output directory (mounted from `./data/netmapper`) |

**Precedence**: CLI flags > container environment (`project.env`) > explicit `--env-file` > defaults.

---

## Usage

By default, `netmapper macs` dumps the output directly inside `/app/data` (host `./data/netmapper/<host>_macs.{txt,json,csv}`) with files owned by your host user, while also printing to stdout. Pass `-o <filename>` to choose a filename inside `/app/data` (suppressing stdout), or `--no-save` to print to stdout only.

### Using `./netmapper.sh`

```bash
# Discover MAC addresses per port (prints table and dumps data/netmapper/<host>_macs.txt)
./netmapper.sh macs

# Compact one-row-per-port summary with MAC counts
./netmapper.sh macs --summary

# Print MIB probe diagnostics to stderr (credentials redacted)
./netmapper.sh macs --debug

# Filter ports by substring or glob pattern (matches name, descr, or alias)
./netmapper.sh macs --port-filter "ether*"

# Include empty ports and the device's own local/self MACs
./netmapper.sh macs --include-empty-ports --include-self

# Select discovery source mode (auto | bridge | arp | all) or walk mode
./netmapper.sh macs --source auto
./netmapper.sh macs --source arp --walk-mode next

# Override connection parameters on the fly
./netmapper.sh macs --host router.example.com --snmp-version 2c --community public

# Dump JSON or CSV directly inside /app/data (host ./data/netmapper/<host>_macs.{json,csv})
./netmapper.sh macs --format json
./netmapper.sh macs --format csv

# Dump to a custom filename inside /app/data (host ./data/netmapper/macs.json)
./netmapper.sh macs --format json -o macs.json

# Print to stdout without writing a file into /app/data
./netmapper.sh macs --no-save

# Crawl neighbors and build a multi-switch topology map (table + ASCII tree)
./netmapper.sh map

# Dump table, JSON, Mermaid, Graphviz DOT, SVG, and PDF + per-device MAC JSON files
./netmapper.sh map --format all --save-per-device --debug

# Pin specific MAC addresses (with optional =Label) onto their leaf switch ports
./netmapper.sh map --format all --mac 00:80:91:00:00:01=Toshiba-Printer --mac 00:00:74:00:00:02=Ricoh-Printer

# Exclude APs or fast-probe unvisited ARP IPs for non-LLDP/non-MikroTik switches
./netmapper.sh map --switches-only
./netmapper.sh map --probe-arp --workers 4
./netmapper.sh map --probe-arp-vendor mikrotik,ubiquiti,tp-link

# Crawl depth is unlimited by default; cap it explicitly if needed
./netmapper.sh map --max-depth 3

# Dump a single map format (json | mermaid | dot | html | svg | pdf) or switch Graphviz layout (dot | twopi | circo | sfdp)
./netmapper.sh map --format html
./netmapper.sh map --format pdf
./netmapper.sh map --format all --layout twopi
./netmapper.sh map --format all -o campus

# Rebuild the Docker image (only needed after Dockerfile or dependency changes) or run tests
./netmapper.sh --build
./netmapper.sh --test
```

### Bulk MikroTik Community Update (`set-community`)

1. Run a topology map with `--show-community` so `topology.json` records which community each device answered on:

```bash
./netmapper.sh map --format json --show-community
```

2. Preview (`--dry-run` by default) or apply the new community across MikroTik RouterOS (SSH) and SwOS (HTTP Digest) devices:

```bash
# Dry-run on devices currently using 'public'
./netmapper.sh set-community --from-community public --old-community public --new-community newcomm

# Canary test on 1 device, then apply to all
./netmapper.sh set-community --from-community public --old-community public --new-community newcomm --limit 1 --apply
./netmapper.sh set-community --from-community public --old-community public --new-community newcomm --apply
```

### Direct `docker compose` Equivalents

```bash
docker compose build
docker compose run --rm netmapper macs
docker compose run --rm netmapper macs --format json
docker compose run --rm netmapper macs --format json -o macs.json
docker compose run --rm netmapper map --format all --save-per-device
docker compose run --rm --entrypoint pytest netmapper -o cache_dir=/tmp/pytest_cache -v
```

---

## Data Mounts & Project Structure

All writable container output data is stored per service under **`./data/<service>`** (`./data/netmapper:/app/data`), which is excluded from git and Docker build contexts. `docker-compose.yml` also bind-mounts `./src`, `./tests`, and `./pyproject.toml` read-only into `/app` with `PYTHONDONTWRITEBYTECODE=1`, so source edits take effect without rebuilding `netmapper:local` unless system packages or dependencies change.

```text
.
├── .dockerignore
├── .gitignore
├── AGENTS.md
├── README.md
├── docker-compose.yml
├── netmapper.sh
├── project.env                # Local configuration (git-ignored)
├── project.env.sample         # Configuration template
├── pyproject.toml
├── build/
│   └── netmapper/
│       └── Dockerfile
├── data/
│   └── netmapper/               # Bind-mounted to /app/data inside the netmapper container
├── src/
│   └── netmapper/
│       ├── __init__.py
│       ├── cli.py
│       ├── config.py
│       ├── discovery.py
│       ├── formatters.py
│       ├── html_formatter.py
│       ├── map_formatters.py
│       ├── mibs.py
│       ├── snmp.py
│       ├── topology.py
│       └── vendors.py
└── tests/
    ├── __init__.py
    ├── test_config.py
    ├── test_discovery.py
    ├── test_formatters.py
    ├── test_map_formatters.py
    ├── test_mibs.py
    ├── test_snmp.py
    ├── test_topology.py
    └── test_vendors.py
```
