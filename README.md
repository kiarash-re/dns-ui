<p align="center">
  <img src="web/static/logo.svg" alt="" width="88">
</p>

<h1 align="center">DNS-UI</h1>

<p align="center">
  <a href="#install">Install</a> · <a href="#uninstall">Uninstall</a> · <a href="#docker">Docker</a>
</p>

<p align="center">Smart DNS server and web panel for reaching services that block your country.</p>

<p align="center">
  <img src="docs/screenshots/overview.png" alt="DNS-UI overview page" width="900">
</p>

DNS-UI answers the domains you pick with the address of one of your servers
abroad, which relays the connection. Everything else resolves normally. It is
made for services and games that block users by country, like Docker Hub,
Gemini and Spotify.

## Features

- DNS over UDP, TCP, TLS and HTTPS
- Domains, wildcards, regex and geosite categories
- Layer 7 (SNI) and Layer 4 (port) forwarding
- Remote nodes over mutual TLS, added with one command
- Native WatTunnel management transport and WireGuard-over-WatTunnel Managed Exit tunnels ([docs/wattunnel.md](docs/wattunnel.md))
- Client whitelist with data limits, speed caps and expiry dates
- Live stats and searchable logs
- [Optional direct-path checks, download bypass safeguards and edge failover](docs/packetway/reliability.md)
- Let's Encrypt for a domain or a plain IP, two-factor sign-in, Telegram alerts and backups
- One-click updates and a full REST API
- Install script, or a Docker image for amd64 and arm64

<table>
  <tr>
    <td><img src="docs/screenshots/dns.png" alt="DNS groups"></td>
    <td><img src="docs/screenshots/nodes.png" alt="Nodes"></td>
    <td><img src="docs/screenshots/clients.png" alt="Clients"></td>
  </tr>
  <tr>
    <td align="center">DNS groups</td>
    <td align="center">Nodes</td>
    <td align="center">Clients</td>
  </tr>
</table>

## Requirements

- Linux (amd64 or arm64) with systemd
- Root access
- nftables (the installer adds it if missing)

## Install

Run this command in a root Bash shell on the panel server.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/kiarash-re/dns-ui/main/install.sh)
```

The installer always installs the latest release. It asks for the sign-in
details and whether to use HTTPS, with Let's Encrypt for a domain or for the
server's IP address, then prints the panel address and password. Save the
password; it can be changed later but not shown again.

Run the same command again to update. It only installs when a newer release
exists, and keeps your data.

## Uninstall

For installations made with `install.sh`, run the built-in uninstaller from
the server menu as root.

```bash
dns-ui
```

Select **9 – Uninstall**. Check the directory shown in the confirmation prompt
before you answer **yes**.

> **Warning:** This deletes the entire local data directory (by default
> `/etc/dns-ui`). Save a backup outside that directory first. The uninstaller
> also removes the systemd service, DNS-UI's nftables table and the binary.

## Docker

Instead of the installer, you can run the image with Docker Compose. It uses the
host's network like the installer's service, so nothing else may use ports 53,
80 and 443.

```sh
curl -fsSLO https://raw.githubusercontent.com/kiarash-re/dns-ui/main/compose.yaml
docker compose up -d
docker logs dns-ui
```

The first start prints the panel address and a random sign-in. To choose them,
set `DNS_UI_USERNAME`, `DNS_UI_PASSWORD`, `DNS_UI_PORT` and `DNS_UI_PATH` in
`compose.yaml` before that start. `DNS_UI_DOMAIN` (a domain or the server's IP)
and `DNS_UI_EMAIL` turn on HTTPS. Layer 4 needs IP forwarding on the host:
`sysctl -w net.ipv4.ip_forward=1`.

- Menu: `docker exec -it dns-ui dns-ui`
- Image: `ghcr.io/kiarash-re/dns-ui` (published for `linux/amd64` and `linux/arm64`)
- Update: `docker compose pull && docker compose up -d`
- Nodes: the **Add node** dialog also shows a `docker run` command for the node

## Database (PostgreSQL + TimescaleDB)

DNS-UI stores configuration, state, and time-series logs in **PostgreSQL 17** with **TimescaleDB** (hypertables for `dns_logs`, `conn_logs`, `roll_dns`, `roll_traffic`, and `syslog`).

`compose.yaml` includes a tuned `timescaledb` (`timescale/timescaledb:latest-pg17`) service listening on `127.0.0.1:5432` and an optional `pgbouncer` (`profiles: ["pgbouncer"]`) transaction-mode pooler on `127.0.0.1:6432`. Set `POSTGRES_PASSWORD` before starting in production.

### PgBouncer (transaction mode)

To route connections through PgBouncer in transaction pool mode, enable the `pgbouncer` profile and set `DNS_UI_DB_PGBOUNCER=true` (switches `pgx` to simple-protocol / statement-cache-free mode):

```sh
DNS_UI_DATABASE_URL="postgres://dnsui:${POSTGRES_PASSWORD}@127.0.0.1:6432/dnsui?sslmode=disable" \
DNS_UI_DB_PGBOUNCER=true \
docker compose --profile pgbouncer up -d
```

### Database environment variables

| Variable | Default | Description |
|---|---|---|
| `DNS_UI_DATABASE_URL` | *(required)* | PostgreSQL connection string (`postgres://user:pass@host:5432/db?sslmode=...`) |
| `DNS_UI_DB_MAX_CONNS` | `25` | Maximum open connections in the `pgxpool` |
| `DNS_UI_DB_MIN_CONNS` | `5` | Minimum idle connections kept warm |
| `DNS_UI_DB_MAX_CONN_LIFETIME` | `30m` | Maximum lifetime of a pooled connection |
| `DNS_UI_DB_MAX_CONN_IDLE_TIME` | `5m` | Idle timeout before closing extra connections |
| `DNS_UI_DB_HEALTH_CHECK_PERIOD` | `30s` | Interval for background pool health checks |
| `DNS_UI_DB_CONNECT_TIMEOUT` | `5s` | Dial / connect timeout |
| `DNS_UI_DB_PGBOUNCER` | `false` | Set `true` when connecting through PgBouncer in transaction pool mode |

### Migrating from SQLite (`dns-ui.db`)

To migrate an existing SQLite database into PostgreSQL / TimescaleDB, run `dns-ui migrate-db` (safe to re-run — all table imports are idempotent and verify destination row counts):

```sh
# Preview row counts without writing to PostgreSQL
dns-ui migrate-db \
  --sqlite /etc/dns-ui/dns-ui.db \
  --dsn "$DNS_UI_DATABASE_URL" \
  --dry-run

# Run the migration (imports config, state, and the last 31 days of logs by default; use --logs-days=0 for all)
dns-ui migrate-db \
  --sqlite /etc/dns-ui/dns-ui.db \
  --dsn "$DNS_UI_DATABASE_URL"
```

## Adding a node

In the panel, open **Nodes > Add node** and run the command it shows as root on
the new server. The command is valid for 30 minutes. The panel server itself can
forward too, as "This server".

### Checking a node connection

Open **Connection diagnostics** on a joined remote node's card. Compare the
current management path with a direct connection from the panel. Each test
opens a fresh connection and calls `GET /v1/hello` with the panel's usual mTLS
credentials. It leaves the saved path and the node's live status unchanged.

Connection time includes proxy setup when using Xray. Time to first byte
starts when the request begins, so it already includes connection and TLS
setup. If the test succeeds but `PUT /v1/config` times out, check the node
logs for that request. The test does not upload or apply a configuration.

### Node health and availability

The Nodes page samples management reachability once a minute. For each of
the last 24 hours, 7 days and 30 days, it shows the success rate and the
number of observed minutes out of the full window. Missing minutes, including
panel downtime, do not count as successes or failures. The local row records
the panel itself. History starts after upgrade and expires after 30 days.
Uptime measures the age of the running service.

An unchanged remote configuration keeps its version across panel rebuilds.
**Syncing** means the panel is waiting for confirmation of a revision. A
previously healthy node can keep serving during this wait. A failed health
check removes a serving node from the healthy pool immediately. **Recovering**
means it needs a second successful check at least two seconds after the first
before rejoining that pool.

Losing the management connection alone does not stop forwarding. A node
can keep using its last configuration, including its existing access rules.
DNS prefers healthy alternatives for new answers. If every target is down
or the group has only one target, DNS can still return that target's address.
New Layer 4 mappings between distinct nodes require the panel relay, so
those requests can fail even while Layer 7 traffic continues.

### GRE4 & GRE6 management tunnels

Remote nodes support five management transports: **Direct**, **Via Panel Xray**,
**GRE4** (GRE over IPv4), **GRE6** (GRE over IPv6), and **WatTunnel**. Open
**Nodes → GRE Tunnel** on any remote node to configure, verify (mTLS + 4 KB MTU
check), cut over, reconnect, disconnect to a fallback mode, or delete the tunnel
from the Web UI with automatic lockout-proof rollback. See
[docs/gre-management.md](docs/gre-management.md) for OS/firewall prerequisites,
addressing limits, and recovery details.

### WatTunnel & Managed Exit tunnels

DNS-UI integrates upstream [JohnWatsoon/WatTunnel](https://github.com/JohnWatsoon/WatTunnel)
(`v5.0.2`, MIT, SHA-256 verified) as a private managed binary under
`<dataDir>/wattunnel/bin/wattun` (never exposing WatTunnel's standalone Web
Panel) for two independent use cases:

- **Use Case A — Management over WatTunnel:** Carries panel-to-node management
  traffic (`mgmt_mode = "wattunnel"`) over any supported WatTunnel carrier
  (including bonded and reverse modes) while preserving end-to-end TLS 1.3 mTLS
  and lockout-proof 6-stage cutover with dead-man's-switch rollback.
- **Use Case B — Edge Traffic over WireGuard-over-WatTunnel → Managed Exit:**
  Routes selected DNS groups' Layer 7 (`SO_MARK`) and Layer 4 (`nftables` mark)
  egress through kernel WireGuard (`dnswt*`) over WatTunnel UDP to a dedicated
  **Managed Exit** node with NAT, multi-edge peer isolation, private/cloud-metadata
  egress blocking, and a multi-layer fail-closed kill switch (`wt_fail_open=false`
  by default).

See [docs/wattunnel.md](docs/wattunnel.md) for architecture diagrams, the full
28-carrier capability matrix, collision-free resource allocation, Managed Exit
enrollment (`install.sh --exit-node`), and troubleshooting.

## How it works

Clients use DNS-UI as their DNS server. Names in your DNS groups are answered
with a node's address, and the node relays the traffic. Other names resolve
normally.

### Layer 7

For TLS and HTTP (ports 443 and 80). The node reads the host name from the
connection and connects to the real site. It never decrypts the traffic.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant D as DNS-UI
    participant N as Node (198.51.100.10)
    participant S as open.spotify.com
    C->>D: DNS query for open.spotify.com
    D-->>C: 198.51.100.10, the node
    C->>N: TLS to port 443, open.spotify.com in the hello
    Note over N,S: reads the name, checks the client<br/>may use this group, looks it up
    N->>S: opens open.spotify.com:443
    Note over C,S: the connection is relayed both ways, still encrypted
```

### Layer 4

For any other TCP or UDP port, such as game traffic. Each group gets a pool IP
on the node. On a lookup, the node maps that client to the real address, then
DNS-UI answers with the pool IP and nftables forwards the group's ports.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant D as DNS-UI
    participant N as Node (pool IP 203.0.113.13)
    participant G as match.igamecj.com
    C->>D: DNS query for match.igamecj.com
    D->>N: map this client to match.igamecj.com
    Note over N,G: looks the name up and adds<br/>client → real IP to nftables
    D-->>C: 203.0.113.13, the pool IP
    C->>N: UDP to 203.0.113.13:17500, a port of the group
    N->>G: forwarded by nftables
    Note over C,G: replies come back the same way, through the node
```

## Ports

| Port | On | Used for |
|---|---|---|
| 53 UDP/TCP | panel | DNS |
| 853 TCP | panel | DNS over TLS (optional) |
| panel port | panel | Web panel, API, DNS over HTTPS (optional) |
| 80, 443 TCP | panel, nodes | Layer 7 forwarding, Let's Encrypt |
| 2097 TCP | nodes | Panel connection |
| group ports | pool IPs | Layer 4 forwarding |

## Managing the server

Run `dns-ui` as root for the server menu (with Docker: `docker exec -it dns-ui
dns-ui`): show the panel address, change the sign-in, port or path, turn off
two-factor, restart, stop, view the log or uninstall. Data lives in
`/etc/dns-ui` and the service is `dns-ui`.

Update the panel from **Settings > Update** or by running the install command again
(with Docker, pull the new image). Nodes then move to the panel's version on their
own, one at a time, including any that were offline once they are back. Nodes in
Docker update by pulling their image.

## Controlled automation

Superadmins can inspect domain evidence, simulate exact changes and review temporary exclusions in **Automation**. The default is observation only. Read the [M7 operator guide](docs/m7-controlled-automation.md) before enabling writes. Isolated VM tests passed. Start with observation and validate each group before enabling automatic changes.

## API

Create a token in **Settings > API** and send it as a bearer token:

```sh
curl -H "Authorization: Bearer $TOKEN" https://panel.example.com:2053/secret/api/v1/groups
```

The **API** page in the panel documents every call.

## Building from source

Needs Go 1.27.4+, Node.js with npm, and curl.

```sh
git clone https://github.com/kiarash-re/dns-ui.git
cd dns-ui
./build.sh
```

The binaries are written to `dist/`. To install one, point the installer at it:

```sh
DNS_UI_BIN=dist/dns-ui-linux-amd64 bash install.sh
```

## License

[PolyForm Perimeter License 1.0.1](LICENSE). Free to use and change, for
personal or commercial purposes, including running a paid DNS service. Selling
DNS-UI or a changed version of it is not allowed. Bundled geo files, flags and
libraries keep their own licenses.
