# Monitoring Hardening & Maintenance TODO

Checklist for securing and maintaining the Prometheus + Grafana stack deployed alongside DNS-UI.

## 1. Lock Down Prometheus (`:9090`)

Prometheus currently has no built-in authentication and should not be exposed to the public internet.

- [ ] **Bind Prometheus to localhost only** and configure retention limits in `/etc/default/prometheus`:
  ```sh
  ARGS="--web.listen-address=127.0.0.1:9090 --storage.tsdb.retention.time=30d --storage.tsdb.retention.size=5GB"
  ```
- [ ] Restart and verify Prometheus only listens on `127.0.0.1:9090`:
  ```sh
  systemctl restart prometheus
  ss -tulpn | grep 9090
  ```
- [ ] Close TCP port `9090` in the host / cloud provider firewall.
- [ ] *(Optional)* Remove the unused default `job_name: node` target from `/etc/prometheus/prometheus.yml` (or install `prometheus-node-exporter` if OS-level metrics are needed later), then run `systemctl restart prometheus`.

## 2. Secure Grafana (`:3000`)

- [ ] Ensure the `admin` password is strong and unique.
- [ ] Disable self-registration and bind Grafana to localhost in `/etc/grafana/grafana.ini`:
  ```ini
  [server]
  http_addr = 127.0.0.1
  http_port = 3000

  [users]
  allow_sign_up = false
  ```
  Then restart:
  ```sh
  systemctl restart grafana-server
  ```
- [ ] Choose one access method and close TCP port `3000` publicly:
  - **Option A (Reverse Proxy + HTTPS):** Put Nginx or Caddy in front of `127.0.0.1:3000` on a dedicated subdomain (e.g., `grafana.<your-domain>`) with TLS.
  - **Option B (SSH Tunnel only):** Keep port `3000` closed and connect when needed:
    ```sh
    ssh -L 3000:127.0.0.1:3000 root@<server>
    ```
    Then open `http://localhost:3000`.

## 3. Configure Alerting (Grafana → Telegram)

- [ ] Create a Telegram Bot (`@BotFather`) and get the Bot Token + target Chat ID.
- [ ] In Grafana, go to **Alerting → Contact points → Add contact point** and configure **Telegram**.
- [ ] Add alert rules for key DNS-UI metrics:
  - **Node Down:** `dnsui_node_up == 0` (for `1m`)
  - **High Node CPU / RAM / Disk:** `dnsui_node_cpu_percent > 85` (and RAM/Disk `> 85%` for `5m`)
  - **Dropped Logs:** `increase(dnsui_logs_dropped_total[5m]) > 0`
  - **PostgreSQL Pool Saturation:** `dnsui_pgxpool_acquired_conns / dnsui_pgxpool_max_conns > 0.85` (for `5m`)

## 4. Backups

- [ ] Include `/etc/prometheus/prometheus.yml` and `/var/lib/grafana/grafana.db` in regular server backups.
