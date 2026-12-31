# Monitoring hardening and maintenance

## 1. Restrict local listeners

- [ ] Arrange SSH forwarding or an authenticated HTTPS reverse proxy before changing the listeners. For example, run `ssh -L 3000:127.0.0.1:3000 user@server` and open `http://localhost:3000`.
- [ ] Use a strong, unique Grafana administrator password. Confirm the Grafana Prometheus data source uses `http://127.0.0.1:9090` on the same host.
- [ ] Review the current retention requirements and back up any history you need to keep. Reducing retention can delete older blocks.
- [ ] Check that the Debian/Ubuntu systemd services use `/etc/default/prometheus` (single-line `ARGS`) and `/etc/grafana/grafana.ini`. Inspect any service overrides and `GF_*` environment settings. Confirm your Prometheus version accepts both retention flags. See the [Prometheus command-line reference](https://prometheus.io/docs/prometheus/latest/command-line/prometheus/) and [Grafana configuration reference](https://grafana.com/docs/grafana/latest/setup-grafana/configure-grafana/).
- [ ] Preview and apply [deploy/harden-monitoring.sh](../deploy/harden-monitoring.sh) from the repository root. The script needs Bash, Python 3, systemd and `ss`. Apply requires both services to be running.

  ```sh
  sudo bash deploy/harden-monitoring.sh --dry-run
  sudo bash deploy/harden-monitoring.sh
  ```

  The script sets Prometheus to `127.0.0.1:9090` with 30d and 5GB retention limits. It sets Grafana to `127.0.0.1:3000` and disables self-registration with `allow_sign_up = false`. It backs up changed files beside the originals, prints their paths and restarts only affected services. Use `--offline-root DIR` to edit a staged filesystem without service operations.

- [ ] Run the printed verification commands. Confirm both listeners are loopback-only, inspect the effective retention flags and check Grafana sign-up is disabled. If a restart fails, inspect the service journal and restore the affected configuration from the printed backup with its original owner and permissions. Restart the affected service and recheck listeners before reopening access.
- [ ] Block public TCP ports 9090 and 3000 in both host and provider firewalls. Check Prometheus targets and remove any unused default node exporter job.

## 2. WatTunnel dashboard and Telegram alerts

- [ ] Import [deploy/grafana/dns-ui-dashboard.json](../deploy/grafana/dns-ui-dashboard.json) and select the Prometheus data source scraping DNS-UI. Check **WatTunnel Observability** for connection status, RTT, packet loss and WireGuard handshake age per tunnel. The handshake chart marks 180 seconds.
- [ ] Create a bot with BotFather. Add a Telegram contact point in Grafana with the bot token and chat ID. Send a test notification and keep credentials out of the repository.
- [ ] Add a child notification policy matching `notify=dnsui-telegram` and select that contact point. The rules template leaves the existing policy tree intact.
- [ ] Copy [deploy/grafana/telegram-alerts.yml](../deploy/grafana/telegram-alerts.yml) into `/etc/grafana/provisioning/alerting/`. Replace `REPLACE_WITH_PROMETHEUS_UID` with the actual Prometheus data source UID and check the organization ID. Restart Grafana or reload alerting provisioning as described in [Grafana file provisioning](https://grafana.com/docs/grafana/latest/alerting/set-up/provision-alerting-resources/file-provisioning/).
- [ ] Verify the eight rules in the DNS-UI folder and test firing and recovery on a staging target.

  | Rule | Condition | Pending period |
  | --- | --- | --- |
  | Node Down | `dnsui_node_up == 0` | 1m |
  | High CPU, RAM and Disk (three rules) | Each node metric exceeds 85% | 5m |
  | Dropped Logs | `increase(dnsui_logs_dropped_total[5m]) > 0` | None |
  | PG Pool Saturation | `dnsui_pgxpool_acquired_conns / dnsui_pgxpool_max_conns > 0.85` | 5m |
  | WatTunnel Disconnected | `dnsui_wattunnel_up == 0` | 1m |
  | WatTunnel Stale WG Handshake | `dnsui_wattunnel_wg_handshake_age_sec > 180` | None |

  Rules run every minute. Missing series are treated as OK so an absent tunnel or unmeasured handshake does not produce a disconnect. Monitor Prometheus scrape availability separately.

## 3. Backups

- [ ] Include Prometheus and Grafana configuration, alert provisioning files and the Grafana database in regular backups. Restrict access to backups containing credentials.
