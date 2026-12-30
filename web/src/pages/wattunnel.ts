import {
  $, ApiError, busy, bytes, clock, confirmBox, copyText, dateTime, del, esc, fail,
  flag, get, icon, openModal, post, put, start, toast,
} from '../common';
import { t } from '../i18n';

// ---------- API Contracts ----------

export interface CoreStatus {
  installed: boolean;
  version: string;
  binary_path: string;
  has_rollback: boolean;
  rollback_version: string;
  arch: string;
  running_tunnels: number;
  total_tunnels: number;
  last_error?: string;
}

export interface LiveStats {
  alive?: boolean;
  last_rx_age_ms?: number;
  srtt_ms?: number;
  min_rtt_ms?: number;
  rate_bps?: number;
  loss_pct?: number;
  streams?: number;
  sessions?: number;
  sessions_up?: number;
  bytes_in?: number;
  bytes_out?: number;
  bytes_in_total?: number;
  bytes_out_total?: number;
  retrans?: number;
  send_errors?: number;
  version?: string;
}

export interface WtHealth {
  connected?: boolean;
  wg_handshake?: boolean;
  routing_ok?: boolean;
  firewall_ok?: boolean;
  exit_ip?: string;
  latency_ms?: number | null;
  error?: string;
}

export interface WTStageResult {
  stage: string;
  status: string;
  message?: string;
  duration_ms?: number;
}

export interface WatTunnelEvent {
  id: number;
  tunnel_id: number;
  ts: string;
  level: string;
  action: string;
  message: string;
}

export interface CarrierInfo {
  name: string;
  category: string;
  default_mtu: number;
  max_mtu: number;
  needs_raw_cap: boolean;
  supports_reverse: boolean;
  supports_bond: boolean;
  stability: string;
  default_port: number;
  description: string;
}

export interface CapabilityEntry {
  feature: string;
  upstream_supported: boolean;
  dns_ui_status: string;
  notes: string;
}

export interface CapabilitiesResponse {
  version: string;
  commit: string;
  carriers: CarrierInfo[];
  presets: string[];
  capability_matrix: CapabilityEntry[];
}

export interface OverviewResponse {
  core: CoreStatus;
  total: number;
  active: number;
  disabled: number;
  disconnected: number;
  stats: LiveStats;
  events: WatTunnelEvent[];
  capability_matrix?: CapabilityEntry[];
}

export interface WatTunnel {
  id: number;
  name: string;
  purpose: 'edge_traffic' | 'mgmt';
  enabled: boolean;
  entry_node_id: number;
  exit_node_id: number;
  carrier: string;
  reverse_mode: boolean;
  bond_mode: string;
  advanced?: Record<string, any> | null;
  transport_port: number;
  local_bind_port: number;
  metrics_port: number;
  has_psk: boolean;
  wg_enabled: boolean;
  wg_iface: string;
  wg_subnet: string;
  wg_entry_ip: string;
  wg_exit_ip: string;
  wg_entry_pub: string;
  wg_exit_pub: string;
  wg_listen_port: number;
  wg_mtu: number;
  route_table: number;
  fwmark: number;
  route_slot: number;
  desired_rev: number;
  applied_entry_rev: number;
  applied_exit_rev: number;
  deploy_status: string;
  deploy_stages?: WTStageResult[];
  last_error: string;
  health_state?: WtHealth | null;
  stats_snapshot?: LiveStats | null;
  created_at?: string;
  updated_at?: string;
}

export interface NodeSummary {
  id: number;
  name: string;
  local: boolean;
  enabled: boolean;
  joined: boolean;
  addr: string;
  cc?: string;
  wt_entry?: boolean;
  wt_exit?: boolean;
}

export interface ExitEntryConn {
  node_id: number;
  name: string;
  tunnel_id: number;
  enabled: boolean;
  health?: WtHealth;
  stats?: LiveStats;
}

export interface SysStats {
  cpus?: number;
  cpu_pct?: number;
  mem_used?: number;
  mem_total?: number;
  load1?: number;
}

export interface ExitServer {
  node_id: number;
  name: string;
  addr: string;
  enabled: boolean;
  entries: ExitEntryConn[];
  connected: number;
  exit_ip: string;
  bytes_in: number;
  bytes_out: number;
  core_version?: string;
  sys?: SysStats;
}

export interface WGPreflightResult {
  ok: boolean;
  os?: string;
  has_ip?: boolean;
  has_wg?: boolean;
  has_nft?: boolean;
  kernel_wireguard?: boolean;
  has_net_admin?: boolean;
  errors?: string[];
  warnings?: string[];
}

export interface CoreNodeRow {
  node_id: number;
  name: string;
  core?: CoreStatus;
  wg_preflight?: WGPreflightResult;
  error?: string;
}

export interface CoreStatusResponse {
  panel: CoreStatus;
  nodes: CoreNodeRow[];
}

export interface ReleaseItem {
  tag: string;
  name: string;
  published_at: string;
  prerelease: boolean;
  asset_name: string;
  download_url: string;
  checksum_url: string;
  size: number;
}

export interface CoreSettings {
  enabled: boolean;
  repo: string;
  pinned_version: string;
  mirror: string;
  auto_heal: boolean;
  default_mtu: number;
  log_level: string;
}

export interface LogLine {
  ts: number;
  tunnel: string;
  line: string;
}

export interface TunnelLogsResponse {
  entry?: LogLine[] | null;
  exit?: LogLine[] | null;
  entry_error?: string;
  exit_error?: string;
  events?: WatTunnelEvent[];
}

export interface TunnelFormInput {
  name: string;
  enabled: boolean;
  purpose: 'edge_traffic' | 'mgmt';
  entry_node_id: number;
  exit_node_id: number;
  carrier: string;
  reverse_mode: boolean;
  bond_mode: string;
  transport_port: number;
  wg_mtu: number;
  preset: string;
  sni: string;
  host: string;
  path: string;
  fingerprint: string;
  fake_sni: string;
  auto_enable_roles?: boolean;
}

// ---------- Pure Formatting & Contract Helpers (Exported for Unit Tests) ----------

export function unavailableText(): string {
  return t('wt.unavailable');
}

export function formatLatencyMs(ms: number | null | undefined, active = true): string {
  if (!active || typeof ms !== 'number' || !Number.isFinite(ms) || ms <= 0) return '—';
  return (ms < 10 ? ms.toFixed(1) : Math.round(ms)) + ' ms';
}

export function formatPacketLoss(lossPct: number | null | undefined, measured: boolean): string {
  if (!measured || typeof lossPct !== 'number' || !Number.isFinite(lossPct) || lossPct < 0) return '—';
  return (lossPct > 0 && lossPct < 0.1 ? lossPct.toFixed(2) : lossPct.toFixed(1)) + '%';
}

export function formatThroughputBps(rateBps: number | null | undefined, active: boolean): string {
  if (!active || typeof rateBps !== 'number' || !Number.isFinite(rateBps) || rateBps < 0) return '—';
  return bytes(rateBps) + '/s';
}

export function formatTrafficPair(bytesOut: number | null | undefined, bytesIn: number | null | undefined, hasData = true): string {
  if (!hasData || (bytesOut == null && bytesIn == null)) return '—';
  const up = typeof bytesOut === 'number' && Number.isFinite(bytesOut) && bytesOut >= 0 ? bytes(bytesOut) : '—';
  const down = typeof bytesIn === 'number' && Number.isFinite(bytesIn) && bytesIn >= 0 ? bytes(bytesIn) : '—';
  return `↑ ${up} / ↓ ${down}`;
}

export function formatExitIP(ip: string | null | undefined): { value: string; available: boolean } {
  const trimmed = (ip || '').trim();
  if (!trimmed) return { value: unavailableText(), available: false };
  return { value: trimmed, available: true };
}

export function formatCpuRam(sys: SysStats | null | undefined): string {
  if (!sys || typeof sys.mem_total !== 'number' || sys.mem_total <= 0) return '—';
  const cpu = typeof sys.cpu_pct === 'number' && Number.isFinite(sys.cpu_pct) ? `${sys.cpu_pct.toFixed(0)}%` : '—';
  const memPct = Math.min(100, Math.max(0, ((sys.mem_used || 0) / sys.mem_total) * 100));
  return `${cpu} / ${memPct.toFixed(0)}%`;
}

export function buildTunnelPayload(input: TunnelFormInput, existingAdvanced?: Record<string, any>): Record<string, any> {
  const advanced: Record<string, any> = {};
  if (existingAdvanced && typeof existingAdvanced === 'object') {
    for (const [k, v] of Object.entries(existingAdvanced)) {
      if (v !== undefined && v !== null && v !== '') advanced[k] = v;
    }
  }
  const setOpt = (k: string, v: string) => {
    const s = (v || '').trim();
    if (s) advanced[k] = s;
    else delete advanced[k];
  };
  setOpt('preset', input.preset);
  setOpt('sni', input.sni);
  setOpt('host', input.host);
  setOpt('path', input.path);
  setOpt('fingerprint', input.fingerprint);
  setOpt('fake_sni', input.fake_sni);

  const isMgmt = input.purpose === 'mgmt';
  const payload: Record<string, any> = {
    name: input.name.trim(),
    enabled: !!input.enabled,
    purpose: input.purpose,
    entry_node_id: isMgmt ? 0 : input.entry_node_id,
    exit_node_id: input.exit_node_id,
    carrier: (input.carrier || 'auto').trim() || 'auto',
    reverse_mode: !!input.reverse_mode,
    bond_mode: isMgmt ? '' : (input.bond_mode || ''),
    transport_port: Math.max(0, Math.min(65535, Math.floor(Number(input.transport_port) || 0))),
    advanced,
  };
  if (!isMgmt) {
    payload.wg_mtu = Math.floor(Number(input.wg_mtu) || 1360);
    if (input.auto_enable_roles) payload.auto_enable_roles = true;
  }
  return payload;
}

export function recoveryHintForStages(stages: WTStageResult[] | undefined, fallbackErr = ''): string {
  const failed = (stages || []).find(s => s.status === 'failed' && s.stage !== 'rollback') || (stages || []).find(s => s.status === 'failed');
  const stage = failed?.stage || '';
  const msg = ((failed?.message || '') + ' ' + fallbackErr).toLowerCase();
  if (stage === 'preflight' || msg.includes('wireguard') && msg.includes('net_admin')) return t('wt.hint.preflight');
  if (stage === 'entry_core' || stage === 'exit_core' || msg.includes('core') || msg.includes('download')) return t('wt.hint.core');
  if (stage === 'connectivity' || msg.includes('sessions') || msg.includes('refused')) return t('wt.hint.connectivity');
  if (stage === 'wg_handshake' || msg.includes('handshake')) return t('wt.hint.handshake');
  if (stage === 'routing_firewall' || msg.includes('nftables') || msg.includes('routing') || msg.includes('firewall')) return t('wt.hint.routing');
  if (stage === 'exit_ip' || msg.includes('exit ip')) return t('wt.hint.exit_ip');
  return t('wt.hint.generic');
}

export function stageLabel(stage: string): string {
  const key = 'wt.stage.' + stage;
  const translated = t(key);
  return translated === key ? stage : translated;
}

export function renderDeployStagesHTML(stages: WTStageResult[], failedError?: string): string {
  const hasFail = !!failedError || stages.some(s => s.status === 'failed');
  const summaryTone = hasFail ? 'err' : 'ok';
  const summaryText = hasFail ? t('wt.modal.deploy_failed') : t('wt.modal.deploy_ok');
  const rows = stages.map(s => {
    const ok = s.status === 'ok';
    const cls = ok ? 'ok' : 'failed';
    const ic = icon(ok ? 'i-check' : 'i-alert', 'icon-14');
    const dur = typeof s.duration_ms === 'number' ? `${s.duration_ms} ms` : '—';
    const msg = s.message ? `<div class="wt-st-msg" dir="ltr">${esc(s.message)}</div>` : '';
    return `<div class="wt-stage ${cls}">`
      + `<span class="wt-st-ic">${ic}</span>`
      + `<div><div><b>${esc(stageLabel(s.stage))}</b></div>${msg}</div>`
      + `<span class="wt-st-dur" dir="ltr">${esc(dur)}</span>`
      + `</div>`;
  }).join('');

  const errBanner = failedError
    ? `<div class="callout err" style="margin-top:8px">${icon('i-alert', 'icon-16')}<div><div><b dir="ltr">${esc(failedError)}</b></div><div style="margin-top:4px;font-size:calc(12px*var(--fs))"><b>${esc(t('wt.modal.recovery_hint_label'))}:</b> ${esc(recoveryHintForStages(stages, failedError))}</div></div></div>`
    : '';

  return `<div class="wt-stages">`
    + `<div class="wt-stages-head"><span>${esc(t('wt.modal.deploy_title'))}</span><span class="pill ${summaryTone === 'ok' ? 'pill--ok' : 'pill--error'}">${esc(summaryText)}</span></div>`
    + `<div class="wt-stage-list">${rows}</div>`
    + errBanner
    + `</div>`;
}

export function formatLogLines(lines: LogLine[] | null | undefined): string {
  if (!lines || !lines.length) return t('wt.logs.empty');
  return lines.map(l => `${clock(l.ts)} [${l.tunnel}] ${l.line}`).join('\n');
}

export function formatEventLines(events: WatTunnelEvent[] | null | undefined): string {
  if (!events || !events.length) return t('wt.overview.events_empty');
  return events.map(ev => {
    const ts = ev.ts ? dateTime(Date.parse(ev.ts)) : '—';
    return `${ts} [${(ev.level || 'info').toUpperCase()}] ${ev.action}: ${ev.message}`;
  }).join('\n');
}

export function diagnosticHintForType(type: string, errMsg = ''): string[] {
  const hints: string[] = [];
  const lower = errMsg.toLowerCase();
  if (type === 'connectivity' || type === 'carrier' || lower.includes('session')) hints.push(t('wt.hint.connectivity'));
  if (type === 'wg_handshake' || lower.includes('handshake')) hints.push(t('wt.hint.handshake'));
  if (type === 'routing' || type === 'firewall' || lower.includes('firewall') || lower.includes('routing')) hints.push(t('wt.hint.routing'));
  if (type === 'exit_ip' || lower.includes('exit ip')) hints.push(t('wt.hint.exit_ip'));
  if (type === 'mtu' || lower.includes('mtu')) hints.push(t('wt.hint.handshake'));
  if (!hints.length) hints.push(t('wt.hint.generic'));
  return hints;
}

// ---------- Page Controller ----------

function runPage() {
  type TabKey = 'overview' | 'tunnels' | 'exits' | 'diagnostics' | 'core';

  let activeTab: TabKey = 'overview';
  let tunnelFilter: 'all' | 'edge_traffic' | 'mgmt' = 'all';
  let overview: OverviewResponse | null = null;
  let capabilities: CapabilitiesResponse | null = null;
  let tunnels: WatTunnel[] = [];
  let nodes: NodeSummary[] = [];
  let exits: ExitServer[] = [];
  let coreStatus: CoreStatusResponse | null = null;
  let releases: ReleaseItem[] | null = null;
  let settings: CoreSettings | null = null;
  let settingsDirty = false;
  let editingTunnel: WatTunnel | null = null;
  let logsTunnelId = 0;
  let logsTunnelName = '';
  let logsData: TunnelLogsResponse | null = null;
  let activeLogsTab: 'entry' | 'exit' | 'events' = 'entry';
  let lastDiagResult: { tunnelId: number; type: string; data?: any; error?: string } | null = null;
  let refreshTimer = 0;
  let refreshing = false;

  const nodeMap = () => new Map(nodes.map(n => [n.id, n]));
  const nodeName = (id: number): string => {
    if (id === 0) return t('wt.panel_host');
    const n = nodeMap().get(id);
    if (!n) return `#${id}`;
    return n.local ? `${n.name} (${t('wt.panel_host')})` : n.name;
  };
  const tunnelNameById = (id: number): string => {
    const found = tunnels.find(x => x.id === id);
    return found ? found.name : (id > 0 ? `#${id}` : '—');
  };

  function selectedCoreTarget(): { target: 'panel' | 'node'; node_id: number; label: string; core?: CoreStatus } {
    const val = $<HTMLSelectElement>('c-target').value || 'panel';
    if (val === 'panel') {
      return { target: 'panel', node_id: 0, label: t('wt.panel_host'), core: coreStatus?.panel };
    }
    const id = Number(val);
    const row = coreStatus?.nodes?.find(n => n.node_id === id);
    return { target: 'node', node_id: id, label: row ? row.name : `Node #${id}`, core: row?.core };
  }

  function updateRefreshIndicator() {
    const paused = document.hidden;
    const dot = $('wt-refresh-dot');
    const lbl = $('wt-refresh-label');
    dot.className = paused ? 'dot dot--off' : 'dot dot--ok';
    lbl.textContent = t(paused ? 'wt.auto_refresh_paused' : 'wt.auto_refresh_on');
  }

  function setTab(tab: TabKey) {
    activeTab = tab;
    $('wt-tabs').querySelectorAll<HTMLButtonElement>('[data-tab]').forEach(btn => {
      const on = btn.getAttribute('data-tab') === tab;
      btn.classList.toggle('on', on);
      btn.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    document.querySelectorAll<HTMLElement>('.pane[data-pane]').forEach(p => {
      p.classList.toggle('on', p.getAttribute('data-pane') === tab);
    });
    if (tab === 'exits') void loadExits();
    if (tab === 'core') void loadCoreTab();
  }

  // ---------- Renderers ----------

  function renderOverview() {
    if (!overview) return;
    const c = overview.core;
    const corePill = $('ov-core-pill');
    if (c.installed) {
      corePill.innerHTML = `<span class="pill pill--ok"><span class="dot dot--ok"></span>${esc(t('wt.overview.installed'))}</span>`;
    } else {
      corePill.innerHTML = `<span class="pill pill--warn"><span class="dot dot--warn"></span>${esc(t('wt.overview.not_installed'))}</span>`;
    }
    $('ov-core-ver').textContent = c.installed ? (c.version || t('wt.overview.installed')) : t('wt.overview.not_installed');
    $('ov-core-arch').textContent = c.arch || '—';
    $('ov-core-procs').textContent = `${c.running_tunnels} / ${c.total_tunnels}`;

    if (coreStatus) {
      const fleetNodes = coreStatus.nodes || [];
      if (fleetNodes.length === 0) {
        $('ov-fleet-ready').textContent = t('wt.overview.fleet_panel_only');
      } else {
        const ready = fleetNodes.filter(n => n.core?.installed && !n.error).length;
        $('ov-fleet-ready').textContent = t('wt.overview.fleet_ready_val', { ready, total: fleetNodes.length });
      }
    } else {
      $('ov-fleet-ready').textContent = '—';
    }

    const coreErr = $('ov-core-err');
    if (c.last_error) {
      coreErr.innerHTML = icon('i-alert', 'icon-16') + `<div class="mono" dir="ltr">${esc(c.last_error)}</div>`;
      coreErr.hidden = false;
    } else {
      coreErr.hidden = true;
    }

    $('ov-active').textContent = String(overview.active);
    $('ov-active-sub').textContent = t('wt.overview.total_sub', { count: overview.total });
    $('ov-disconnected').textContent = String(overview.disconnected);
    $('ov-disabled-sub').textContent = t('wt.overview.disabled_sub', { count: overview.disabled });

    const s = overview.stats || {};
    const hasActive = overview.active > 0 && !!s.alive;
    const hasTraffic = overview.total > 0 && ((s.bytes_in_total || 0) > 0 || (s.bytes_out_total || 0) > 0);
    const measuredRtt = hasActive && typeof s.srtt_ms === 'number' && s.srtt_ms > 0;

    $('ov-traffic').innerHTML = hasTraffic
      ? esc(formatTrafficPair(s.bytes_out_total, s.bytes_in_total, true))
      : `<span class="wt-unavail">— (${esc(t('wt.unavailable'))})</span>`;
    $('ov-throughput').innerHTML = hasActive
      ? esc(formatThroughputBps(s.rate_bps, true))
      : `<span class="wt-unavail">— (${esc(t('wt.unavailable'))})</span>`;
    $('ov-latency').innerHTML = measuredRtt
      ? esc(formatLatencyMs(s.srtt_ms, true))
      : `<span class="wt-unavail">— (${esc(t('wt.unavailable'))})</span>`;
    $('ov-loss').innerHTML = measuredRtt
      ? esc(formatPacketLoss(s.loss_pct, true))
      : `<span class="wt-unavail">— (${esc(t('wt.unavailable'))})</span>`;

    const events = overview.events || [];
    $('ov-events').innerHTML = events.length ? events.map(ev => {
      const lvl = (ev.level || 'info').toLowerCase();
      const pillCls = lvl === 'error' ? 'pill--error' : lvl === 'warn' ? 'pill--warn' : 'pill--info';
      const lvlText = t('wt.level.' + (lvl === 'error' || lvl === 'warn' ? lvl : 'info'));
      const ts = ev.ts ? dateTime(Date.parse(ev.ts)) : '—';
      return `<tr>`
        + `<td class="mono muted" dir="ltr" data-label="${esc(t('wt.overview.col_time'))}">${esc(ts)}</td>`
        + `<td data-label="${esc(t('wt.overview.col_level'))}"><span class="pill ${pillCls}">${esc(lvlText)}</span></td>`
        + `<td data-label="${esc(t('wt.overview.col_tunnel'))}"><b>${esc(tunnelNameById(ev.tunnel_id))}</b></td>`
        + `<td class="mono" dir="ltr" data-label="${esc(t('wt.overview.col_action'))}">${esc(ev.action || '—')}</td>`
        + `<td data-label="${esc(t('wt.overview.col_message'))}"><span class="mono" dir="ltr" style="font-size:calc(12px*var(--fs))">${esc(ev.message || '—')}</span></td>`
        + `</tr>`;
    }).join('') : `<tr><td colspan="5" class="empty">${esc(t('wt.overview.events_empty'))}</td></tr>`;
  }

  function tunnelStatusPill(tun: WatTunnel): string {
    const h = tun.health_state || {};
    if (!tun.enabled || tun.deploy_status === 'disabled') {
      return `<span class="pill pill--off"><span class="dot dot--off"></span>${esc(t('wt.status.disabled'))}</span>`;
    }
    if (tun.deploy_status === 'failed') {
      return `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(t('wt.status.failed'))}</span>`;
    }
    if (tun.deploy_status === 'provisioning') {
      return `<span class="pill pill--warn"><span class="dot dot--warn"></span>${esc(t('wt.status.provisioning'))}</span>`;
    }
    if (h.connected) {
      return `<span class="pill pill--ok"><span class="dot dot--ok dot--live"></span>${esc(t('wt.status.connected'))}</span>`;
    }
    return `<span class="pill pill--warn"><span class="dot dot--warn"></span>${esc(t('wt.status.disconnected'))}</span>`;
  }

  function renderTunnels() {
    $('wt-tab-tunnels-count').textContent = String(tunnels.length);
    const edgeCount = tunnels.filter(x => x.purpose === 'edge_traffic').length;
    const mgmtCount = tunnels.filter(x => x.purpose === 'mgmt').length;
    $('tf-all').textContent = String(tunnels.length);
    $('tf-edge').textContent = String(edgeCount);
    $('tf-mgmt').textContent = String(mgmtCount);

    const list = tunnelFilter === 'all' ? tunnels : tunnels.filter(x => x.purpose === tunnelFilter);
    const emptyMsg = tunnels.length ? t('wt.tunnels.empty_filtered') : t('wt.tunnels.empty');

    $('wt-tunnels-rows').innerHTML = list.length ? list.map(tun => {
      const h = tun.health_state || {};
      const st = tun.stats_snapshot || {};
      const connected = tun.enabled && !!h.connected;
      const purposeTag = tun.purpose === 'mgmt'
        ? `<span class="tag tag--dns">${esc(t('wt.purpose.mgmt'))}</span>`
        : `<span class="tag tag--l7">${esc(t('wt.purpose.edge_traffic'))}</span>`;
      const routeHtml = `<span dir="ltr" style="display:inline-flex;align-items:center;gap:5px;flex-wrap:wrap">`
        + `<span>${esc(nodeName(tun.entry_node_id))}</span>`
        + `<span class="muted">→</span>`
        + `<span>${esc(nodeName(tun.exit_node_id))}</span>`
        + `</span>`;
      const carrierExtra = [
        tun.reverse_mode ? 'rev' : '',
        tun.bond_mode ? tun.bond_mode : '',
        tun.advanced && tun.advanced.preset ? String(tun.advanced.preset) : '',
      ].filter(Boolean).join(' · ');
      const wgCell = tun.purpose === 'edge_traffic' && tun.wg_iface
        ? `<div class="mono" dir="ltr"><b>${esc(tun.wg_iface)}</b></div><div class="mono muted" dir="ltr" style="font-size:calc(11px*var(--fs))">${esc(tun.wg_subnet || '—')} · MTU ${tun.wg_mtu || 1360}</div>`
        : `<span class="muted">—</span>`;
      const lat = connected ? formatLatencyMs((st.srtt_ms && st.srtt_ms > 0) ? st.srtt_ms : h.latency_ms, true) : '—';
      const tp = connected && st.alive ? formatThroughputBps(st.rate_bps, true) : '—';
      const liveCell = (lat === '—' && tp === '—')
        ? `<span class="wt-unavail">—</span>`
        : `<div class="mono" dir="ltr">${esc(lat)}</div><div class="mono muted" dir="ltr" style="font-size:calc(11px*var(--fs))">${esc(tp)}</div>`;
      const synced = tun.applied_entry_rev === tun.desired_rev && tun.applied_exit_rev === tun.desired_rev && tun.desired_rev > 0;
      const revText = synced
        ? t('wt.tunnels.rev_synced', { desired: tun.desired_rev })
        : t('wt.tunnels.rev_pending', { desired: tun.desired_rev, entry: tun.applied_entry_rev, exit: tun.applied_exit_rev });
      const errLine = tun.last_error || h.error;
      const toggleTitle = tun.enabled ? t('wt.tunnels.act_disable') : t('wt.tunnels.act_enable');

      return `<tr class="${tun.enabled ? '' : 'off'}">`
        + `<td data-label="${esc(t('wt.tunnels.col_name'))}"><b>${esc(tun.name)}</b>${errLine ? `<div class="wt-err-line" dir="ltr" title="${esc(errLine)}">${esc(errLine)}</div>` : ''}</td>`
        + `<td data-label="${esc(t('wt.tunnels.col_purpose'))}">${purposeTag}</td>`
        + `<td data-label="${esc(t('wt.tunnels.col_route'))}">${routeHtml}</td>`
        + `<td data-label="${esc(t('wt.tunnels.col_carrier'))}"><div class="mono" dir="ltr">${esc(tun.carrier || 'auto')}</div>${carrierExtra ? `<div class="muted" style="font-size:calc(11px*var(--fs))">${esc(carrierExtra)}</div>` : ''}</td>`
        + `<td data-label="${esc(t('wt.tunnels.col_wg'))}">${wgCell}</td>`
        + `<td data-label="${esc(t('wt.tunnels.col_status'))}">${tunnelStatusPill(tun)}</td>`
        + `<td data-label="${esc(t('wt.tunnels.col_live'))}">${liveCell}</td>`
        + `<td class="mono muted" dir="ltr" data-label="${esc(t('wt.tunnels.col_rev'))}">${esc(revText)}</td>`
        + `<td class="r" data-label="${esc(t('wt.tunnels.col_actions'))}"><div class="wt-actions">`
        + `<label class="switch" title="${esc(toggleTitle)}" style="margin-inline-end:4px"><input type="checkbox" data-wt-toggle="${tun.id}" ${tun.enabled ? 'checked' : ''} aria-label="${esc(toggleTitle)}"><i></i></label>`
        + `<button type="button" class="icon-btn" data-wt-restart="${tun.id}" title="${esc(t('wt.tunnels.act_restart'))}"${tun.enabled ? '' : ' disabled'}>${icon('i-refresh', 'icon-15')}</button>`
        + `<button type="button" class="icon-btn" data-wt-test="${tun.id}" title="${esc(t('wt.tunnels.act_test'))}"${tun.enabled ? '' : ' disabled'}>${icon('i-activity', 'icon-15')}</button>`
        + `<button type="button" class="icon-btn" data-wt-edit="${tun.id}" title="${esc(t('wt.tunnels.act_edit'))}">${icon('i-edit', 'icon-15')}</button>`
        + `<button type="button" class="icon-btn" data-wt-logs="${tun.id}" title="${esc(t('wt.tunnels.act_logs'))}">${icon('i-terminal', 'icon-15')}</button>`
        + `<button type="button" class="icon-btn danger" data-wt-del="${tun.id}" title="${esc(t('wt.tunnels.act_delete'))}">${icon('i-trash', 'icon-15')}</button>`
        + `</div></td>`
        + `</tr>`;
    }).join('') : `<tr><td colspan="9" class="empty">${esc(emptyMsg)}</td></tr>`;

    populateDiagnosticTunnels();
  }

  function renderExits() {
    $('wt-tab-exits-count').textContent = String(exits.length);
    const nm = nodeMap();
    $('wt-exits-rows').innerHTML = exits.length ? exits.map(ex => {
      const n = nm.get(ex.node_id);
      const totalEntries = (ex.entries || []).length;
      let healthPill: string;
      if (!ex.enabled) {
        healthPill = `<span class="pill pill--off"><span class="dot dot--off"></span>${esc(t('wt.status.disabled'))}</span>`;
      } else if (totalEntries === 0) {
        healthPill = `<span class="pill pill--info"><span class="dot dot--info"></span>${esc(t('wt.status.idle'))}</span>`;
      } else if (ex.connected === totalEntries) {
        healthPill = `<span class="pill pill--ok"><span class="dot dot--ok dot--live"></span>${esc(t('wt.status.healthy'))}</span>`;
      } else if (ex.connected > 0) {
        healthPill = `<span class="pill pill--warn"><span class="dot dot--warn"></span>${esc(t('wt.status.degraded'))}</span>`;
      } else {
        healthPill = `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(t('wt.status.disconnected'))}</span>`;
      }

      const exitIP = formatExitIP(ex.exit_ip);
      const exitIPHtml = exitIP.available
        ? `<bdi class="mono" dir="ltr">${esc(exitIP.value)}</bdi>`
        : `<span class="wt-unavail">${esc(exitIP.value)}</span>`;

      const entryChips = (ex.entries || []).map(e => {
        const ok = e.enabled && e.health?.connected;
        return `<span class="badge ${ok ? 'ok' : ''}">${esc(e.name || ('#' + e.node_id))}</span>`;
      }).join('');
      const entriesCell = `<div>${esc(t('wt.exits.entries_count', { connected: ex.connected, total: totalEntries }))}</div>`
        + (entryChips ? `<div class="wt-entries">${entryChips}</div>` : '');

      const hasTraffic = (ex.bytes_in || 0) > 0 || (ex.bytes_out || 0) > 0;
      const trafficCell = hasTraffic
        ? `<bdi class="mono" dir="ltr">${esc(formatTrafficPair(ex.bytes_out, ex.bytes_in, true))}</bdi>`
        : `<span class="wt-unavail">—</span>`;
      const coreVer = ex.core_version
        ? `<bdi class="mono" dir="ltr">${esc(ex.core_version)}</bdi>`
        : `<span class="wt-unavail">${esc(t('wt.unavailable'))}</span>`;
      const cpuRam = formatCpuRam(ex.sys);
      const resCell = cpuRam === '—'
        ? `<span class="wt-unavail">—</span>`
        : `<bdi class="mono" dir="ltr">${esc(cpuRam)}</bdi>`;

      return `<tr>`
        + `<td data-label="${esc(t('wt.exits.col_node'))}"><div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">${n && !n.local && n.cc ? flag(n.cc) : ''}<b>${esc(ex.name)}</b><span class="mono muted" dir="ltr" style="font-size:calc(11.5px*var(--fs))">${esc(ex.addr || '')}</span></div></td>`
        + `<td data-label="${esc(t('wt.exits.col_health'))}">${healthPill}</td>`
        + `<td data-label="${esc(t('wt.exits.col_exit_ip'))}">${exitIPHtml}</td>`
        + `<td data-label="${esc(t('wt.exits.col_entries'))}">${entriesCell}</td>`
        + `<td data-label="${esc(t('wt.exits.col_traffic'))}">${trafficCell}</td>`
        + `<td data-label="${esc(t('wt.exits.col_core'))}">${coreVer}</td>`
        + `<td data-label="${esc(t('wt.exits.col_resources'))}">${resCell}</td>`
        + `</tr>`;
    }).join('') : `<tr><td colspan="7" class="empty">${esc(t('wt.exits.empty'))}</td></tr>`;
  }

  function populateDiagnosticTunnels() {
    const sel = $<HTMLSelectElement>('d-tunnel');
    const prev = sel.value;
    const enabled = tunnels.filter(x => x.enabled);
    if (!enabled.length) {
      sel.innerHTML = `<option value="">${esc(t('wt.diag.no_tunnels'))}</option>`;
      $<HTMLButtonElement>('d-run').disabled = true;
      return;
    }
    $<HTMLButtonElement>('d-run').disabled = false;
    sel.innerHTML = enabled.map(tun =>
      `<option value="${tun.id}">${esc(tun.name)} (${esc(t('wt.purpose.' + tun.purpose))} · ${esc(tun.carrier || 'auto')})</option>`,
    ).join('');
    if (prev && Array.from(sel.options).some(o => o.value === prev)) sel.value = prev;
  }

  function renderDiagnosticResult() {
    const pill = $('d-result-pill');
    const body = $('d-result-body');
    if (!lastDiagResult) {
      pill.innerHTML = '';
      body.innerHTML = `<div class="empty">${esc(t('wt.diag.result_empty'))}</div>`;
      return;
    }
    const { tunnelId, type, data, error } = lastDiagResult;
    const tun = tunnels.find(x => x.id === tunnelId);
    let passed = !error;
    if (!error && data && typeof data === 'object') {
      if (typeof data.ok === 'boolean') passed = data.ok;
      else if (typeof data.wg_handshake === 'boolean' && type === 'wg_handshake') passed = data.wg_handshake;
      else if (typeof data.connected === 'boolean') passed = data.connected;
    }
    pill.innerHTML = passed
      ? `<span class="pill pill--ok"><span class="dot dot--ok"></span>${esc(t('wt.diag.pass'))}</span>`
      : `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(t('wt.diag.fail'))}</span>`;

    const boolBadge = (val: unknown) => {
      if (typeof val !== 'boolean') return `<span class="wt-unavail">— (${esc(t('wt.unavailable'))})</span>`;
      return val
        ? `<span class="pill pill--ok"><span class="dot dot--ok"></span>${esc(t('wt.diag.pass'))}</span>`
        : `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(t('wt.diag.fail'))}</span>`;
    };

    const items: string[] = [];
    const addItem = (label: string, html: string) => {
      items.push(`<div class="wt-diag-item"><small>${esc(label)}</small><b>${html}</b></div>`);
    };

    addItem(t('wt.diag.field.status'), passed ? `<span style="color:var(--ok)">${esc(t('wt.diag.pass'))}</span>` : `<span style="color:var(--error)">${esc(t('wt.diag.fail'))}</span>`);

    if (data && typeof data === 'object') {
      if ('carrier' in data) addItem(t('wt.diag.field.carrier'), `<span class="mono" dir="ltr">${esc(data.carrier || '—')}</span>`);
      if ('latency_ms' in data) {
        const l = formatLatencyMs(data.latency_ms, true);
        addItem(t('wt.diag.field.latency'), l === '—' ? `<span class="wt-unavail">—</span>` : `<span class="mono" dir="ltr">${esc(l)}</span>`);
      }
      if ('wg_handshake' in data) addItem(t('wt.diag.field.handshake'), boolBadge(data.wg_handshake));
      if ('exit_ip' in data || type === 'exit_ip') {
        const ip = formatExitIP(data.exit_ip);
        addItem(t('wt.diag.field.exit_ip'), ip.available ? `<span class="mono" dir="ltr">${esc(ip.value)}</span>` : `<span class="wt-unavail">${esc(ip.value)}</span>`);
      }
      if ('routing_ok' in data || type === 'routing') {
        const val = 'routing_ok' in data ? data.routing_ok : data.ok;
        addItem(t('wt.diag.field.routing'), boolBadge(val));
      }
      if ('firewall_ok' in data || type === 'firewall') {
        const val = 'firewall_ok' in data ? data.firewall_ok : data.ok;
        addItem(t('wt.diag.field.firewall'), boolBadge(val));
      }
      if ('wg_mtu' in data) addItem(t('wt.diag.field.wg_mtu'), `<span class="mono" dir="ltr">${esc(data.wg_mtu)}</span>`);
      if ('echo_bytes' in data) addItem(t('wt.diag.field.echo_bytes'), `<span class="mono" dir="ltr">${esc(data.echo_bytes)} B</span>`);

      if (type === 'speedtest') {
        for (const [k, v] of Object.entries(data)) {
          if (v === null || v === undefined || typeof v === 'object') continue;
          addItem(k.replace(/_/g, ' '), `<span class="mono" dir="ltr">${esc(String(v))}</span>`);
        }
      }
    }

    let extraHtml = '';
    if (type === 'carrier' && tun && capabilities?.carriers) {
      const baseCarrier = (tun.carrier || 'udp').split('+')[0].split(':')[0].replace(/-rev$/, '');
      const cap = capabilities.carriers.find(c => c.name === baseCarrier);
      if (cap) {
        extraHtml += `<div class="wt-stages" style="margin-top:12px"><div class="wt-stages-head"><span>${esc(t('wt.diag.carrier_caps_title'))}: <b class="mono" dir="ltr">${esc(cap.name)}</b></span><span class="tag">${esc(cap.stability)}</span></div>`
          + `<div class="wt-diag-grid">`
          + `<div class="wt-diag-item"><small>${esc(t('wt.diag.cap_raw'))}</small><b>${esc(cap.needs_raw_cap ? t('wt.diag.yes') : t('wt.diag.no'))}</b></div>`
          + `<div class="wt-diag-item"><small>${esc(t('wt.diag.cap_reverse'))}</small><b>${esc(cap.supports_reverse ? t('wt.diag.yes') : t('wt.diag.no'))}</b></div>`
          + `<div class="wt-diag-item"><small>${esc(t('wt.diag.cap_bond'))}</small><b>${esc(cap.supports_bond ? t('wt.diag.yes') : t('wt.diag.no'))}</b></div>`
          + `<div class="wt-diag-item"><small>${esc(t('wt.diag.cap_port'))}</small><b class="mono" dir="ltr">${cap.default_port > 0 ? cap.default_port : '—'}</b></div>`
          + `</div><div class="help" style="margin-top:8px">${esc(cap.description)}</div></div>`;
      }
    }

    const errText = error || (data && typeof data === 'object' ? data.error : '');
    const errHtml = errText
      ? `<div class="callout err" style="margin-top:12px">${icon('i-alert', 'icon-16')}<div><div><b>${esc(t('wt.diag.field.error'))}:</b> <span class="mono" dir="ltr">${esc(errText)}</span></div></div></div>`
      : '';

    const hintsHtml = !passed
      ? `<div class="callout warn" style="margin-top:10px">${icon('i-shield', 'icon-16')}<div><div><b>${esc(t('wt.diag.hints_title'))}</b></div><ul style="list-style:disc;padding-inline-start:18px;margin-top:4px">${diagnosticHintForType(type, errText || '').map(h => `<li>${esc(h)}</li>`).join('')}</ul></div></div>`
      : '';

    body.innerHTML = `<div class="wt-diag-grid">${items.join('')}</div>${extraHtml}${errHtml}${hintsHtml}`;
  }

  function renderCoreTargets() {
    if (!coreStatus) return;
    const sel = $<HTMLSelectElement>('c-target');
    const prev = sel.value || 'panel';
    const opts = [`<option value="panel">${esc(t('wt.panel_host'))}</option>`];
    for (const n of coreStatus.nodes || []) {
      opts.push(`<option value="${n.node_id}">${esc(n.name)}${n.error ? ' (' + esc(t('wt.status.offline')) + ')' : ''}</option>`);
    }
    sel.innerHTML = opts.join('');
    if (Array.from(sel.options).some(o => o.value === prev)) sel.value = prev;
    else sel.value = 'panel';

    const cur = selectedCoreTarget();
    const rbBtn = $<HTMLButtonElement>('c-rollback');
    rbBtn.disabled = !cur.core?.has_rollback;

    const allRows: { name: string; isPanel: boolean; core?: CoreStatus; preflight?: WGPreflightResult; err?: string }[] = [
      { name: t('wt.panel_host'), isPanel: true, core: coreStatus.panel },
      ...(coreStatus.nodes || []).map(n => ({ name: n.name, isPanel: false, core: n.core, preflight: n.wg_preflight, err: n.error })),
    ];

    $('c-targets-rows').innerHTML = allRows.map(r => {
      const c = r.core;
      let stHtml: string;
      if (r.err) {
        stHtml = `<span class="pill pill--error" title="${esc(r.err)}"><span class="dot dot--error"></span>${esc(t('wt.status.offline'))}</span>`;
      } else if (c?.installed) {
        stHtml = `<span class="pill pill--ok"><span class="dot dot--ok"></span>${esc(t('wt.overview.installed'))}</span>`;
      } else {
        stHtml = `<span class="pill pill--warn"><span class="dot dot--warn"></span>${esc(t('wt.overview.not_installed'))}</span>`;
      }
      const ver = c?.installed ? (c.version || t('wt.overview.installed')) : '—';
      const arch = c?.arch || '—';
      const procs = c ? `${c.running_tunnels} / ${c.total_tunnels}` : '—';
      const rb = c?.has_rollback
        ? `<span class="pill pill--info">${esc(t('wt.core.rollback_ready', { version: c.rollback_version || '?' }))}</span>`
        : `<span class="wt-unavail">${esc(t('wt.core.rollback_none'))}</span>`;
      let pfHtml = `<span class="wt-unavail">—</span>`;
      if (r.preflight) {
        pfHtml = r.preflight.ok
          ? `<span class="pill pill--ok">${esc(t('wt.diag.pass'))}</span>`
          : `<span class="pill pill--error" title="${esc((r.preflight.errors || []).join(', '))}">${esc(t('wt.diag.fail'))}</span>`;
      }

      return `<tr>`
        + `<td data-label="${esc(t('wt.core.col_target'))}"><b>${esc(r.name)}</b>${r.err ? `<div class="wt-err-line" dir="ltr" title="${esc(r.err)}">${esc(r.err)}</div>` : ''}</td>`
        + `<td data-label="${esc(t('wt.core.col_installed'))}">${stHtml}</td>`
        + `<td class="mono" dir="ltr" data-label="${esc(t('wt.core.col_version'))}">${esc(ver)}</td>`
        + `<td class="mono" dir="ltr" data-label="${esc(t('wt.core.col_arch'))}">${esc(arch)}</td>`
        + `<td class="mono" dir="ltr" data-label="${esc(t('wt.core.col_service'))}">${esc(procs)}</td>`
        + `<td data-label="${esc(t('wt.core.col_rollback'))}">${rb}</td>`
        + `<td data-label="${esc(t('wt.core.col_preflight'))}">${pfHtml}</td>`
        + `</tr>`;
    }).join('');
  }

  function renderReleases() {
    const tbody = $('c-releases-rows');
    if (releases === null) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty">${esc(t('wt.core.releases_empty'))}</td></tr>`;
      return;
    }
    if (!releases.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty">${esc(t('wt.core.releases_none'))}</td></tr>`;
      return;
    }
    const curVer = selectedCoreTarget().core?.version || '';
    tbody.innerHTML = releases.map(rel => {
      const isCur = curVer && (rel.tag === curVer || ('v' + curVer) === rel.tag);
      const dt = rel.published_at ? dateTime(Date.parse(rel.published_at)) : '—';
      return `<tr>`
        + `<td data-label="${esc(t('wt.core.col_release_tag'))}"><b class="mono" dir="ltr">${esc(rel.tag)}</b>`
        + (isCur ? ` <span class="badge ok">${esc(t('wt.core.installed_badge'))}</span>` : '')
        + (rel.prerelease ? ` <span class="badge warn">${esc(t('wt.core.prerelease_badge'))}</span>` : '')
        + `</td>`
        + `<td class="mono" dir="ltr" data-label="${esc(t('wt.core.col_release_asset'))}">${esc(rel.asset_name || '—')}</td>`
        + `<td class="mono" dir="ltr" data-label="${esc(t('wt.core.col_release_size'))}">${rel.size > 0 ? esc(bytes(rel.size)) : '—'}</td>`
        + `<td class="mono muted" dir="ltr" data-label="${esc(t('wt.core.col_release_date'))}">${esc(dt)}</td>`
        + `<td class="r"><button type="button" class="btn btn--primary" data-core-install="${esc(rel.tag)}">${icon('i-download', 'icon-14')}<span>${esc(t('wt.core.install_btn'))}</span></button></td>`
        + `</tr>`;
    }).join('');
  }

  function renderSettings() {
    if (!settings || settingsDirty) return;
    $<HTMLInputElement>('cs-repo').value = settings.repo || '';
    $<HTMLInputElement>('cs-pinned').value = settings.pinned_version || '';
    $<HTMLInputElement>('cs-mirror').value = settings.mirror || '';
    $<HTMLInputElement>('cs-mtu').value = String(settings.default_mtu || 1360);
    $<HTMLSelectElement>('cs-log').value = settings.log_level || 'info';
    $<HTMLInputElement>('cs-autoheal').checked = !!settings.auto_heal;
  }

  // ---------- Modal Helpers ----------

  function populateCarrierAndPresetOptions() {
    const carrierSel = $<HTMLSelectElement>('t-carrier');
    const prevCarrier = carrierSel.value;
    const carriers = capabilities?.carriers || [];
    carrierSel.innerHTML = `<option value="auto">${esc(t('wt.modal.carrier_auto'))}</option>`
      + carriers.map(c => `<option value="${esc(c.name)}">${esc(c.name)} — ${esc(c.category)} (${esc(c.stability)})</option>`).join('');
    if (prevCarrier && Array.from(carrierSel.options).some(o => o.value === prevCarrier)) carrierSel.value = prevCarrier;

    const presetSel = $<HTMLSelectElement>('t-preset');
    const prevPreset = presetSel.value;
    const presets = capabilities?.presets || ['rst-fast', 'cf', 'mci', 'irancell', 'blackout', 'low-churn', 'stealth', 'plain'];
    presetSel.innerHTML = `<option value="">${esc(t('wt.modal.preset_none'))}</option>`
      + presets.map(p => `<option value="${esc(p)}">${esc(p)}</option>`).join('');
    if (prevPreset && Array.from(presetSel.options).some(o => o.value === prevPreset)) presetSel.value = prevPreset;
  }

  function updateCarrierHints() {
    const carrierName = $<HTMLSelectElement>('t-carrier').value;
    const cap = capabilities?.carriers?.find(c => c.name === carrierName);
    const hint = $('t-carrier-hint');
    const revInput = $<HTMLInputElement>('t-reverse');
    const revHint = $('t-reverse-hint');
    if (cap) {
      hint.textContent = t('wt.modal.carrier_meta', { category: cap.category, stability: cap.stability, mtu: cap.default_mtu }) + ' · ' + cap.description;
      if (!cap.supports_reverse) {
        revInput.checked = false;
        revInput.disabled = true;
        revHint.textContent = t('wt.modal.reverse_unsupported');
      } else {
        revInput.disabled = false;
        revHint.textContent = t('wt.modal.reverse_hint');
      }
    } else {
      hint.textContent = '';
      revInput.disabled = false;
      revHint.textContent = t('wt.modal.reverse_hint');
    }
  }

  function populateNodeDropdowns(purpose: 'edge_traffic' | 'mgmt', presetEntry?: number, presetExit?: number) {
    const entrySel = $<HTMLSelectElement>('t-entry');
    const exitSel = $<HTMLSelectElement>('t-exit');
    const isMgmt = purpose === 'mgmt';
    const enabledNodes = nodes.filter(n =>
      (n.enabled && (n.local || n.joined)) ||
      (presetEntry !== undefined && n.id === presetEntry) ||
      (presetExit !== undefined && n.id === presetExit),
    );

    $('t-mgmt-entry-hint').hidden = !isMgmt;
    $('t-bond-row').hidden = isMgmt;
    $('t-mtu-field').hidden = isMgmt;

    if (isMgmt) {
      entrySel.innerHTML = `<option value="0">${esc(t('wt.panel_host'))}</option>`;
      entrySel.value = '0';
      entrySel.disabled = true;

      const remoteNodes = enabledNodes.filter(n => !n.local);
      exitSel.innerHTML = remoteNodes.length
        ? remoteNodes.map(n => `<option value="${n.id}">${esc(n.name)} (${esc(n.addr)})</option>`).join('')
        : `<option value="">${esc(t('wt.modal.no_nodes'))}</option>`;
      exitSel.disabled = !!editingTunnel;
      if (presetExit && Array.from(exitSel.options).some(o => o.value === String(presetExit))) {
        exitSel.value = String(presetExit);
      }
      return;
    }

    entrySel.disabled = !!editingTunnel;
    exitSel.disabled = !!editingTunnel;

    const buildGrouped = (primary: NodeSummary[], secondary: NodeSummary[]) => {
      if (!primary.length && !secondary.length) {
        return `<option value="">${esc(t('wt.modal.no_nodes'))}</option>`;
      }
      const opt = (n: NodeSummary) => `<option value="${n.id}">${esc(n.local ? `${n.name} (${t('wt.panel_host')})` : `${n.name} (${n.addr})`)}${n.wt_entry || n.wt_exit ? '' : ''}</option>`;
      let html = '';
      if (primary.length) html += `<optgroup label="${esc(t('wt.modal.group_eligible'))}">${primary.map(opt).join('')}</optgroup>`;
      if (secondary.length) html += `<optgroup label="${esc(t('wt.modal.group_other'))}">${secondary.map(opt).join('')}</optgroup>`;
      return html;
    };

    const entryPrimary = enabledNodes.filter(n => n.wt_entry || n.local);
    const entryOther = enabledNodes.filter(n => !n.wt_entry && !n.local);
    entrySel.innerHTML = buildGrouped(entryPrimary, entryOther);

    const exitPrimary = enabledNodes.filter(n => n.wt_exit);
    const exitOther = enabledNodes.filter(n => !n.wt_exit);
    exitSel.innerHTML = buildGrouped(exitPrimary, exitOther);

    if (presetEntry && Array.from(entrySel.options).some(o => o.value === String(presetEntry))) {
      entrySel.value = String(presetEntry);
    }
    if (presetExit && Array.from(exitSel.options).some(o => o.value === String(presetExit))) {
      exitSel.value = String(presetExit);
    } else if (exitSel.value === entrySel.value) {
      const diff = Array.from(exitSel.options).find(o => o.value && o.value !== entrySel.value);
      if (diff) exitSel.value = diff.value;
    }
  }

  function openTunnelModal(tun: WatTunnel | null) {
    editingTunnel = tun;
    populateCarrierAndPresetOptions();

    $('t-modal-title').textContent = t(tun ? 'wt.modal.edit_title' : 'wt.modal.create_title');
    $('t-save').textContent = t(tun ? 'wt.modal.save_edit' : 'wt.modal.save_create');
    $<HTMLInputElement>('t-enabled').checked = tun ? tun.enabled : true;
    $<HTMLInputElement>('t-name').value = tun ? tun.name : '';

    const purpose: 'edge_traffic' | 'mgmt' = tun ? tun.purpose : 'edge_traffic';
    const purposeSel = $<HTMLSelectElement>('t-purpose');
    purposeSel.value = purpose;
    purposeSel.disabled = !!tun;
    $('t-purpose-lock').hidden = !tun;

    populateNodeDropdowns(purpose, tun?.entry_node_id, tun?.exit_node_id);

    const carrierSel = $<HTMLSelectElement>('t-carrier');
    const cVal = tun?.carrier || 'auto';
    if (!Array.from(carrierSel.options).some(o => o.value === cVal)) {
      carrierSel.insertAdjacentHTML('beforeend', `<option value="${esc(cVal)}">${esc(cVal)}</option>`);
    }
    carrierSel.value = cVal;
    updateCarrierHints();

    const adv = (tun?.advanced && typeof tun.advanced === 'object') ? tun.advanced : {};
    $<HTMLInputElement>('t-reverse').checked = !!tun?.reverse_mode;
    $<HTMLSelectElement>('t-bond').value = tun?.bond_mode || '';
    $<HTMLSelectElement>('t-preset').value = String(adv.preset || '');
    $<HTMLInputElement>('t-port').value = tun && tun.transport_port ? String(tun.transport_port) : '';
    $<HTMLInputElement>('t-mtu').value = String(tun?.wg_mtu || settings?.default_mtu || 1360);
    $<HTMLInputElement>('t-sni').value = String(adv.sni || '');
    $<HTMLInputElement>('t-host').value = String(adv.host || '');
    $<HTMLInputElement>('t-path').value = String(adv.path || '');
    $<HTMLInputElement>('t-fp').value = String(adv.fingerprint || '');
    $<HTMLInputElement>('t-fakesni').value = String(adv.fake_sni || '');

    const hasAdvanced = !!(tun && (tun.reverse_mode || tun.bond_mode || tun.transport_port || adv.preset || adv.sni || adv.host || adv.path || adv.fingerprint || adv.fake_sni));
    $<HTMLDetailsElement>('t-adv-details').open = hasAdvanced;

    const deployBox = $('t-deploy-box');
    if (tun && tun.deploy_stages && tun.deploy_stages.length > 0) {
      deployBox.innerHTML = renderDeployStagesHTML(tun.deploy_stages, tun.last_error || undefined);
      deployBox.hidden = false;
    } else {
      deployBox.innerHTML = '';
      deployBox.hidden = true;
    }

    openModal('m-tunnel');
  }

  function renderLogsViewer() {
    const errEl = $('l-err');
    const viewer = $('l-viewer');
    if (!logsData) {
      errEl.hidden = true;
      viewer.textContent = t('common.loading');
      return;
    }
    if (activeLogsTab === 'entry') {
      if (logsData.entry_error) {
        errEl.innerHTML = icon('i-alert', 'icon-16') + `<div class="mono" dir="ltr">${esc(t('wt.logs.error_prefix') + logsData.entry_error)}</div>`;
        errEl.hidden = false;
      } else {
        errEl.hidden = true;
      }
      viewer.textContent = formatLogLines(logsData.entry);
    } else if (activeLogsTab === 'exit') {
      if (logsData.exit_error) {
        errEl.innerHTML = icon('i-alert', 'icon-16') + `<div class="mono" dir="ltr">${esc(t('wt.logs.error_prefix') + logsData.exit_error)}</div>`;
        errEl.hidden = false;
      } else {
        errEl.hidden = true;
      }
      viewer.textContent = formatLogLines(logsData.exit);
    } else {
      errEl.hidden = true;
      viewer.textContent = formatEventLines(logsData.events);
    }
    viewer.scrollTop = viewer.scrollHeight;
  }

  async function fetchTunnelLogs() {
    if (!logsTunnelId) return;
    logsData = await get<TunnelLogsResponse>(`wattunnel/tunnels/${logsTunnelId}/logs?limit=200`);
    renderLogsViewer();
  }

  // ---------- Data Loaders ----------

  async function loadOverviewAndTunnels() {
    const [ov, tuns] = await Promise.all([
      get<OverviewResponse>('wattunnel/overview'),
      get<WatTunnel[]>('wattunnel/tunnels'),
    ]);
    overview = ov;
    tunnels = tuns || [];
    renderOverview();
    renderTunnels();
  }

  async function loadExits() {
    exits = (await get<ExitServer[]>('wattunnel/exits')) || [];
    renderExits();
  }

  async function loadCoreTab() {
    const [cs, st] = await Promise.all([
      get<CoreStatusResponse>('wattunnel/core/status'),
      get<CoreSettings>('wattunnel/settings'),
    ]);
    coreStatus = cs;
    settings = st;
    renderOverview();
    renderCoreTargets();
    renderReleases();
    renderSettings();
  }

  async function loadAll() {
    if (refreshing) return;
    refreshing = true;
    try {
      const [ov, tuns, ns, caps, ex, cs, st] = await Promise.all([
        get<OverviewResponse>('wattunnel/overview'),
        get<WatTunnel[]>('wattunnel/tunnels'),
        get<NodeSummary[]>('nodes'),
        capabilities ? Promise.resolve(capabilities) : get<CapabilitiesResponse>('wattunnel/capabilities'),
        get<ExitServer[]>('wattunnel/exits'),
        get<CoreStatusResponse>('wattunnel/core/status'),
        get<CoreSettings>('wattunnel/settings'),
      ]);
      overview = ov;
      tunnels = tuns || [];
      nodes = ns || [];
      capabilities = caps;
      exits = ex || [];
      coreStatus = cs;
      settings = st;
      renderOverview();
      renderTunnels();
      renderExits();
      renderCoreTargets();
      renderReleases();
      renderSettings();
    } finally {
      refreshing = false;
    }
  }

  async function smartTick() {
    if (document.hidden || refreshing) return;
    try {
      if (activeTab === 'overview') {
        await loadOverviewAndTunnels();
      } else if (activeTab === 'tunnels') {
        await loadOverviewAndTunnels();
      } else if (activeTab === 'exits') {
        await loadExits();
      }
    } catch { /* keep last known state on transient poll failure */ }
  }

  function startRefreshLoop() {
    if (refreshTimer) window.clearInterval(refreshTimer);
    refreshTimer = window.setInterval(() => { void smartTick(); }, 10000);
    updateRefreshIndicator();
  }

  // ---------- Event Wiring ----------

  $('wt-tabs').addEventListener('click', e => {
    const btn = (e.target as HTMLElement).closest<HTMLElement>('[data-tab]');
    if (!btn) return;
    setTab(btn.getAttribute('data-tab') as TabKey);
  });

  $('wt-refresh').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    await loadAll();
  }).catch(fail));

  $('wt-create-top').addEventListener('click', () => openTunnelModal(null));
  $('wt-create-btn').addEventListener('click', () => openTunnelModal(null));

  document.querySelectorAll<HTMLElement>('[data-tfilter]').forEach(btn => {
    btn.addEventListener('click', () => {
      tunnelFilter = btn.getAttribute('data-tfilter') as 'all' | 'edge_traffic' | 'mgmt';
      document.querySelectorAll('[data-tfilter]').forEach(b => b.classList.toggle('on', b === btn));
      renderTunnels();
    });
  });

  $<HTMLSelectElement>('t-purpose').addEventListener('change', e => {
    const p = (e.currentTarget as HTMLSelectElement).value as 'edge_traffic' | 'mgmt';
    populateNodeDropdowns(p);
  });

  $<HTMLSelectElement>('t-carrier').addEventListener('change', () => updateCarrierHints());

  $('t-save').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const name = $<HTMLInputElement>('t-name').value.trim();
    if (!name) throw new Error(t('wt.modal.err_name_required'));

    const purpose = $<HTMLSelectElement>('t-purpose').value as 'edge_traffic' | 'mgmt';
    const entryId = purpose === 'mgmt' ? 0 : Number($<HTMLSelectElement>('t-entry').value);
    const exitId = Number($<HTMLSelectElement>('t-exit').value);

    if (purpose === 'mgmt') {
      if (!exitId || exitId < 1) throw new Error(t('wt.modal.err_nodes_required'));
    } else {
      if (!entryId || !exitId || entryId === exitId) throw new Error(t('wt.modal.err_nodes_required'));
    }

    const mtu = Number($<HTMLInputElement>('t-mtu').value || 1360);
    if (purpose === 'edge_traffic' && (mtu < 1280 || mtu > 1420)) {
      throw new Error(t('wt.modal.err_mtu_range'));
    }

    const nm = nodeMap();
    const entryNode = nm.get(entryId);
    const exitNode = nm.get(exitId);
    const needsAutoRole = purpose === 'edge_traffic' && !!(
      (entryNode && !entryNode.local && !entryNode.wt_entry) ||
      (exitNode && !exitNode.local && !exitNode.wt_exit)
    );

    const payload = buildTunnelPayload({
      name,
      enabled: $<HTMLInputElement>('t-enabled').checked,
      purpose,
      entry_node_id: entryId,
      exit_node_id: exitId,
      carrier: $<HTMLSelectElement>('t-carrier').value || 'auto',
      reverse_mode: $<HTMLInputElement>('t-reverse').checked,
      bond_mode: $<HTMLSelectElement>('t-bond').value,
      transport_port: Number($<HTMLInputElement>('t-port').value || 0),
      wg_mtu: mtu,
      preset: $<HTMLSelectElement>('t-preset').value,
      sni: $<HTMLInputElement>('t-sni').value,
      host: $<HTMLInputElement>('t-host').value,
      path: $<HTMLInputElement>('t-path').value,
      fingerprint: $<HTMLInputElement>('t-fp').value,
      fake_sni: $<HTMLInputElement>('t-fakesni').value,
      auto_enable_roles: needsAutoRole,
    }, editingTunnel?.advanced ?? undefined);

    const deployBox = $('t-deploy-box');
    deployBox.hidden = false;
    deployBox.innerHTML = `<div class="callout">${icon('i-refresh', 'icon-16')}<div>${esc(t('wt.modal.provisioning'))}</div></div>`;

    try {
      const res = editingTunnel
        ? await put<WatTunnel>(`wattunnel/tunnels/${editingTunnel.id}`, payload)
        : await post<WatTunnel>('wattunnel/tunnels', payload);
      if (res.deploy_stages && res.deploy_stages.length > 0) {
        deployBox.innerHTML = renderDeployStagesHTML(res.deploy_stages);
      } else {
        deployBox.hidden = true;
      }
      toast(t(editingTunnel ? 'wt.modal.toast_updated' : 'wt.modal.toast_created', { name: res.name }));
      editingTunnel = res;
      await loadAll();
    } catch (err) {
      if (err instanceof ApiError && Array.isArray(err.data?.deploy_stages) && err.data.deploy_stages.length > 0) {
        deployBox.innerHTML = renderDeployStagesHTML(err.data.deploy_stages, err.message);
      } else {
        deployBox.innerHTML = `<div class="callout err">${icon('i-alert', 'icon-16')}<div><div class="mono" dir="ltr">${esc(err instanceof Error ? err.message : String(err))}</div></div></div>`;
      }
      fail(err);
      await loadAll().catch(() => {});
    }
  }));

  // Tunnel table row actions
  $('wt-tunnels-rows').addEventListener('change', async e => {
    const inp = (e.target as HTMLElement).closest<HTMLInputElement>('[data-wt-toggle]');
    if (!inp) return;
    const id = Number(inp.getAttribute('data-wt-toggle'));
    const tun = tunnels.find(x => x.id === id);
    const enabled = inp.checked;
    inp.disabled = true;
    try {
      await post(`wattunnel/tunnels/${id}/toggle`, { enabled });
      toast(t(enabled ? 'wt.tunnels.toast_enabled' : 'wt.tunnels.toast_disabled', { name: tun?.name || `#${id}` }));
      await loadAll();
    } catch (err) {
      inp.checked = !enabled;
      fail(err);
    } finally {
      inp.disabled = false;
    }
  });

  $('wt-tunnels-rows').addEventListener('click', async e => {
    const el = e.target as HTMLElement;

    const restartBtn = el.closest<HTMLElement>('[data-wt-restart]');
    if (restartBtn) {
      const id = Number(restartBtn.getAttribute('data-wt-restart'));
      const tun = tunnels.find(x => x.id === id);
      busy(restartBtn, async () => {
        await post(`wattunnel/tunnels/${id}/restart`);
        toast(t('wt.tunnels.toast_restarted', { name: tun?.name || `#${id}` }));
        await loadAll();
      }).catch(fail);
      return;
    }

    const testBtn = el.closest<HTMLElement>('[data-wt-test]');
    if (testBtn) {
      const id = Number(testBtn.getAttribute('data-wt-test'));
      const tun = tunnels.find(x => x.id === id);
      busy(testBtn, async () => {
        try {
          const r = await post<any>(`wattunnel/tunnels/${id}/test`);
          const parts: string[] = [];
          if (r?.exit_ip) parts.push(r.exit_ip);
          if (typeof r?.latency_ms === 'number' && r.latency_ms > 0) parts.push(`${Math.round(r.latency_ms)} ms`);
          toast(t('wt.tunnels.toast_test_ok', { name: tun?.name || `#${id}`, detail: parts.join(' · ') || 'OK' }));
        } catch (err) {
          toast(t('wt.tunnels.toast_test_fail', { name: tun?.name || `#${id}`, error: err instanceof Error ? err.message : String(err) }), 'err');
        }
        await loadAll();
      });
      return;
    }

    const editBtn = el.closest<HTMLElement>('[data-wt-edit]');
    if (editBtn) {
      const id = Number(editBtn.getAttribute('data-wt-edit'));
      const tun = tunnels.find(x => x.id === id);
      if (tun) openTunnelModal(tun);
      return;
    }

    const logsBtn = el.closest<HTMLElement>('[data-wt-logs]');
    if (logsBtn) {
      const id = Number(logsBtn.getAttribute('data-wt-logs'));
      const tun = tunnels.find(x => x.id === id);
      logsTunnelId = id;
      logsTunnelName = tun?.name || `#${id}`;
      logsData = null;
      activeLogsTab = 'entry';
      $('l-modal-title').textContent = t('wt.logs.title', { name: logsTunnelName });
      $('l-tabs').querySelectorAll('button').forEach(b => b.classList.toggle('on', b.getAttribute('data-ltab') === 'entry'));
      renderLogsViewer();
      openModal('m-logs');
      fetchTunnelLogs().catch(fail);
      return;
    }

    const delBtn = el.closest<HTMLElement>('[data-wt-del]');
    if (delBtn) {
      const id = Number(delBtn.getAttribute('data-wt-del'));
      const tun = tunnels.find(x => x.id === id);
      const name = tun?.name || `#${id}`;
      const ok = await confirmBox(t('wt.tunnels.delete_title', { name }), esc(t('wt.tunnels.delete_body')), t('common.delete'), true);
      if (!ok) return;
      try {
        await del(`wattunnel/tunnels/${id}`);
        toast(t('wt.tunnels.toast_deleted', { name }));
        await loadAll();
      } catch (err) {
        if (err instanceof ApiError && err.status === 409) {
          const forceOk = await confirmBox(
            t('wt.tunnels.delete_force_title', { name }),
            esc(t('wt.tunnels.delete_force_body')),
            t('wt.tunnels.delete_force_btn'),
            true,
          );
          if (!forceOk) return;
          try {
            await del(`wattunnel/tunnels/${id}?force=1`);
            toast(t('wt.tunnels.toast_deleted', { name }));
            await loadAll();
          } catch (err2) { fail(err2); }
        } else {
          fail(err);
        }
      }
    }
  });

  // Logs modal controls
  $('l-tabs').addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest<HTMLElement>('[data-ltab]');
    if (!b) return;
    activeLogsTab = b.getAttribute('data-ltab') as 'entry' | 'exit' | 'events';
    $('l-tabs').querySelectorAll('button').forEach(x => x.classList.toggle('on', x === b));
    renderLogsViewer();
  });
  $('l-refresh').addEventListener('click', e => busy(e.currentTarget as HTMLElement, () => fetchTunnelLogs()).catch(fail));
  $('l-copy').addEventListener('click', async () => {
    await copyText($('l-viewer').textContent || '');
    toast(t('wt.logs.copied'));
  });

  // Diagnostics controls
  $<HTMLSelectElement>('d-type').addEventListener('change', e => {
    const isSpeed = (e.currentTarget as HTMLSelectElement).value === 'speedtest';
    $('d-speed-dir-wrap').hidden = !isSpeed;
    $('d-speed-mb-wrap').hidden = !isSpeed;
  });

  $('d-run').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const tunnelId = Number($<HTMLSelectElement>('d-tunnel').value);
    if (!tunnelId) return;
    const type = $<HTMLSelectElement>('d-type').value;
    const body: Record<string, any> = { tunnel_id: tunnelId, type };
    if (type === 'speedtest') {
      body.dir = $<HTMLSelectElement>('d-speed-dir').value || 'down';
      body.mb = Math.max(1, Math.min(256, Number($<HTMLInputElement>('d-speed-mb').value) || 8));
    }
    $('d-result-pill').innerHTML = '';
    $('d-result-body').innerHTML = `<div class="callout">${icon('i-refresh', 'icon-16')}<div>${esc(t('wt.diag.running'))}</div></div>`;
    try {
      const data = await post<any>('wattunnel/diagnostics', body);
      lastDiagResult = { tunnelId, type, data };
    } catch (err) {
      lastDiagResult = { tunnelId, type, error: err instanceof Error ? err.message : String(err) };
    }
    renderDiagnosticResult();
  }));

  // Core Management controls
  $<HTMLSelectElement>('c-target').addEventListener('change', () => {
    const cur = selectedCoreTarget();
    $<HTMLButtonElement>('c-rollback').disabled = !cur.core?.has_rollback;
    renderReleases();
  });

  $('c-fetch-releases').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    releases = (await get<ReleaseItem[]>('wattunnel/core/releases')) || [];
    renderReleases();
  }).catch(fail));

  $('c-releases-rows').addEventListener('click', e => {
    const btn = (e.target as HTMLElement).closest<HTMLElement>('[data-core-install]');
    if (!btn) return;
    const version = btn.getAttribute('data-core-install')!;
    const cur = selectedCoreTarget();
    busy(btn, async () => {
      await post('wattunnel/core/install', { target: cur.target, node_id: cur.node_id, version });
      toast(t('wt.core.toast_installed', { version, target: cur.label }));
      await loadCoreTab();
    }).catch(fail);
  });

  $('c-rollback').addEventListener('click', async e => {
    const cur = selectedCoreTarget();
    const rbVer = cur.core?.rollback_version || '?';
    const ok = await confirmBox(
      t('wt.core.rollback_confirm_title', { target: cur.label }),
      esc(t('wt.core.rollback_confirm_body', { version: rbVer })),
      t('wt.core.rollback_btn'),
      true,
    );
    if (!ok) return;
    busy(e.currentTarget as HTMLElement, async () => {
      const st = await post<CoreStatus>('wattunnel/core/rollback', { target: cur.target, node_id: cur.node_id });
      toast(t('wt.core.toast_rolled_back', { target: cur.label, version: st.version || rbVer }));
      await loadCoreTab();
    }).catch(fail);
  });

  $('c-upload-btn').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const inp = $<HTMLInputElement>('c-upload-file');
    const file = inp.files && inp.files[0];
    if (!file) throw new Error(t('wt.core.upload_err_file'));
    const cur = selectedCoreTarget();
    const fd = new FormData();
    fd.append('file', file);
    fd.append('target', cur.target);
    fd.append('node_id', String(cur.node_id));
    const sha = $<HTMLInputElement>('c-upload-sha').value.trim();
    if (sha) fd.append('sha256', sha);
    const st = await post<CoreStatus>('wattunnel/core/upload', fd);
    toast(t('wt.core.toast_uploaded', { version: st.version || 'OK', target: cur.label }));
    inp.value = '';
    $<HTMLInputElement>('c-upload-sha').value = '';
    await loadCoreTab();
  }).catch(fail));

  for (const id of ['cs-repo', 'cs-pinned', 'cs-mirror', 'cs-mtu', 'cs-log', 'cs-autoheal']) {
    const el = $(id);
    if (el) {
      el.addEventListener('input', () => { settingsDirty = true; });
      el.addEventListener('change', () => { settingsDirty = true; });
    }
  }

  $('c-settings-save').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const body: CoreSettings = {
      enabled: settings ? settings.enabled : true,
      repo: $<HTMLInputElement>('cs-repo').value.trim(),
      pinned_version: $<HTMLInputElement>('cs-pinned').value.trim(),
      mirror: $<HTMLInputElement>('cs-mirror').value.trim(),
      default_mtu: Number($<HTMLInputElement>('cs-mtu').value) || 1360,
      log_level: $<HTMLSelectElement>('cs-log').value || 'info',
      auto_heal: $<HTMLInputElement>('cs-autoheal').checked,
    };
    settings = await put<CoreSettings>('wattunnel/settings', body);
    settingsDirty = false;
    toast(t('wt.core.toast_settings_saved'));
    renderSettings();
  }).catch(fail));

  // Visibility-aware smart refresh
  document.addEventListener('visibilitychange', () => {
    updateRefreshIndicator();
    if (!document.hidden) void smartTick();
  });

  // Re-render dynamic tables/labels cleanly on EN <-> FA language switch
  window.addEventListener('dns-ui:lang', () => {
    updateRefreshIndicator();
    renderOverview();
    renderTunnels();
    renderExits();
    renderDiagnosticResult();
    renderCoreTargets();
    renderReleases();
  });

  // Support hash deep-linking (#tunnels, #exits, #diagnostics, #core)
  const hashTab = location.hash.slice(1) as TabKey;
  if (['overview', 'tunnels', 'exits', 'diagnostics', 'core'].includes(hashTab)) {
    setTab(hashTab);
  }

  void loadAll().then(() => {
    startRefreshLoop();
  });
}

if (typeof window !== 'undefined' && typeof document !== 'undefined' && document.getElementById('wt-tabs')) {
  start(async () => { runPage(); });
}
