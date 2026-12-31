import { renderRail, $, busy, bytes, closeModals, confirmBox, copyText, dateOnly, dateTime, del, duration, esc, fail, flag, fmt, get, icon, isSuperadmin, openModal, patch, post, put, spark, start, status, toast } from '../common';
import { t } from '../i18n';
import { type NodeDNSFields, openNodeDNS, renderNodeDNSCard } from '../node-dns-upstreams';

interface Port { proto: string; from: number; to?: number }
interface SysStats { cpu_pct: number; mem_used: number; mem_total: number; disk_used: number; disk_total: number; load1: number }
interface XrayLive { installed: boolean; version: string; running: boolean; active_tag: string; error?: string; tun_up?: boolean }
const mg = (key: string) => t('nodes.management.' + key);
function managementError(error: string): string {
  const keys: Record<string, string> = {
    'timeout': 'timeout', 'request timed out': 'timeout', 'context deadline exceeded': 'timeout',
    'authentication failed': 'auth_failed', 'connection failed': 'connection_failed', 'node request failed': 'failed',
    'client certificate not requested': 'unverified', 'missing node version': 'missing_version',
    'diagnostics already running or capacity reached': 'busy',
  };
  return Object.prototype.hasOwnProperty.call(keys, error) ? mg(keys[error]) : error;
}
interface Live {
  health_state: string; reachable: boolean; traffic_eligible: boolean;
  status: string; last_seen: number; latency_ms: number; error?: string; version?: string; started?: number;
  addrs?: string[]; open: number; l4_maps: number; spark: number[]; synced: boolean;
  updating?: boolean; update_error?: string; docker?: boolean; sys?: SysStats; xray?: XrayLive;
  geo_version?: string; dns_running?: boolean; dns_total?: number;
}
interface NodeEdgeAffinityStatus {
  preferred_edge_id?: number;
  preferred_edge_name?: string;
  preferred_edge_addr?: string;
  preferred_edge_status?: 'active' | 'disabled' | 'draining' | 'offline' | 'unhealthy' | 'not_found' | 'none' | string;
  active: boolean;
  failover_active: boolean;
  fallback_edge_id?: number;
  fallback_edge_name?: string;
  override_count?: number;
}
interface NodePoolSummary {
  total_ips: number;
  primary_included: boolean;
  primary_groups: number;
  extra_ips: number;
  used_ips: number;
  free_ips: number;
  total_groups: number;
  shared_port_groups: number;
  recommended_pool_size: string;
  sizing_hint?: 'direct_only' | 'compact_28' | 'oversized' | string;
}
interface NodeGREConfig {
  mode?: string;
  interface?: string;
  panel_outer_ip?: string;
  node_outer_ip?: string;
  panel_inner_ip?: string;
  node_inner_ip?: string;
  prefix_len?: number;
  mtu?: number;
  ttl?: number;
  key?: number;
  mss?: number;
  fallback_mode?: string;
}
interface GREStageResult {
  stage: string;
  label: string;
  status: 'ok' | 'failed' | 'skipped' | 'rolled_back' | 'running' | string;
  duration_ms?: number;
  message?: string;
  error?: string;
}
interface NodeGREState {
  status?: string;
  last_action?: string;
  last_attempt_at?: number;
  last_success_at?: number;
  last_error?: string;
  hint?: string;
  latency_ms?: number;
  mtu_verified?: boolean;
  stages?: GREStageResult[];
}
interface GREPreflightResult {
  ok: boolean;
  os: string;
  mode: string;
  has_ip_binary: boolean;
  has_modprobe: boolean;
  kernel_module_loaded: boolean;
  ipv6_enabled: boolean;
  can_manage_links: boolean;
  warnings?: string[];
  errors?: string[];
}
interface GREInterfaceStatus {
  interface: string;
  exists: boolean;
  up: boolean;
  oper_state?: string;
  mtu?: number;
  addrs?: string[];
  rx_bytes?: number;
  tx_bytes?: number;
  rx_packets?: number;
  tx_packets?: number;
  error?: string;
}
interface NodeGREStatusResponse {
  configured: boolean;
  committed?: Record<string, unknown>;
  staged?: Record<string, unknown>;
  staged_expires_at?: number;
  interface: GREInterfaceStatus;
  preflight: GREPreflightResult;
  error?: string;
}
interface GREGetResponse {
  node_id: number;
  mgmt_mode: string;
  config: NodeGREConfig;
  state: NodeGREState;
  panel_status: GREInterfaceStatus;
  panel_preflight: Record<string, GREPreflightResult>;
  node_reachable: boolean;
  node_unsupported: boolean;
  node_status?: NodeGREStatusResponse | null;
  node_error?: string;
  detected_panel_v4?: string;
  detected_panel_v6?: string;
  defaults: Record<string, NodeGREConfig>;
}
interface GREApplyResponse {
  ok: boolean;
  mgmt_mode?: string;
  config?: NodeGREConfig;
  state?: NodeGREState;
  stages?: GREStageResult[];
  error?: string;
  hint?: string;
}
interface WTStage { stage: string; status: string; duration_ms?: number; message?: string }
interface WTState {
  status?: string; active?: boolean; latency_ms?: number; last_verified_at?: number;
  last_error?: string; stages?: WTStage[];
}
interface WTRuntime { running: boolean; state: string; last_error?: string }
interface WTManagement {
  mgmt_mode: string;
  mgmt_wt: { tunnel_id?: number; carrier?: string; reverse?: boolean; transport_port?: number; fallback_mode?: string; advanced?: unknown };
  mgmt_wt_state: WTState;
  local?: WTRuntime;
  remote?: { staged_expires_at?: number; runtime_status?: WTRuntime; error?: string };
  error?: string;
}
const wtText = (en: string, fa: string) => document.documentElement.lang === 'fa' ? fa : en;

const availabilityWindows = ['24h', '7d', '30d'] as const;
interface Node extends NodeDNSFields {
  availability?: Record<typeof availabilityWindows[number], { percent: number; samples: number; expected: number }>;
  id: number; name: string; local: boolean; enabled: boolean; drain?: boolean; addr: string; addr6: string; api_port: number;
  mgmt_settings?: { protocol?: string; [key: string]: string | number | undefined };
  mgmt_addr?: string; mgmt_port?: number; mgmt_mode?: string; mgmt_xray_tag?: string;
  wt_entry?: boolean; wt_exit?: boolean; mgmt_wt_state?: WTState;
  mgmt_gre?: NodeGREConfig; mgmt_gre_state?: NodeGREState;
  l7: boolean; l4: boolean; dns: boolean; xray: boolean; pool: string[];
  preferred_edge_id?: number; edge_overrides?: Record<string, number>;
  edge_affinity?: NodeEdgeAffinityStatus; pool_summary?: NodePoolSummary;
  cert_expires: number; join_expires: number; joined: boolean; cc: string; live: Live; traffic_24h: number;
  pool_use: Record<string, { group: string; ports: Port[] }[]>; detected: string[]; install?: string; install_docker?: string;
}
interface Diagnostics {
  ok: boolean; mode: 'direct' | 'xray' | 'gre4' | 'gre6' | 'wattunnel'; address: string;
  stage: string; error?: string;
  connect_ms?: number; tls_ms?: number; ttfb_ms?: number; total_ms: number;
  tls_version?: string; protocol?: string; mtls: boolean; status_code?: number;
}
interface Trace extends Pick<Diagnostics, 'protocol' | 'tls_version' | 'connect_ms' | 'tls_ms' | 'ttfb_ms' | 'total_ms' | 'status_code'> {
  timestamp: string; method: string; path: string; conn_reused: boolean; correlation_id: string; failure_stage: string;
  server_timings?: Record<string, number>; req_wire_bytes: number; resp_wire_bytes: number;
  direction?: string; size: number; compressed?: boolean;
}
interface HistoryReport {
  health_state: string; traffic_eligible: boolean; last_health_ok: number; last_sync_ok: number; last_poll_ok: number;
  sync_retry_count: number; next_sync_retry_at: number; recent_traces: Trace[];
}
interface Series {
  success_rate: number; reused_count: number; min_ms: number; avg_ms: number; max_ms: number;
  attempts: (Diagnostics & {conn_reused: boolean})[];
}
type TestResult = Diagnostics | Series | Record<'http1' | 'h2', Record<'repeated' | 'persistent', Series>>
  | {unsupported: boolean; attempts: Trace[]};
interface NodeLogLine { ts: number; level: string; comp: string; msg: string }
interface Release { tag: string; name: string; published_at: string; prerelease: boolean }

const PNAME: Record<string, string> = { tcp: 'TCP', udp: 'UDP', both: 'TCP+UDP' };
const portText = (p: Port) => PNAME[p.proto] + ' ' + p.from + (p.to && p.to !== p.from ? '-' + p.to : '');

function tr(key: string, fallback: string, vars?: Record<string, string | number>): string {
  const v = t(key, vars);
  return v && v !== key ? v : fallback;
}

function fmtMem(used: number, total: number): string {
  if (total >= 1073741824) return (used / 1073741824).toFixed(1) + '/' + (total / 1073741824).toFixed(1) + ' GB';
  return bytes(used) + '/' + bytes(total);
}

function sysHtml(s?: SysStats): string {
  if (!s) return '';
  const parts: string[] = [];
  parts.push('CPU <b>' + Math.round(s.cpu_pct) + '%</b>');
  if (s.mem_total > 0) parts.push('RAM <b>' + fmtMem(s.mem_used, s.mem_total) + '</b>');
  if (s.disk_total > 0) parts.push('Disk <b>' + Math.round((s.disk_used / s.disk_total) * 100) + '%</b>');
  if (!parts.length) return '';
  const tip = s.load1 > 0 ? ' title="Load average (1m): ' + s.load1.toFixed(2) + '"' : '';
  return '<div class="n-sys"' + tip + '>' + parts.join(' · ') + '</div>';
}

function isGREMode(m?: string): m is 'gre4' | 'gre6' {
  return m === 'gre4' || m === 'gre6';
}

function isGREConfigured(cfg?: NodeGREConfig | null): boolean {
  if (!cfg) return false;
  return !!(
    (cfg.mode && cfg.mode.trim())
    || (cfg.panel_outer_ip && cfg.panel_outer_ip.trim())
    || (cfg.node_outer_ip && cfg.node_outer_ip.trim())
    || (cfg.panel_inner_ip && cfg.panel_inner_ip.trim())
    || (cfg.node_inner_ip && cfg.node_inner_ip.trim())
  );
}

function managementModeLabel(mode?: string): string {
  if (mode === 'wattunnel') return 'WatTunnel';
  if (mode === 'gre4') return 'GRE4';
  if (mode === 'gre6') return 'GRE6';
  if (mode === 'xray') return tr('nodes.mgmt_xray', 'Via Panel Xray');
  return tr('nodes.mgmt_direct', 'Direct');
}

function greStatusLabel(st?: string): string {
  const s = st || 'unconfigured';
  return tr('nodes.gre_status_' + s, s);
}

function greStatusTone(st?: string): string {
  switch (st) {
    case 'active': return 'ok';
    case 'provisioning': return 'info';
    case 'degraded':
    case 'rolled_back': return 'warn';
    case 'failed': return 'err';
    default: return '';
  }
}

async function tunnelRequest<T>(method: string, path: string, body?: unknown): Promise<{ ok: boolean; status: number; data: T | null; errorText: string }> {
  const init: RequestInit = { method, headers: { 'X-DNS-UI': '1' }, credentials: 'same-origin' };
  if (body !== undefined) {
    (init.headers as Record<string, string>)['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const r = await fetch('api/v1/' + path, init);
  if (r.status === 401 && !location.pathname.endsWith('/login')) {
    location.href = 'login';
    throw new Error('sign in first');
  }
  const text = await r.text();
  let data: T | null = null;
  try { data = text ? JSON.parse(text) as T : null; } catch { /* not JSON */ }
  const errMsg = (data && typeof data === 'object' && 'error' in data && typeof (data as { error?: unknown }).error === 'string')
    ? String((data as { error?: string }).error)
    : (text || r.statusText);
  return { ok: r.ok, status: r.status, data, errorText: errMsg };
}

function meterClass(pct: number): string {
  if (pct >= 90) return 'err';
  if (pct >= 75) return 'warn';
  return '';
}

interface RollingUpdate {
  active: boolean; halted: boolean; halt_reason?: string; target_version?: string;
  started_at?: number; finished_at?: number;
  nodes: {
    node_id: number; name: string; status: string; reason?: string; reason_code?: string;
    from_version?: string; to_version?: string; rolled_back?: boolean;
  }[] | null;
}

const rollingTones = {
  queued: 'off', updating: 'info', verifying: 'info', completed: 'ok', rolled_back: 'error',
  failed: 'error', halted: 'error', skipped: 'off', unknown: 'off', active: 'info',
};
function rollingPill(status: string) {
  const phase = Object.prototype.hasOwnProperty.call(rollingTones, status) ? status as keyof typeof rollingTones : 'unknown';
  return '<span class="pill pill--' + rollingTones[phase] + '">' + esc(t('nodes.rolling.' + phase)) + '</span>';
}

function rollingReason(reason = '', code = '') {
  // Older panels send the skip reason as English text without a code.
  const key = code || reason.toLowerCase().replace(/ /g, '_');
  return tr('nodes.rolling.reason.' + key, reason || code);
}

export function renderRollingUpdate(state: RollingUpdate): string {
  const nodes = state.nodes || [];
  if (!state.active && !state.halted && !state.started_at && !nodes.length) return '';
  const rollback = nodes.some(n => n.rolled_back || n.status === 'rolled_back');
  const halted = state.halted || nodes.some(n => n.status === 'halted');
  // The backend prefixes the halt alert and remaining rows with the failed node's name.
  const halt = state.halt_reason || '';
  const failed = nodes.find(n => n.reason && halt === n.name + ': ' + n.reason);
  const haltText = failed ? failed.name + ': ' + rollingReason(failed.reason, failed.reason_code) : rollingReason(halt);
  const overall = halted ? 'halted' : rollback ? 'rolled_back' : nodes.some(n => n.status === 'failed') ? 'failed'
    : state.active ? 'active' : nodes.every(n => n.status === 'skipped') ? 'skipped' : 'completed';
  const version = (value: string) => '<bdi class="mono" dir="ltr">' + esc(value) + '</bdi>';
  const header = '<div class="rolling-row"><strong>' + esc(t('nodes.rolling.title')) + '</strong>'
    + (state.target_version ? '<span>' + esc(t('nodes.rolling.target')) + '</span>' + version(state.target_version) : '')
    + rollingPill(overall) + '</div>';
  const alert = halted || rollback
    ? '<div class="callout err rolling-alert" role="alert">' + icon('i-alert', 'icon-16') + '<div>'
      + (halted ? '<strong>' + esc(t('nodes.rolling.halted')) + '</strong> ' : '')
      + (rollback ? esc(t('nodes.rolling.rollback')) + ' ' : '')
      + '<bdi>' + esc(haltText) + '</bdi></div></div>' : '';
  const rows = nodes.map(n => {
    const phase = n.rolled_back ? 'rolled_back' : n.status === 'updated' ? 'completed' : n.status;
    const versions = [n.from_version, n.to_version].filter(Boolean).join(' → ');
    const reason = halt && n.reason === halt ? haltText : rollingReason(n.reason, n.reason_code);
    return '<li class="rolling-row"><bdi>' + esc(n.name || '#' + n.node_id) + '</bdi>'
      + (versions ? version(versions) : '') + rollingPill(phase)
      + (reason ? '<div class="rolling-reason" dir="auto">' + esc(reason) + '</div>' : '') + '</li>';
  });
  return header + alert + (rows.length ? '<ul class="rolling-list">' + rows.join('') + '</ul>' : '');
}

export function mountRollingUpdate() {
  const path = 'nodes/rolling-update';
  const button = $<HTMLButtonElement>('btn-rolling');
  const panel = $('rolling-status');
  let state: RollingUpdate | undefined;
  let polling = false, starting = false, unavailable = false;
  let generation = 0;
  let previous = '';
  button.hidden = false;

  function render() {
    button.disabled = starting || unavailable || !state || state.active;
    const html = (unavailable ? '<div class="callout warn">' + esc(t('nodes.rolling.unavailable')) + '</div>' : '')
      + (state ? renderRollingUpdate(state) : '');
    panel.hidden = !html;
    // Keep scroll position and avoid announcing unchanged polls.
    if (html !== previous) {
      panel.innerHTML = html;
      previous = html;
    }
  }
  async function refresh() {
    if (starting || polling) return;
    polling = true;
    const request = generation;
    try {
      const current = await get<RollingUpdate>(path);
      if (request !== generation) return;
      state = current;
      unavailable = false;
    } catch {
      if (request === generation) unavailable = true;
    } finally {
      polling = false;
      render();
    }
  }

  button.addEventListener('click', async () => {
    if (button.disabled) return;
    const confirmed = await confirmBox(t('nodes.rolling.title'), esc(t('nodes.rolling.confirm')), t('nodes.rolling.start'), false);
    if (!confirmed || button.disabled) return;
    generation++;
    starting = true;
    render();
    try {
      state = await post<RollingUpdate>(path);
      unavailable = false;
      toast(t(state.active ? 'nodes.rolling.started' : 'nodes.rolling.idle'));
    } catch (e) {
      fail(e);
      unavailable = true;
    } finally {
      starting = false;
      render();
    }
  });
  window.addEventListener('dns-ui:lang', render);
  return refresh;
}

start(async () => {
  let nodes: Node[] = [];
  const role = new URLSearchParams(location.search).get("role");
  let roleFilter: 'all' | 'dns' | 'edge' = role === 'dns' || role === 'edge' ? role : 'all';
  let statusFilter: '' | 'online' | 'down' | 'drain' | 'outdated' = '';
  let drawnOnce = false;
  const restartingIds = new Set<number>();

  const inp = (id: string) => $<HTMLInputElement>(id);
  const sel = (id: string) => $<HTMLSelectElement>(id);
  const nodeById = (id: number) => nodes.find(n => n.id === id);

  function isOutdated(n: Node): boolean {
    const panelVer = status ? status.version : '';
    return !n.local && !!n.live.version && !!panelVer && n.live.version !== panelVer;
  }

  function isUpdatable(n: Node): boolean {
    return isOutdated(n) && n.enabled && n.joined && n.live.status === 'ok' && !n.live.docker && !n.live.updating;
  }

  function isOnline(n: Node): boolean {
    return n.enabled && (n.local || n.joined) && n.live.status === 'ok';
  }

  function isDown(n: Node): boolean {
    return n.enabled && (n.live.status === 'down' || n.live.status === 'warn' || (!n.local && !n.joined));
  }

  function isControlPlane(n: Node): boolean {
    if (n.wt_entry || n.wt_exit) return false;
    if (n.local) return !n.dns && !n.l7 && !n.l4;
    return !n.dns && !n.l7 && !n.l4 && !n.xray;
  }

  function isEdgeOnly(n: Node): boolean {
    if (n.wt_entry || n.wt_exit) return !n.dns;
    if (n.local) return !n.dns && (n.l7 || n.l4);
    return !n.dns && (n.l7 || n.l4 || n.xray);
  }

  function wtPill(state?: WTState, unreachable = false): string {
    const status = unreachable ? 'degraded' : state?.status || (state?.active ? 'active' : 'unconfigured');
    const label = status === 'cleanup_failed' ? wtText('Cleanup failed', 'پاک‌سازی ناموفق') : greStatusLabel(status);
    const latency = state?.latency_ms != null ? ' · <bdi>' + state.latency_ms.toFixed(1) + ' ms</bdi>' : '';
    return '<span class="badge ' + (status === 'cleanup_failed' ? 'err' : greStatusTone(status)) + '">'
      + wtText('Mgmt', 'مدیریت') + ' · WatTunnel · ' + esc(label) + latency + '</span>';
  }

  function stateHtml(n: Node): string {
    const l = n.live;
    if (!n.enabled) return '<span class="st" style="color:var(--text-3)"><span class="dot"></span>' + esc(tr('common.disabled', 'Off')) + '</span>';
    if (!n.local && !n.joined) return '<span class="st" style="color:var(--warn)"><span class="dot dot--warn dot--live"></span>' + esc(tr('nodes.waiting_join', 'Waiting to join')) + '</span>';
    const tone = l.status === 'ok' ? 'ok' : l.status === 'warn' ? 'warn' : 'error';
    return '<span class="st" style="color:var(--' + tone + ')"><span class="dot dot--' + tone + ' dot--live"></span>'
      + esc(mg(l.health_state)) + '</span>';
  }

  function roleBadges(n: Node): string {
    const parts: string[] = [];
    if (isControlPlane(n)) {
      parts.push('<span class="badge role-cp">' + esc(tr('nodes.control_plane', 'Control Plane')) + '</span>');
    } else {
      if (n.dns) parts.push('<span class="badge role-dns">DNS</span>');
      if (n.xray) parts.push('<span class="badge role-ir">' + esc(tr('nodes.iran_tunnel', 'Iran Tunnel')) + '</span>');
      else if ((n.l7 || n.l4) && n.cc !== 'IR') parts.push('<span class="badge role-fd">' + esc(tr('nodes.foreign_direct', 'Foreign Direct')) + '</span>');
    }
    return parts.join('');
  }

  function edgeStatusLabel(st?: string): string {
    if (!st || st === 'none') return '';
    return tr('nodes.edge_status_' + st, st);
  }

  function edgeAffinityHtml(n: Node): string {
    if (!n.dns) return '';
    const aff = n.edge_affinity;
    if (!aff) return '';
    const hasPref = !!aff.preferred_edge_id;
    const ovCount = aff.override_count || 0;
    if (!hasPref && !ovCount) return '';

    const parts: string[] = [];
    if (hasPref) {
      const name = aff.preferred_edge_name || ('#' + aff.preferred_edge_id);
      const label = tr('nodes.edge_affinity_label', 'Edge');
      const stText = edgeStatusLabel(aff.preferred_edge_status);
      if (aff.active) {
        const tip = aff.preferred_edge_addr
          ? ' title="' + esc(tr('nodes.edge_affinity_active_tip', 'Preferred Edge affinity active ({addr})', { addr: aff.preferred_edge_addr })) + '"'
          : '';
        parts.push('<span class="aff-badge ok"' + tip + '>' + esc(label) + ': <bdi class="aff-name">' + esc(name) + '</bdi></span>');
      } else if (aff.failover_active) {
        const fbName = aff.fallback_edge_name || stText || tr('nodes.edge_affinity_default_fallback', 'default routing');
        const tipFallback = aff.fallback_edge_name || tr('nodes.edge_affinity_default_fallback', 'default routing');
        const tip = tr('nodes.edge_affinity_failover_tip', 'Preferred Edge {name} is {status}; failing over to {fallback}', {
          name,
          status: stText || 'unavailable',
          fallback: tipFallback,
        });
        parts.push(
          '<span class="aff-badge warn" title="' + esc(tip) + '">'
          + esc(label) + ': <bdi class="aff-name">' + esc(name) + '</bdi> ' + (document.documentElement.dir === 'rtl' ? '←' : '→') + ' '
          + esc(tr('nodes.edge_affinity_failover', 'Failover'))
          + ' (<bdi class="aff-name">' + esc(fbName) + '</bdi>)</span>',
        );
      } else {
        const tip = tr('nodes.edge_affinity_unavailable_tip', 'Preferred Edge {name} is {status}', {
          name,
          status: stText || 'unavailable',
        });
        parts.push(
          '<span class="aff-badge warn" title="' + esc(tip) + '">'
          + esc(label) + ': <bdi class="aff-name">' + esc(name) + '</bdi>'
          + (stText ? ' (' + esc(stText) + ')' : '')
          + '</span>',
        );
      }
    }
    if (ovCount > 0) {
      parts.push('<span class="aff-ov">' + esc(tr('nodes.edge_overrides_count', '+{count} group overrides', { count: ovCount })) + '</span>');
    }
    return '<div class="n-affinity">' + parts.join('') + '</div>';
  }

  function poolHtml(n: Node): string {
    const l = n.live;
    const ps = n.pool_summary;
    const maxShow = 4;
    let ipsHtml: string;
    if (!n.pool.length) {
      ipsHtml = ps?.primary_included
        ? '<span class="n-pool-meta">' + esc(tr('nodes.pool_primary_only', 'Primary IP only')) + '</span>'
        : esc(tr('common.none', 'none'));
    } else if (n.pool.length <= maxShow) {
      ipsHtml = '<span dir="ltr">' + n.pool.map(esc).join(', ') + '</span>';
    } else {
      const more = n.pool.length - maxShow;
      ipsHtml = '<span dir="ltr">' + n.pool.slice(0, maxShow).map(esc).join(', ') + '</span>'
        + '<span class="n-pool-more" title="' + esc(n.pool.join(', ')) + '">'
        + esc(tr('nodes.pool_more', '+{count} more', { count: more })) + '</span>';
    }
    const mapsHtml = l.l4_maps
      ? ' · ' + esc(tr('nodes.pool_l4_maps', '{count} client mappings', { count: l.l4_maps }))
      : '';

    let head = '';
    if ((n.l4 || ps) && ps) {
      let hintBadge = '';
      if (ps.sizing_hint === 'direct_only') {
        hintBadge = '<span class="badge" title="' + esc(tr('nodes.pool_hint_direct_tip', 'All current L4 groups use unique ports on the primary Edge IP; no extra pool IPs needed.')) + '">' + esc(tr('nodes.pool_hint_direct', 'Direct')) + '</span>';
      } else if (ps.sizing_hint === 'compact_28') {
        hintBadge = '<span class="badge ok" title="' + esc(tr('nodes.pool_hint_compact_28_tip', 'Compact /28 pool sizing ({rec}) for shared-port multi-destination services.', { rec: ps.recommended_pool_size || '/28' })) + '">' + esc(tr('nodes.pool_hint_compact_28', '/28 compact')) + '</span>';
      } else if (ps.sizing_hint === 'oversized') {
        hintBadge = '<span class="badge warn" title="' + esc(tr('nodes.pool_hint_oversized_tip', 'Pool has many unused IPs. Recommended compact size: {rec}.', { rec: ps.recommended_pool_size || '/28' })) + '">' + esc(tr('nodes.pool_hint_oversized', 'Oversized')) + '</span>';
      } else if (ps.sizing_hint) {
        hintBadge = '<span class="badge">' + esc(ps.sizing_hint) + '</span>';
      }
      const metaParts = [esc(tr('nodes.pool_used', '{used} / {total} IPs used', { used: ps.used_ips, total: ps.total_ips }))];
      if (ps.primary_groups > 0) {
        metaParts.push(esc(tr('nodes.pool_primary_groups', '{count} primary direct', { count: ps.primary_groups })));
      }
      head = '<div class="n-pool-head"><strong>' + esc(tr('nodes.pool_l4_label', 'L4 Pool')) + '</strong><span class="n-pool-meta">' + metaParts.join(' · ') + '</span>' + hintBadge + '</div>';
    }
    return '<div class="n-pool">' + head + '<div class="n-pool-ips">' + esc(tr('nodes.pool_ips', 'Pool IPs')) + ': ' + ipsHtml + mapsHtml + '</div></div>';
  }

  function availabilityHtml(n: Node): string {
    if (!n.enabled || (!n.local && !n.joined)) return '';
    const cells = availabilityWindows.map(window => {
      const row = n.availability?.[window];
      const value = row?.samples ? row.percent.toFixed(row.percent < 100 && row.percent > 99.99 ? 3 : 2) + '%' : '—';
      const coverage = row?.samples ? '<bdi dir="ltr">' + row.samples + '/' + row.expected + '</bdi>' : '—';
      return { label: esc(t('nodes.window.' + window)), value, coverage };
    });
    return '<table class="n-availability" title="' + esc(t('nodes.availability_tip')) + '">'
      + '<thead><tr><th scope="col">' + esc(t('nodes.availability')) + '</th>'
      + cells.map(c => '<th scope="col">' + c.label + '</th>').join('') + '</tr></thead>'
      + '<tbody><tr><th scope="row">' + esc(t('nodes.reachable')) + '</th>'
      + cells.map(c => '<td dir="ltr">' + c.value + '</td>').join('') + '</tr>'
      + '<tr><th scope="row">' + esc(t('nodes.samples')) + '</th>'
      + cells.map(c => '<td>' + c.coverage + '</td>').join('') + '</tr></tbody></table>';
  }

  function card(n: Node): string {
    const l = n.live;
    const ok = isOnline(n);
    const ver = l.version || '-';
    const outdated = isOutdated(n);
    const up = l.started ? duration(Date.now() / 1000 - l.started) : '-';
    const cls = !n.enabled ? ' off' : ((!n.local && !n.joined) || l.status === 'warn' || l.status === 'down') ? ' warn' : '';
    const certDays = n.cert_expires ? Math.floor((n.cert_expires - Date.now() / 1000) / 86400) : 0;
    let foot = n.local
      ? tr('nodes.runs_local', 'Runs on the panel server')
      : !n.joined
        ? tr('nodes.run_install', 'Run the install command on the server')
        : 'mTLS · cert valid ' + certDays + ' d' + (l.error ? ' · ' + esc(managementError(l.error)) : '');
    if (l.updating) foot = '<span style="color:var(--info)">Updating to ' + esc(status ? status.version : '') + '…</span>';
    else if (l.update_error) foot += ' · <span style="color:var(--warn)" title="' + esc(l.update_error) + '">update failed</span>';
    else if (outdated && l.docker && !n.local) foot += ' · <span style="color:var(--warn)" title="docker compose pull &amp;&amp; docker compose up -d">pull the new image</span>';

    const canUpdate = isUpdatable(n);
    const canOperate = n.local || n.joined;
    const isSpinning = restartingIds.has(n.id);
    const tunnelLabel = n.mgmt_mode === 'wattunnel' ? wtText('Manage WatTunnel', 'مدیریت تونل WatTunnel') : tr('nodes.gre_btn', 'GRE Tunnel');

    return '<div class="node' + cls + '" data-node-card="' + n.id + '">'
      + '<div class="n-head">'
      + flag(n.cc)
      + '<b>' + esc(n.name) + '</b>'
      + (n.local ? '<span class="badge">panel</span>' : '')
      + roleBadges(n)
      + (n.drain ? '<span class="badge warn" title="Drain mode: no new DNS answers">' + esc(tr('nodes.drain', 'Drain')) + '</span>' : '')
      + stateHtml(n)
      + '</div>'
      + '<div class="n-addr">'
      + '<span class="mono" dir="ltr">' + esc(n.addr) + '</span>'
      + (n.l7 ? '<span class="tag tag--l7">L7</span>' : '')
      + (n.l4 ? '<span class="tag tag--l4">L4</span>' : '')
      + (n.dns ? '<span class="tag tag--dns">DNS</span>' : '')
      + (n.xray ? '<span class="tag tag--xray">Xray</span>' : '')
      + (n.wt_entry ? '<span class="tag tag--gre">' + wtText('WatTunnel Entry', 'ورودی WatTunnel') + '</span>' : '')
      + (n.wt_exit ? '<span class="tag tag--gre">' + wtText('WatTunnel Exit', 'خروجی WatTunnel') + '</span>' : '')
      + (!n.local && n.mgmt_mode === 'wattunnel' ? wtPill(n.mgmt_wt_state, l.status === 'down' || l.status === 'warn') : '')
      + (!n.local && n.mgmt_mode === 'xray' ? '<span class="tag tag--xray" title="' + esc(tr('nodes.mgmt_via_xray_tip', 'Managed via panel Xray')) + '">' + esc(tr('nodes.mgmt_xray_badge', 'Mgmt: Xray')) + (n.mgmt_xray_tag ? ' (' + esc(n.mgmt_xray_tag) + ')' : '') + '</span>' : '')
      + (!n.local && isGREMode(n.mgmt_mode) ? (() => {
        const modeUp = n.mgmt_mode!.toUpperCase();
        const iface = n.mgmt_gre?.interface || '';
        const peer = n.mgmt_gre?.node_inner_ip || '';
        const arrow = document.documentElement.dir === 'rtl' ? '←' : '→';
        const suffix = iface && peer ? ' (' + iface + ' ' + arrow + ' ' + peer + ')' : iface ? ' (' + iface + ')' : '';
        const tip = tr('nodes.mgmt_gre_tip', 'Managed via {mode} tunnel ({iface} → {ip})', { mode: modeUp, iface: iface || '-', ip: peer || '-' });
        return '<span class="tag tag--gre" title="' + esc(tip) + '"><bdi>' + esc(tr('nodes.mgmt_gre_badge', 'Mgmt: {mode}', { mode: modeUp })) + esc(suffix) + '</bdi></span>';
      })() : '')
      + (!n.local && (n.mgmt_gre_state?.status === 'degraded' || n.mgmt_gre_state?.status === 'rolled_back' || n.mgmt_gre_state?.status === 'failed') ? (() => {
        const st = n.mgmt_gre_state!.status!;
        const tone = st === 'failed' ? 'err' : 'warn';
        const tip = n.mgmt_gre_state?.last_error ? ' title="' + esc(n.mgmt_gre_state.last_error) + '"' : '';
        return '<span class="badge ' + tone + '"' + tip + '>GRE: ' + esc(greStatusLabel(st)) + '</span>';
      })() : '')
      + (!n.local && n.mgmt_addr ? '<span class="tag" title="' + esc(tr('nodes.mgmt_custom_addr_tip', 'Custom management endpoint')) + '">Mgmt: ' + esc(n.mgmt_addr) + (n.mgmt_port ? ':' + n.mgmt_port : '') + '</span>' : '')
      + (l.reachable && !l.traffic_eligible && !n.local ? '<span class="badge warn">' + esc(mg('excluded')) + '</span>' : '')
      + (l.docker ? '<span class="tag">Docker</span>' : '')
      + '</div>'
      + edgeAffinityHtml(n)
      + '<div class="n-stats">'
      + '<div><small>' + esc(tr('nodes.latency', 'Latency')) + '</small><span>' + (n.local ? '0 ms' : ok ? l.latency_ms.toFixed(l.latency_ms < 10 ? 1 : 0) + ' ms' : 'n/a') + '</span></div>'
      + '<div><small>' + esc(tr('nodes.traffic_24h', 'Traffic 24h')) + '</small><span>' + bytes(n.traffic_24h) + '</span></div>'
      + '<div><small>' + esc(tr('nodes.uptime', 'Uptime')) + '</small><span>' + (ok ? up : 'n/a') + '</span></div>'
      + '<div><small>' + esc(tr('nodes.version', 'Version')) + '</small><span class="n-ver"' + (outdated ? ' style="color:var(--warn)" title="The panel runs ' + esc(status!.version) + '"' : '') + '>' + esc(ver) + (outdated ? ' <span class="badge warn">' + esc(tr('nodes.outdated', 'Outdated')) + '</span>' : '') + '</span></div>'
      + '</div>'
      + availabilityHtml(n)
      + sysHtml(l.sys)
      + '<svg data-sp="' + n.id + '"></svg>'
      + poolHtml(n)
      + renderNodeDNSCard(n)
      + '<div class="n-actions">'
      + '<button type="button" class="icon-btn" data-stats="' + n.id + '" data-id="' + n.id + '" aria-label="Stats" title="' + esc(tr('nodes.stats', 'Stats')) + '">' + icon('i-gauge', 'icon-16') + '</button>'
      + (!n.local && n.joined ? '<button type="button" class="icon-btn" data-diag="' + n.id + '" aria-label="' + esc(t('nodes.diag')) + '" title="' + esc(t('nodes.diag')) + '">' + icon('i-activity', 'icon-16') + '</button>' : '')
      + (!n.local ? '<button type="button" class="icon-btn' + (isGREMode(n.mgmt_mode) || n.mgmt_mode === 'wattunnel' ? ' is-on' : '') + '" '
        + (n.mgmt_mode === 'wattunnel' ? 'data-wt' : 'data-gre') + '="' + n.id + '" data-id="' + n.id + '" aria-label="' + esc(tunnelLabel) + '" title="' + esc(tunnelLabel) + '">' + icon('i-link', 'icon-16') + '</button>' : '')
      + (canOperate ? '<button type="button" class="icon-btn" data-logs="' + n.id + '" data-id="' + n.id + '" aria-label="Logs" title="' + esc(tr('nodes.live_logs', 'Live logs')) + '">' + icon('i-terminal', 'icon-16') + '</button>' : '')
      + (canOperate ? '<button type="button" class="icon-btn" data-sync="' + n.id + '" data-id="' + n.id + '" aria-label="Force sync" title="' + esc(tr('nodes.sync', 'Force sync')) + '">' + icon('i-route', 'icon-16') + '</button>' : '')
      + (canOperate ? '<button type="button" class="icon-btn" data-geo="' + n.id + '" data-id="' + n.id + '" aria-label="Update geofiles" title="' + esc(tr('nodes.geo_update', 'Update geofiles')) + '">' + icon('i-map', 'icon-16') + '</button>' : '')
      + (n.xray && canOperate ? '<button type="button" class="icon-btn" data-xray="' + n.id + '" data-id="' + n.id + '" aria-label="Xray core" title="' + esc(tr('nodes.xray_update_title', 'Update Xray-core')) + '">' + icon('i-zap', 'icon-16') + '</button>' : '')
      + '<button type="button" class="icon-btn' + (n.drain ? ' is-on' : '') + '" data-drain="' + n.id + '" data-id="' + n.id + '" aria-label="Toggle drain" title="' + esc(tr('nodes.drain', 'Drain')) + '">' + icon('i-shield', 'icon-16') + '</button>'
      + (n.local ? '' : '<button type="button" class="icon-btn' + (n.enabled ? '' : ' is-off') + '" data-enable="' + n.id + '" data-id="' + n.id + '" aria-label="' + (n.enabled ? 'Disable' : 'Enable') + '" title="' + esc(n.enabled ? tr('common.disabled', 'Disable') : tr('common.enabled', 'Enable')) + '">' + icon(n.enabled ? 'i-check' : 'i-stop', 'icon-16') + '</button>')
      + (canUpdate ? '<button type="button" class="icon-btn" data-update="' + n.id + '" data-id="' + n.id + '" aria-label="Update" title="' + esc(tr('nodes.update', 'Update')) + ' (' + esc(status!.version) + ')">' + icon('i-download', 'icon-16') + '</button>' : '')
      + (canOperate ? '<button type="button" class="icon-btn' + (isSpinning ? ' spin' : '') + '" data-restart="' + n.id + '" data-id="' + n.id + '" aria-label="Restart" title="' + esc(tr('nodes.restart', 'Restart')) + '">' + icon('i-refresh', 'icon-16') + '</button>' : '')
      + '<span class="act-sp"></span>'
      + '<button type="button" class="icon-btn" data-edit="' + n.id + '" data-id="' + n.id + '" aria-label="Edit" title="' + esc(tr('common.edit', 'Edit')) + '">' + icon('i-edit', 'icon-16') + '</button>'
      + (n.local ? '' : '<button type="button" class="icon-btn danger" data-del="' + n.id + '" data-id="' + n.id + '" aria-label="Delete" title="' + esc(tr('common.delete', 'Delete')) + '">' + icon('i-trash', 'icon-16') + '</button>')
      + '</div>'
      + '<div class="n-foot"><span class="grow">' + foot + '</span></div>'
      + '</div>';
  }

  function updateToolbarAndHeader() {
    const updatable = nodes.filter(isUpdatable);
    const btn = $('btn-update-all');
    btn.hidden = updatable.length === 0;
    if (updatable.length > 0) {
      $('btn-update-all-t').textContent = tr('nodes.update_all', 'Update all outdated') + ' (' + updatable.length + ')';
    }
    const counts = {
      all: nodes.length,
      dns: nodes.filter(n => n.dns).length,
      edge: nodes.filter(isEdgeOnly).length,
      online: nodes.filter(isOnline).length,
      down: nodes.filter(isDown).length,
      drain: nodes.filter(n => !!n.drain).length,
      outdated: nodes.filter(isOutdated).length,
    };
    $('n-role-chips').querySelectorAll<HTMLButtonElement>('[data-role]').forEach(b => {
      const r = b.getAttribute('data-role') as keyof typeof counts;
      b.classList.toggle('on', roleFilter === r);
      const label = r === 'all' ? tr('nodes.filter_all', 'All') : r === 'dns' ? tr('nodes.filter_dns', 'DNS') : tr('nodes.filter_edge', 'Edge');
      b.innerHTML = esc(label) + ' <b>' + counts[r] + '</b>';
    });
    $('n-status-chips').querySelectorAll<HTMLButtonElement>('[data-status]').forEach(b => {
      const s = b.getAttribute('data-status') as keyof typeof counts;
      b.classList.toggle('on', statusFilter === s);
      const label = s === 'online' ? tr('nodes.filter_online', 'Online') : s === 'down' ? tr('nodes.filter_down', 'Down') : s === 'drain' ? tr('nodes.filter_drain', 'Drain') : tr('nodes.filter_outdated', 'Outdated');
      b.innerHTML = esc(label) + ' <b>' + counts[s] + '</b>';
    });
  }

  function filteredNodes(): Node[] {
    const q = inp('n-q').value.trim().toLowerCase();
    return nodes.filter(n => {
      if (q && !n.name.toLowerCase().includes(q) && !n.addr.toLowerCase().includes(q) && !(n.mgmt_addr || '').toLowerCase().includes(q) && !(n.mgmt_gre?.interface || '').toLowerCase().includes(q) && !(n.mgmt_gre?.node_inner_ip || '').toLowerCase().includes(q)) return false;
      if (roleFilter === 'dns' && !n.dns) return false;
      if (roleFilter === 'edge' && !isEdgeOnly(n)) return false;
      if (statusFilter === 'online' && !isOnline(n)) return false;
      if (statusFilter === 'down' && !isDown(n)) return false;
      if (statusFilter === 'drain' && !n.drain) return false;
      if (statusFilter === 'outdated' && !isOutdated(n)) return false;
      return true;
    });
  }

  function sectionHtml(title: string, ic: string, list: Node[], includeAddCard = false): string {
    if (!list.length && !includeAddCard) return '';
    const onCount = list.filter(isOnline).length;
    const meta = list.length ? onCount + ' / ' + list.length + ' ' + tr('common.online', 'online').toLowerCase() : '';
    return '<section class="section">'
      + '<div class="section-head"><h2 class="section-title">' + icon(ic, 'icon-16') + esc(title) + '</h2><span class="section-meta">' + esc(meta) + '</span></div>'
      + '<div class="cards' + (drawnOnce ? ' drawn' : '') + '">'
      + list.map(card).join('')
      + (includeAddCard ? '<button type="button" class="add-card" data-new>' + icon('i-plus', 'icon-20') + esc(tr('nodes.add_node', 'Add node')) + '</button>' : '')
      + '</div></section>';
  }

  function draw() {
    updateToolbarAndHeader();
    const wrap = $('nodes-wrap');
    const list = filteredNodes();
    const hasFilters = !!inp('n-q').value.trim() || roleFilter !== 'all' || statusFilter !== '';
    if (!list.length) {
      wrap.innerHTML = hasFilters
        ? '<div class="empty">' + esc(tr('nodes.no_match', 'No nodes match the current filters.')) + '</div>'
        : '<div class="cards' + (drawnOnce ? ' drawn' : '') + '"><button type="button" class="add-card" data-new>' + icon('i-plus', 'icon-20') + esc(tr('nodes.add_node', 'Add node')) + '</button></div>';
      drawnOnce = true;
      return;
    }
    const dnsList = list.filter(n => n.dns);
    const edgeList = list.filter(isEdgeOnly);
    const cpList = list.filter(isControlPlane);

    const addInEdge = !hasFilters && edgeList.length > 0;
    const addInDns = !hasFilters && !addInEdge && dnsList.length > 0;
    const addInCp = !hasFilters && !addInEdge && !addInDns && cpList.length > 0;

    const focusedDNS = wrap.querySelector<HTMLElement>('[data-ndns]:focus')?.dataset;
    wrap.innerHTML = sectionHtml(tr('nodes.dns_nodes', 'DNS Nodes'), 'i-globe', dnsList, addInDns)
      + sectionHtml(tr('nodes.edge_nodes', 'Edge Nodes'), 'i-server', edgeList, addInEdge)
      + sectionHtml(tr('nodes.control_plane', 'Control Plane'), 'i-cpu', cpList, addInCp);
    drawnOnce = true;
    if (focusedDNS) {
      wrap.querySelector<HTMLElement>(`[data-ndns="${focusedDNS.ndns}"][data-action="${focusedDNS.action}"]`)?.focus({ preventScroll: true });
    }

    wrap.querySelectorAll<SVGElement>('[data-sp]').forEach(el => {
      const n = nodeById(+el.getAttribute('data-sp')!);
      if (!n) return;
      spark(el, n.live.spark.length ? n.live.spark : [0, 0], n.enabled && n.live.status === 'ok' ? 's1' : 'warn');
    });
  }

  async function load() {
    nodes = await get<Node[]>('nodes');
    for (const id of Array.from(restartingIds)) {
      const n = nodeById(id);
      if (!n || isOnline(n)) restartingIds.delete(id);
    }
    draw();
  }
  const refreshRolling = isSuperadmin() ? mountRollingUpdate() : undefined;
  void refreshRolling?.();
  await load();
  const requested = new URLSearchParams(location.search).get("node");
  if (requested && /^\d+$/.test(requested)) {
    const card = document.querySelector<HTMLElement>(`[data-node-card="${requested}"]`);
    card?.scrollIntoView({ block: 'center' });
    card?.querySelector<HTMLElement>('[data-stats]')?.focus({ preventScroll: true });
  }
  setInterval(() => {
    void refreshRolling?.();
    if (document.querySelector('.modal:not([hidden])')) return;
    load().catch(() => { /* retry next time */ });
  }, 5000);

  window.addEventListener('dns-ui:lang', () => draw());

  inp('n-q').addEventListener('input', draw);
  $('n-role-chips').addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-role]');
    if (!b) return;
    roleFilter = b.getAttribute('data-role') as 'all' | 'dns' | 'edge';
    const url = new URL(location.href);
    if (roleFilter === 'all') url.searchParams.delete('role');
    else url.searchParams.set('role', roleFilter);
    history.replaceState(null, '', url);
    renderRail();
    draw();
  });
  $('n-status-chips').addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-status]');
    if (!b) return;
    const next = b.getAttribute('data-status') as 'online' | 'down' | 'drain' | 'outdated';
    statusFilter = statusFilter === next ? '' : next;
    draw();
  });

  $('btn-update-all').addEventListener('click', async e => {
    const updatable = nodes.filter(isUpdatable);
    if (!updatable.length) return;
    const names = updatable.map(n => n.name).join(', ');
    const ok = await confirmBox(
      tr('nodes.update_all_title', 'Update all outdated nodes?'),
      t('nodes.update_all_body', { version: esc(status?.version || '—'), count: updatable.length, names: esc(names) }),
      tr('nodes.update_all_btn', 'Update all'),
    );
    if (!ok) return;
    busy(e.currentTarget as HTMLElement, async () => {
      const r = await post<{ ok: boolean; queued?: string[] }>('nodes/updateall');
      const count = r && r.queued ? r.queued.length : updatable.length;
      toast('Rolling update started for ' + count + ' node(s)');
      await load();
    }).catch(fail);
  });

  // ---- editor (#m-node) ----
  let self: Node | null = null, pool: string[] = [], joinDone = false;
  function poolVis() { $('n-pool-row').hidden = !inp('n-l4').checked; }
  function dnsVis() { $('n-preferred-edge-row').hidden = !inp('n-dns').checked; }
  function populatePreferredEdge(selectedId: number) {
    const select = sel('n-preferred-edge');
    const edges = nodes.filter(x => x.l7 || x.l4);
    const opts = ['<option value="0">' + esc(tr('nodes.preferred_edge_default', 'Default (Group routing / Round-Robin)')) + '</option>'];
    let hasSelected = selectedId === 0;
    for (const edge of edges) {
      if (edge.id === selectedId) hasSelected = true;
      let statusNote = '';
      if (!edge.enabled) statusNote = tr('common.disabled', 'Disabled');
      else if (edge.drain) statusNote = tr('nodes.filter_drain', 'Draining');
      else if (!isOnline(edge)) statusNote = tr('common.offline', 'Offline');
      const label = edge.name + ' (' + edge.addr + ')' + (statusNote ? ' — ' + statusNote : '');
      opts.push('<option value="' + edge.id + '">' + esc(label) + '</option>');
    }
    if (!hasSelected && selectedId > 0) {
      opts.push('<option value="' + selectedId + '">' + esc(tr('nodes.preferred_edge_not_found', '#{id} (not found)', { id: selectedId })) + '</option>');
    }
    select.innerHTML = opts.join('');
    select.value = String(selectedId || 0);
  }
  function labelWT() {
    document.querySelectorAll<HTMLElement>('[data-wt-fa]').forEach(el => {
      el.dataset.wtEn ??= el.textContent || '';
      el.textContent = wtText(el.dataset.wtEn, el.dataset.wtFa!);
    });
  }
  labelWT();
  window.addEventListener('dns-ui:lang', () => {
    labelWT();
    if (!$('m-node').hidden) mgmtVis();
  });

  function mgmtVis() {
    const isLocal = !!(self && self.local);
    const mode = sel('n-mgmt-mode').value;
    const isGRE = !isLocal && isGREMode(mode);
    $('n-advanced').hidden = isLocal;
    $('n-mgmt-mode-row').hidden = isLocal;
    $('n-mgmt-addr-row').hidden = isLocal;
    $('n-mgmt-xray-row').hidden = isLocal || mode !== 'xray';
    $('n-mgmt-gre-row').hidden = !isGRE;
    const activeWT = self?.mgmt_mode === 'wattunnel';
    sel('n-mgmt-mode').disabled = activeWT;
    inp('n-addr').disabled = isLocal || activeWT;
    $('n-mgmt-wt-row').hidden = isLocal || mode !== 'wattunnel';
    $('n-open-wt').hidden = !self;
    $('n-mgmt-wt-text').textContent = activeWT
      ? wtText('Disconnect in the wizard to verify fallback before changing the management path or address.', 'پیش از تغییر مسیر مدیریت یا آدرس، تونل را در راهنما قطع کنید تا مسیر جایگزین بررسی شود.')
      : self?.enabled && self.joined
        ? wtText('Verify and switch management in six stages. The wizard uses the saved node settings.', 'مسیر مدیریت در شش مرحله با تنظیمات ذخیره‌شده نود بررسی و تغییر می‌کند.')
        : wtText('Save, enable and join the node via Direct or Xray first.', 'ابتدا نود را با مسیر مستقیم یا Xray ذخیره، فعال و متصل کنید.');
    if (isGRE) {
      const openBtn = $<HTMLButtonElement>('n-open-gre');
      if (self) {
        $('n-mgmt-gre-text').textContent = tr('nodes.mgmt_gre_callout', "GRE tunnels are provisioned via a safe 6-stage verification & cutover wizard with automatic dead-man's-switch rollback so you never lose management access.");
        openBtn.hidden = false;
      } else {
        $('n-mgmt-gre-text').textContent = tr('nodes.mgmt_gre_callout_new', 'Save and join this node using Direct or Xray first, then open the GRE Tunnel wizard to safely verify and cut over.');
        openBtn.hidden = true;
      }
    }
  }
  function drawPool() {
    $('n-pool').innerHTML = pool.filter(p => !self || self.detected.indexOf(p) < 0).map(p => '<span class="dtag" style="background:color-mix(in srgb,var(--s3) 14%,transparent);color:var(--s3)">' + esc(p) + '<button type="button" data-rmp="' + esc(p) + '" aria-label="Remove">' + icon('i-x', 'icon-14') + '</button></span>').join('');
  }
  function drawDetected() {
    const n = self;
    if (!n || !n.detected.length) { $('n-detected').innerHTML = ''; return; }
    $('n-detected').innerHTML = '<div class="det-h">Addresses found on ' + (n.local ? 'this server' : esc(n.name)) + '. Tick the ones to use as pool IPs.</div><div class="det">'
      + n.detected.map(ip => {
        const isMain = ip === n.addr, use = n.pool_use[ip] || [], on = pool.indexOf(ip) > -1, locked = use.length > 0;
        const note = locked ? icon('i-lock', 'icon-14') + ' used by ' + use.length + ' group' + (use.length > 1 ? 's' : '') : on ? (isMain ? 'main address, pool IP' : 'pool IP, no groups yet') : (isMain ? 'main address' : 'unused');
        return '<div class="det-ip"><label' + (locked ? ' title="Move or delete the groups using it first"' : '') + '><input type="checkbox" data-pip="' + esc(ip) + '"' + (on ? ' checked' : '') + (locked ? ' disabled' : '') + '>' + esc(ip) + '<small>' + note + '</small></label>'
          + (use.length ? '<div class="det-use">' + use.map(u => '<div><b>' + esc(u.group) + '</b><span>' + u.ports.map(p => '<i>' + portText(p) + '</i>').join('') + '</span></div>').join('') + '</div>' : '')
          + '</div>';
      }).join('') + '</div>';
  }
  function isValidIPv4(s: string): boolean {
    const parts = s.split('.');
    if (parts.length !== 4) return false;
    return parts.every(p => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
  }
  function isValidPoolEntry(s: string): boolean {
    const slash = s.indexOf('/');
    if (slash < 0) return isValidIPv4(s);
    const ip = s.slice(0, slash);
    const prefixStr = s.slice(slash + 1);
    if (!isValidIPv4(ip) || !/^\d{1,2}$/.test(prefixStr)) return false;
    const prefix = Number(prefixStr);
    return prefix >= 26 && prefix <= 32;
  }
  function commitPool(txt: string): boolean {
    const tokens = txt.split(/[\s,]+/).filter(Boolean);
    for (const tok of tokens) {
      if (!isValidPoolEntry(tok)) {
        toast(tr('nodes.pool_invalid_entry', 'Invalid IPv4 address or CIDR (/26–/32): {value}', { value: tok }), 'err');
        return false;
      }
    }
    tokens.forEach(ip => { if (pool.indexOf(ip) < 0) pool.push(ip); });
    drawPool();
    return true;
  }
  inp('n-pool-q').addEventListener('keydown', e => {
    const el = e.target as HTMLInputElement;
    if (e.key === ' ' || e.key === 'Enter' || e.key === ',') { e.preventDefault(); if (commitPool(el.value)) el.value = ''; }
    else if (e.key === 'Backspace' && !el.value) {
      for (let i = pool.length - 1; i >= 0; i--) {
        const ip = pool[i];
        const isDetected = !!(self && self.detected.indexOf(ip) > -1);
        const isLocked = !!(self && self.pool_use[ip] && self.pool_use[ip].length > 0);
        if (!isDetected && !isLocked) { pool.splice(i, 1); drawPool(); break; }
      }
    }
  });
  inp('n-pool-q').addEventListener('blur', e => { const el = e.target as HTMLInputElement; if (el.value.trim() && commitPool(el.value)) { el.value = ''; } });
  $('poolbox').addEventListener('click', e => { if (!(e.target as HTMLElement).closest('button')) inp('n-pool-q').focus(); });
  $('n-detected').addEventListener('change', e => {
    const el = e.target as HTMLInputElement, ip = el.getAttribute('data-pip'); if (!ip) return;
    const i = pool.indexOf(ip);
    if (el.checked && i < 0) pool.push(ip);
    if (!el.checked && i > -1) pool.splice(i, 1);
    drawDetected();
  });
  function showCmd(cmd: string, hint?: string, docker?: string) {
    $('n-cmd-t').textContent = cmd; $('n-cmd-row').hidden = !cmd;
    $('n-cmd-h').textContent = hint || 'Run on the node as root. The token is valid for 30 minutes.';
    $('n-dcmd-t').textContent = docker || ''; $('n-dcmd-row').hidden = !docker;
  }
  const advanced = $<HTMLDetailsElement>('n-advanced');
  const settings = Array.from(advanced.querySelectorAll('input'));
  function fill(n: Node | null) {
    advanced.open = false;
    sel('n-protocol').value = n?.mgmt_settings?.protocol || 'auto';
    settings.forEach(el => { el.value = String(n?.mgmt_settings?.[el.id.slice(2)] || el.defaultValue); });
    self = n;
    joinDone = false;
    $('n-title').textContent = n ? 'Edit ' + n.name : tr('nodes.add_node', 'Add node');
    inp('n-on').checked = n ? n.enabled : true;
    inp('n-drain').checked = n ? !!n.drain : false;
    inp('n-name').value = n ? n.name : ''; inp('n-addr').value = n ? n.addr : '';
    inp('n-port').value = String(n && n.api_port ? n.api_port : 2097);
    sel('n-mgmt-mode').value = n?.mgmt_mode || 'direct';
    inp('n-mgmt-xray-tag').value = n && n.mgmt_xray_tag ? n.mgmt_xray_tag : '';
    inp('n-mgmt-addr').value = n && n.mgmt_addr ? n.mgmt_addr : '';
    inp('n-mgmt-port').value = n && n.mgmt_port ? String(n.mgmt_port) : '';
    inp('n-l7').checked = n ? n.l7 : true; inp('n-l4').checked = n ? n.l4 : false;
    inp('n-dns').checked = n ? !!n.dns : false; inp('n-xray').checked = n ? !!n.xray : false;
    inp('n-wt-entry').checked = !!n?.wt_entry;
    inp('n-wt-exit').checked = !!n?.wt_exit;
    // Always show #n-dns-row (including for n.local) so admins can toggle Pure Control Plane mode.
    $('n-dns-row').hidden = false;
    $('n-dns-hint').textContent = n && n.local
      ? wtText('Runs the Panel DNS server here. Uncheck all roles for Pure Control Plane mode.', 'سرویس DNS پنل را اینجا اجرا می‌کند. برای حالت فقط مدیریت، همه نقش‌ها را غیرفعال کنید.')
      : 'Runs an independent Secondary DNS server on port 53 (UDP/TCP) synced from this panel. Survives panel restarts and sends query logs back.';
    pool = n ? n.pool.slice() : [];
    inp('n-name').disabled = !!n?.local;
    $('n-port-row').hidden = !!(n && (n.local || n.joined));
    inp('n-on').closest('.frow')!.toggleAttribute('hidden', !!(n && n.local));
    $('n-token').hidden = !(n && !n.local);
    $('n-save').textContent = n ? tr('common.save', 'Save') : 'Save and show install command';
    showCmd('');
    populatePreferredEdge(n?.preferred_edge_id || 0);
    drawPool(); drawDetected(); poolVis(); dnsVis(); mgmtVis();
  }
  inp('n-l4').addEventListener('change', poolVis);
  inp('n-dns').addEventListener('change', dnsVis);
  sel('n-mgmt-mode').addEventListener('change', mgmtVis);
  $('n-open-wt').addEventListener('click', () => { if (self) openWTModal(self); });
  $('n-open-gre').addEventListener('click', () => {
    if (!self) return;
    const target = self;
    const want = sel('n-mgmt-mode').value;
    const pref: 'gre4' | 'gre6' = want === 'gre6' ? 'gre6' : 'gre4';
    $('m-node').hidden = true;
    openGREModal(target, pref);
  });
  $('n-copy').addEventListener('click', () => {
    copyText($('n-cmd-t').textContent || '').then(() => toast('Install command copied'), () => toast('Select the command and copy it', 'err'));
  });
  $('n-dcopy').addEventListener('click', () => {
    copyText($('n-dcmd-t').textContent || '').then(() => toast('Docker command copied'), () => toast('Select the command and copy it', 'err'));
  });
  $('n-save').addEventListener('click', e => {
    if (joinDone) { joinDone = false; closeModals(); return; }
    busy(e.currentTarget as HTMLElement, async () => {
      const pending = inp('n-pool-q').value.trim(); if (pending) { if (!commitPool(pending)) return; inp('n-pool-q').value = ''; }
      const invalid = settings.find(el => !el.validity.valid);
      if (invalid && !self?.local) { advanced.open = true; invalid.reportValidity(); return; }
      const mgmtMode = sel('n-mgmt-mode').value || 'direct';
      if (mgmtMode === 'wattunnel' && self?.mgmt_mode !== 'wattunnel') {
        if (self?.enabled && self.joined) openWTModal(self);
        else toast($('n-mgmt-wt-text').textContent!, 'err');
        return;
      }
      if (!self?.local && isGREMode(mgmtMode)) {
        const hasMatchingGRE = !!(self && isGREConfigured(self.mgmt_gre) && (self.mgmt_gre?.mode || '').toLowerCase() === mgmtMode);
        if (!hasMatchingGRE) {
          if (self) {
            const target = self;
            toast(tr('nodes.mgmt_gre_save_guide', 'Use the GRE Tunnel wizard to verify and activate {mode} safely.', { mode: mgmtMode.toUpperCase() }));
            $('m-node').hidden = true;
            openGREModal(target, mgmtMode);
          } else {
            toast(tr('nodes.mgmt_gre_callout_new', 'Save and join this node using Direct or Xray first, then open the GRE Tunnel wizard to safely verify and cut over.'), 'err');
          }
          return;
        }
      }
      const mgmtPortVal = parseInt(inp('n-mgmt-port').value.trim(), 10);
      const prefEdgeVal = inp('n-dns').checked ? (parseInt(sel('n-preferred-edge').value, 10) || 0) : 0;
      const body = {
        name: inp('n-name').value,
        addr: inp('n-addr').value,
        enabled: inp('n-on').checked,
        drain: inp('n-drain').checked,
        l7: inp('n-l7').checked,
        l4: inp('n-l4').checked,
        dns: inp('n-dns').checked,
        xray: inp('n-xray').checked,
        wt_entry: inp('n-wt-entry').checked,
        wt_exit: inp('n-wt-exit').checked,
        pool,
        preferred_edge_id: prefEdgeVal,
        ...(self?.edge_overrides ? { edge_overrides: self.edge_overrides } : {}),
        api_port: +inp('n-port').value || 2097,
        mgmt_addr: inp('n-mgmt-addr').value.trim(),
        mgmt_port: Number.isFinite(mgmtPortVal) && mgmtPortVal > 0 ? mgmtPortVal : 0,
        mgmt_settings: { protocol: sel('n-protocol').value, ...Object.fromEntries(settings.map(el => [el.id.slice(2), el.valueAsNumber])) },
        mgmt_mode: mgmtMode,
        mgmt_xray_tag: mgmtMode === 'xray' ? inp('n-mgmt-xray-tag').value.trim() : '',
        ...(self?.mgmt_gre && isGREConfigured(self.mgmt_gre) ? { mgmt_gre: self.mgmt_gre } : {}),
      };
      if (self) {
        await put('nodes/' + self.id, body);
        closeModals(); toast((body.name || self.name) + ' saved'); await load();
      } else {
        const n = await post<Node>('nodes', body);
        await load();
        self = nodeById(n.id) || n;
        $('n-title').textContent = 'Install ' + n.name;
        showCmd(n.install || '', undefined, n.install_docker);
        $('n-save').textContent = 'Done';
        $('n-token').hidden = false;
        joinDone = true;
      }
    }).catch(fail);
  });
  $('n-token').addEventListener('click', e => {
    if (!self) return;
    const cur = self;
    busy(e.currentTarget as HTMLElement, async () => {
      const r = await post<{ install: string; install_docker: string }>('nodes/' + cur.id + '/token');
      showCmd(r.install, cur.joined ? 'Running this on another server replaces ' + cur.name + '. The token is valid for 30 minutes.' : undefined, r.install_docker);
    }).catch(fail);
  });

  // ---- Node Stats Modal (#m-node-stats) ----
  let statsNodeId = 0;

  function renderStats(n: Node) {
    $('ns-title').textContent = n.name + ' · ' + tr('nodes.stats', 'Stats');
    const l = n.live;
    const s = l.sys;
    let metersHtml = '';
    if (s) {
      const cpu = Math.max(0, Math.min(100, Math.round(s.cpu_pct)));
      const ram = s.mem_total > 0 ? Math.max(0, Math.min(100, Math.round((s.mem_used / s.mem_total) * 100))) : 0;
      const disk = s.disk_total > 0 ? Math.max(0, Math.min(100, Math.round((s.disk_used / s.disk_total) * 100))) : 0;
      metersHtml = '<div class="ns-meters">'
        + '<div class="m-row"><b>CPU</b><div class="meter"><i class="' + meterClass(cpu) + '" style="width:' + cpu + '%"></i></div><span>' + cpu + '%</span></div>'
        + '<div class="m-row"><b>RAM</b><div class="meter"><i class="' + meterClass(ram) + '" style="width:' + ram + '%"></i></div><span>' + (s.mem_total > 0 ? esc(fmtMem(s.mem_used, s.mem_total)) : '-') + '</span></div>'
        + '<div class="m-row"><b>Disk</b><div class="meter"><i class="' + meterClass(disk) + '" style="width:' + disk + '%"></i></div><span>' + (s.disk_total > 0 ? disk + '% · ' + esc(fmtMem(s.disk_used, s.disk_total)) : '-') + '</span></div>'
        + '</div>';
    }
    const certDays = n.cert_expires ? Math.floor((n.cert_expires - Date.now() / 1000) / 86400) : 0;
    const certVal = n.local ? 'Local' : n.cert_expires ? dateOnly(n.cert_expires) + ' (' + certDays + ' d)' : '-';
    const latVal = n.local ? '0 ms' : isOnline(n) ? l.latency_ms.toFixed(l.latency_ms < 10 ? 1 : 0) + ' ms' : 'n/a';
    const kvHtml = '<div class="kvg three">'
      + '<div><small>Load (1m)</small><b>' + (s ? s.load1.toFixed(2) : '-') + '</b></div>'
      + '<div><small>Traffic 24h</small><b>' + esc(bytes(n.traffic_24h)) + '</b></div>'
      + '<div><small>Open Conns</small><b>' + fmt(l.open || 0) + '</b></div>'
      + '<div><small>L4 Maps</small><b>' + fmt(l.l4_maps || 0) + '</b></div>'
      + '<div><small>mTLS Latency</small><b>' + esc(latVal) + '</b></div>'
      + '<div><small>Cert Expiry</small><b>' + esc(certVal) + '</b></div>'
      + '<div><small>Geo Version</small><b>' + esc(l.geo_version || '-') + '</b></div>'
      + '<div><small>DNS Queries</small><b>' + fmt(l.dns_total || 0) + '</b></div>'
      + '<div><small>Version</small><b>' + esc(l.version || '-') + '</b></div>'
      + '</div>';
    let xrayHtml = '';
    if (n.xray || l.xray) {
      const xr = l.xray;
      const stBadge = xr && xr.running
        ? '<span class="badge ok">Running</span>'
        : xr && xr.installed
          ? '<span class="badge warn">Stopped</span>'
          : '<span class="badge">Not installed</span>';
      xrayHtml = '<div class="ns-xray">'
        + '<div class="ns-xray-head">' + icon('i-zap', 'icon-15') + '<span>Xray-core</span>' + stBadge + (xr && xr.tun_up ? '<span class="badge ok">TUN</span>' : '') + '</div>'
        + '<div class="mono" style="font-size:12px;color:var(--text-2)">Version: <b>' + esc(xr && xr.version ? xr.version : '-') + '</b> · Active outbound: <b>' + esc(xr && xr.active_tag ? xr.active_tag : '-') + '</b></div>'
        + (xr && xr.error ? '<div class="ns-err">' + esc(xr.error) + '</div>' : '')
        + '</div>';
    }
    $('ns-body').innerHTML = metersHtml + kvHtml + xrayHtml;
  }

  async function openStatsModal(n: Node) {
    statsNodeId = n.id;
    renderStats(n);
    openModal('m-node-stats');
    try {
      const fresh = await get<Node>('nodes/' + n.id);
      if (statsNodeId === n.id && !$('m-node-stats').hidden) renderStats(fresh);
    } catch { /* keep cached view */ }
  }

  $('ns-refresh').addEventListener('click', e => {
    if (!statsNodeId) return;
    const id = statsNodeId;
    busy(e.currentTarget as HTMLElement, async () => {
      const fresh = await get<Node>('nodes/' + id);
      renderStats(fresh);
    }).catch(fail);
  });

  // ---- Live Node & Xray Logs Modal (#m-node-logs) ----
  let logsNodeId = 0;
  let logType: 'node' | 'xray' = 'node';
  let logsTimer: number | null = null;
  let logsRev = 0;

  function stopLogsAuto() {
    if (logsTimer !== null) {
      clearInterval(logsTimer);
      logsTimer = null;
    }
    inp('nl-auto').checked = false;
  }

  function closeLogsState() {
    logsRev++;
    logsNodeId = 0;
    stopLogsAuto();
  }

  function syncLogTabs() {
    const n = nodeById(logsNodeId);
    const xrayTab = $<HTMLButtonElement>('nl-tab-xray');
    xrayTab.disabled = !(n && n.xray);
    $('nl-tabs').querySelectorAll<HTMLButtonElement>('[data-logtype]').forEach(b => {
      b.classList.toggle('on', b.getAttribute('data-logtype') === logType);
    });
    const isNode = logType === 'node';
    sel('nl-level').hidden = !isNode;
    sel('nl-since').hidden = !isNode;
  }

  function formatLogLine(entry: NodeLogLine | string): string {
    if (typeof entry === 'string') return entry;
    const ts = entry.ts ? dateTime(entry.ts) : '';
    const lvl = (entry.level || 'INFO').toUpperCase().padEnd(5, ' ');
    const comp = entry.comp ? '[' + entry.comp + '] ' : '';
    return (ts ? ts + ' ' : '') + lvl + ' ' + comp + (entry.msg || '');
  }

  async function fetchNodeLogs() {
    if (!logsNodeId || $('m-node-logs').hidden) {
      closeLogsState();
      return;
    }
    const rev = ++logsRev;
    const id = logsNodeId;
    const lines = sel('nl-lines').value || '200';
    const qs = new URLSearchParams();
    qs.set('type', logType);
    qs.set('lines', lines);
    if (logType === 'node') {
      const level = sel('nl-level').value;
      if (level && level !== 'all') qs.set('level', level);
      const sinceSec = +sel('nl-since').value || 0;
      if (sinceSec > 0) qs.set('since', String(Date.now() - sinceSec * 1000));
    }
    const isCurrent = () => rev === logsRev && logsNodeId === id && !$('m-node-logs').hidden;
    try {
      const r = await get<{ lines?: (NodeLogLine | string)[] }>('nodes/' + id + '/logs' + '?' + qs.toString());
      if (!isCurrent()) return;
      const out = $('nl-out');
      const arr = (r && r.lines) || [];
      out.textContent = arr.length ? arr.map(formatLogLine).join('\n') : '(no log entries)';
      out.scrollTop = out.scrollHeight;
    } catch (er) {
      if (!isCurrent()) return;
      $('nl-out').textContent = 'Error: ' + (er instanceof Error ? er.message : String(er));
    }
  }

  function openLogsModal(n: Node) {
    logsRev++;
    stopLogsAuto();
    logsNodeId = n.id;
    logType = 'node';
    $('nl-title').textContent = n.name + ' · ' + tr('nodes.live_logs', 'Live Logs');
    $('nl-out').textContent = 'Loading…';
    syncLogTabs();
    openModal('m-node-logs');
    fetchNodeLogs();
  }

  $('nl-tabs').addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-logtype]');
    if (!b || b.disabled) return;
    logType = b.getAttribute('data-logtype') as 'node' | 'xray';
    syncLogTabs();
    $('nl-out').textContent = 'Loading…';
    fetchNodeLogs();
  });
  for (const id of ['nl-level', 'nl-since', 'nl-lines']) {
    $(id).addEventListener('change', () => { fetchNodeLogs(); });
  }
  $('nl-refresh').addEventListener('click', e => {
    busy(e.currentTarget as HTMLElement, fetchNodeLogs).catch(fail);
  });
  inp('nl-auto').addEventListener('change', () => {
    if (inp('nl-auto').checked) {
      if (logsTimer !== null) clearInterval(logsTimer);
      logsTimer = window.setInterval(() => {
        if ($('m-node-logs').hidden) { closeLogsState(); return; }
        fetchNodeLogs();
      }, 3000);
    } else {
      stopLogsAuto();
    }
  });
  // Stop polling and invalidate in-flight requests whenever the logs modal closes
  $('m-node-logs').addEventListener('click', e => {
    if (e.target === $('m-node-logs') || (e.target as HTMLElement).closest('[data-close]')) closeLogsState();
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && !$('m-node-logs').hidden) closeLogsState();
  });

  // ---- Xray Core Update & Restart Modal (#m-node-xray) ----
  let xrayNodeId = 0;
  let xrayReleasesLoaded = false;

  async function loadXrayVersions() {
    const select = sel('nx-ver');
    if (xrayReleasesLoaded && select.options.length > 1) return;
    try {
      const r = await get<{ installed: boolean; current: string; releases: Release[] }>('xray/versions');
      const rels = (r && r.releases) || [];
      select.innerHTML = '<option value="latest">latest</option>'
        + rels.map(rel => '<option value="' + esc(rel.tag) + '">' + esc(rel.tag) + (rel.prerelease ? ' (pre)' : '') + '</option>').join('');
      xrayReleasesLoaded = true;
    } catch {
      select.innerHTML = '<option value="latest">latest</option>';
    }
  }

  function openXrayModal(n: Node) {
    xrayNodeId = n.id;
    $('nx-title').textContent = n.name + ' · Xray-core';
    const xr = n.live.xray;
    const st = xr && xr.running
      ? '<span class="badge ok">Running</span>'
      : xr && xr.installed
        ? '<span class="badge warn">Stopped</span>'
        : '<span class="badge">Not installed</span>';
    $('nx-cur').innerHTML = st
      + '<span>Installed: <b class="mono">' + esc(xr && xr.version ? xr.version : 'none') + '</b></span>'
      + (xr && xr.active_tag ? '<span>Active: <b class="mono">' + esc(xr.active_tag) + '</b></span>' : '');
    openModal('m-node-xray');
    loadXrayVersions();
  }

  $('nx-update').addEventListener('click', e => {
    if (!xrayNodeId) return;
    const id = xrayNodeId;
    const n = nodeById(id);
    const version = sel('nx-ver').value || 'latest';
    const mirror = inp('nx-mirror').value.trim();
    busy(e.currentTarget as HTMLElement, async () => {
      await post('xray/nodes/' + id + '/update', { version, mirror });
      toast((n ? n.name : 'Node') + ': Xray-core updated to ' + version);
      closeModals();
      await load();
    }).catch(fail);
  });

  $('nx-restart').addEventListener('click', e => {
    if (!xrayNodeId) return;
    const id = xrayNodeId;
    const n = nodeById(id);
    busy(e.currentTarget as HTMLElement, async () => {
      await post('xray/nodes/' + id + '/restart');
      toast((n ? n.name : 'Node') + ': Xray-core restarted');
      await load();
    }).catch(fail);
  });

  function diagnosticsHtml(d: Diagnostics): string {
    const viaXray = d.mode === 'xray';
    const connect = t(viaXray ? 'nodes.diag_proxy' : 'nodes.diag_connect');
    const stage = d.stage === 'connect' ? connect : t('nodes.diag_' + d.stage);
    const ms = (n?: number) => n == null ? '—' : n.toFixed(1) + ' ms';
    const row = (key: string, value: string) => '<dt>' + esc(key) + '</dt><dd><bdi>' + esc(value) + '</bdi></dd>';
    return '<div class="ns-xray"><strong style="color:var(' + (d.ok ? '--ok' : '--error') + ')">'
      + esc(d.ok ? t('nodes.diag_done') : t('nodes.diag_failed') + ' ' + stage) + '</strong>'
      + '<bdi dir="ltr" class="mono">' + esc(d.address) + '</bdi>'
      + (d.error && d.error !== d.stage + ' failed' ? '<div class="ns-err" dir="auto">' + esc(managementError(d.error)) + '</div>' : '')
      + '<dl>' + row(t('nodes.mgmt_mode'), managementModeLabel(d.mode))
      + row(connect, ms(d.connect_ms)) + row(t('nodes.diag_tls'), ms(d.tls_ms))
      + row('mTLS', t(d.mtls ? 'nodes.diag_verified' : 'nodes.diag_unknown'))
      + row(t('nodes.diag_protocol'), [d.tls_version, d.protocol].filter(Boolean).join(' · ') || '—')
      + row('HTTP', d.status_code ? String(d.status_code) : '—')
      + row(t('nodes.diag_ttfb'), ms(d.ttfb_ms)) + row(t('nodes.diag_total'), ms(d.total_ms))
      + '</dl></div>';
  }

  const detail = (label: string, value: string) => '<dt>' + esc(label) + '</dt><dd><bdi>' + esc(value) + '</bdi></dd>';
  const durationMS = (ms?: number) => ms == null ? '—' : ms.toFixed(1) + ' ms';

  function traceHtml(d: Trace): string {
    const title = d.direction
      ? [mg(d.direction), bytes(d.size), mg(d.compressed ? 'compressed' : 'plain')].join(' · ')
      : dateTime(Date.parse(d.timestamp)) + ' · ' + d.method + ' ' + d.path;
    const stage = d.failure_stage ? t('nodes.diag_' + d.failure_stage) : '';
    const timings = Object.entries(d.server_timings || {}).map(([key, ms]) => detail(mg(key), ms.toFixed(2))).join('');
    return '<details><summary><bdi>' + esc(title) + '</bdi> · ' + esc(d.protocol || '—') + ' · '
      + (d.status_code || '—') + ' · ' + durationMS(d.total_ms)
      + (stage ? ' · <span style="color:var(--error)">' + esc(stage) + '</span>' : '')
      + (d.direction ? ' · ' + esc(mg('wire')) + ' ' + bytes(d.direction === 'download' ? d.resp_wire_bytes : d.req_wire_bytes) : '')
      + '</summary><dl>' + detail(mg('id'), d.correlation_id)
      + detail(t('nodes.diag_protocol'), [d.protocol, d.tls_version, mg(d.conn_reused ? 'reused' : 'fresh')].join(' · '))
      + detail(t('nodes.diag_connect'), durationMS(d.connect_ms)) + detail(t('nodes.diag_tls'), durationMS(d.tls_ms))
      + detail(t('nodes.diag_ttfb'), durationMS(d.ttfb_ms)) + detail(mg('upload'), bytes(d.req_wire_bytes))
      + detail(mg('download'), bytes(d.resp_wire_bytes)) + '</dl>'
      + (timings ? '<strong>' + esc(mg('server')) + '</strong><dl>' + timings + '</dl>' : '') + '</details>';
  }

  function seriesHtml(s: Series): string {
    return '<dl>' + detail(mg('success'), s.success_rate.toFixed(1) + '%')
      + detail(mg('latency'), [s.min_ms, s.avg_ms, s.max_ms].map(v => v.toFixed(1)).join(' / '))
      + detail(mg('reused'), s.reused_count + ' / ' + s.attempts.length) + '</dl>'
      + s.attempts.map((d, i) => '<details><summary>' + (i + 1) + ' · ' + esc(mg(d.conn_reused ? 'reused' : 'fresh'))
        + ' · ' + esc(d.protocol || '—') + ' · ' + durationMS(d.total_ms)
        + ' · ' + esc(t('nodes.diag_' + d.stage)) + '</summary>' + diagnosticsHtml(d) + '</details>').join('');
  }

  function testHtml(result: TestResult): string {
    if ('address' in result) return diagnosticsHtml(result);
    if ('unsupported' in result) return result.unsupported ? esc(mg('unsupported')) : result.attempts.map(traceHtml).join('');
    if ('success_rate' in result) return seriesHtml(result);
    return (['http1', 'h2'] as const).map(p => (['repeated', 'persistent'] as const).map(k =>
      '<h3><bdi>' + (p === 'http1' ? 'HTTP/1.1' : 'HTTP/2') + '</bdi> · ' + esc(mg(k)) + '</h3>' + seriesHtml(result[p][k])).join('')).join('');
  }

  function overviewHtml(l: HistoryReport): string {
    const stamp = (s: number) => s ? dateTime(s * 1000) : '—';
    return '<dl>' + detail(mg('state'), mg(l.health_state)) + detail(mg('traffic'), mg(l.traffic_eligible ? 'eligible' : 'excluded'))
      + detail(mg('last_health_ok'), stamp(l.last_health_ok)) + detail(mg('last_sync_ok'), stamp(l.last_sync_ok))
      + detail(mg('last_poll_ok'), stamp(l.last_poll_ok)) + detail(mg('retry'), String(l.sync_retry_count))
      + detail(mg('next'), stamp(l.next_sync_retry_at)) + '</dl>';
  }

  let diagSession = 0;
  function openDiagnostics(n: Node) {
    const session = ++diagSession;
    const run = $<HTMLButtonElement>('nd-run');
    const mode = sel('nd-mode'), protocol = sel('nd-protocol'), test = sel('nd-test');
    const out = $('nd-result'), summary = $('nd-summary'), tabs = $('nd-tabs');
    const path = 'nodes/' + n.id + '/diagnostics';
    const nonDirect = !!n.mgmt_mode && n.mgmt_mode !== 'direct';
    const report: Record<string, HistoryReport | TestResult> = {};
    const choices: Record<string, string[]> = {
      overview: ['single'], connection: ['single', 'repeated', 'protocol_compare'],
      payloads: ['payload', 'config_dryrun'], persistent: ['persistent'], recent: [],
    };
    let tab = 'overview';
    $('nd-name').textContent = n.name;
    $('nd-current').textContent = t('nodes.diag_current') + ' · ' + managementModeLabel(n.mgmt_mode);
    mode.value = 'current';
    mode.options[1].hidden = !nonDirect;
    protocol.value = n.mgmt_settings?.protocol || 'auto';
    tabs.innerHTML = Object.keys(choices).map(k => '<button type="button" class="btn" data-tab="' + k + '">' + esc(mg(k)) + '</button>').join('');
    function lock(pending: boolean) {
      run.disabled = test.disabled = pending;
      mode.disabled = pending || !nonDirect;
      protocol.disabled = pending || test.value === 'protocol_compare';
      tabs.querySelectorAll('button').forEach(button => { button.disabled = pending; });
    }
    async function execute(history: boolean) {
      lock(true);
      out.textContent = t('nodes.diag_running');
      try {
        if (history) {
          const h = await get<HistoryReport>(path + '/history');
          if (session !== diagSession) return;
          report.history = h;
          if (tab === 'overview') summary.innerHTML = overviewHtml(h);
          out.innerHTML = tab === 'recent' ? h.recent_traces.slice().reverse().map(traceHtml).join('') || esc(mg('empty')) : '';
        } else {
          const d = await post<TestResult>(path, { mode: mode.value, protocol: protocol.value, test: test.value });
          if (session !== diagSession) return;
          report[[mode.value, protocol.value, test.value].join('/')] = d;
          out.innerHTML = testHtml(d);
        }
      } catch (e) {
        if (session === diagSession) out.textContent = managementError(e instanceof Error ? e.message : String(e));
      } finally {
        if (session === diagSession) lock(false);
      }
    }
    function selectTab(key: string) {
      tab = key;
      tabs.querySelectorAll('button').forEach(button => button.setAttribute('aria-pressed', String(button.dataset.tab === tab)));
      out.textContent = summary.textContent = '';
      $('nd-settings').hidden = tab === 'recent';
      $('nd-test-row').hidden = choices[tab].length < 2;
      test.replaceChildren(...choices[tab].map(k => new Option(mg(k), k)));
      run.textContent = tab === 'recent' ? mg('refresh') : t('nodes.diag_run');
      lock(false);
      if (tab === 'overview' || tab === 'recent') void execute(true);
    }
    tabs.onclick = e => {
      const key = (e.target as HTMLElement).closest('button')?.dataset.tab;
      if (key) selectTab(key);
    };
    mode.onchange = protocol.onchange = test.onchange = () => { out.textContent = ''; lock(false); };
    run.onclick = () => execute(tab === 'recent');
    $('nd-copy').onclick = () => copyText(JSON.stringify(report, null, 2)).then(() => toast(mg('copied')), fail);
    selectTab('overview');
    openModal('m-node-diag');
  }

  // ---- GRE Management Tunnel Modal (#m-node-gre) ----
  let greNodeId = 0;
  let greData: GREGetResponse | null = null;
  let greReqSeq = 0;
  let greBusy = false;

  const GRE_PIPELINE_STAGES: { stage: string; fallback: string }[] = [
    { stage: 'validate', fallback: 'Validate configuration & preflight' },
    { stage: 'panel_setup', fallback: 'Configure panel GRE interface' },
    { stage: 'node_setup', fallback: 'Stage GRE interface on remote node' },
    { stage: 'verify', fallback: 'Verify mTLS & 4 KB MTU over GRE' },
    { stage: 'commit', fallback: 'Commit GRE configuration on node' },
    { stage: 'cutover', fallback: 'Switch panel management traffic to GRE' },
  ];

  function looksLikeIPv6(s: string): boolean { return s.includes(':'); }
  function looksLikeIPv4(s: string): boolean { return /^\d{1,3}(\.\d{1,3}){3}$/.test(s.trim()); }

  function renderGREModeInfo(mode: 'gre4' | 'gre6') {
    const modeText = mode === 'gre6'
      ? tr('nodes.gre_info_gre6', 'GRE6 requires IPv6 outer IPs (IPv6 Next Header 47 + ip6_gre). Supports inner IPv4 (MTU 576–1448, default 1380) or inner IPv6 (MTU 1280–1448).')
      : tr('nodes.gre_info_gre4', 'GRE4 requires IPv4 outer IPs (IP protocol 47). Supports inner IPv4 (MTU 576–1476, default 1400) or inner IPv6 (MTU 1280–1476).');
    const secText = tr('nodes.gre_info_security', 'End-to-end TLS 1.3 mTLS remains active inside GRE. Permit IP protocol 47 between both outer IPs in host and datacenter firewalls.');
    $('ng-mode-info').innerHTML = icon('i-shield', 'icon-16')
      + '<div><div>' + esc(modeText) + '</div><div style="margin-top:4px;color:var(--text-2)">' + esc(secText) + '</div></div>';
    inp('ng-mtu').max = mode === 'gre6' ? '1448' : '1476';
    inp('ng-panel-outer').placeholder = mode === 'gre6' ? '2001:db8::10' : '203.0.113.10';
    inp('ng-node-outer').placeholder = mode === 'gre6' ? '2001:db8::20' : '198.51.100.50';
    inp('ng-panel-inner').placeholder = mode === 'gre6' ? 'fd00:250:2::1' : '10.250.2.1';
    inp('ng-node-inner').placeholder = mode === 'gre6' ? 'fd00:250:2::2' : '10.250.2.2';
  }

  function renderGREDetectedHints(data: GREGetResponse, mode: 'gre4' | 'gre6') {
    const n = nodeById(data.node_id);
    const panelIP = mode === 'gre6' ? (data.detected_panel_v6 || '') : (data.detected_panel_v4 || '');
    const nodeIP = mode === 'gre6' ? (n?.addr6 || '') : (n?.addr || '');
    $('ng-panel-outer-hint').innerHTML = panelIP
      ? tr('nodes.gre_detected', 'Detected: {ip}', { ip: '<button type="button" class="ng-hint-btn mono" data-fill-target="ng-panel-outer" data-fill-val="' + esc(panelIP) + '" dir="ltr">' + esc(panelIP) + '</button>' })
      : esc(tr('nodes.gre_detected_none', 'Not detected automatically'));
    $('ng-node-outer-hint').innerHTML = nodeIP
      ? tr('nodes.gre_detected', 'Detected: {ip}', { ip: '<button type="button" class="ng-hint-btn mono" data-fill-target="ng-node-outer" data-fill-val="' + esc(nodeIP) + '" dir="ltr">' + esc(nodeIP) + '</button>' })
      : esc(tr('nodes.gre_detected_none', 'Not detected automatically'));
  }

  function renderGREOverview(data: GREGetResponse) {
    const st = data.state || {};
    const statusKey = st.status || (isGREConfigured(data.config) ? 'disconnected' : 'unconfigured');
    const tone = greStatusTone(statusKey);
    const parts: string[] = [
      '<span class="ng-kv">' + esc(tr('nodes.gre_active_mode', 'Active management')) + ': <b>' + esc(managementModeLabel(data.mgmt_mode)) + '</b></span>',
      '<span class="ng-kv">' + esc(tr('nodes.gre_tunnel_status', 'Tunnel status')) + ': <span class="badge' + (tone ? ' ' + tone : '') + '">' + esc(greStatusLabel(statusKey)) + '</span></span>',
    ];
    if (st.last_attempt_at) {
      parts.push('<span class="ng-kv">' + esc(tr('nodes.gre_last_attempt', 'Last attempt')) + ': <b dir="ltr">' + esc(dateTime(st.last_attempt_at * 1000)) + '</b></span>');
    }
    if (st.latency_ms && st.latency_ms > 0) {
      parts.push('<span class="ng-kv">' + esc(tr('nodes.gre_verified_latency', 'Verified latency')) + ': <b dir="ltr">' + st.latency_ms.toFixed(1) + ' ms</b></span>');
    }
    if (st.mtu_verified) {
      parts.push('<span class="badge ok">' + esc(tr('nodes.gre_mtu_ok', '4 KB MTU OK')) + '</span>');
    }
    $('ng-overview').innerHTML = '<div class="ng-summary">' + parts.join('') + '</div>';
  }

  function renderGREBanners(data: GREGetResponse, mode: 'gre4' | 'gre6') {
    const n = nodeById(data.node_id);
    const banners: string[] = [];
    if (n && !n.joined) {
      banners.push('<div class="callout warn">' + icon('i-alert', 'icon-16') + '<div>' + esc(tr('nodes.gre_warn_not_joined', 'This node has not joined the panel yet. Join the node first before configuring a GRE tunnel.')) + '</div></div>');
    } else if (data.node_unsupported) {
      banners.push('<div class="callout err">' + icon('i-alert', 'icon-16') + '<div>' + esc(tr('nodes.gre_warn_unsupported', 'This remote node is running an older version without GRE management support. Update the node first and retry.')) + '</div></div>');
    } else if (!data.node_reachable) {
      const errDetail = data.node_error ? '<div class="ns-err" dir="ltr" style="margin-top:4px">' + esc(data.node_error) + '</div>' : '';
      banners.push('<div class="callout warn">' + icon('i-alert', 'icon-16') + '<div><div>' + esc(tr('nodes.gre_warn_unreachable', 'Node is currently unreachable over its active management path. An active Direct or Xray path is required to remotely configure the node.')) + '</div>' + errDetail + '</div></div>');
    }

    const panelPF = data.panel_preflight?.[mode];
    if (panelPF?.errors?.length) {
      banners.push('<div class="callout err">' + icon('i-alert', 'icon-16') + '<div><b>' + esc(tr('nodes.gre_preflight_panel_err', 'Panel preflight check failed')) + ' (' + esc(mode.toUpperCase()) + ')</b><ul>'
        + panelPF.errors.map(e => '<li>' + esc(e) + '</li>').join('') + '</ul></div></div>');
    }
    if (panelPF?.warnings?.length) {
      banners.push('<div class="callout warn">' + icon('i-alert', 'icon-16') + '<div><b>' + esc(tr('nodes.gre_preflight_panel_warn', 'Panel preflight warning')) + ' (' + esc(mode.toUpperCase()) + ')</b><ul>'
        + panelPF.warnings.map(w => '<li>' + esc(w) + '</li>').join('') + '</ul></div></div>');
    }

    const nodePF = data.node_status?.preflight;
    if (nodePF?.errors?.length) {
      banners.push('<div class="callout err">' + icon('i-alert', 'icon-16') + '<div><b>' + esc(tr('nodes.gre_preflight_node_err', 'Node preflight check failed')) + '</b><ul>'
        + nodePF.errors.map(e => '<li>' + esc(e) + '</li>').join('') + '</ul></div></div>');
    }
    if (nodePF?.warnings?.length) {
      banners.push('<div class="callout warn">' + icon('i-alert', 'icon-16') + '<div><b>' + esc(tr('nodes.gre_preflight_node_warn', 'Node preflight warning')) + '</b><ul>'
        + nodePF.warnings.map(w => '<li>' + esc(w) + '</li>').join('') + '</ul></div></div>');
    }
    $('ng-banners').innerHTML = banners.join('');
  }

  function renderGREIfaceCard(title: string, iface?: GREInterfaceStatus | null, unavailableNote?: string): string {
    if (unavailableNote) {
      return '<div class="ng-iface"><div class="ng-iface-head"><span>' + esc(title) + '</span><span class="badge warn">' + esc(tr('nodes.gre_iface_unavailable', 'Unavailable')) + '</span></div>'
        + '<div class="help">' + esc(unavailableNote) + '</div></div>';
    }
    const exists = !!(iface && iface.exists);
    const up = !!(iface && iface.up);
    const badge = exists
      ? (up ? '<span class="badge ok">' + esc(tr('nodes.gre_iface_up', 'UP')) + '</span>' : '<span class="badge warn">' + esc(tr('nodes.gre_iface_down', 'DOWN')) + '</span>')
      : '<span class="badge">' + esc(tr('nodes.gre_iface_missing', 'Not created')) + '</span>';
    const name = iface?.interface || '—';
    const addrs = iface?.addrs?.length ? iface.addrs.join(', ') : '—';
    const mtu = iface?.mtu ? String(iface.mtu) : '—';
    const pkts = tr('nodes.gre_iface_pkts', 'pkts');
    const rx = exists ? bytes(iface?.rx_bytes || 0) + ' (' + fmt(iface?.rx_packets || 0) + ' ' + pkts + ')' : '—';
    const tx = exists ? bytes(iface?.tx_bytes || 0) + ' (' + fmt(iface?.tx_packets || 0) + ' ' + pkts + ')' : '—';
    return '<div class="ng-iface">'
      + '<div class="ng-iface-head"><span>' + esc(title) + ' <b class="mono" dir="ltr">' + esc(name) + '</b></span>' + badge + '</div>'
      + '<dl class="ng-iface-meta">'
      + '<dt>' + esc(tr('nodes.gre_iface_addrs', 'Addresses')) + '</dt><dd dir="ltr" title="' + esc(addrs) + '">' + esc(addrs) + '</dd>'
      + '<dt>' + esc(tr('nodes.gre_iface_mtu', 'MTU')) + '</dt><dd dir="ltr">' + esc(mtu) + '</dd>'
      + '<dt>' + esc(tr('nodes.gre_iface_rx', 'RX')) + '</dt><dd dir="ltr">' + esc(rx) + '</dd>'
      + '<dt>' + esc(tr('nodes.gre_iface_tx', 'TX')) + '</dt><dd dir="ltr">' + esc(tx) + '</dd>'
      + '</dl>'
      + (iface?.error ? '<div class="ns-err" dir="ltr">' + esc(iface.error) + '</div>' : '')
      + '</div>';
  }

  function renderGREInterfaces(data: GREGetResponse) {
    const panelCard = renderGREIfaceCard(tr('nodes.gre_panel_iface', 'Panel interface'), data.panel_status);
    let nodeUnavail = '';
    if (data.node_unsupported) nodeUnavail = tr('nodes.gre_warn_unsupported', 'Node version does not support GRE management.');
    else if (!data.node_reachable) nodeUnavail = data.node_error || tr('nodes.gre_warn_unreachable', 'Node unreachable');
    const nodeCard = renderGREIfaceCard(tr('nodes.gre_node_iface', 'Node interface'), data.node_status?.interface, nodeUnavail);
    $('ng-ifaces').innerHTML = panelCard + nodeCard;
  }

  function renderGREErrorBox(errStr?: string, hint?: string, rolledBack?: boolean) {
    const box = $('ng-error-box');
    if (!errStr && !hint && !rolledBack) {
      box.hidden = true;
      box.innerHTML = '';
      return;
    }
    const cls = rolledBack ? 'callout warn' : 'callout err';
    let inner = '<div><b>' + esc(tr('nodes.gre_error_title', 'Troubleshooting & Error Details')) + '</b>';
    if (rolledBack) {
      inner += '<div style="margin-top:4px;font-weight:600">' + esc(tr('nodes.gre_rollback_preserved', 'Automatic rollback preserved your previous management path.')) + '</div>';
    }
    if (errStr) {
      inner += '<div class="ns-err" dir="ltr" style="margin-top:4px">' + esc(errStr) + '</div>';
    }
    if (hint) {
      inner += '<div style="margin-top:6px"><b>' + esc(tr('nodes.gre_hint_label', 'Suggested fix')) + ':</b> ' + esc(hint) + '</div>';
    }
    inner += '</div>';
    box.hidden = false;
    box.innerHTML = '<div class="' + cls + '">' + icon('i-alert', 'icon-16') + inner + '</div>';
  }

  function tunnelStageRows(stages: GREStageResult[]) {
    const badgeFor = (st: string) => {
      const cls = st === 'ok' ? 'ok' : st === 'failed' ? 'err' : st === 'rolled_back' ? 'warn' : st === 'running' ? 'info' : '';
      const lbl = st === 'pending' ? wtText('Pending', 'در انتظار') : tr('nodes.gre_stage_status_' + st, st);
      return '<span class="badge' + (cls ? ' ' + cls : '') + '">' + esc(lbl) + '</span>';
    };
    return stages.map(s => {
      const lbl = s.label || s.stage;
      const ms = typeof s.duration_ms === 'number' && s.status !== 'running' ? s.duration_ms + ' ms' : '';
      return '<div class="ng-stage">'
        + badgeFor(s.status)
        + '<div><div class="ng-stage-lbl">' + esc(lbl) + '</div>'
        + (s.message ? '<div class="ng-stage-msg">' + esc(s.message) + '</div>' : '')
        + (s.error ? '<div class="ng-stage-err" dir="ltr">' + esc(s.error) + '</div>' : '')
        + '</div>'
        + '<span class="ng-stage-ms" dir="ltr">' + esc(ms) + '</span>'
        + '</div>';
    }).join('');
  }

  function renderGREStages(stages?: GREStageResult[]) {
    const el = $('ng-stages');
    if (!stages || !stages.length) {
      el.hidden = true;
      el.innerHTML = '';
      return;
    }
    const rows = tunnelStageRows(stages.map(s => ({ ...s, label: tr('nodes.gre_stage_' + s.stage, s.label || s.stage) })));
    el.hidden = false;
    el.innerHTML = '<div class="ng-stages"><div class="ng-stages-h">' + icon('i-route', 'icon-14') + '<span>' + esc(tr('nodes.gre_stages_title', 'Cutover pipeline (6 stages)')) + '</span></div>'
      + '<div class="ng-stage-list">' + rows + '</div></div>';
  }

  function updateGREActionButtons(data: GREGetResponse | null) {
    const configured = !!(data && isGREConfigured(data.config));
    const activeOrDegraded = !!(data && (isGREMode(data.mgmt_mode) || data.state?.status === 'active' || data.state?.status === 'degraded'));
    $('ng-reconnect').hidden = !configured;
    $('ng-disconnect').hidden = !activeOrDegraded;
    $('ng-delete').hidden = !configured;
    const applyBtn = $<HTMLButtonElement>('ng-apply');
    const n = data ? nodeById(data.node_id) : null;
    const canApply = !greBusy && !!data && (!n || n.joined) && !data.node_unsupported;
    applyBtn.disabled = !canApply;
    $<HTMLButtonElement>('ng-reconnect').disabled = greBusy;
    $<HTMLButtonElement>('ng-disconnect').disabled = greBusy;
    $<HTMLButtonElement>('ng-delete').disabled = greBusy;
    $<HTMLButtonElement>('ng-refresh').disabled = greBusy;
  }

  function populateGREForm(data: GREGetResponse, preferredMode?: 'gre4' | 'gre6' | null) {
    const cfg = data.config || {};
    const cfgMode = isGREMode(cfg.mode) ? cfg.mode : null;
    const activeMode = isGREMode(data.mgmt_mode) ? data.mgmt_mode : null;
    const mode: 'gre4' | 'gre6' = preferredMode || activeMode || cfgMode || 'gre4';
    const def = data.defaults?.[mode] || {};
    const useCfg = isGREConfigured(cfg) && (!cfgMode || cfgMode === mode);

    sel('ng-mode').value = mode;
    inp('ng-panel-outer').value = (useCfg && cfg.panel_outer_ip) || def.panel_outer_ip || '';
    inp('ng-node-outer').value = (useCfg && cfg.node_outer_ip) || def.node_outer_ip || '';
    inp('ng-panel-inner').value = (useCfg && cfg.panel_inner_ip) || def.panel_inner_ip || '';
    inp('ng-node-inner').value = (useCfg && cfg.node_inner_ip) || def.node_inner_ip || '';
    inp('ng-prefix-len').value = String((useCfg && cfg.prefix_len) || def.prefix_len || (mode === 'gre6' ? 126 : 30));
    inp('ng-iface').value = (useCfg && cfg.interface) || def.interface || ('dnsgre' + data.node_id);
    inp('ng-mtu').value = String((useCfg && cfg.mtu) || def.mtu || (mode === 'gre6' ? 1380 : 1400));
    inp('ng-ttl').value = String((useCfg && cfg.ttl) || def.ttl || 64);
    inp('ng-key').value = String((useCfg && cfg.key) || 0);
    inp('ng-mss').value = String((useCfg && cfg.mss) || 0);
    const fb = (useCfg && cfg.fallback_mode) || def.fallback_mode || 'direct';
    sel('ng-fallback').value = fb === 'xray' ? 'xray' : 'direct';
    $<HTMLDetailsElement>('ng-adv').open = (useCfg && ((cfg.key || 0) > 0 || (cfg.mss || 0) > 0));

    renderGREModeInfo(mode);
    renderGREDetectedHints(data, mode);
  }

  function applyGREModeSwitch(newMode: 'gre4' | 'gre6') {
    renderGREModeInfo(newMode);
    if (!greData) return;
    const def = greData.defaults?.[newMode] || {};
    const wantV6 = newMode === 'gre6';
    const familyMismatch = (v: string) => {
      const s = v.trim();
      if (!s) return true;
      return wantV6 ? looksLikeIPv4(s) : looksLikeIPv6(s);
    };
    if (familyMismatch(inp('ng-panel-outer').value)) inp('ng-panel-outer').value = def.panel_outer_ip || '';
    if (familyMismatch(inp('ng-node-outer').value)) inp('ng-node-outer').value = def.node_outer_ip || '';
    if (familyMismatch(inp('ng-panel-inner').value)) inp('ng-panel-inner').value = def.panel_inner_ip || '';
    if (familyMismatch(inp('ng-node-inner').value)) inp('ng-node-inner').value = def.node_inner_ip || '';
    const pfx = parseInt(inp('ng-prefix-len').value, 10) || 0;
    if (!pfx || (wantV6 && pfx <= 32) || (!wantV6 && pfx > 32)) {
      inp('ng-prefix-len').value = String(def.prefix_len || (wantV6 ? 126 : 30));
    }
    const curMTU = parseInt(inp('ng-mtu').value, 10) || 0;
    if (!curMTU || (wantV6 && curMTU === 1400) || (!wantV6 && curMTU === 1380) || (wantV6 && curMTU > 1448)) {
      inp('ng-mtu').value = String(def.mtu || (wantV6 ? 1380 : 1400));
    }
    if (!inp('ng-iface').value.trim()) inp('ng-iface').value = def.interface || ('dnsgre' + greData.node_id);
    if (!inp('ng-ttl').value.trim()) inp('ng-ttl').value = String(def.ttl || 64);

    renderGREDetectedHints(greData, newMode);
    renderGREBanners(greData, newMode);
  }

  function readGREFormConfig(): NodeGREConfig {
    const mode = sel('ng-mode').value === 'gre6' ? 'gre6' : 'gre4';
    return {
      mode,
      interface: inp('ng-iface').value.trim(),
      panel_outer_ip: inp('ng-panel-outer').value.trim(),
      node_outer_ip: inp('ng-node-outer').value.trim(),
      panel_inner_ip: inp('ng-panel-inner').value.trim(),
      node_inner_ip: inp('ng-node-inner').value.trim(),
      prefix_len: parseInt(inp('ng-prefix-len').value, 10) || 0,
      mtu: parseInt(inp('ng-mtu').value, 10) || 0,
      ttl: parseInt(inp('ng-ttl').value, 10) || 64,
      key: Math.max(0, parseInt(inp('ng-key').value, 10) || 0),
      mss: Math.max(0, parseInt(inp('ng-mss').value, 10) || 0),
      fallback_mode: sel('ng-fallback').value === 'xray' ? 'xray' : 'direct',
    };
  }

  async function loadGREData(id: number, populateForm: boolean, preferredMode?: 'gre4' | 'gre6' | null, preserveReport = false) {
    const seq = ++greReqSeq;
    try {
      const data = await get<GREGetResponse>('nodes/' + id + '/gre');
      if (seq !== greReqSeq || greNodeId !== id) return;
      greData = data;
      $('ng-loading').hidden = true;
      $('ng-content').hidden = false;
      if (populateForm) {
        populateGREForm(data, preferredMode);
      }
      const curMode: 'gre4' | 'gre6' = sel('ng-mode').value === 'gre6' ? 'gre6' : 'gre4';
      renderGREOverview(data);
      renderGREBanners(data, curMode);
      renderGREInterfaces(data);
      renderGREDetectedHints(data, curMode);
      if (!preserveReport) {
        const st = data.state || {};
        const rolledBack = st.status === 'rolled_back' || !!(st.stages && st.stages.some(s => s.status === 'rolled_back'));
        renderGREErrorBox(st.last_error, st.hint, rolledBack);
        renderGREStages(st.stages);
      }
      updateGREActionButtons(data);
    } catch (er) {
      if (seq !== greReqSeq || greNodeId !== id) return;
      $('ng-loading').hidden = true;
      $('ng-content').hidden = false;
      renderGREErrorBox(er instanceof Error ? er.message : String(er));
      updateGREActionButtons(greData);
    }
  }

  function openGREModal(n: Node, preferredMode?: 'gre4' | 'gre6') {
    greNodeId = n.id;
    greData = null;
    greBusy = false;
    $('ng-title').textContent = n.name + ' · ' + tr('nodes.gre_title', 'GRE Management Tunnel');
    $('ng-loading').hidden = false;
    $('ng-content').hidden = true;
    $('ng-error-box').hidden = true;
    $('ng-stages').hidden = true;
    updateGREActionButtons(null);
    openModal('m-node-gre');
    void loadGREData(n.id, true, preferredMode || null);
  }

  sel('ng-mode').addEventListener('change', () => {
    const next: 'gre4' | 'gre6' = sel('ng-mode').value === 'gre6' ? 'gre6' : 'gre4';
    applyGREModeSwitch(next);
  });

  $('m-node-gre').addEventListener('click', e => {
    const fillBtn = (e.target as HTMLElement).closest<HTMLElement>('[data-fill-target]');
    if (!fillBtn) return;
    const targetId = fillBtn.getAttribute('data-fill-target');
    const val = fillBtn.getAttribute('data-fill-val') || '';
    if (targetId && val) inp(targetId).value = val;
  });

  $('ng-refresh').addEventListener('click', e => {
    if (!greNodeId) return;
    const id = greNodeId;
    busy(e.currentTarget as HTMLElement, () => loadGREData(id, false)).catch(fail);
  });

  $('ng-apply').addEventListener('click', async e => {
    if (!greNodeId || greBusy) return;
    const id = greNodeId;
    const n = nodeById(id);
    const cfg = readGREFormConfig();
    greBusy = true;
    updateGREActionButtons(greData);
    renderGREErrorBox();
    renderGREStages(GRE_PIPELINE_STAGES.map(s => ({ stage: s.stage, label: s.fallback, status: 'running' })));
    try {
      await busy(e.currentTarget as HTMLElement, async () => {
        const res = await tunnelRequest<GREApplyResponse>('POST', 'nodes/' + id + '/gre/apply', cfg);
        const d = res.data;
        const stages = d?.stages || d?.state?.stages;
        const rolledBack = d?.state?.status === 'rolled_back' || !!(stages && stages.some(s => s.status === 'rolled_back'));
        if (stages && stages.length) renderGREStages(stages);
        else $('ng-stages').hidden = true;

        if (res.ok && d?.ok) {
          renderGREErrorBox();
          toast(tr('nodes.gre_toast_applied', '{name}: GRE tunnel active ({mode})', { name: n ? n.name : '#' + id, mode: (d.mgmt_mode || cfg.mode || 'gre').toUpperCase() }));
          await load();
          await loadGREData(id, false, null, true);
        } else {
          const errMsg = d?.error || d?.state?.last_error || res.errorText || 'GRE apply failed';
          const hint = d?.hint || d?.state?.hint || '';
          renderGREErrorBox(errMsg, hint, rolledBack);
          toast(errMsg, 'err');
          await load().catch(() => { /* ignore */ });
          await loadGREData(id, false, null, true);
        }
      });
    } catch (er) {
      $('ng-stages').hidden = true;
      renderGREErrorBox(er instanceof Error ? er.message : String(er));
      fail(er);
    } finally {
      greBusy = false;
      updateGREActionButtons(greData);
    }
  });

  $('ng-reconnect').addEventListener('click', async e => {
    if (!greNodeId || greBusy) return;
    const id = greNodeId;
    const n = nodeById(id);
    greBusy = true;
    updateGREActionButtons(greData);
    try {
      await busy(e.currentTarget as HTMLElement, async () => {
        const res = await tunnelRequest<GREApplyResponse>('POST', 'nodes/' + id + '/gre/reconnect', {});
        const d = res.data;
        const stages = d?.stages || d?.state?.stages;
        const rolledBack = d?.state?.status === 'rolled_back' || !!(stages && stages.some(s => s.status === 'rolled_back'));
        if (stages && stages.length) renderGREStages(stages);
        if (res.ok && d?.ok) {
          renderGREErrorBox();
          toast(tr('nodes.gre_toast_reconnected', '{name}: GRE tunnel reconnected', { name: n ? n.name : '#' + id }));
        } else {
          const errMsg = d?.error || d?.state?.last_error || res.errorText || 'GRE reconnect failed';
          const hint = d?.hint || d?.state?.hint || '';
          renderGREErrorBox(errMsg, hint, rolledBack);
          toast(errMsg, 'err');
        }
        await load().catch(() => { /* ignore */ });
        await loadGREData(id, false, null, true);
      });
    } catch (er) {
      fail(er);
    } finally {
      greBusy = false;
      updateGREActionButtons(greData);
    }
  });

  $('ng-disconnect').addEventListener('click', async e => {
    if (!greNodeId || greBusy) return;
    const id = greNodeId;
    const n = nodeById(id);
    const fb = sel('ng-fallback').value === 'xray' ? 'xray' : 'direct';
    greBusy = true;
    updateGREActionButtons(greData);
    try {
      await busy(e.currentTarget as HTMLElement, async () => {
        await post('nodes/' + id + '/gre/disconnect', { fallback_mode: fb });
        toast(tr('nodes.gre_toast_disconnected', '{name}: GRE disconnected, switched to {mode}', { name: n ? n.name : '#' + id, mode: managementModeLabel(fb) }));
        await load();
        await loadGREData(id, false);
      });
    } catch (er) {
      fail(er);
    } finally {
      greBusy = false;
      updateGREActionButtons(greData);
    }
  });

  $('ng-delete').addEventListener('click', async e => {
    if (!greNodeId || greBusy) return;
    const id = greNodeId;
    const n = nodeById(id);
    const fb = sel('ng-fallback').value === 'xray' ? 'xray' : 'direct';
    const name = n ? n.name : '#' + id;
    const ok = await confirmBox(
      tr('nodes.gre_delete_title', 'Delete GRE tunnel for {name}?', { name }),
      tr('nodes.gre_delete_body', 'Removes the GRE interface on both panel and node, clears the saved GRE configuration, and switches management to <b>{fallback}</b>.', { fallback: esc(managementModeLabel(fb)) }),
      tr('nodes.gre_delete', 'Delete Tunnel'),
      true,
    );
    if (!ok) return;
    greBusy = true;
    try {
      await busy(e.currentTarget as HTMLElement, async () => {
        await del('nodes/' + id + '/gre?fallback_mode=' + encodeURIComponent(fb));
        toast(tr('nodes.gre_toast_deleted', '{name}: GRE tunnel deleted', { name }));
        await load();
      });
    } catch (er) {
      fail(er);
    } finally {
      greBusy = false;
      updateGREActionButtons(greData);
    }
  });

  // ---- WatTunnel management ----
  function renderWTStages(stages: WTStage[] = [], staged = false) {
    const labels: Record<string, string> = {
      preflight: wtText('Check the current path, cores and ports', 'بررسی مسیر فعلی، هسته‌ها و درگاه‌ها'),
      stage_node: wtText('Stage the node listener and arm rollback', 'آماده‌سازی نود و فعال‌سازی بازگشت خودکار'),
      start_client: wtText('Start the panel client', 'راه‌اندازی کلاینت پنل'),
      verify: wtText('Verify mTLS and 4 KB echo', 'بررسی mTLS و بازگشت ۴ کیلوبایت داده'),
      commit: wtText('Commit on the node', 'تثبیت تنظیمات در نود'),
      cutover: wtText('Switch panel management to WatTunnel', 'تغییر مسیر مدیریت پنل به WatTunnel'),
    };
    if (stages.some(s => s.stage === 'rollback')) labels.rollback = wtText('Restore the previous configuration', 'بازیابی تنظیمات قبلی');
    const failed = stages.some(s => s.status === 'failed');
    $('nw-stages').innerHTML = tunnelStageRows(Object.entries(labels).map(([stage, label], index) => {
      const result = stages.find(s => s.stage === stage);
      // The GET endpoint exposes the staging deadline, not a stream of individual stage results.
      const status = failed ? 'skipped' : staged && index < 2 ? 'ok' : 'pending';
      return { stage, label, status, ...result };
    }));
  }

  let wtSession = 0;
  function openWTModal(n: Node) {
    if (inp('n-addr').value.trim() !== n.addr) {
      sel('n-mgmt-mode').value = n.mgmt_mode || 'direct';
      mgmtVis();
      toast(wtText('Save the new address before configuring WatTunnel.', 'پیش از تنظیم WatTunnel آدرس جدید را ذخیره کنید.'), 'err');
      return;
    }
    const session = ++wtSession;
    const modal = $('m-node-wt');
    const visible = () => session === wtSession && !modal.hidden;
    const path = 'nodes/' + n.id + '/wattunnel';
    const carrier = sel('nw-carrier'), port = inp('nw-port'), reverse = inp('nw-reverse'), fallback = sel('nw-fallback');
    const button = (action: string) => $<HTMLButtonElement>('nw-' + action);
    let data: WTManagement | undefined, results: WTStage[] | undefined;
    let timer = 0, request = 0, working = false, populate = true, failedTunnel = false;
    const eligible = n.enabled && n.joined;
    $('m-node').hidden = true;
    $('nw-name').textContent = n.name;
    $('nw-status').textContent = t('common.loading');
    $('nw-error').hidden = $('nw-live-error').hidden = true;
    $('nw-progress').textContent = '';
    $('nw-fields').hidden = true;
    renderWTStages();
    openModal(modal.id);

    function controls() {
      const configured = !!data?.mgmt_wt.tunnel_id;
      const active = data?.mgmt_mode === 'wattunnel';
      button('delete').hidden = !configured && !failedTunnel;
      button('reconnect').hidden = !configured;
      button('disconnect').hidden = !active && data?.mgmt_wt_state.status !== 'cleanup_failed';
      const locked = working || !data || populate || !!data.remote?.staged_expires_at;
      button('apply').disabled = button('reconnect').disabled = locked || !eligible;
      button('disconnect').disabled = button('delete').disabled = locked;
      button('back').disabled = working;
      carrier.disabled = reverse.disabled = port.disabled = fallback.disabled = locked;
    }

    function showStatus(d: WTManagement) {
      const cfg = d.mgmt_wt, state = d.mgmt_wt_state;
      const remote = d.remote?.runtime_status, deadline = d.remote?.staged_expires_at;
      if (populate) {
        carrier.querySelector('[data-saved]')?.remove();
        if (cfg.carrier && !Array.from(carrier.options).some(o => o.value === cfg.carrier)) {
          const saved = new Option(cfg.carrier, cfg.carrier);
          saved.dataset.saved = 'true';
          carrier.add(saved);
        }
        carrier.value = cfg.carrier || 'auto';
        reverse.checked = !!cfg.reverse;
        port.value = String(cfg.transport_port || 0);
        fallback.value = cfg.fallback_mode || (d.mgmt_mode === 'xray' ? 'xray' : 'direct');
        populate = false;
        $('nw-fields').hidden = false;
      }
      const runtime = (r?: WTRuntime) => r?.state || (r?.running ? wtText('Running', 'فعال') : wtText('Stopped', 'متوقف'));
      const parts = [t('nodes.gre_active_mode') + ' · ' + managementModeLabel(d.mgmt_mode),
        wtText('Panel', 'پنل') + ' · ' + runtime(d.local),
        wtText('Node', 'نود') + ' · ' + (d.remote ? runtime(remote) : wtText('Unavailable', 'در دسترس نیست'))];
      if (state.last_verified_at) parts.push(wtText('Verified', 'تأیید شد') + ' · ' + dateTime(state.last_verified_at * 1000));
      if (deadline) parts.push(wtText('Automatic rollback at ', 'زمان بازگشت خودکار ') + dateTime(deadline * 1000));
      $('nw-status').innerHTML = wtPill(state, d.mgmt_mode === 'wattunnel' && (!!d.error || !d.local?.running || !remote?.running))
        + parts.map(part => '<span>' + esc(part) + '</span>').join('');
      const warning = [!eligible && wtText('Enable and join this node before activation.', 'پیش از فعال‌سازی، نود را فعال و متصل کنید.'),
        d.error, d.remote?.error, state.last_error, d.local?.last_error, remote?.last_error].filter(Boolean).join(' · ');
      $('nw-live-error').textContent = warning;
      $('nw-live-error').hidden = !warning;
      renderWTStages(results ?? state.stages, !!deadline);
      controls();
    }

    function schedule() {
      clearTimeout(timer);
      timer = window.setTimeout(() => { if (visible()) void refresh(); }, working ? 2000 : 10000);
    }
    async function refresh() {
      const seq = ++request;
      clearTimeout(timer);
      button('refresh').disabled = true;
      try {
        const d = await get<WTManagement>(path);
        if (!visible() || seq !== request) return;
        data = d;
        showStatus(d);
      } catch (e) {
        if (!visible() || seq !== request) return;
        $('nw-live-error').textContent = String(e);
        $('nw-live-error').hidden = false;
        if (!data) $('nw-status').textContent = wtText('Status unavailable', 'وضعیت در دسترس نیست');
      } finally {
        if (visible() && seq === request) {
          button('refresh').disabled = false;
          schedule();
        }
      }
    }

    async function change(action: 'apply' | 'reconnect' | 'disconnect' | 'delete') {
      if (working || !data || !visible()) return;
      if (action === 'apply' && !port.reportValidity()) return;
      if (action === 'delete') {
        const ok = await confirmBox(wtText('Delete management WatTunnel?', 'تونل مدیریت WatTunnel حذف شود؟'),
          wtText('Remove the saved tunnel on both hosts. Fallback path', 'تونل ذخیره‌شده در دو میزبان حذف می‌شود. مسیر جایگزین') + ' · ' + esc(managementModeLabel(fallback.value)), t('nodes.gre_delete'));
        if (session !== wtSession) return;
        openModal(modal.id);
        if (!ok) return;
      }
      const cutover = action === 'apply' || action === 'reconnect';
      working = true;
      controls();
      $('nw-error').hidden = true;
      $('nw-progress').textContent = cutover ? t('nodes.gre_applying') : wtText('Checking fallback…', 'بررسی مسیر جایگزین…');
      if (cutover) {
        results = [];
        renderWTStages(results);
      }
      schedule();
      try {
        const body = action === 'apply' ? {
          carrier: carrier.value, reverse: reverse.checked, transport_port: port.valueAsNumber,
          fallback_mode: fallback.value, advanced: data.mgmt_wt.advanced,
        } : action === 'reconnect' ? {} : { fallback_mode: fallback.value };
        const remove = action === 'delete';
        const res = await tunnelRequest<{ id?: number; deploy_stages?: WTStage[] }>(remove ? 'DELETE' : 'POST',
          remove ? path + '?fallback_mode=' + encodeURIComponent(fallback.value) : path + '/' + action, remove ? undefined : body);
        if (!visible()) return;
        results = res.data?.deploy_stages ?? (res.ok ? undefined : results);
        if (results) renderWTStages(results);
        if (!res.ok) {
          // A failed first deployment can leave a disabled row without a committed node config.
          if (res.data?.id) failedTunnel = true;
          throw new Error(res.errorText);
        }
        failedTunnel = false;
        populate = true;
        toast(n.name + ' · ' + wtText('WatTunnel updated', 'WatTunnel به‌روز شد'));
      } catch (e) {
        if (!visible()) return;
        $('nw-error').textContent = e instanceof Error ? e.message : String(e);
        $('nw-error').hidden = false;
      } finally {
        void load().catch(fail);
        if (visible()) {
          $('nw-progress').textContent = '';
          await refresh();
          if (visible()) {
            working = false;
            controls();
            schedule();
          }
        }
      }
    }
    for (const action of ['apply', 'reconnect', 'disconnect', 'delete'] as const) {
      button(action).onclick = () => void change(action);
    }
    button('refresh').onclick = () => void refresh();
    button('back').onclick = () => {
      modal.hidden = true;
      clearTimeout(timer);
      self = nodeById(n.id) || n;
      if (data && !populate) self = { ...self, mgmt_mode: data.mgmt_mode };
      sel('n-mgmt-mode').value = self.mgmt_mode || 'direct';
      mgmtVis();
      openModal('m-node');
    };
    controls();
    void refresh();
  }

  // ---- Global Click Actions (all indexed by data-id) ----
  document.addEventListener('click', async e => {
    const el = e.target as HTMLElement;
    if (el.closest('[data-new]')) { fill(null); openModal('m-node'); return; }
    const rp = el.closest('[data-rmp]'); if (rp) { pool.splice(pool.indexOf(rp.getAttribute('data-rmp')!), 1); drawPool(); return; }

    const dnsButton = el.closest<HTMLElement>('[data-ndns]');
    if (dnsButton) {
      await openNodeDNS(Number(dnsButton.dataset.ndns), dnsButton.dataset.action === 'test_dns', load);
      return;
    }
    const diagBtn = el.closest<HTMLElement>('[data-diag]');
    if (diagBtn) {
      const n = nodeById(Number(diagBtn.dataset.diag));
      if (n) openDiagnostics(n);
      return;
    }
    const wtBtn = el.closest<HTMLElement>('[data-wt]');
    if (wtBtn) {
      const n = nodeById(Number(wtBtn.dataset.wt));
      if (n) { fill(n); openWTModal(n); }
      return;
    }
    const greBtn = el.closest<HTMLElement>('[data-gre]');
    if (greBtn) {
      const n = nodeById(+(greBtn.getAttribute('data-id') || greBtn.getAttribute('data-gre')!));
      if (n) openGREModal(n);
      return;
    }
    const statsBtn = el.closest<HTMLElement>('[data-stats]');
    if (statsBtn) {
      const n = nodeById(+(statsBtn.getAttribute('data-id') || statsBtn.getAttribute('data-stats')!));
      if (n) openStatsModal(n);
      return;
    }
    const logsBtn = el.closest<HTMLElement>('[data-logs]');
    if (logsBtn) {
      const n = nodeById(+(logsBtn.getAttribute('data-id') || logsBtn.getAttribute('data-logs')!));
      if (n) openLogsModal(n);
      return;
    }
    const syncBtn = el.closest<HTMLElement>('[data-sync]');
    if (syncBtn) {
      const n = nodeById(+(syncBtn.getAttribute('data-id') || syncBtn.getAttribute('data-sync')!));
      if (!n) return;
      syncBtn.classList.add('spin');
      try {
        await post('nodes/' + n.id + '/sync');
        toast(n.name + ': config synced');
        await load();
      } catch (er) { fail(er); }
      finally { syncBtn.classList.remove('spin'); }
      return;
    }
    const geoBtn = el.closest<HTMLElement>('[data-geo]');
    if (geoBtn) {
      const n = nodeById(+(geoBtn.getAttribute('data-id') || geoBtn.getAttribute('data-geo')!));
      if (!n) return;
      geoBtn.classList.add('spin');
      try {
        const r = await post<{ ok: boolean; version?: string; changed?: boolean }>('nodes/' + n.id + '/geo');
        toast(n.name + ': geofiles ' + (r && r.changed ? 'updated' : 'up to date') + (r && r.version ? ' (' + r.version + ')' : ''));
        await load();
      } catch (er) { fail(er); }
      finally { geoBtn.classList.remove('spin'); }
      return;
    }
    const xrayBtn = el.closest<HTMLElement>('[data-xray]');
    if (xrayBtn) {
      const n = nodeById(+(xrayBtn.getAttribute('data-id') || xrayBtn.getAttribute('data-xray')!));
      if (n) openXrayModal(n);
      return;
    }
    const drainBtn = el.closest<HTMLElement>('[data-drain]');
    if (drainBtn) {
      const n = nodeById(+(drainBtn.getAttribute('data-id') || drainBtn.getAttribute('data-drain')!));
      if (!n) return;
      try {
        await patch('nodes/' + n.id, { drain: !n.drain });
        toast(n.name + (n.drain ? ': drain mode disabled' : ': drain mode enabled'));
        await load();
      } catch (er) { fail(er); }
      return;
    }
    const enableBtn = el.closest<HTMLElement>('[data-enable]');
    if (enableBtn) {
      const n = nodeById(+(enableBtn.getAttribute('data-id') || enableBtn.getAttribute('data-enable')!));
      if (!n || n.local) return;
      try {
        await patch('nodes/' + n.id, { enabled: !n.enabled });
        toast(n.name + (n.enabled ? ' disabled' : ' enabled'));
        await load();
      } catch (er) { fail(er); }
      return;
    }
    const ed = el.closest<HTMLElement>('[data-edit]');
    if (ed) {
      const n = nodeById(+(ed.getAttribute('data-id') || ed.getAttribute('data-edit')!));
      if (n) { fill(n); openModal('m-node'); }
      return;
    }
    const up = el.closest<HTMLButtonElement>('[data-update]');
    if (up) {
      const n = nodeById(+(up.getAttribute('data-id') || up.getAttribute('data-update')!));
      if (!n) return;
      up.disabled = true;
      try {
        await post('nodes/' + n.id + '/update');
        toast(n.name + ' is updating to ' + (status ? status.version : 'the panel\'s version'));
        await load();
      } catch (er) { fail(er); up.disabled = false; }
      return;
    }
    const rs = el.closest<HTMLElement>('[data-restart]');
    if (rs) {
      const n = nodeById(+(rs.getAttribute('data-id') || rs.getAttribute('data-restart')!));
      if (!n) return;
      restartingIds.add(n.id);
      rs.classList.add('spin');
      try {
        await post('nodes/' + n.id + '/restart');
        toast(n.local ? 'Forwarding restarted on this server' : n.name + ' is restarting');
      } catch (er) {
        restartingIds.delete(n.id);
        rs.classList.remove('spin');
        fail(er);
        return;
      }
      // Poll briefly until reconnected (max 5 attempts)
      let tries = 0;
      const poll = () => {
        tries++;
        load().then(() => {
          if (restartingIds.has(n.id) && tries < 5) setTimeout(poll, 2000);
          else { restartingIds.delete(n.id); draw(); }
        }).catch(() => {
          if (tries < 5) setTimeout(poll, 2000);
          else { restartingIds.delete(n.id); draw(); }
        });
      };
      setTimeout(poll, 2500);
      return;
    }
    const dl = el.closest<HTMLElement>('[data-del]');
    if (dl) {
      const n = nodeById(+(dl.getAttribute('data-id') || dl.getAttribute('data-del')!));
      if (!n) return;
      const how = n.live.docker ? 'Remove its container on the server: <span class="kbd">docker rm -f dns-ui</span>.' : 'Uninstall it on the server with <span class="kbd">dns-ui</span>, option 9.';
      if (await confirmBox('Delete ' + n.name + '?', 'The panel stops using it. ' + how)) {
        try { await del('nodes/' + n.id); toast(n.name + ' deleted'); await load(); } catch (er) { fail(er); }
      }
    }
  });
});
