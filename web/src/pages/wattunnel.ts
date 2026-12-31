import {
  $, ApiError, busy, bytes, clock, confirmBox, copyText, dateTime, del, duration, esc, fail,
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

export interface CarrierStateEntry {
  muted?: boolean;
  active?: boolean;
  state?: string;
}

export interface LiveStats {
  alive?: boolean;
  last_rx_age_ms?: number;
  srtt_ms?: number | null;
  min_rtt_ms?: number | null;
  rate_bps?: number | null;
  loss_pct?: number | null;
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
  muted_carriers?: string[] | null;
  carrier_states?: Record<string, boolean | string | CarrierStateEntry> | null;
}

export interface TunnelRuntimeStatus {
  name?: string;
  running?: boolean;
  pid?: number;
  state?: string;
  started_at?: number;
  uptime_sec?: number;
  restarts?: number;
  last_error?: string;
  metrics_addr?: string;
  config_hash?: string;
  rss_bytes?: number;
  cpu_percent?: number;
  stats?: LiveStats | null;
}

export interface WGPeerStatus {
  public_key: string;
  endpoint?: string;
  allowed_ips?: string[];
  latest_handshake_unix?: number;
  handshake_age_sec?: number;
  rx_bytes?: number;
  tx_bytes?: number;
  persistent_keepalive?: number;
}

export interface WGStatus {
  interface: string;
  up: boolean;
  public_key?: string;
  listen_port?: number;
  mtu?: number;
  peers?: WGPeerStatus[];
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

export interface LinkedGroupRef {
  id: number;
  name: string;
  layer: string;
  enabled: boolean;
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
  groups_by_tunnel?: Record<string, LinkedGroupRef[]>;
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
  stats?: LiveStats | null;
  per_leg_ports?: Record<string, number> | null;
  created_at?: string;
  updated_at?: string;
}

export interface HistorySample {
  ts: number;
  alive?: boolean;
  srtt_ms?: number | null;
  min_rtt_ms?: number | null;
  rate_bps?: number | null;
  loss_pct?: number | null;
  retrans?: number;
  bytes_in?: number;
  bytes_out?: number;
  sessions_up?: number;
}

export interface TunnelHistoryResponse {
  tunnel_id: number;
  name: string;
  samples: HistorySample[];
}

export interface CarrierToggleResponse {
  tunnel_id: number;
  carrier: string;
  muted: boolean;
  status?: string;
}

export interface BenchmarkPathResult {
  transport: string;
  label: string;
  available: boolean;
  latency_ms?: number | null;
  throughput_mbps?: number | null;
  throughput_scope?: string;
  exit_ip?: string;
  error?: string;
  reason?: string;
}

export interface BenchmarkResponse {
  edge_node_id: number;
  edge_node_name: string;
  tunnel_id?: number;
  tunnel_name?: string;
  measured_at: number;
  paths: BenchmarkPathResult[];
}

export interface BenchmarkRequest {
  edge_node_id?: number;
  tunnel_id?: number;
  xray_tag?: string;
  target_url?: string;
  bytes?: number;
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

export interface TunnelInspectResponse {
  tunnel: WatTunnel;
  entry_node?: NodeSummary | null;
  exit_node?: NodeSummary | null;
  entry_runtime?: TunnelRuntimeStatus | null;
  exit_runtime?: TunnelRuntimeStatus | null;
  entry_wg?: WGStatus | null;
  exit_wg?: WGStatus | null;
  entry_config_redacted?: string;
  exit_config_redacted?: string;
  entry_error?: string;
  exit_error?: string;
  entry_config_error?: string;
  exit_config_error?: string;
  groups?: LinkedGroupRef[];
}

export interface FullCheckItem {
  name: string;
  ok: boolean;
  duration_ms: number;
  summary?: string;
  detail?: unknown;
}

export interface FullCheckResponse {
  ok: boolean;
  total_ms: number;
  checks: FullCheckItem[];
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
  has_ethtool?: boolean;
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

// ---------- Constants & Pure Helpers (Exported for Unit Tests) ----------

export const QUICK_SWITCH_PRESETS = ['mci', 'irancell', 'blackout', 'cf', 'rst-fast', 'stealth', 'plain'] as const;
export const QUICK_SWITCH_CARRIERS = ['tls', 'tcp', 'udp', 'wss', 'grpc', 'icmp'] as const;
export const FORTRESS_LEGS = ['icmp', 'tcp', 'tls', 'wss', 'udp'] as const;
export const WG_PREFLIGHT_FIX_CMD = 'apt-get update && apt-get install -y wireguard-tools iproute2 nftables ethtool';
export const SPARKLINE_WINDOW_SEC = 300;
export const MAX_SPARK_SAMPLES = 60;

export interface SparklineSample {
  ts: number;
  rtt: number;
}

export type LegMuteState = 'muted' | 'active' | 'unknown';

export function normalizeSampleTs(ts: number | string | null | undefined): number | null {
  if (typeof ts === 'number') {
    if (!Number.isFinite(ts) || ts <= 0) return null;
    return ts >= 1e11 ? Math.floor(ts / 1000) : Math.floor(ts);
  }
  if (typeof ts === 'string') {
    const trimmed = ts.trim();
    if (!trimmed) return null;
    const ms = Date.parse(trimmed);
    if (!Number.isFinite(ms) || ms <= 0) return null;
    return Math.floor(ms / 1000);
  }
  return null;
}

/**
 * Deduplicates by timestamp, enforces the rolling 5-minute window (300s), and caps sample count.
 */
export function pruneSparklineSamples(
  samples: readonly SparklineSample[] | null | undefined,
  opts: { nowSec?: number; windowSec?: number; maxSamples?: number } = {},
): SparklineSample[] {
  if (!samples || !samples.length) return [];
  const windowSec = typeof opts.windowSec === 'number' && opts.windowSec > 0 ? opts.windowSec : SPARKLINE_WINDOW_SEC;
  const maxSamples = typeof opts.maxSamples === 'number' && opts.maxSamples > 0 ? opts.maxSamples : MAX_SPARK_SAMPLES;

  const byTs = new Map<number, number>();
  for (const s of samples) {
    if (!s) continue;
    const ts = normalizeSampleTs(s.ts);
    const rtt = s.rtt;
    if (ts === null || typeof rtt !== 'number' || !Number.isFinite(rtt) || rtt <= 0) continue;
    byTs.set(ts, rtt);
  }
  if (!byTs.size) return [];

  const sorted = Array.from(byTs.entries())
    .sort((a, b) => a[0] - b[0])
    .map(([ts, rtt]) => ({ ts, rtt }));

  const latestTs = sorted[sorted.length - 1].ts;
  const normNow = normalizeSampleTs(opts.nowSec);
  const anchor = normNow !== null ? Math.max(normNow, latestTs) : latestTs;
  const cutoff = anchor - windowSec;

  const windowed = sorted.filter(s => s.ts >= cutoff);
  if (windowed.length > maxSamples) return windowed.slice(windowed.length - maxSamples);
  return windowed;
}

/**
 * Extracts timestamped, deduplicated, 5-minute-windowed srtt_ms samples from /history.
 * Never fabricates placeholder points when empty, invalid, or alive===false.
 */
export function extractHistorySparklineSamples(
  res: TunnelHistoryResponse | null | undefined,
  opts: { nowSec?: number; windowSec?: number; maxSamples?: number } = {},
): SparklineSample[] {
  if (!res || !Array.isArray(res.samples) || !res.samples.length) return [];
  const raw: SparklineSample[] = [];
  for (const s of res.samples) {
    if (!s || s.alive === false) continue;
    const ts = normalizeSampleTs(s.ts);
    const rtt = s.srtt_ms;
    if (ts !== null && typeof rtt === 'number' && Number.isFinite(rtt) && rtt > 0) {
      raw.push({ ts, rtt });
    }
  }
  return pruneSparklineSamples(raw, opts);
}

/**
 * Extracts real finite positive srtt_ms samples from GET /api/v1/wattunnel/tunnels/{id}/history.
 * Never fabricates placeholder points when empty, invalid, or alive===false.
 */
export function extractHistoryRttSamples(
  res: TunnelHistoryResponse | null | undefined,
  maxSamples = 60,
): number[] {
  if (!res || !Array.isArray(res.samples) || !res.samples.length) return [];
  const pts: number[] = [];
  for (const s of res.samples) {
    if (!s || s.alive === false) continue;
    const rtt = s.srtt_ms;
    if (typeof rtt === 'number' && Number.isFinite(rtt) && rtt > 0) {
      pts.push(rtt);
    }
  }
  if (pts.length > maxSamples) return pts.slice(pts.length - maxSamples);
  return pts;
}

/**
 * Combines real /history points with observed live points without ever fabricating synthetic values.
 */
export function mergeHistorySamples(
  historyPoints: number[],
  livePoints: number[],
  maxSamples = 60,
): number[] {
  const valid = [...(historyPoints || []), ...(livePoints || [])].filter(
    v => typeof v === 'number' && Number.isFinite(v) && v > 0,
  );
  if (valid.length > maxSamples) return valid.slice(valid.length - maxSamples);
  return valid;
}

export interface SparklineStore {
  getSamples(tunnelId: number, nowSec?: number): SparklineSample[];
  getRttValues(tunnelId: number, nowSec?: number): number[];
  needsHistorySeed(tunnelId: number, force?: boolean): boolean;
  hasHistoryFailed(tunnelId: number): boolean;
  applyHistorySuccess(
    tunnelId: number,
    res: TunnelHistoryResponse | null | undefined,
    opts?: { force?: boolean; nowSec?: number },
  ): boolean;
  applyHistoryFailure(tunnelId: number): void;
  recordSnapshot(tun: Pick<WatTunnel, 'id' | 'enabled' | 'updated_at' | 'health_state' | 'stats_snapshot' | 'stats'>, nowSec?: number): boolean;
  clear(tunnelId: number): void;
}

/**
 * Manages timestamped per-tunnel RTT sparkline buffers with:
 * - 5-minute (300s) rolling window enforcement
 * - snapshot deduplication (unchanged updated_at never appends duplicate points)
 * - retryable failed /history fetches (never marked seeded on failure)
 * - stale-point clearing when /history succeeds with empty samples
 */
export function createSparklineStore(opts: {
  windowSec?: number;
  maxSamples?: number;
  nowSec?: () => number;
} = {}): SparklineStore {
  const windowSec = typeof opts.windowSec === 'number' && opts.windowSec > 0 ? opts.windowSec : SPARKLINE_WINDOW_SEC;
  const maxSamples = typeof opts.maxSamples === 'number' && opts.maxSamples > 0 ? opts.maxSamples : MAX_SPARK_SAMPLES;
  const clockSec = opts.nowSec || (() => Math.floor(Date.now() / 1000));

  const buffers = new Map<number, SparklineSample[]>();
  const seeded = new Set<number>();
  const failed = new Set<number>();
  const lastSnapshotTs = new Map<number, number>();

  const getSamples = (tunnelId: number, nowSec?: number): SparklineSample[] => {
    const cur = buffers.get(tunnelId);
    if (!cur || !cur.length) return [];
    const pruned = pruneSparklineSamples(cur, { nowSec: nowSec ?? clockSec(), windowSec, maxSamples });
    if (pruned.length !== cur.length) {
      if (pruned.length) buffers.set(tunnelId, pruned);
      else buffers.delete(tunnelId);
    }
    return pruned;
  };

  return {
    getSamples,
    getRttValues(tunnelId: number, nowSec?: number): number[] {
      return getSamples(tunnelId, nowSec).map(s => s.rtt);
    },
    needsHistorySeed(tunnelId: number, force = false): boolean {
      return force || !seeded.has(tunnelId);
    },
    hasHistoryFailed(tunnelId: number): boolean {
      return failed.has(tunnelId);
    },
    applyHistorySuccess(
      tunnelId: number,
      res: TunnelHistoryResponse | null | undefined,
      applyOpts: { force?: boolean; nowSec?: number } = {},
    ): boolean {
      const hadFailure = failed.delete(tunnelId);
      seeded.add(tunnelId);
      const now = applyOpts.nowSec ?? clockSec();
      const prev = buffers.get(tunnelId) || [];
      const pts = extractHistorySparklineSamples(res, { nowSec: now, windowSec, maxSamples });
      if (!pts.length) {
        buffers.delete(tunnelId);
        return hadFailure || prev.length > 0;
      }
      const existing = applyOpts.force ? [] : prev;
      const merged = pruneSparklineSamples([...existing, ...pts], { nowSec: now, windowSec, maxSamples });
      buffers.set(tunnelId, merged);
      return true;
    },
    applyHistoryFailure(tunnelId: number): void {
      seeded.delete(tunnelId);
      failed.add(tunnelId);
    },
    recordSnapshot(
      tun: Pick<WatTunnel, 'id' | 'enabled' | 'updated_at' | 'health_state' | 'stats_snapshot' | 'stats'>,
      nowSec?: number,
    ): boolean {
      const snapTs = normalizeSampleTs(tun.updated_at);
      if (!tun.enabled || !tun.health_state?.connected) {
        if (snapTs !== null) lastSnapshotTs.set(tun.id, snapTs);
        return false;
      }
      // Do not manufacture trend points when /history has failed or has not yet seeded.
      if (failed.has(tun.id) || !seeded.has(tun.id)) {
        if (snapTs !== null) lastSnapshotTs.set(tun.id, snapTs);
        return false;
      }
      // Require an explicit, strictly newer observation timestamp so repeated polls never append duplicates.
      if (snapTs === null) return false;
      const prevSnap = lastSnapshotTs.get(tun.id);
      if (prevSnap !== undefined && snapTs <= prevSnap) return false;
      lastSnapshotTs.set(tun.id, snapTs);

      // Use live stats srtt_ms only (never repeatedly append stale cached health_state.latency_ms).
      const st = tun.stats ?? tun.stats_snapshot;
      if (!st || st.alive === false) return false;
      const rtt = st.srtt_ms;
      if (typeof rtt !== 'number' || !Number.isFinite(rtt) || rtt <= 0) return false;

      const now = nowSec ?? clockSec();
      const existing = getSamples(tun.id, now);
      if (existing.length && snapTs <= existing[existing.length - 1].ts) return false;

      const next = pruneSparklineSamples([...existing, { ts: snapTs, rtt }], { nowSec: now, windowSec, maxSamples });
      const appended = next.some(s => s.ts === snapTs && s.rtt === rtt);
      if (next.length) buffers.set(tun.id, next);
      else buffers.delete(tun.id);
      return appended;
    },
    clear(tunnelId: number): void {
      buffers.delete(tunnelId);
      seeded.delete(tunnelId);
      failed.delete(tunnelId);
      lastSnapshotTs.delete(tunnelId);
    },
  };
}

/**
 * Extracts individual carrier leg IDs for bonded tunnels (carrier contains '+' or equals 'fortress').
 * Returns [] for non-bonded single-carrier tunnels.
 */
export function extractBondedLegs(carrier: string | null | undefined): string[] {
  const expr = (carrier || '').trim().toLowerCase();
  if (!expr) return [];
  if (expr === 'fortress') return [...FORTRESS_LEGS];
  if (!expr.includes('+')) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of expr.split('+')) {
    const leg = raw.trim();
    if (!leg || seen.has(leg)) continue;
    seen.add(leg);
    out.push(leg);
  }
  return out;
}

export function formatPerLegPorts(
  perLegPorts: Record<string, number> | null | undefined,
): Array<{ carrier: string; port: number }> {
  if (!perLegPorts || typeof perLegPorts !== 'object') return [];
  const out: Array<{ carrier: string; port: number }> = [];
  for (const [carrier, port] of Object.entries(perLegPorts)) {
    const key = carrier.trim();
    if (!key) continue;
    if (typeof port === 'number' && Number.isFinite(port) && port > 0) {
      out.push({ carrier: key, port: Math.floor(port) });
    }
  }
  return out;
}

function parseCarrierStateEntry(entry: unknown): LegMuteState | null {
  if (typeof entry === 'string') {
    const v = entry.trim().toLowerCase();
    if (v === 'muted' || v === 'disabled' || v === 'paused') return 'muted';
    if (v === 'active' || v === 'enabled' || v === 'up') return 'active';
    return null;
  }
  if (typeof entry === 'boolean') {
    return entry ? 'active' : 'muted';
  }
  if (entry && typeof entry === 'object') {
    const obj = entry as CarrierStateEntry;
    if (typeof obj.muted === 'boolean') return obj.muted ? 'muted' : 'active';
    if (typeof obj.state === 'string') return parseCarrierStateEntry(obj.state);
    if (typeof obj.active === 'boolean') return obj.active ? 'active' : 'muted';
  }
  return null;
}

export function hasLiveCarrierMuteState(st: LiveStats | null | undefined): boolean {
  if (!st || typeof st !== 'object') return false;
  if (Array.isArray(st.muted_carriers)) return true;
  if (st.carrier_states && typeof st.carrier_states === 'object' && Object.keys(st.carrier_states).length > 0) {
    return true;
  }
  return false;
}

/**
 * Resolves a bonded leg's mute state honestly:
 * - Uses confirmed in-session toggle state or live stats (`carrier_states` / `muted_carriers`) when present.
 * - Returns `'unknown'` when neither source reports the leg's state (never falsely assumes Active).
 */
export function resolveLegMuteState(
  leg: string,
  opts: {
    liveStats?: LiveStats | null;
    legStates?: Map<string, boolean> | Record<string, boolean> | null;
    mutedLegs?: Set<string> | null;
  } = {},
): LegMuteState {
  const norm = (leg || '').trim().toLowerCase();
  if (!norm) return 'unknown';
  const base = norm.split(':')[0];

  // 1. Confirmed in-session toggle state ({ muted: boolean })
  if (opts.legStates instanceof Map) {
    if (opts.legStates.has(norm)) return opts.legStates.get(norm) ? 'muted' : 'active';
    if (opts.legStates.has(leg)) return opts.legStates.get(leg) ? 'muted' : 'active';
  } else if (opts.legStates && typeof opts.legStates === 'object') {
    if (typeof opts.legStates[norm] === 'boolean') return opts.legStates[norm] ? 'muted' : 'active';
    if (typeof opts.legStates[leg] === 'boolean') return opts.legStates[leg] ? 'muted' : 'active';
  }

  // 2. Legacy explicit muted set: only proves muted when present; never implies active when absent
  if (opts.mutedLegs && (opts.mutedLegs.has(norm) || opts.mutedLegs.has(leg))) {
    return 'muted';
  }

  // 3. Live stats carrier_states or muted_carriers
  const st = opts.liveStats;
  if (st && typeof st === 'object') {
    if (st.carrier_states && typeof st.carrier_states === 'object') {
      const lowered = new Map<string, unknown>();
      for (const [k, v] of Object.entries(st.carrier_states)) {
        lowered.set(k.trim().toLowerCase(), v);
      }
      const matched = lowered.has(norm)
        ? parseCarrierStateEntry(lowered.get(norm))
        : (lowered.has(base) ? parseCarrierStateEntry(lowered.get(base)) : null);
      if (matched) return matched;
    }
    if (Array.isArray(st.muted_carriers)) {
      const mutedSet = new Set(
        st.muted_carriers
          .filter((c): c is string => typeof c === 'string')
          .map(c => c.trim().toLowerCase()),
      );
      return (mutedSet.has(norm) || mutedSet.has(base)) ? 'muted' : 'active';
    }
  }

  return 'unknown';
}

export function renderBondedLegsHTML(opts: {
  tunnelId: number;
  carrier: string | null | undefined;
  enabled: boolean;
  perLegPorts?: Record<string, number> | null;
  liveStats?: LiveStats | null;
  legStates?: Map<string, boolean> | Record<string, boolean> | null;
  mutedLegs?: Set<string> | null;
  togglingLegs?: Set<string> | null;
}): string {
  const legs = extractBondedLegs(opts.carrier);
  if (!legs.length) return '';
  const ports = opts.perLegPorts || {};
  const toggling = opts.togglingLegs || new Set<string>();

  const chips = legs.map(leg => {
    const base = leg.split(':')[0];
    const port = ports[leg] || ports[base] || 0;
    const label = port > 0 ? `${leg}:${port}` : leg;
    const state = resolveLegMuteState(leg, {
      liveStats: opts.liveStats,
      legStates: opts.legStates,
      mutedLegs: opts.mutedLegs,
    });
    const isBusy = toggling.has(`${opts.tunnelId}:${leg}`);
    const disabled = !opts.enabled || isBusy;
    const chipCls = state === 'muted' ? ' is-muted' : (state === 'active' ? ' is-active' : ' is-unknown');
    const stateDot = state === 'muted'
      ? 'dot--warn'
      : (state === 'active' ? (opts.enabled ? 'dot--ok' : 'dot--off') : 'dot--off');
    const stateBadge = state === 'muted'
      ? `<span class="wt-leg-state">${esc(t('wt.legs.muted'))}</span>`
      : (state === 'active' ? `<span class="wt-leg-state">${esc(t('wt.legs.active'))}</span>` : '');
    const btnText = state === 'muted'
      ? t('wt.legs.unmute')
      : (state === 'active' ? t('wt.legs.mute') : t('wt.legs.toggle'));
    return `<span class="wt-leg-chip${chipCls}" data-leg-state="${state}">`
      + `<span class="dot ${stateDot}"></span>`
      + `<span class="wt-leg-id" dir="ltr">${esc(label)}</span>`
      + stateBadge
      + `<button type="button" class="wt-leg-btn" data-wt-leg-toggle="${opts.tunnelId}" data-leg-carrier="${esc(leg)}"${disabled ? ' disabled' : ''}>${esc(btnText)}</button>`
      + `</span>`;
  }).join('');

  return `<div class="wt-legs">`
    + `<div class="wt-legs-head"><span>${esc(t('wt.legs.title'))}</span><span class="mono" dir="ltr">${legs.length}</span></div>`
    + `<div class="wt-legs-row">${chips}</div>`
    + `</div>`;
}

export function buildBenchmarkRequest(opts: {
  edgeNodeId?: number;
  tunnelId?: number;
  mb?: number;
  xrayTag?: string;
  targetUrl?: string;
}): BenchmarkRequest {
  const rawMb = typeof opts.mb === 'number' && Number.isFinite(opts.mb) ? Math.floor(opts.mb) : 8;
  const clampedMb = Math.max(1, Math.min(256, rawMb));
  const req: BenchmarkRequest = {
    bytes: clampedMb * 1024 * 1024,
  };
  if (typeof opts.edgeNodeId === 'number' && opts.edgeNodeId > 0) {
    req.edge_node_id = opts.edgeNodeId;
  }
  if (typeof opts.tunnelId === 'number' && opts.tunnelId > 0) {
    req.tunnel_id = opts.tunnelId;
  }
  if (opts.xrayTag && opts.xrayTag.trim()) {
    req.xray_tag = opts.xrayTag.trim();
  }
  if (opts.targetUrl && opts.targetUrl.trim()) {
    req.target_url = opts.targetUrl.trim();
  }
  return req;
}

export function renderBenchmarkResultHTML(
  res: BenchmarkResponse | null | undefined,
  error?: string,
): string {
  if (error) {
    return `<div class="callout err">${icon('i-alert', 'icon-16')}<div class="mono" dir="ltr">${esc(error)}</div></div>`;
  }
  if (!res || !Array.isArray(res.paths) || !res.paths.length) {
    return `<div class="empty">${esc(t('wt.diag.bench_empty'))}</div>`;
  }
  const timeStr = res.measured_at ? dateTime(res.measured_at * 1000) : '—';
  const metaText = t('wt.diag.bench_meta', { node: res.edge_node_name || `#${res.edge_node_id}`, time: timeStr });
  const tunTag = res.tunnel_name
    ? `<span class="tag" dir="ltr">${esc(res.tunnel_name)}</span>`
    : '';

  const rows = res.paths.map(p => {
    const statusPill = p.available
      ? `<span class="pill pill--ok"><span class="dot dot--ok"></span>${esc(t('wt.diag.bench_available'))}</span>`
      : `<span class="pill ${p.error ? 'pill--error' : 'pill--off'}"><span class="dot ${p.error ? 'dot--error' : 'dot--off'}"></span>${esc(t('wt.diag.bench_unavailable'))}</span>`;
    const rtt = p.available ? formatLatencyMs(p.latency_ms, true) : '—';
    const hasTp = p.available && typeof p.throughput_mbps === 'number' && Number.isFinite(p.throughput_mbps) && p.throughput_mbps > 0;
    const rawScope = (p.throughput_scope || '').trim().toLowerCase();
    let tpScopeAttr = '';
    let tpHtml: string;
    if (hasTp && rawScope !== 'latency_only') {
      const mbpsStr = `${p.throughput_mbps! >= 100 ? p.throughput_mbps!.toFixed(0) : p.throughput_mbps!.toFixed(1)} Mbps`;
      if (rawScope === 'wattunnel_engine') {
        tpScopeAttr = ' data-throughput-scope="wattunnel_engine"';
        tpHtml = `${esc(mbpsStr)} <span class="wt-bench-scope">(${esc(t('wt.diag.bench_scope_engine'))})</span>`;
      } else {
        if (rawScope) tpScopeAttr = ` data-throughput-scope="${esc(rawScope)}"`;
        tpHtml = esc(mbpsStr);
      }
    } else if (p.available) {
      tpScopeAttr = ' data-throughput-scope="latency_only"';
      tpHtml = `<span class="wt-unavail">— (${esc(t('wt.diag.bench_latency_only'))})</span>`;
    } else {
      tpHtml = `<span class="wt-unavail">—</span>`;
    }
    const ip = p.available && (p.exit_ip || '').trim()
      ? `<bdi class="mono" dir="ltr">${esc(p.exit_ip!.trim())}</bdi>`
      : `<span class="wt-unavail">—</span>`;
    const note = (p.error || p.reason || '').trim();
    const noteHtml = note
      ? `<span class="mono${p.error ? ' wt-err-line' : ' muted'}" dir="ltr" style="font-size:calc(11.5px*var(--fs));white-space:normal">${esc(note)}</span>`
      : `<span class="wt-unavail">—</span>`;

    return `<tr>`
      + `<td data-label="${esc(t('wt.diag.bench_col_transport'))}"><b>${esc(p.label || p.transport)}</b></td>`
      + `<td data-label="${esc(t('wt.diag.bench_col_status'))}">${statusPill}</td>`
      + `<td class="mono" dir="ltr" data-label="${esc(t('wt.diag.bench_col_rtt'))}">${rtt === '—' ? '<span class="wt-unavail">—</span>' : esc(rtt)}</td>`
      + `<td class="mono" dir="ltr" data-label="${esc(t('wt.diag.bench_col_throughput'))}"${tpScopeAttr}>${tpHtml}</td>`
      + `<td data-label="${esc(t('wt.diag.bench_col_exit_ip'))}">${ip}</td>`
      + `<td data-label="${esc(t('wt.diag.bench_col_notes'))}">${noteHtml}</td>`
      + `</tr>`;
  }).join('');

  return `<div class="wt-bench-meta"><span>${esc(metaText)}</span>${tunTag}</div>`
    + `<div class="wt-table-wrap"><table class="lt">`
    + `<thead><tr>`
    + `<th>${esc(t('wt.diag.bench_col_transport'))}</th>`
    + `<th>${esc(t('wt.diag.bench_col_status'))}</th>`
    + `<th>${esc(t('wt.diag.bench_col_rtt'))}</th>`
    + `<th>${esc(t('wt.diag.bench_col_throughput'))}</th>`
    + `<th>${esc(t('wt.diag.bench_col_exit_ip'))}</th>`
    + `<th>${esc(t('wt.diag.bench_col_notes'))}</th>`
    + `</tr></thead>`
    + `<tbody>${rows}</tbody>`
    + `</table></div>`;
}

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

export function formatHandshakeAge(ageSec: number | null | undefined, latestUnix?: number | null): string {
  if (latestUnix !== undefined && latestUnix !== null && latestUnix <= 0) {
    return t('wt.inspect.wg_handshake_never');
  }
  if (typeof ageSec !== 'number' || !Number.isFinite(ageSec) || ageSec < 0) {
    return t('wt.inspect.wg_handshake_never');
  }
  return t('wt.inspect.wg_handshake_ago', { age: duration(ageSec) });
}

export function needsPreflightFix(pf: WGPreflightResult | null | undefined): boolean {
  if (!pf) return false;
  if (pf.has_wg === false || pf.has_ip === false || pf.has_nft === false) return true;
  if (!pf.ok && Array.isArray(pf.errors) && pf.errors.some(e => /\b(wg|wireguard|ip|nft|ethtool|unavailable|missing)\b/i.test(e))) {
    return true;
  }
  return false;
}

/**
 * Renders an inline SVG sparkline ONLY from real live samples (>= 2 finite positive points).
 * Never fabricates data points when insufficient or unavailable.
 */
export function renderSparklineSVG(
  samples: number[] | null | undefined,
  opts: { color?: string; emptyLabel?: string } = {},
): string {
  const valid = (samples || []).filter(v => typeof v === 'number' && Number.isFinite(v) && v > 0);
  const w = 180;
  const h = 26;
  const col = opts.color || 'var(--accent)';
  if (valid.length < 2) {
    const lbl = opts.emptyLabel || t('wt.card.spark_inactive');
    return `<svg class="wt-spark-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-label="${esc(lbl)}" data-spark-empty="1">`
      + `<line x1="0" y1="${h - 4}" x2="${w}" y2="${h - 4}" stroke="var(--border-strong)" stroke-width="1.2" stroke-dasharray="3 3" opacity=".75"/>`
      + `</svg>`;
  }
  const min = Math.min(...valid);
  const max = Math.max(...valid);
  const span = max - min;
  const padTop = 3;
  const padBot = 3;
  const usableH = h - padTop - padBot;
  const step = w / (valid.length - 1);
  const pts = valid.map((v, i) => {
    const x = +(i * step).toFixed(1);
    const norm = span > 0.001 ? (v - min) / span : 0.5;
    const y = +(padTop + (1 - norm) * usableH).toFixed(1);
    return [x, y] as const;
  });
  const lineD = pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x} ${y}`).join(' ');
  const areaD = `${lineD} L${w} ${h} L0 ${h} Z`;
  const [lastX, lastY] = pts[pts.length - 1];
  return `<svg class="wt-spark-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" data-spark-points="${valid.length}">`
    + `<path d="${areaD}" fill="${col}" opacity=".14"/>`
    + `<path d="${lineD}" fill="none" stroke="${col}" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>`
    + `<circle cx="${lastX}" cy="${lastY}" r="2.3" fill="${col}"/>`
    + `</svg>`;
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

/**
 * Builds a PUT /api/v1/wattunnel/tunnels/{id} payload for instant Preset or Carrier switching,
 * strictly preserving all existing tunnel fields and advanced options.
 */
export function buildQuickSwitchPayload(
  tun: WatTunnel,
  patch: { carrier?: string; preset?: string },
): Record<string, any> {
  const advanced: Record<string, any> = {};
  if (tun.advanced && typeof tun.advanced === 'object') {
    for (const [k, v] of Object.entries(tun.advanced)) {
      if (v !== undefined && v !== null && v !== '') advanced[k] = v;
    }
  }
  if (patch.preset !== undefined) {
    const p = patch.preset.trim();
    if (p) advanced.preset = p;
    else delete advanced.preset;
  }
  const isMgmt = tun.purpose === 'mgmt';
  const payload: Record<string, any> = {
    name: tun.name,
    enabled: tun.enabled,
    purpose: tun.purpose,
    entry_node_id: isMgmt ? 0 : tun.entry_node_id,
    exit_node_id: tun.exit_node_id,
    carrier: patch.carrier !== undefined ? (patch.carrier.trim() || 'auto') : (tun.carrier || 'auto'),
    reverse_mode: !!tun.reverse_mode,
    bond_mode: isMgmt ? '' : (tun.bond_mode || ''),
    transport_port: tun.transport_port || 0,
    local_bind_port: tun.local_bind_port || 0,
    metrics_port: tun.metrics_port || 0,
    advanced,
  };
  if (!isMgmt) {
    payload.wg_mtu = tun.wg_mtu || 1360;
    if (tun.wg_listen_port) payload.wg_listen_port = tun.wg_listen_port;
  }
  return payload;
}

export interface ParsedSpeedtest {
  ok: boolean;
  mbps: number | null;
  durationMs: number | null;
  bytesTotal: number | null;
  dir: string;
  error: string;
}

export function parseSpeedtestResult(data: Record<string, any> | null | undefined, fallbackDir = 'down'): ParsedSpeedtest {
  if (!data || typeof data !== 'object') {
    return { ok: false, mbps: null, durationMs: null, bytesTotal: null, dir: fallbackDir, error: unavailableText() };
  }
  const err = typeof data.error === 'string' ? data.error.trim() : '';
  const num = (...keys: string[]): number | null => {
    for (const k of keys) {
      const v = data[k];
      if (typeof v === 'number' && Number.isFinite(v) && v >= 0) return v;
    }
    return null;
  };
  const bytesTotal = num('bytes', 'bytes_transferred', 'total_bytes', 'transferred_bytes');
  let durationMs = num('duration_ms', 'elapsed_ms');
  if (durationMs === null) {
    const sec = num('duration_s', 'elapsed_s', 'seconds', 'duration_sec');
    if (sec !== null) durationMs = Math.round(sec * 1000);
  }
  let mbps = num('mbps', 'throughput_mbps', 'speed_mbps');
  if (mbps === null) {
    const bps = num('bps', 'rate_bps', 'bytes_per_sec');
    if (bps !== null && bps > 0) mbps = (bps * 8) / 1e6;
    else if (bytesTotal !== null && bytesTotal > 0 && durationMs !== null && durationMs > 0) {
      mbps = (bytesTotal * 8) / (durationMs * 1000);
    }
  }
  const dir = String(data.dir || data.direction || fallbackDir);
  const ok = !err && (data.ok !== false) && (mbps !== null || bytesTotal !== null);
  return { ok, mbps, durationMs, bytesTotal, dir, error: err };
}

export function formatCheckDetail(detail: unknown): string {
  if (detail === null || detail === undefined || detail === '') return '';
  if (typeof detail === 'string') return detail.trim();
  if (typeof detail === 'number' || typeof detail === 'boolean') return String(detail);
  if (typeof detail === 'object') {
    const entries = Object.entries(detail as Record<string, unknown>).filter(([, v]) => v !== null && v !== undefined && v !== '');
    if (!entries.length) return '';
    const simple = entries.every(([, v]) => typeof v !== 'object');
    if (simple) {
      return entries.map(([k, v]) => `${k}=${v}`).join(' · ');
    }
    try { return JSON.stringify(detail); } catch { return ''; }
  }
  return '';
}

export function filterLogLines(lines: LogLine[] | null | undefined, query: string): LogLine[] {
  if (!lines || !lines.length) return [];
  const q = (query || '').trim().toLowerCase();
  if (!q) return lines;
  return lines.filter(l =>
    (l.line || '').toLowerCase().includes(q) || (l.tunnel || '').toLowerCase().includes(q),
  );
}

export function recoveryHintForStages(stages: WTStageResult[] | undefined, fallbackErr = ''): string {
  const failed = (stages || []).find(s => s.status === 'failed' && s.stage !== 'rollback') || (stages || []).find(s => s.status === 'failed');
  const stage = failed?.stage || '';
  const msg = ((failed?.message || '') + ' ' + fallbackErr).toLowerCase();
  if (stage === 'preflight' || (msg.includes('wireguard') && msg.includes('net_admin'))) return t('wt.hint.preflight');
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
  type InspectTab = 'summary' | 'wireguard' | 'configs' | 'logs';

  let activeTab: TabKey = 'overview';
  let overviewFilter: 'all' | 'edge_traffic' | 'mgmt' = 'all';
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

  // Timestamped 5-minute RTT sparkline store seeded from /history (never fabricated!)
  const sparklines = createSparklineStore({
    windowSec: SPARKLINE_WINDOW_SEC,
    maxSamples: MAX_SPARK_SAMPLES,
  });
  const historyInFlight = new Set<number>();
  const legMuteStates = new Map<number, Map<string, boolean>>();
  const togglingLegs = new Set<string>();
  const cardFullChecks = new Map<number, FullCheckResponse>();
  const cardBusyStage = new Map<number, string>();

  // Quick Switch Popover state
  let qsTunnelId = 0;

  // Inspect Modal state
  let inspectTunnelId = 0;
  let inspectTab: InspectTab = 'summary';
  let inspectData: TunnelInspectResponse | null = null;
  let inspectFallback = false;
  let inspectLogs: TunnelLogsResponse | null = null;
  let inspectLogFilter = '';

  // Logs Modal state
  let logsTunnelId = 0;
  let logsTunnelName = '';
  let logsData: TunnelLogsResponse | null = null;
  let activeLogsTab: 'entry' | 'exit' | 'events' = 'entry';

  // Diagnostics tab state
  let lastFullCheck: { tunnelId: number; result?: FullCheckResponse; error?: string } | null = null;
  let lastSpeedtest: { tunnelId: number; dir: string; mb: number; data?: Record<string, any>; error?: string } | null = null;
  let lastBenchmark: { result?: BenchmarkResponse; error?: string } | null = null;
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
  const nodeShortName = (id: number): string => {
    if (id === 0) return 'Panel';
    const n = nodeMap().get(id);
    if (!n) return `#${id}`;
    return n.name;
  };
  const tunnelNameById = (id: number): string => {
    const found = tunnels.find(x => x.id === id);
    return found ? found.name : (id > 0 ? `#${id}` : '—');
  };
  const linkedGroupsFor = (tunnelId: number): LinkedGroupRef[] => {
    const map = overview?.groups_by_tunnel;
    if (!map) return [];
    return map[String(tunnelId)] || (map as any)[tunnelId] || [];
  };

  function recordLiveSamples(list: WatTunnel[]) {
    for (const tun of list) {
      sparklines.recordSnapshot(tun);
    }
  }

  async function seedTunnelHistories(list: WatTunnel[], force = false) {
    const targets = list.filter(
      tun => tun.enabled && !historyInFlight.has(tun.id) && sparklines.needsHistorySeed(tun.id, force),
    );
    if (!targets.length) return;
    let changed = false;
    await Promise.allSettled(
      targets.map(async tun => {
        historyInFlight.add(tun.id);
        try {
          const res = await get<TunnelHistoryResponse>(`wattunnel/tunnels/${tun.id}/history`);
          if (sparklines.applyHistorySuccess(tun.id, res, { force })) {
            changed = true;
          }
        } catch {
          sparklines.applyHistoryFailure(tun.id);
          changed = true;
        } finally {
          historyInFlight.delete(tun.id);
        }
      }),
    );
    if (changed) renderTunnelCards();
  }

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

  function closeQuickSwitch() {
    qsTunnelId = 0;
    $('wt-qs-pop').hidden = true;
  }

  function setTab(tab: TabKey) {
    closeQuickSwitch();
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

  function renderTunnelCards() {
    const edgeCount = tunnels.filter(x => x.purpose === 'edge_traffic').length;
    const mgmtCount = tunnels.filter(x => x.purpose === 'mgmt').length;
    $('ovf-all').textContent = String(tunnels.length);
    $('ovf-edge').textContent = String(edgeCount);
    $('ovf-mgmt').textContent = String(mgmtCount);

    const list = overviewFilter === 'all' ? tunnels : tunnels.filter(x => x.purpose === overviewFilter);
    const grid = $('ov-tunnels-grid');
    if (!list.length) {
      const msg = tunnels.length ? t('wt.tunnels.empty_filtered') : t('wt.tunnels.empty');
      grid.innerHTML = `<div class="c-card" style="grid-column:1/-1;padding:24px;text-align:center"><div class="empty">${esc(msg)}</div></div>`;
      return;
    }

    const nm = nodeMap();
    grid.innerHTML = list.map(tun => {
      const h = tun.health_state || {};
      const st = tun.stats_snapshot || {};
      const connected = tun.enabled && !!h.connected;
      const isMgmt = tun.purpose === 'mgmt';
      const cardCls = !tun.enabled
        ? 'is-off'
        : tun.deploy_status === 'failed'
          ? 'is-err'
          : !connected
            ? 'is-warn'
            : '';

      const purposeTag = isMgmt
        ? `<span class="tag tag--dns">${esc(t('wt.purpose.mgmt'))}</span>`
        : `<span class="tag tag--l7">${esc(t('wt.purpose.edge_traffic'))}</span>`;

      const entryNode = nm.get(tun.entry_node_id);
      const exitNode = nm.get(tun.exit_node_id);
      const entryFlag = entryNode && !entryNode.local && entryNode.cc ? flag(entryNode.cc) : '';
      const exitFlag = exitNode && !exitNode.local && exitNode.cc ? flag(exitNode.cc) : '';

      const rawRtt = (st.srtt_ms && st.srtt_ms > 0) ? st.srtt_ms : h.latency_ms;
      const rttStr = connected ? formatLatencyMs(rawRtt, true) : '—';
      const lossMeasured = connected && typeof st.srtt_ms === 'number' && st.srtt_ms > 0;
      const lossStr = formatPacketLoss(st.loss_pct, lossMeasured);

      const carrierLabel = (tun.carrier || 'auto').toUpperCase();
      const presetVal = tun.advanced?.preset ? String(tun.advanced.preset) : '';
      const midParts = [
        `<span class="wt-path-carrier">${esc(carrierLabel)}</span>`,
        presetVal ? `<span class="muted">${esc(presetVal)}</span>` : '',
        tun.reverse_mode ? `<span class="muted">rev</span>` : '',
        rttStr !== '—' ? `<span>${esc(rttStr)}</span>` : '',
        lossStr !== '—' ? `<span>${esc(lossStr)}</span>` : '',
      ].filter(Boolean).join('<span class="muted">·</span>');

      const exitIP = formatExitIP(h.exit_ip);
      const exitIPHtml = !isMgmt
        ? (exitIP.available
          ? `<button type="button" class="wt-path-ip ok" data-copy-ip="${esc(exitIP.value)}" title="${esc(t('wt.card.exit_ip'))}">${esc(exitIP.value)}</button>`
          : `<span class="wt-path-ip" title="${esc(t('wt.card.exit_ip'))}"><span class="wt-unavail">${esc(exitIP.value)}</span></span>`)
        : '';

      const pathStateCls = !tun.enabled ? '' : connected ? 'is-up' : tun.deploy_status === 'failed' ? 'is-err' : '';

      // Layer Health Strip
      let layerStripHtml = '';
      if (isMgmt) {
        const localBind = tun.local_bind_port > 0
          ? t('wt.card.mgmt_local', { port: tun.local_bind_port })
          : '127.0.0.1:—';
        layerStripHtml = `<span class="wt-lchip info">${esc(t('wt.card.mgmt_mtls'))}</span>`
          + `<span class="wt-lchip" dir="ltr">${esc(localBind)}</span>`
          + `<span class="wt-lchip">${esc(t('wt.card.mgmt_no_wg'))}</span>`;
      } else {
        const hsOk = connected && !!h.wg_handshake;
        const routeOk = connected && h.routing_ok !== false;
        const fwOk = connected && h.firewall_ok !== false;
        layerStripHtml = `<span class="wt-lchip ${tun.enabled ? (hsOk ? 'ok' : 'warn') : ''}" dir="ltr">`
          + `${esc(t('wt.card.wg_iface'))}: ${esc(tun.wg_iface || '—')} · ${esc(t(hsOk ? 'wt.card.handshake_ok' : 'wt.card.handshake_wait'))}`
          + `</span>`
          + (tun.route_table ? `<span class="wt-lchip ${tun.enabled ? (routeOk ? 'ok' : 'warn') : ''}">${esc(t('wt.card.kill_switch', { table: tun.route_table }))}</span>` : '')
          + `<span class="wt-lchip ${tun.enabled ? (fwOk ? 'ok' : 'warn') : ''}">${esc(t(fwOk ? 'wt.card.firewall_isolated' : 'wt.card.firewall_warn'))}</span>`
          + `<span class="wt-lchip" dir="ltr">${esc(t('wt.card.mtu', { mtu: tun.wg_mtu || 1360 }))}</span>`;
      }

      // Sparkline & Telemetry Strip
      const samples = sparklines.getRttValues(tun.id);
      const sparkEmptyLbl = sparklines.hasHistoryFailed(tun.id)
        ? t('wt.card.spark_unavailable')
        : (connected ? t('wt.card.spark_collecting') : t('wt.card.spark_inactive'));
      const sparkSvg = renderSparklineSVG(samples, {
        color: connected ? 'var(--ok)' : 'var(--accent)',
        emptyLabel: sparkEmptyLbl,
      });
      const sparkMeta = samples.length >= 2
        ? `${formatLatencyMs(Math.min(...samples), true)}–${formatLatencyMs(Math.max(...samples), true)}`
        : sparkEmptyLbl;

      // Bonded legs + per_leg_ports mute/unmute controls
      const bondedLegsHtml = renderBondedLegsHTML({
        tunnelId: tun.id,
        carrier: tun.carrier,
        enabled: tun.enabled,
        perLegPorts: tun.per_leg_ports,
        liveStats: tun.stats ?? tun.stats_snapshot,
        legStates: legMuteStates.get(tun.id),
        togglingLegs,
      });

      const tpStr = connected && st.alive ? formatThroughputBps(st.rate_bps, true) : '—';
      const hasTraffic = ((st.bytes_in_total || st.bytes_in || 0) > 0 || (st.bytes_out_total || st.bytes_out || 0) > 0);
      const trafficStr = hasTraffic
        ? formatTrafficPair(st.bytes_out_total ?? st.bytes_out, st.bytes_in_total ?? st.bytes_in, true)
        : '—';

      // Connected DNS Groups
      const linked = linkedGroupsFor(tun.id);
      let groupsHtml = '';
      if (!isMgmt) {
        if (linked.length) {
          groupsHtml = `<div class="wt-groups-row">`
            + `<span class="wt-groups-lbl">${esc(t('wt.card.groups_label'))}:</span>`
            + linked.map(g => `<span class="wt-gchip${g.enabled ? '' : ' off'}">${esc(g.name)}<small>${esc(g.layer)}</small></span>`).join('')
            + `</div>`;
        } else {
          groupsHtml = `<div class="wt-groups-row"><span class="wt-groups-lbl">${esc(t('wt.card.groups_none'))}</span></div>`;
        }
      }

      // Inline Full Check or Quick Switch stage banner
      const busyMsg = cardBusyStage.get(tun.id);
      const busyHtml = busyMsg
        ? `<div class="callout" style="padding:7px 9px;font-size:calc(12px*var(--fs))">${icon('i-refresh', 'icon-14')}<div>${esc(busyMsg)}</div></div>`
        : '';

      const chk = cardFullChecks.get(tun.id);
      let checkHtml = '';
      if (chk) {
        const passed = chk.checks.filter(c => c.ok).length;
        const total = chk.checks.length;
        const headText = t(chk.ok ? 'wt.card.check_passed' : 'wt.card.check_failed', {
          passed,
          total,
          ms: Math.round(chk.total_ms || 0),
        });
        const dots = chk.checks.map(c => {
          const det = formatCheckDetail(c.detail);
          return `<span class="wt-chk-dot ${c.ok ? 'ok' : 'err'}" title="${esc(det || c.summary || '')}">`
            + `${c.ok ? '✓' : '✕'} ${esc(stageLabel(c.name))}`
            + `</span>`;
        }).join('');
        checkHtml = `<div class="wt-card-check ${chk.ok ? 'ok' : 'err'}">`
          + `<div class="wt-card-check-head"><span>${esc(headText)}</span>`
          + `<button type="button" class="icon-btn" data-dismiss-check="${tun.id}" style="width:22px;height:22px" aria-label="Dismiss">${icon('i-x', 'icon-14')}</button></div>`
          + `<div class="wt-card-check-pills">${dots}</div>`
          + `</div>`;
      }

      const errLine = tun.last_error || h.error;
      const errHtml = errLine
        ? `<div class="wt-err-line" dir="ltr" title="${esc(errLine)}">${esc(errLine)}</div>`
        : '';
      const toggleTitle = tun.enabled ? t('wt.tunnels.act_disable') : t('wt.tunnels.act_enable');

      return `<article class="wt-card ${cardCls}" data-tunnel-card="${tun.id}">`
        + `<div class="wt-c-head">`
        + `<span class="wt-c-name" title="${esc(tun.name)}">${esc(tun.name)}</span>`
        + purposeTag
        + `<div class="wt-c-head-right">`
        + tunnelStatusPill(tun)
        + `<label class="switch" title="${esc(toggleTitle)}"><input type="checkbox" data-wt-toggle="${tun.id}" ${tun.enabled ? 'checked' : ''} aria-label="${esc(toggleTitle)}"><i></i></label>`
        + `</div>`
        + `</div>`
        + errHtml
        + `<div class="wt-path ${pathStateCls}">`
        + `<span class="wt-path-node" title="${esc(nodeName(tun.entry_node_id))}">${entryFlag}<span>${esc(nodeShortName(tun.entry_node_id))}</span></span>`
        + `<span class="wt-path-track"><span class="wt-path-line"></span><span class="wt-path-mid">${midParts}</span><span class="wt-path-line"></span><span class="wt-path-arrow">▶</span></span>`
        + `<span class="wt-path-node" title="${esc(nodeName(tun.exit_node_id))}">${exitFlag}<span>${esc(nodeShortName(tun.exit_node_id))}</span></span>`
        + exitIPHtml
        + `</div>`
        + `<div class="wt-layers">${layerStripHtml}</div>`
        + bondedLegsHtml
        + `<div class="wt-telemetry">`
        + `<div class="wt-spark-wrap">`
        + `<div class="wt-spark-head"><span>${esc(t('wt.card.spark_rtt'))}</span><span class="mono" dir="ltr">${esc(sparkMeta)}</span></div>`
        + sparkSvg
        + `</div>`
        + `<div class="wt-tel-nums" dir="ltr">`
        + `<b>${esc(tpStr)}</b>`
        + `<span>${esc(trafficStr)}</span>`
        + `</div>`
        + `</div>`
        + groupsHtml
        + busyHtml
        + checkHtml
        + `<div class="wt-card-acts">`
        + `<button type="button" class="btn wt-btn-xs" data-wt-qswitch="${tun.id}">${icon('i-zap', 'icon-14')}<span>${esc(t('wt.card.quick_switch'))}</span></button>`
        + `<button type="button" class="btn wt-btn-xs" data-wt-fullcheck="${tun.id}"${tun.enabled ? '' : ' disabled'}>${icon('i-shield', 'icon-14')}<span>${esc(t('wt.card.full_check'))}</span></button>`
        + `<button type="button" class="btn wt-btn-xs" data-wt-inspect="${tun.id}">${icon('i-eye', 'icon-14')}<span>${esc(t('wt.card.inspect'))}</span></button>`
        + `<span class="act-sp"></span>`
        + `<button type="button" class="icon-btn" data-wt-logs="${tun.id}" title="${esc(t('wt.tunnels.act_logs'))}">${icon('i-terminal', 'icon-14')}</button>`
        + `<button type="button" class="icon-btn" data-wt-restart="${tun.id}" title="${esc(t('wt.tunnels.act_restart'))}"${tun.enabled ? '' : ' disabled'}>${icon('i-refresh', 'icon-14')}</button>`
        + `<button type="button" class="icon-btn" data-wt-edit="${tun.id}" title="${esc(t('wt.tunnels.act_edit'))}">${icon('i-edit', 'icon-14')}</button>`
        + `<button type="button" class="icon-btn danger" data-wt-del="${tun.id}" title="${esc(t('wt.tunnels.act_delete'))}">${icon('i-trash', 'icon-14')}</button>`
        + `</div>`
        + `</article>`;
    }).join('');
  }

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
    $('ov-core-meta').textContent = `${c.arch || '—'} · ${c.running_tunnels}/${c.total_tunnels} proc`;

    $('ov-active').textContent = `${overview.active} / ${overview.total}`;
    $('ov-active-sub').textContent = t('wt.overview.disconnected_sub', {
      disconnected: overview.disconnected,
      disabled: overview.disabled,
    });

    const s = overview.stats || {};
    const hasActive = overview.active > 0 && !!s.alive;
    const hasTraffic = overview.total > 0 && ((s.bytes_in_total || 0) > 0 || (s.bytes_out_total || 0) > 0);
    const measuredRtt = hasActive && typeof s.srtt_ms === 'number' && s.srtt_ms > 0;

    $('ov-throughput').innerHTML = hasActive
      ? esc(formatThroughputBps(s.rate_bps, true))
      : `<span class="wt-unavail">—</span>`;
    $('ov-traffic').textContent = hasTraffic
      ? formatTrafficPair(s.bytes_out_total, s.bytes_in_total, true)
      : t('wt.unavailable');
    $('ov-latency').innerHTML = measuredRtt
      ? esc(formatLatencyMs(s.srtt_ms, true))
      : `<span class="wt-unavail">—</span>`;
    $('ov-procs-sub').textContent = hasActive && typeof s.sessions_up === 'number'
      ? `${s.sessions_up}/${s.sessions || s.sessions_up} sess`
      : t('wt.overview.total_sub', { count: overview.total });
    $('ov-loss').innerHTML = measuredRtt
      ? esc(formatPacketLoss(s.loss_pct, true))
      : `<span class="wt-unavail">—</span>`;
    $('ov-loss-sub').textContent = hasActive && typeof s.retrans === 'number'
      ? `${s.retrans} retrans`
      : '—';

    if (coreStatus) {
      const fleetNodes = coreStatus.nodes || [];
      if (fleetNodes.length === 0) {
        $('ov-fleet-ready').textContent = t('wt.overview.fleet_panel_only');
        $('ov-fleet-pill').innerHTML = c.installed
          ? `<span class="dot dot--ok"></span>`
          : `<span class="dot dot--warn"></span>`;
      } else {
        const ready = fleetNodes.filter(n => n.core?.installed && !n.error).length;
        $('ov-fleet-ready').textContent = t('wt.overview.fleet_ready_val', { ready, total: fleetNodes.length });
        const allOk = ready === fleetNodes.length && c.installed;
        $('ov-fleet-pill').innerHTML = `<span class="dot ${allOk ? 'dot--ok' : 'dot--warn'}"></span>`;
      }
    } else {
      $('ov-fleet-ready').textContent = '—';
      $('ov-fleet-pill').innerHTML = '';
    }

    const coreErr = $('ov-core-err');
    if (c.last_error) {
      coreErr.innerHTML = icon('i-alert', 'icon-16') + `<div class="mono" dir="ltr">${esc(c.last_error)}</div>`;
      coreErr.hidden = false;
    } else {
      coreErr.hidden = true;
    }

    renderTunnelCards();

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
        + `<button type="button" class="icon-btn" data-wt-inspect="${tun.id}" title="${esc(t('wt.tunnels.act_inspect'))}">${icon('i-eye', 'icon-15')}</button>`
        + `<button type="button" class="icon-btn" data-wt-restart="${tun.id}" title="${esc(t('wt.tunnels.act_restart'))}"${tun.enabled ? '' : ' disabled'}>${icon('i-refresh', 'icon-15')}</button>`
        + `<button type="button" class="icon-btn" data-wt-fullcheck="${tun.id}" title="${esc(t('wt.card.full_check'))}"${tun.enabled ? '' : ' disabled'}>${icon('i-shield', 'icon-15')}</button>`
        + `<button type="button" class="icon-btn" data-wt-edit="${tun.id}" title="${esc(t('wt.tunnels.act_edit'))}">${icon('i-edit', 'icon-15')}</button>`
        + `<button type="button" class="icon-btn" data-wt-logs="${tun.id}" title="${esc(t('wt.tunnels.act_logs'))}">${icon('i-terminal', 'icon-15')}</button>`
        + `<button type="button" class="icon-btn danger" data-wt-del="${tun.id}" title="${esc(t('wt.tunnels.act_delete'))}">${icon('i-trash', 'icon-15')}</button>`
        + `</div></td>`
        + `</tr>`;
    }).join('') : `<tr><td colspan="9" class="empty">${esc(emptyMsg)}</td></tr>`;

    populateDiagnosticTunnels();
    populateBenchmarkSelectors();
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

  // ---------- Diagnostics Renderers ----------

  function populateDiagnosticTunnels() {
    const sel = $<HTMLSelectElement>('d-tunnel');
    const prev = sel.value;
    const enabled = tunnels.filter(x => x.enabled);
    const dis = !enabled.length;
    $<HTMLButtonElement>('d-run').disabled = dis;
    $<HTMLButtonElement>('d-full-run').disabled = dis;
    $<HTMLButtonElement>('d-speed-run').disabled = dis;
    if (dis) {
      sel.innerHTML = `<option value="">${esc(t('wt.diag.no_tunnels'))}</option>`;
      return;
    }
    sel.innerHTML = enabled.map(tun =>
      `<option value="${tun.id}">${esc(tun.name)} (${esc(t('wt.purpose.' + tun.purpose))} · ${esc(tun.carrier || 'auto')})</option>`,
    ).join('');
    if (prev && Array.from(sel.options).some(o => o.value === prev)) sel.value = prev;
  }

  function populateBenchmarkTunnels(edgeNodeId: number) {
    const sel = $<HTMLSelectElement>('d-bench-tunnel');
    const prev = sel.value;
    const edgeTunnels = tunnels.filter(
      x => x.enabled && x.purpose === 'edge_traffic' && (edgeNodeId <= 0 || x.entry_node_id === edgeNodeId),
    );
    sel.innerHTML = `<option value="">${esc(t('wt.diag.bench_tunnel_auto'))}</option>`
      + edgeTunnels.map(tun => `<option value="${tun.id}">${esc(tun.name)} (${esc(tun.carrier || 'auto')})</option>`).join('');
    if (prev && Array.from(sel.options).some(o => o.value === prev)) sel.value = prev;
  }

  function populateBenchmarkSelectors() {
    const nodeSel = $<HTMLSelectElement>('d-bench-node');
    const prev = nodeSel.value;
    const eligible = nodes.filter(n => n.enabled && (n.local || n.joined));
    const runBtn = $<HTMLButtonElement>('d-bench-run');
    if (!eligible.length) {
      nodeSel.innerHTML = `<option value="">${esc(t('wt.diag.bench_no_nodes'))}</option>`;
      runBtn.disabled = true;
      populateBenchmarkTunnels(0);
      return;
    }
    runBtn.disabled = false;
    nodeSel.innerHTML = eligible.map(n =>
      `<option value="${n.id}">${esc(n.local ? `${n.name} (${t('wt.panel_host')})` : `${n.name} (${n.addr})`)}</option>`,
    ).join('');
    if (prev && Array.from(nodeSel.options).some(o => o.value === prev)) nodeSel.value = prev;
    populateBenchmarkTunnels(Number(nodeSel.value) || 0);
  }

  function renderBenchmarkResult() {
    const pill = $('d-bench-pill');
    const body = $('d-bench-body');
    if (!lastBenchmark) {
      pill.innerHTML = '';
      body.innerHTML = `<div class="empty">${esc(t('wt.diag.bench_empty'))}</div>`;
      return;
    }
    if (lastBenchmark.error) {
      pill.innerHTML = `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(t('wt.diag.fail'))}</span>`;
      body.innerHTML = renderBenchmarkResultHTML(null, lastBenchmark.error);
      return;
    }
    const r = lastBenchmark.result;
    const availCount = (r?.paths || []).filter(p => p.available).length;
    const totalCount = (r?.paths || []).length;
    pill.innerHTML = availCount > 0
      ? `<span class="pill pill--ok"><span class="dot dot--ok"></span>${availCount}/${totalCount} ${esc(t('wt.diag.bench_available'))}</span>`
      : `<span class="pill pill--warn"><span class="dot dot--warn"></span>0/${totalCount} ${esc(t('wt.diag.bench_available'))}</span>`;
    body.innerHTML = renderBenchmarkResultHTML(r);
  }

  function renderFullCheckResult() {
    const pill = $('d-full-pill');
    const body = $('d-full-body');
    if (!lastFullCheck) {
      pill.innerHTML = '';
      body.innerHTML = `<div class="empty">${esc(t('wt.diag.full_empty'))}</div>`;
      return;
    }
    if (lastFullCheck.error) {
      pill.innerHTML = `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(t('wt.diag.fail'))}</span>`;
      body.innerHTML = `<div class="callout err">${icon('i-alert', 'icon-16')}<div class="mono" dir="ltr">${esc(lastFullCheck.error)}</div></div>`;
      return;
    }
    const r = lastFullCheck.result!;
    pill.innerHTML = `<span class="pill ${r.ok ? 'pill--ok' : 'pill--error'}"><span class="dot ${r.ok ? 'dot--ok' : 'dot--error'}"></span>${esc(t(r.ok ? 'wt.diag.pass' : 'wt.diag.fail'))} · ${esc(t('wt.diag.full_total_ms', { ms: Math.round(r.total_ms || 0) }))}</span>`;
    const rows = (r.checks || []).map(c => {
      const det = formatCheckDetail(c.detail);
      return `<div class="wt-check-row ${c.ok ? 'ok' : 'err'}">`
        + `<span class="wt-check-ic">${icon(c.ok ? 'i-check' : 'i-alert', 'icon-16')}</span>`
        + `<div>`
        + `<div><b>${esc(stageLabel(c.name))}</b></div>`
        + (c.summary ? `<div class="wt-check-sum">${esc(c.summary)}</div>` : '')
        + (det ? `<div class="wt-check-det" dir="ltr">${esc(det)}</div>` : '')
        + `</div>`
        + `<span class="mono muted" dir="ltr" style="font-size:calc(11.5px*var(--fs));white-space:nowrap">${typeof c.duration_ms === 'number' ? `${Math.round(c.duration_ms)} ms` : '—'}</span>`
        + `</div>`;
    }).join('');
    body.innerHTML = `<div class="wt-check-list">${rows || `<div class="empty">${esc(t('wt.diag.full_empty'))}</div>`}</div>`;
  }

  function renderSpeedtestResult() {
    const pill = $('d-speed-pill');
    const body = $('d-speed-body');
    if (!lastSpeedtest) {
      pill.innerHTML = '';
      body.innerHTML = `<div class="empty">${esc(t('wt.diag.speed_empty'))}</div>`;
      return;
    }
    if (lastSpeedtest.error) {
      pill.innerHTML = `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(t('wt.diag.fail'))}</span>`;
      body.innerHTML = `<div class="callout err">${icon('i-alert', 'icon-16')}<div class="mono" dir="ltr">${esc(lastSpeedtest.error)}</div></div>`;
      return;
    }
    const parsed = parseSpeedtestResult(lastSpeedtest.data, lastSpeedtest.dir);
    pill.innerHTML = parsed.ok
      ? `<span class="pill pill--ok"><span class="dot dot--ok"></span>${esc(t('wt.diag.pass'))}</span>`
      : `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(t('wt.diag.fail'))}</span>`;
    if (!parsed.ok) {
      body.innerHTML = `<div class="callout err">${icon('i-alert', 'icon-16')}<div class="mono" dir="ltr">${esc(parsed.error || t('wt.unavailable'))}</div></div>`;
      return;
    }
    const mbpsText = parsed.mbps !== null ? `${parsed.mbps >= 100 ? parsed.mbps.toFixed(0) : parsed.mbps.toFixed(1)} Mbps` : '—';
    const gaugePct = parsed.mbps !== null ? Math.min(100, Math.max(4, Math.round((Math.log10(parsed.mbps + 1) / Math.log10(1001)) * 100))) : 0;
    const durText = parsed.durationMs !== null
      ? (parsed.durationMs >= 1000 ? `${(parsed.durationMs / 1000).toFixed(2)} s` : `${Math.round(parsed.durationMs)} ms`)
      : '—';
    const bytesText = parsed.bytesTotal !== null ? bytes(parsed.bytesTotal) : '—';
    const dirLabel = parsed.dir === 'up' ? t('wt.diag.speed_up') : t('wt.diag.speed_down');

    body.innerHTML = `<div class="wt-speed-box">`
      + `<div class="wt-speed-hero">`
      + `<span class="wt-speed-mbps" dir="ltr">${esc(mbpsText)}</span>`
      + `<span class="tag">${esc(dirLabel)}</span>`
      + `</div>`
      + `<div class="wt-gauge"><i style="width:${gaugePct}%"></i></div>`
      + `<div class="wt-diag-grid" style="margin-top:4px">`
      + `<div class="wt-diag-item"><small>${esc(t('wt.diag.speed_mbps'))}</small><b class="mono" dir="ltr">${esc(mbpsText)}</b></div>`
      + `<div class="wt-diag-item"><small>${esc(t('wt.diag.speed_duration'))}</small><b class="mono" dir="ltr">${esc(durText)}</b></div>`
      + `<div class="wt-diag-item"><small>${esc(t('wt.diag.speed_bytes'))}</small><b class="mono" dir="ltr">${esc(bytesText)}</b></div>`
      + `</div>`
      + `</div>`;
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

  // ---------- Core Management Renderers ----------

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
        const pf = r.preflight;
        const missing: string[] = [];
        if (pf.has_wg === false) missing.push('wg');
        if (pf.has_ip === false) missing.push('ip');
        if (pf.has_nft === false) missing.push('nft');
        const detailTitle = (pf.errors && pf.errors.length ? pf.errors : missing).join(', ');
        const badge = pf.ok
          ? `<span class="pill pill--ok">${esc(t('wt.diag.pass'))}</span>`
          : `<span class="pill pill--error" title="${esc(detailTitle)}">${esc(t('wt.diag.fail'))}${missing.length ? ` (${esc(missing.join(', '))})` : ''}</span>`;
        const fixBtn = needsPreflightFix(pf)
          ? `<button type="button" class="btn wt-btn-xs" data-copy-fix title="${esc(WG_PREFLIGHT_FIX_CMD)}">${icon('i-copy', 'icon-14')}<span>${esc(t('wt.core.copy_fix_btn'))}</span></button>`
          : '';
        pfHtml = `<div class="wt-pf-cell">${badge}${fixBtn}</div>`;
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

  // ---------- Linux Admin Inspect Drawer / Modal ----------

  function renderRuntimePanel(title: string, rt: TunnelRuntimeStatus | null | undefined, nodeErr?: string): string {
    if (!rt) {
      return `<div class="wt-ins-panel"><div class="wt-ins-panel-h"><span>${esc(title)}</span><span class="wt-unavail">${esc(t('wt.unavailable'))}</span></div>`
        + (nodeErr ? `<div class="wt-err-line" dir="ltr" title="${esc(nodeErr)}">${esc(nodeErr)}</div>` : '')
        + `</div>`;
    }
    const st = rt.stats || {};
    const pill = rt.running
      ? `<span class="pill pill--ok"><span class="dot dot--ok"></span>${esc(rt.state || t('wt.status.active'))}</span>`
      : `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(rt.state || t('wt.status.disconnected'))}</span>`;
    const cpuRam = (typeof rt.cpu_percent === 'number' || typeof rt.rss_bytes === 'number')
      ? `${typeof rt.cpu_percent === 'number' ? rt.cpu_percent.toFixed(1) + '%' : '—'} / ${typeof rt.rss_bytes === 'number' && rt.rss_bytes > 0 ? bytes(rt.rss_bytes) : '—'}`
      : '—';
    const sess = typeof st.sessions === 'number' ? `${st.sessions_up ?? 0} / ${st.sessions}` : '—';
    const retrans = (typeof st.retrans === 'number' || typeof st.send_errors === 'number')
      ? `${st.retrans ?? 0} / ${st.send_errors ?? 0}`
      : '—';
    return `<div class="wt-ins-panel">`
      + `<div class="wt-ins-panel-h"><span>${esc(title)}</span>${pill}</div>`
      + `<dl class="wt-ins-dl">`
      + `<dt>${esc(t('wt.inspect.pid'))}</dt><dd dir="ltr">${rt.pid ? esc(rt.pid) : '—'}</dd>`
      + `<dt>${esc(t('wt.inspect.uptime'))}</dt><dd dir="ltr">${rt.uptime_sec ? esc(duration(rt.uptime_sec)) : '—'}</dd>`
      + `<dt>${esc(t('wt.inspect.cpu_ram'))}</dt><dd dir="ltr">${esc(cpuRam)}</dd>`
      + `<dt>${esc(t('wt.inspect.sessions'))}</dt><dd dir="ltr">${esc(sess)}</dd>`
      + `<dt>${esc(t('wt.inspect.retrans'))}</dt><dd dir="ltr">${esc(retrans)}</dd>`
      + `<dt>${esc(t('wt.inspect.restarts'))}</dt><dd dir="ltr">${esc(rt.restarts ?? 0)}</dd>`
      + `</dl>`
      + (rt.last_error ? `<div class="wt-err-line" dir="ltr" title="${esc(rt.last_error)}">${esc(rt.last_error)}</div>` : '')
      + `</div>`;
  }

  function renderWGPanel(title: string, wg: WGStatus | null | undefined, fallbackPub: string, fallbackIface: string, fallbackMtu: number): string {
    const pub = wg?.public_key || fallbackPub || '';
    const iface = wg?.interface || fallbackIface || '—';
    const mtu = wg?.mtu || fallbackMtu || 0;
    const upPill = wg
      ? (wg.up
        ? `<span class="pill pill--ok"><span class="dot dot--ok"></span>UP</span>`
        : `<span class="pill pill--error"><span class="dot dot--error"></span>DOWN</span>`)
      : `<span class="wt-unavail">${esc(t('wt.unavailable'))}</span>`;
    const keyRow = pub
      ? `<div class="wt-key-row"><code title="${esc(pub)}">${esc(pub)}</code><button type="button" class="icon-btn" data-copy-val="${esc(pub)}" style="width:24px;height:24px" aria-label="Copy">${icon('i-copy', 'icon-14')}</button></div>`
      : `<span class="wt-unavail">—</span>`;
    const peers = wg?.peers || [];
    const peersHtml = peers.length ? peers.map(p =>
      `<div style="border-top:1px solid var(--border);padding-top:8px;margin-top:4px;display:flex;flex-direction:column;gap:5px">`
      + `<div class="wt-key-row"><code title="${esc(p.public_key)}">${esc(p.public_key)}</code><button type="button" class="icon-btn" data-copy-val="${esc(p.public_key)}" style="width:24px;height:24px" aria-label="Copy">${icon('i-copy', 'icon-14')}</button></div>`
      + `<dl class="wt-ins-dl">`
      + `<dt>${esc(t('wt.inspect.wg_peer_endpoint'))}</dt><dd dir="ltr">${esc(p.endpoint || '—')}</dd>`
      + `<dt>${esc(t('wt.inspect.wg_allowed_ips'))}</dt><dd dir="ltr">${esc((p.allowed_ips || []).join(', ') || '—')}</dd>`
      + `<dt>${esc(t('wt.inspect.wg_handshake'))}</dt><dd dir="ltr">${esc(formatHandshakeAge(p.handshake_age_sec, p.latest_handshake_unix))}</dd>`
      + `<dt>${esc(t('wt.inspect.wg_rx_tx'))}</dt><dd dir="ltr">${esc(`${bytes(p.rx_bytes || 0)} / ${bytes(p.tx_bytes || 0)}`)}</dd>`
      + `</dl></div>`,
    ).join('') : `<div class="help" style="margin-top:4px">${esc(t('wt.inspect.wg_no_peers'))}</div>`;

    return `<div class="wt-ins-panel">`
      + `<div class="wt-ins-panel-h"><span>${esc(title)}</span>${upPill}</div>`
      + `<dl class="wt-ins-dl">`
      + `<dt>${esc(t('wt.inspect.wg_iface'))}</dt><dd dir="ltr">${esc(iface)}</dd>`
      + `<dt>${esc(t('wt.inspect.wg_mtu'))}</dt><dd dir="ltr">${mtu ? esc(mtu) : '—'}</dd>`
      + `<dt>${esc(t('wt.inspect.wg_listen_port'))}</dt><dd dir="ltr">${wg?.listen_port ? esc(wg.listen_port) : '—'}</dd>`
      + `</dl>`
      + `<div><div style="font-size:calc(11px*var(--fs));color:var(--text-3);margin-bottom:3px">${esc(t('wt.inspect.wg_pubkey'))}</div>${keyRow}</div>`
      + peersHtml
      + `</div>`;
  }

  function renderInspectBody() {
    const body = $('ins-body');
    const fb = $('ins-fallback');
    if (inspectFallback) {
      fb.innerHTML = icon('i-alert', 'icon-16') + `<div>${esc(t('wt.inspect.fallback_notice'))}</div>`;
      fb.hidden = false;
    } else {
      fb.hidden = true;
    }

    const tun = inspectData?.tunnel || tunnels.find(x => x.id === inspectTunnelId);
    if (!tun) {
      body.innerHTML = `<div class="empty">${esc(t('common.loading'))}</div>`;
      return;
    }
    $('ins-title').textContent = t('wt.inspect.title', { name: tun.name });
    $('ins-status-pill').innerHTML = tunnelStatusPill(tun);

    if (inspectTab === 'summary') {
      const entryNode = inspectData?.entry_node || nodeMap().get(tun.entry_node_id);
      const exitNode = inspectData?.exit_node || nodeMap().get(tun.exit_node_id);
      const groups = inspectData?.groups || linkedGroupsFor(tun.id);
      const kv = (lbl: string, val: string) =>
        `<div class="wt-ins-kv"><small>${esc(lbl)}</small><b dir="ltr">${esc(val)}</b></div>`;

      const allocGrid = `<div class="wt-ins-grid">`
        + kv(t('wt.inspect.entry_node'), entryNode ? `${entryNode.name} (${entryNode.addr || 'local'})` : nodeName(tun.entry_node_id))
        + kv(t('wt.inspect.exit_node'), exitNode ? `${exitNode.name} (${exitNode.addr || 'local'})` : nodeName(tun.exit_node_id))
        + kv(t('wt.inspect.transport_port'), tun.transport_port ? String(tun.transport_port) : 'auto')
        + kv(t('wt.inspect.local_bind_port'), tun.local_bind_port ? String(tun.local_bind_port) : '—')
        + kv(t('wt.inspect.wg_listen_port'), tun.wg_listen_port ? String(tun.wg_listen_port) : '—')
        + kv(t('wt.inspect.metrics_port'), tun.metrics_port ? String(tun.metrics_port) : '—')
        + kv(t('wt.inspect.wg_subnet'), tun.wg_subnet || '—')
        + kv(t('wt.inspect.route_table'), tun.route_table ? String(tun.route_table) : '—')
        + kv(t('wt.inspect.fwmark'), tun.fwmark ? `0x${tun.fwmark.toString(16)} (${tun.fwmark})` : '—')
        + kv(t('wt.inspect.route_slot'), tun.route_slot ? String(tun.route_slot) : '—')
        + (() => {
          const legPorts = formatPerLegPorts(tun.per_leg_ports);
          return legPorts.length
            ? kv(t('wt.legs.ports_label'), legPorts.map(p => `${p.carrier}:${p.port}`).join(', '))
            : '';
        })()
        + `</div>`;

      const insBondedLegs = renderBondedLegsHTML({
        tunnelId: tun.id,
        carrier: tun.carrier,
        enabled: tun.enabled,
        perLegPorts: tun.per_leg_ports,
        liveStats: inspectData?.entry_runtime?.stats ?? tun.stats ?? tun.stats_snapshot,
        legStates: legMuteStates.get(tun.id),
        togglingLegs,
      });
      const bondedBlock = insBondedLegs
        ? `<div class="wt-ins-panel" style="margin-bottom:12px">${insBondedLegs}</div>`
        : '';

      const runtimeSplit = `<div class="wt-ins-split" style="margin-bottom:12px">`
        + renderRuntimePanel(t('wt.inspect.runtime_entry'), inspectData?.entry_runtime, inspectData?.entry_error)
        + renderRuntimePanel(t('wt.inspect.runtime_exit'), inspectData?.exit_runtime, inspectData?.exit_error)
        + `</div>`;

      const groupsBlock = `<div class="wt-ins-panel">`
        + `<div class="wt-ins-panel-h"><span>${esc(t('wt.inspect.linked_groups'))}</span><span class="mono muted">${groups.length}</span></div>`
        + (groups.length
          ? `<div class="wt-groups-row">${groups.map(g => `<span class="wt-gchip${g.enabled ? '' : ' off'}">${esc(g.name)}<small>${esc(g.layer)}</small></span>`).join('')}</div>`
          : `<div class="help">${esc(t('wt.card.groups_none'))}</div>`)
        + `</div>`;

      body.innerHTML = allocGrid + bondedBlock + runtimeSplit + groupsBlock;
      return;
    }

    if (inspectTab === 'wireguard') {
      if (tun.purpose === 'mgmt') {
        body.innerHTML = `<div class="callout">${icon('i-shield', 'icon-16')}<div>${esc(t('wt.inspect.wg_not_used'))}</div></div>`;
        return;
      }
      body.innerHTML = `<div class="wt-ins-split">`
        + renderWGPanel(t('wt.inspect.wg_entry'), inspectData?.entry_wg, tun.wg_entry_pub, tun.wg_iface, tun.wg_mtu)
        + renderWGPanel(t('wt.inspect.wg_exit'), inspectData?.exit_wg, tun.wg_exit_pub, tun.wg_iface, tun.wg_mtu)
        + `</div>`;
      return;
    }

    if (inspectTab === 'configs') {
      const entryCfg = (inspectData?.entry_config_redacted || '').trim();
      const exitCfg = (inspectData?.exit_config_redacted || '').trim();
      const cfgCard = (title: string, content: string, id: string, errMsg?: string) =>
        `<div class="wt-ins-panel">`
        + `<div class="wt-ins-panel-h"><span>${esc(title)}</span>`
        + (content ? `<button type="button" class="btn wt-btn-xs" data-copy-cfg="${id}">${icon('i-copy', 'icon-14')}<span>${esc(t('common.copy'))}</span></button>` : '')
        + `</div>`
        + (errMsg ? `<div class="wt-err-line" dir="ltr" title="${esc(errMsg)}">${esc(errMsg)}</div>` : '')
        + `<pre class="wt-code-box" id="${id}">${esc(content || t('wt.inspect.cfg_empty'))}</pre>`
        + `</div>`;
      body.innerHTML = `<div class="wt-ins-split">`
        + cfgCard(t('wt.inspect.cfg_entry'), entryCfg, 'ins-cfg-entry', inspectData?.entry_config_error)
        + cfgCard(t('wt.inspect.cfg_exit'), exitCfg, 'ins-cfg-exit', inspectData?.exit_config_error)
        + `</div>`;
      return;
    }

    // Split Logs tab
    const renderSplitLogText = (lines: LogLine[] | null | undefined, err?: string) => {
      if (err) return `${t('wt.logs.error_prefix')}${err}`;
      if (!inspectLogs) return t('common.loading');
      const filtered = filterLogLines(lines, inspectLogFilter);
      if (!filtered.length) return inspectLogFilter.trim() ? t('wt.inspect.logs_no_match') : t('wt.logs.empty');
      return formatLogLines(filtered);
    };

    const existingFilter = document.getElementById('ins-log-filter') as HTMLInputElement | null;
    if (!existingFilter) {
      body.innerHTML = `<div class="toolbar" style="margin-bottom:10px">`
        + `<label class="search" style="flex:1;min-width:200px">${icon('i-search', 'icon-16')}<input id="ins-log-filter" value="${esc(inspectLogFilter)}" placeholder="${esc(t('wt.inspect.logs_filter_ph'))}"></label>`
        + `<button type="button" class="btn wt-btn-xs" id="ins-logs-refresh">${icon('i-refresh', 'icon-14')}<span>${esc(t('common.refresh'))}</span></button>`
        + `</div>`
        + `<div class="wt-ins-split">`
        + `<div class="wt-ins-panel"><div class="wt-ins-panel-h"><span>${esc(t('wt.inspect.logs_entry'))}</span><button type="button" class="icon-btn" data-copy-cfg="ins-log-entry" style="width:26px;height:26px">${icon('i-copy', 'icon-14')}</button></div><pre class="wt-log" id="ins-log-entry" dir="ltr"></pre></div>`
        + `<div class="wt-ins-panel"><div class="wt-ins-panel-h"><span>${esc(t('wt.inspect.logs_exit'))}</span><button type="button" class="icon-btn" data-copy-cfg="ins-log-exit" style="width:26px;height:26px">${icon('i-copy', 'icon-14')}</button></div><pre class="wt-log" id="ins-log-exit" dir="ltr"></pre></div>`
        + `</div>`;
      $('ins-log-filter').addEventListener('input', e => {
        inspectLogFilter = (e.currentTarget as HTMLInputElement).value;
        updateInspectLogPanes();
      });
      $('ins-logs-refresh').addEventListener('click', e => busy(e.currentTarget as HTMLElement, () => fetchInspectLogs()).catch(fail));
    }
    const updateInspectLogPanes = () => {
      const ePre = document.getElementById('ins-log-entry');
      const xPre = document.getElementById('ins-log-exit');
      if (ePre) {
        ePre.textContent = renderSplitLogText(inspectLogs?.entry, inspectLogs?.entry_error);
        ePre.scrollTop = ePre.scrollHeight;
      }
      if (xPre) {
        xPre.textContent = renderSplitLogText(inspectLogs?.exit, inspectLogs?.exit_error);
        xPre.scrollTop = xPre.scrollHeight;
      }
    };
    updateInspectLogPanes();
  }

  async function fetchInspectLogs() {
    if (!inspectTunnelId) return;
    inspectLogs = await get<TunnelLogsResponse>(`wattunnel/tunnels/${inspectTunnelId}/logs?limit=200`);
    if (inspectTab === 'logs') renderInspectBody();
  }

  async function fetchInspectData() {
    if (!inspectTunnelId) return;
    inspectFallback = false;
    try {
      inspectData = await get<TunnelInspectResponse>(`wattunnel/tunnels/${inspectTunnelId}/inspect`);
    } catch (err) {
      if (err instanceof ApiError && (err.status === 404 || err.status === 405 || err.status === 501)) {
        const localTun = tunnels.find(x => x.id === inspectTunnelId);
        inspectFallback = true;
        inspectData = localTun ? {
          tunnel: localTun,
          entry_node: nodeMap().get(localTun.entry_node_id) || null,
          exit_node: nodeMap().get(localTun.exit_node_id) || null,
          groups: linkedGroupsFor(localTun.id),
        } : null;
      } else {
        throw err;
      }
    }
    if (inspectData && hasLiveCarrierMuteState(inspectData.entry_runtime?.stats)) {
      legMuteStates.delete(inspectTunnelId);
    }
    renderInspectBody();
  }

  function openInspectModal(tunnelId: number, initialTab: InspectTab = 'summary') {
    closeQuickSwitch();
    inspectTunnelId = tunnelId;
    inspectTab = initialTab;
    inspectData = null;
    inspectLogs = null;
    inspectFallback = false;
    inspectLogFilter = '';
    $('ins-tabs').querySelectorAll('button').forEach(b => b.classList.toggle('on', b.getAttribute('data-itab') === initialTab));
    $('ins-body').innerHTML = `<div class="empty">${esc(t('common.loading'))}</div>`;
    const tun = tunnels.find(x => x.id === tunnelId);
    if (tun) {
      $('ins-title').textContent = t('wt.inspect.title', { name: tun.name });
      $('ins-status-pill').innerHTML = tunnelStatusPill(tun);
    }
    openModal('m-inspect');
    void fetchInspectData().catch(fail);
    if (initialTab === 'logs') void fetchInspectLogs().catch(fail);
  }

  // ---------- Full Check Runner (with graceful fallback to /test) ----------

  async function executeFullCheck(tunnelId: number): Promise<FullCheckResponse> {
    try {
      return await post<FullCheckResponse>(`wattunnel/tunnels/${tunnelId}/full-check`, {});
    } catch (err) {
      if (err instanceof ApiError && (err.status === 404 || err.status === 405 || err.status === 501)) {
        const t0 = Date.now();
        try {
          const r = await post<any>(`wattunnel/tunnels/${tunnelId}/test`, {});
          const dur = Date.now() - t0;
          const ok = r?.ok !== false && r?.connected !== false;
          const summary = [r?.exit_ip, typeof r?.latency_ms === 'number' ? `${Math.round(r.latency_ms)} ms` : ''].filter(Boolean).join(' · ') || (ok ? 'OK' : 'Failed');
          return {
            ok,
            total_ms: dur,
            checks: [{ name: 'connectivity', ok, duration_ms: dur, summary, detail: r?.error || '' }],
          };
        } catch (testErr) {
          const dur = Date.now() - t0;
          const msg = testErr instanceof Error ? testErr.message : String(testErr);
          return {
            ok: false,
            total_ms: dur,
            checks: [{ name: 'connectivity', ok: false, duration_ms: dur, summary: t('wt.diag.fail'), detail: msg }],
          };
        }
      }
      throw err;
    }
  }

  // ---------- Quick Switch Popover ----------

  function openQuickSwitch(tunnelId: number, anchor: HTMLElement) {
    const pop = $('wt-qs-pop');
    if (!pop.hidden && qsTunnelId === tunnelId) {
      closeQuickSwitch();
      return;
    }
    const tun = tunnels.find(x => x.id === tunnelId);
    if (!tun) return;
    qsTunnelId = tunnelId;

    const curPreset = String(tun.advanced?.preset || '');
    const curCarrier = (tun.carrier || 'auto').toLowerCase();

    const presetList = capabilities?.presets?.length ? capabilities.presets : [...QUICK_SWITCH_PRESETS];
    const presetsToShow = Array.from(new Set([...QUICK_SWITCH_PRESETS, ...presetList]));

    $('wt-qs-presets').innerHTML =
      `<button type="button" class="wt-qs-opt${curPreset === '' ? ' on' : ''}" data-qs-preset="">none</button>`
      + presetsToShow.map(p =>
        `<button type="button" class="wt-qs-opt${curPreset === p ? ' on' : ''}" data-qs-preset="${esc(p)}">${esc(p)}</button>`,
      ).join('');

    $('wt-qs-carriers').innerHTML = QUICK_SWITCH_CARRIERS.map(c =>
      `<button type="button" class="wt-qs-opt${curCarrier === c ? ' on' : ''}" data-qs-carrier="${esc(c)}">${esc(c)}</button>`,
    ).join('');

    pop.hidden = false;
    const rect = anchor.getBoundingClientRect();
    const popRect = pop.getBoundingClientRect();
    const top = (rect.bottom + 6 + popRect.height > window.innerHeight)
      ? Math.max(12, rect.top - popRect.height - 6)
      : rect.bottom + 6;
    let left = rect.left;
    if (left + popRect.width > window.innerWidth - 12) {
      left = Math.max(12, window.innerWidth - popRect.width - 12);
    }
    pop.style.top = `${Math.round(top)}px`;
    pop.style.left = `${Math.round(left)}px`;
  }

  async function applyQuickSwitch(patch: { carrier?: string; preset?: string }) {
    const id = qsTunnelId;
    const tun = tunnels.find(x => x.id === id);
    closeQuickSwitch();
    if (!tun) return;
    const changeLabel = patch.carrier !== undefined
      ? `carrier:${patch.carrier}`
      : `preset:${patch.preset || 'none'}`;
    cardBusyStage.set(id, t('wt.card.qs_applying', { change: changeLabel, name: tun.name }));
    renderTunnelCards();
    try {
      const payload = buildQuickSwitchPayload(tun, patch);
      await put<WatTunnel>(`wattunnel/tunnels/${id}`, payload);
      toast(t('wt.card.qs_applied', { name: tun.name, change: changeLabel }));
      cardBusyStage.delete(id);
      await loadAll();
    } catch (err) {
      cardBusyStage.delete(id);
      renderTunnelCards();
      fail(err);
      await loadAll().catch(() => {});
    }
  }

  // ---------- Create / Edit Modal Helpers ----------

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
      const opt = (n: NodeSummary) => `<option value="${n.id}">${esc(n.local ? `${n.name} (${t('wt.panel_host')})` : `${n.name} (${n.addr})`)}</option>`;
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
    closeQuickSwitch();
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
    recordLiveSamples(tunnels);
    renderOverview();
    renderTunnels();
    void seedTunnelHistories(tunnels, false);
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

  async function loadAll(forceHistory = false) {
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
      if (forceHistory) {
        for (const tun of tunnels) {
          if (hasLiveCarrierMuteState(tun.stats ?? tun.stats_snapshot)) {
            legMuteStates.delete(tun.id);
          }
        }
      }
      recordLiveSamples(tunnels);
      renderOverview();
      renderTunnels();
      renderExits();
      renderCoreTargets();
      renderReleases();
      renderSettings();
      void seedTunnelHistories(tunnels, forceHistory);
    } finally {
      refreshing = false;
    }
  }

  async function smartTick() {
    if (document.hidden || refreshing) return;
    try {
      if (activeTab === 'overview' || activeTab === 'tunnels') {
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

  // ---------- Shared Tunnel Action Handler (Cards + Table) ----------

  async function handleTunnelToggle(inp: HTMLInputElement) {
    const id = Number(inp.getAttribute('data-wt-toggle'));
    const tun = tunnels.find(x => x.id === id);
    const enabled = inp.checked;
    inp.disabled = true;
    try {
      await post(`wattunnel/tunnels/${id}/toggle`, { enabled });
      if (!enabled) {
        sparklines.clear(id);
        legMuteStates.delete(id);
      }
      toast(t(enabled ? 'wt.tunnels.toast_enabled' : 'wt.tunnels.toast_disabled', { name: tun?.name || `#${id}` }));
      await loadAll();
    } catch (err) {
      inp.checked = !enabled;
      fail(err);
    } finally {
      inp.disabled = false;
    }
  }

  async function handleCarrierToggle(tunnelId: number, carrier: string) {
    const key = `${tunnelId}:${carrier}`;
    if (togglingLegs.has(key)) return;
    const tun = tunnels.find(x => x.id === tunnelId);
    togglingLegs.add(key);
    renderTunnelCards();
    if (inspectTunnelId === tunnelId && !$('m-inspect').hidden) renderInspectBody();
    try {
      const res = await post<CarrierToggleResponse>(`wattunnel/tunnels/${tunnelId}/carrier-toggle`, {
        carrier,
        side: 'entry',
      });
      const stateMap = legMuteStates.get(tunnelId) || new Map<string, boolean>();
      stateMap.set(carrier.trim().toLowerCase(), !!res.muted);
      legMuteStates.set(tunnelId, stateMap);
      toast(t(res.muted ? 'wt.legs.toast_muted' : 'wt.legs.toast_unmuted', {
        carrier: res.carrier || carrier,
        name: tun?.name || `#${tunnelId}`,
      }));
    } catch (err) {
      fail(err);
    } finally {
      togglingLegs.delete(key);
      renderTunnelCards();
      if (inspectTunnelId === tunnelId && !$('m-inspect').hidden) renderInspectBody();
    }
  }

  async function handleTunnelActionClick(el: HTMLElement) {
    const legBtn = el.closest<HTMLElement>('[data-wt-leg-toggle]');
    if (legBtn) {
      const id = Number(legBtn.getAttribute('data-wt-leg-toggle'));
      const carrier = legBtn.getAttribute('data-leg-carrier') || '';
      if (id && carrier) void handleCarrierToggle(id, carrier);
      return;
    }

    const copyIpBtn = el.closest<HTMLElement>('[data-copy-ip]');
    if (copyIpBtn) {
      await copyText(copyIpBtn.getAttribute('data-copy-ip') || '');
      toast(t('wt.card.copied_ip'));
      return;
    }

    const dismissChk = el.closest<HTMLElement>('[data-dismiss-check]');
    if (dismissChk) {
      cardFullChecks.delete(Number(dismissChk.getAttribute('data-dismiss-check')));
      renderTunnelCards();
      return;
    }

    const qsBtn = el.closest<HTMLElement>('[data-wt-qswitch]');
    if (qsBtn) {
      openQuickSwitch(Number(qsBtn.getAttribute('data-wt-qswitch')), qsBtn);
      return;
    }

    const inspectBtn = el.closest<HTMLElement>('[data-wt-inspect]');
    if (inspectBtn) {
      openInspectModal(Number(inspectBtn.getAttribute('data-wt-inspect')), 'summary');
      return;
    }

    const fullCheckBtn = el.closest<HTMLElement>('[data-wt-fullcheck]');
    if (fullCheckBtn) {
      const id = Number(fullCheckBtn.getAttribute('data-wt-fullcheck'));
      const tun = tunnels.find(x => x.id === id);
      busy(fullCheckBtn, async () => {
        try {
          const res = await executeFullCheck(id);
          cardFullChecks.set(id, res);
          lastFullCheck = { tunnelId: id, result: res };
          renderTunnelCards();
          renderFullCheckResult();
          const passed = res.checks.filter(c => c.ok).length;
          toast(
            t(res.ok ? 'wt.card.check_passed' : 'wt.card.check_failed', {
              passed,
              total: res.checks.length,
              ms: Math.round(res.total_ms || 0),
            }),
            res.ok ? 'ok' : 'err',
          );
        } catch (err) {
          toast(t('wt.tunnels.toast_test_fail', { name: tun?.name || `#${id}`, error: err instanceof Error ? err.message : String(err) }), 'err');
        }
        await loadOverviewAndTunnels().catch(() => {});
      });
      return;
    }

    const restartBtn = el.closest<HTMLElement>('[data-wt-restart]');
    if (restartBtn) {
      const id = Number(restartBtn.getAttribute('data-wt-restart'));
      const tun = tunnels.find(x => x.id === id);
      busy(restartBtn, async () => {
        await post(`wattunnel/tunnels/${id}/restart`);
        sparklines.clear(id);
        legMuteStates.delete(id);
        toast(t('wt.tunnels.toast_restarted', { name: tun?.name || `#${id}` }));
        await loadAll(true);
      }).catch(fail);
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
      closeQuickSwitch();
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
      closeQuickSwitch();
      const id = Number(delBtn.getAttribute('data-wt-del'));
      const tun = tunnels.find(x => x.id === id);
      const name = tun?.name || `#${id}`;
      const ok = await confirmBox(t('wt.tunnels.delete_title', { name }), esc(t('wt.tunnels.delete_body')), t('common.delete'), true);
      if (!ok) return;
      try {
        await del(`wattunnel/tunnels/${id}`);
        cardFullChecks.delete(id);
        sparklines.clear(id);
        legMuteStates.delete(id);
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
            cardFullChecks.delete(id);
            sparklines.clear(id);
            legMuteStates.delete(id);
            toast(t('wt.tunnels.toast_deleted', { name }));
            await loadAll();
          } catch (err2) { fail(err2); }
        } else {
          fail(err);
        }
      }
    }
  }

  // ---------- Event Wiring ----------

  $('wt-tabs').addEventListener('click', e => {
    const btn = (e.target as HTMLElement).closest<HTMLElement>('[data-tab]');
    if (!btn) return;
    setTab(btn.getAttribute('data-tab') as TabKey);
  });

  $('ov-fleet-btn').addEventListener('click', () => setTab('core'));

  $('wt-refresh').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    await loadAll(true);
  }).catch(fail));

  $('wt-create-top').addEventListener('click', () => openTunnelModal(null));
  $('ov-create-btn').addEventListener('click', () => openTunnelModal(null));
  $('wt-create-btn').addEventListener('click', () => openTunnelModal(null));

  document.querySelectorAll<HTMLElement>('[data-ovfilter]').forEach(btn => {
    btn.addEventListener('click', () => {
      overviewFilter = btn.getAttribute('data-ovfilter') as 'all' | 'edge_traffic' | 'mgmt';
      document.querySelectorAll('[data-ovfilter]').forEach(b => b.classList.toggle('on', b === btn));
      renderTunnelCards();
    });
  });

  document.querySelectorAll<HTMLElement>('[data-tfilter]').forEach(btn => {
    btn.addEventListener('click', () => {
      tunnelFilter = btn.getAttribute('data-tfilter') as 'all' | 'edge_traffic' | 'mgmt';
      document.querySelectorAll('[data-tfilter]').forEach(b => b.classList.toggle('on', b === btn));
      renderTunnels();
    });
  });

  // Overview Cards & Tunnels Table actions
  for (const containerId of ['ov-tunnels-grid', 'wt-tunnels-rows']) {
    $(containerId).addEventListener('change', e => {
      const inp = (e.target as HTMLElement).closest<HTMLInputElement>('[data-wt-toggle]');
      if (inp) void handleTunnelToggle(inp);
    });
    $(containerId).addEventListener('click', e => {
      void handleTunnelActionClick(e.target as HTMLElement);
    });
  }

  // Quick Switch Popover interactions
  $('wt-qs-pop').addEventListener('click', e => {
    const el = e.target as HTMLElement;
    const presetBtn = el.closest<HTMLElement>('[data-qs-preset]');
    if (presetBtn) {
      void applyQuickSwitch({ preset: presetBtn.getAttribute('data-qs-preset') || '' });
      return;
    }
    const carrierBtn = el.closest<HTMLElement>('[data-qs-carrier]');
    if (carrierBtn) {
      void applyQuickSwitch({ carrier: carrierBtn.getAttribute('data-qs-carrier') || 'auto' });
    }
  });
  document.addEventListener('click', e => {
    const pop = $('wt-qs-pop');
    if (pop.hidden) return;
    const el = e.target as HTMLElement;
    if (!pop.contains(el) && !el.closest('[data-wt-qswitch]')) closeQuickSwitch();
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && !$('wt-qs-pop').hidden) closeQuickSwitch();
  });

  // Inspect Modal interactions
  $('ins-tabs').addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest<HTMLElement>('[data-itab]');
    if (!b) return;
    inspectTab = b.getAttribute('data-itab') as InspectTab;
    $('ins-tabs').querySelectorAll('button').forEach(x => x.classList.toggle('on', x === b));
    $('ins-body').innerHTML = '';
    renderInspectBody();
    if (inspectTab === 'logs' && !inspectLogs) {
      void fetchInspectLogs().catch(fail);
    }
  });
  $('ins-refresh').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    await fetchInspectData();
    if (inspectTab === 'logs' || inspectLogs) await fetchInspectLogs();
  }).catch(fail));
  $('ins-body').addEventListener('click', async e => {
    const el = e.target as HTMLElement;
    const legBtn = el.closest<HTMLElement>('[data-wt-leg-toggle]');
    if (legBtn) {
      const id = Number(legBtn.getAttribute('data-wt-leg-toggle'));
      const carrier = legBtn.getAttribute('data-leg-carrier') || '';
      if (id && carrier) void handleCarrierToggle(id, carrier);
      return;
    }
    const valBtn = el.closest<HTMLElement>('[data-copy-val]');
    if (valBtn) {
      await copyText(valBtn.getAttribute('data-copy-val') || '');
      toast(t('wt.inspect.copied'));
      return;
    }
    const cfgBtn = el.closest<HTMLElement>('[data-copy-cfg]');
    if (cfgBtn) {
      const targetEl = document.getElementById(cfgBtn.getAttribute('data-copy-cfg') || '');
      if (targetEl) {
        await copyText(targetEl.textContent || '');
        toast(t('wt.inspect.copied'));
      }
    }
  });

  // Create / Edit Modal wiring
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

  // Diagnostics controls: Full Check, Speedtest, Targeted Probe
  $('d-full-run').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const tunnelId = Number($<HTMLSelectElement>('d-tunnel').value);
    if (!tunnelId) return;
    $('d-full-pill').innerHTML = '';
    $('d-full-body').innerHTML = `<div class="callout">${icon('i-refresh', 'icon-16')}<div>${esc(t('wt.diag.full_running'))}</div></div>`;
    try {
      const result = await executeFullCheck(tunnelId);
      lastFullCheck = { tunnelId, result };
      cardFullChecks.set(tunnelId, result);
      renderTunnelCards();
    } catch (err) {
      lastFullCheck = { tunnelId, error: err instanceof Error ? err.message : String(err) };
    }
    renderFullCheckResult();
  }));

  $('d-speed-run').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const tunnelId = Number($<HTMLSelectElement>('d-tunnel').value);
    if (!tunnelId) return;
    const dir = $<HTMLSelectElement>('d-speed-dir').value || 'down';
    const mb = Math.max(1, Math.min(256, Number($<HTMLInputElement>('d-speed-mb').value) || 8));
    $('d-speed-pill').innerHTML = '';
    $('d-speed-body').innerHTML = `<div class="wt-speed-box">`
      + `<div style="font-size:calc(12.5px*var(--fs));font-weight:600">${esc(t('wt.diag.speed_running', { mb, dir }))}</div>`
      + `<div class="wt-gauge indeterminate"><i></i></div>`
      + `</div>`;
    try {
      const data = await post<Record<string, any>>(`wattunnel/tunnels/${tunnelId}/speedtest`, { dir, mb });
      lastSpeedtest = { tunnelId, dir, mb, data };
    } catch (err) {
      lastSpeedtest = { tunnelId, dir, mb, error: err instanceof Error ? err.message : String(err) };
    }
    renderSpeedtestResult();
  }));

  $<HTMLSelectElement>('d-bench-node').addEventListener('change', e => {
    const nodeId = Number((e.currentTarget as HTMLSelectElement).value) || 0;
    populateBenchmarkTunnels(nodeId);
  });

  $('d-bench-run').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const edgeNodeId = Number($<HTMLSelectElement>('d-bench-node').value) || 0;
    const tunnelId = Number($<HTMLSelectElement>('d-bench-tunnel').value) || 0;
    if (!edgeNodeId && !tunnelId) return;
    const mb = Math.max(1, Math.min(256, Math.floor(Number($<HTMLInputElement>('d-bench-mb').value) || 8)));
    $('d-bench-pill').innerHTML = '';
    $('d-bench-body').innerHTML = `<div class="wt-speed-box">`
      + `<div style="font-size:calc(12.5px*var(--fs));font-weight:600">${esc(t('wt.diag.bench_running', { mb }))}</div>`
      + `<div class="wt-gauge indeterminate"><i></i></div>`
      + `</div>`;
    try {
      const req = buildBenchmarkRequest({ edgeNodeId, tunnelId, mb });
      const result = await post<BenchmarkResponse>('wattunnel/benchmark', req);
      lastBenchmark = { result };
    } catch (err) {
      lastBenchmark = { error: err instanceof Error ? err.message : String(err) };
    }
    renderBenchmarkResult();
  }));

  $('d-run').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const tunnelId = Number($<HTMLSelectElement>('d-tunnel').value);
    if (!tunnelId) return;
    const type = $<HTMLSelectElement>('d-type').value;
    $('d-result-pill').innerHTML = '';
    $('d-result-body').innerHTML = `<div class="callout">${icon('i-refresh', 'icon-16')}<div>${esc(t('wt.diag.running'))}</div></div>`;
    try {
      const data = await post<any>('wattunnel/diagnostics', { tunnel_id: tunnelId, type });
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

  $('c-targets-rows').addEventListener('click', async e => {
    const fixBtn = (e.target as HTMLElement).closest<HTMLElement>('[data-copy-fix]');
    if (!fixBtn) return;
    await copyText(WG_PREFLIGHT_FIX_CMD);
    toast(t('wt.core.copy_fix_toast'));
  });

  $('c-install-all').addEventListener('click', async e => {
    const version = ($<HTMLInputElement>('cs-pinned').value || settings?.pinned_version || capabilities?.version || 'v5.0.2').trim();
    const targets: { target: 'panel' | 'node'; node_id: number; label: string }[] = [
      { target: 'panel', node_id: 0, label: t('wt.panel_host') },
    ];
    for (const row of coreStatus?.nodes || []) {
      if (!row.error) {
        targets.push({ target: 'node', node_id: row.node_id, label: row.name });
      }
    }
    const ok = await confirmBox(
      t('wt.core.install_all_confirm_title', { version }),
      esc(t('wt.core.install_all_confirm_body', { version, count: targets.length })),
      t('wt.core.install_btn'),
      false,
    );
    if (!ok) return;

    const btn = e.currentTarget as HTMLElement;
    const bar = $('c-bulk-progress');
    const lbl = $('c-bulk-label');
    const pct = $('c-bulk-pct');
    const fill = $('c-bulk-fill');
    await busy(btn, async () => {
      bar.hidden = false;
      let okCount = 0;
      let failCount = 0;
      for (let i = 0; i < targets.length; i++) {
        const cur = targets[i];
        const msg = t('wt.core.install_all_progress', { version, target: cur.label, current: i + 1, total: targets.length });
        lbl.textContent = msg;
        const p = Math.round((i / targets.length) * 100);
        pct.textContent = `${p}%`;
        fill.style.width = `${p}%`;
        toast(msg);
        try {
          await post('wattunnel/core/install', { target: cur.target, node_id: cur.node_id, version });
          okCount++;
        } catch (err) {
          failCount++;
          toast(`${cur.label}: ${err instanceof Error ? err.message : String(err)}`, 'err');
        }
      }
      pct.textContent = '100%';
      fill.style.width = '100%';
      if (failCount === 0) {
        toast(t('wt.core.install_all_done', { version, ok: okCount, total: targets.length }));
      } else {
        toast(t('wt.core.install_all_partial', { version, ok: okCount, total: targets.length, failed: failCount }), 'err');
      }
      await loadCoreTab().catch(() => {});
      window.setTimeout(() => { bar.hidden = true; }, 1800);
    });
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

  // Re-render dynamic views cleanly on EN <-> FA language switch
  window.addEventListener('dns-ui:lang', () => {
    updateRefreshIndicator();
    renderOverview();
    renderTunnels();
    renderExits();
    renderFullCheckResult();
    renderSpeedtestResult();
    renderBenchmarkResult();
    renderDiagnosticResult();
    renderCoreTargets();
    renderReleases();
    if (inspectTunnelId && !$('m-inspect').hidden) {
      $('ins-body').innerHTML = '';
      renderInspectBody();
    }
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
