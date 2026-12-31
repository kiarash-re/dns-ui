import type { NodeDNSFields } from '../node-dns-upstreams';

export interface Port { proto: string; from: number; to?: number }
export interface SysStats { cpu_pct: number; mem_used: number; mem_total: number; disk_used: number; disk_total: number; load1: number }
interface XrayLive { installed: boolean; version: string; running: boolean; active_tag: string; error?: string; tun_up?: boolean }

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
export interface NodeGREConfig {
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
export interface GREStageResult {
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
export interface GREInterfaceStatus {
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
export interface GREGetResponse {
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
export interface GREApplyResponse {
  ok: boolean;
  mgmt_mode?: string;
  config?: NodeGREConfig;
  state?: NodeGREState;
  stages?: GREStageResult[];
  error?: string;
  hint?: string;
}
export interface WTStage { stage: string; status: string; duration_ms?: number; message?: string }
export interface WTState {
  status?: string; active?: boolean; latency_ms?: number; last_verified_at?: number;
  last_error?: string; stages?: WTStage[];
}
export interface WTRuntime { running: boolean; state: string; last_error?: string }
export interface WTManagement {
  mgmt_mode: string;
  mgmt_wt: { tunnel_id?: number; carrier?: string; reverse?: boolean; transport_port?: number; fallback_mode?: string; advanced?: unknown };
  mgmt_wt_state: WTState;
  local?: WTRuntime;
  remote?: { staged_expires_at?: number; runtime_status?: WTRuntime; error?: string };
  error?: string;
}

export const availabilityWindows = ['24h', '7d', '30d'] as const;
export interface Node extends NodeDNSFields {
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
export interface Diagnostics {
  ok: boolean; mode: 'direct' | 'xray' | 'gre4' | 'gre6' | 'wattunnel'; address: string;
  stage: string; error?: string;
  connect_ms?: number; tls_ms?: number; ttfb_ms?: number; total_ms: number;
  tls_version?: string; protocol?: string; mtls: boolean; status_code?: number;
}
export interface Trace extends Pick<Diagnostics, 'protocol' | 'tls_version' | 'connect_ms' | 'tls_ms' | 'ttfb_ms' | 'total_ms' | 'status_code'> {
  timestamp: string; method: string; path: string; conn_reused: boolean; correlation_id: string; failure_stage: string;
  server_timings?: Record<string, number>; req_wire_bytes: number; resp_wire_bytes: number;
  direction?: string; size: number; compressed?: boolean;
}
export interface HistoryReport {
  health_state: string; traffic_eligible: boolean; last_health_ok: number; last_sync_ok: number; last_poll_ok: number;
  sync_retry_count: number; next_sync_retry_at: number; recent_traces: Trace[];
}
export interface Series {
  success_rate: number; reused_count: number; min_ms: number; avg_ms: number; max_ms: number;
  attempts: (Diagnostics & {conn_reused: boolean})[];
}
export type TestResult = Diagnostics | Series | Record<'http1' | 'h2', Record<'repeated' | 'persistent', Series>>
  | {unsupported: boolean; attempts: Trace[]};
export interface NodeLogLine { ts: number; level: string; comp: string; msg: string }
export interface Release { tag: string; name: string; published_at: string; prerelease: boolean }
