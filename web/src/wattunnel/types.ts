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
  exit_mode?: 'managed' | 'external';
  external_endpoint?: string;
  external_wg_pub?: string;
  ipv6_enabled?: boolean;
  ipv6_subnet?: string;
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
  wg_entry_ip6?: string;
  wg_exit_ip6?: string;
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
  wat1_uri?: string;
  psk?: string;
  name: string;
  enabled: boolean;
  purpose: 'edge_traffic' | 'mgmt';
  entry_node_id: number;
  exit_node_id: number;
  exit_mode?: 'managed' | 'external';
  external_endpoint?: string;
  external_wg_pub?: string;
  ipv6_enabled?: boolean;
  ipv6_subnet?: string;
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
