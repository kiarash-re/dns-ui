import { t } from '../i18n';
import { MAX_SPARK_SAMPLES, SPARKLINE_WINDOW_SEC, createSparklineStore } from './sparklines';
import type {
  BenchmarkResponse, CapabilitiesResponse, CoreSettings, CoreStatusResponse, ExitServer,
  FullCheckResponse, LinkedGroupRef, NodeSummary, OverviewResponse, ReleaseItem,
  TunnelInspectResponse, TunnelLogsResponse, WatTunnel,
} from './types';

export type TabKey = 'overview' | 'tunnels' | 'exits' | 'diagnostics' | 'core';
export type InspectTab = 'summary' | 'wireguard' | 'configs' | 'logs';

export interface TunnelRoutes {
  history(id: number): string;
  carrierToggle(id: number): string;
  benchmark: string;
}

export class TunnelState {
  constructor(readonly routes: TunnelRoutes) {}

  activeTab: TabKey = 'overview';
  overviewFilter: 'all' | 'edge_traffic' | 'mgmt' = 'all';
  tunnelFilter: 'all' | 'edge_traffic' | 'mgmt' = 'all';
  overview: OverviewResponse | null = null;
  capabilities: CapabilitiesResponse | null = null;
  tunnels: WatTunnel[] = [];
  nodes: NodeSummary[] = [];
  exits: ExitServer[] = [];
  coreStatus: CoreStatusResponse | null = null;
  releases: ReleaseItem[] | null = null;
  settings: CoreSettings | null = null;
  settingsDirty = false;
  editingTunnel: WatTunnel | null = null;

  // Timestamped 5-minute RTT sparkline store seeded from /history (never fabricated!)
  readonly sparklines = createSparklineStore({
    windowSec: SPARKLINE_WINDOW_SEC,
    maxSamples: MAX_SPARK_SAMPLES,
  });
  readonly historyInFlight = new Set<number>();
  readonly legMuteStates = new Map<number, Map<string, boolean>>();
  readonly togglingLegs = new Set<string>();
  readonly cardFullChecks = new Map<number, FullCheckResponse>();
  readonly cardBusyStage = new Map<number, string>();

  // Quick Switch Popover state
  qsTunnelId = 0;

  // Inspect Modal state
  inspectTunnelId = 0;
  inspectTab: InspectTab = 'summary';
  inspectData: TunnelInspectResponse | null = null;
  inspectFallback = false;
  inspectLogs: TunnelLogsResponse | null = null;
  inspectLogFilter = '';

  // Logs Modal state
  logsTunnelId = 0;
  logsTunnelName = '';
  logsData: TunnelLogsResponse | null = null;
  activeLogsTab: 'entry' | 'exit' | 'events' = 'entry';

  // Diagnostics tab state
  lastFullCheck: { tunnelId: number; result?: FullCheckResponse; error?: string } | null = null;
  lastSpeedtest: { tunnelId: number; dir: string; mb: number; data?: Record<string, any>; error?: string } | null = null;
  lastBenchmark: { result?: BenchmarkResponse; error?: string } | null = null;
  lastDiagResult: { tunnelId: number; type: string; data?: any; error?: string } | null = null;

  refreshTimer = 0;
  refreshing = false;

  readonly nodeMap = () => new Map(this.nodes.map(n => [n.id, n]));
  readonly nodeName = (id: number): string => {
    if (id === 0) return t('wt.panel_host');
    const n = this.nodeMap().get(id);
    if (!n) return `#${id}`;
    return n.local ? `${n.name} (${t('wt.panel_host')})` : n.name;
  };
  readonly nodeShortName = (id: number): string => {
    if (id === 0) return 'Panel';
    const n = this.nodeMap().get(id);
    if (!n) return `#${id}`;
    return n.name;
  };
  readonly tunnelNameById = (id: number): string => {
    const found = this.tunnels.find(x => x.id === id);
    return found ? found.name : (id > 0 ? `#${id}` : '—');
  };
  readonly linkedGroupsFor = (tunnelId: number): LinkedGroupRef[] => {
    const map = this.overview?.groups_by_tunnel;
    if (!map) return [];
    return map[String(tunnelId)] || (map as any)[tunnelId] || [];
  };
}
