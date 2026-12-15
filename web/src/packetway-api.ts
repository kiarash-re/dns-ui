// PacketWay Phase B (B1–B5) admin API client reconciled with:
// Keeps zero DOM dependencies so it is cleanly testable in Node.js as well as the browser.

export class PacketWayApiError extends Error {
  status: number;
  constructor(status: number, msg: string) {
    super(msg);
    this.status = status;
  }
}

export async function packetwayFetch<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { 'X-DNS-UI': '1' };
  const init: RequestInit = { method, headers, credentials: 'same-origin' };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch('api/v1/packetway/' + path, init);
  if (res.status === 401 && typeof location !== 'undefined' && !location.pathname.endsWith('/login')) {
    location.href = 'login';
    throw new PacketWayApiError(401, 'sign in first');
  }
  const text = await res.text();
  let data: any = null;
  try { data = text ? JSON.parse(text) : null; } catch { /* plain text error */ }
  if (!res.ok) {
    const msg = (data && (data.error || data.message)) || text.trim() || res.statusText;
    throw new PacketWayApiError(res.status, msg);
  }
  return data as T;
}

// ---------- B1 / B2 Routing & Country Affinity ----------

export interface RoutingChoice {
  resolver_id: number;
  group_id: number;
  service_id: string;
  current_edge_id: number;
  proposed_edge_id: number;
  current_edge_name?: string;
  proposed_edge_name?: string;
  sample_size: number;
  evidence_at: string | number;
  reason: string;
  degraded?: boolean;
  country?: string;
}

interface RouteOptions {
  hosts?: Record<string, Record<string, string>>;
  endpoint?: string;
  affinity?: boolean;
  strict?: boolean;
}

export interface RoutingState extends RouteOptions {
  enabled: boolean;
  mode: string;
  availability: string;
  reason?: string;
  choices: RoutingChoice[];
}

export interface RoutingUpdatePayload extends RouteOptions {
  enabled: boolean;
  mode: string;
}

// ---------- B3 Daily Usage & Cost Forecasts ----------

export interface CostDailyRow {
  day: string;
  provider?: string;
  path?: string;
  bytes: number;
  currency?: string;
  partial?: boolean;
}

export interface CostForecast {
  provider: string;
  path: string;
  currency: string;
  cycle_start: string;
  daily?: Record<string, number>;
  today_bytes: number;
  actual_bytes: number;
  remaining_bytes: string | number;
  projected_bytes?: string | number;
  charge?: string;
  budget_alert?: boolean;
  reason?: string;
  available?: boolean;
}

export interface CostsState {
  tariffs?: unknown[];
  enabled: boolean;
  available: boolean;
  reason?: string;
  daily: CostDailyRow[];
  forecasts: CostForecast[];
}

export interface CostsUpdatePayload {
  tariffs?: unknown[];
  enabled: boolean;
}

// ---------- B4 Public Status & B5 Reports Queue ----------

export type ReportStatus = 'new' | 'investigating' | 'resolved' | 'dismissed';
export type IncidentStatus = 'open' | 'investigating' | 'resolved' | 'dismissed';
export type ServiceHealthState = 'healthy' | 'degraded' | 'down' | 'unknown';

export const REPORT_STATUSES: readonly ReportStatus[] = ['new', 'investigating', 'resolved', 'dismissed'];

export interface PublicServiceConfig {
  id: string;
  label_en: string;
  label_fa: string;
  group_ids?: number[];
  hostnames?: string[];
}

export interface MaintenanceNotice {
  id: string;
  title_en: string;
  title_fa: string;
  summary_en?: string;
  summary_fa?: string;
  service_ids?: string[];
  starts_at?: string;
  ends_at?: string;
  approved?: boolean;
}

export interface ReportsSettings {
  publish_enabled: boolean;
  intake_enabled: boolean;
  title_en: string;
  title_fa: string;
  snapshot_ttl_seconds: number;
  retention_days: number;
  dedup_window_minutes: number;
  services: PublicServiceConfig[];
  maintenance: MaintenanceNotice[];
}

export interface PublicStatusPreviewService {
  id: string;
  label_en: string;
  label_fa: string;
  state: ServiceHealthState;
  last_observed_at: string | null;
  coverage: 'full' | 'partial' | 'none';
}

export interface PublicStatusPreview {
  title_en: string;
  title_fa: string;
  overall_state: ServiceHealthState;
  generated_at: string;
  expires_at: string;
  intake_enabled: boolean;
  services: PublicStatusPreviewService[];
  maintenance: MaintenanceNotice[];
}

export interface ReportCounts {
  new: number;
  investigating: number;
  resolved: number;
  dismissed: number;
  total: number;
}

export interface ReportLinks {
  domain?: string;
  m6_domain_detail?: string;
  m6_evidence?: string;
  m5_preview?: {
    endpoint: string;
    method: string;
    payload: { mode: string; domain: string };
  };
}

export interface ReportItem {
  id: number;
  receipt?: string;
  service_id?: string;
  hostname?: string;
  symptom: string;
  occurred_at?: string;
  isp?: string;
  device_class?: string;
  notes?: string;
  status: ReportStatus;
  report_count: number;
  incident_id?: number;
  review_note?: string;
  reviewed_by?: string;
  created_at?: string | number;
  updated_at?: string | number;
  last_reported_at?: string | number;
  expires_at?: string | number;
  links?: ReportLinks;
}

export interface ReportIncident {
  id: number;
  title: string;
  status: IncidentStatus;
  service_id?: string;
  summary?: string;
  report_ids: number[];
  report_count: number;
  total_submissions: number;
  created_at?: string;
  updated_at?: string;
  resolved_at?: string | null;
}

export interface ReportsResponse {
  settings: ReportsSettings;
  public_status_preview: PublicStatusPreview | null;
  counts: ReportCounts;
  reports: ReportItem[];
  incidents: ReportIncident[];
  total: number;
  available: boolean;
  reason?: string;
}

export type ReportsSettingsUpdatePayload = Partial<ReportsSettings>;

export interface UpdateReportActionPayload {
  action: 'update_report';
  report_id: number;
  status: ReportStatus;
  review_note?: string;
  incident_id?: number;
}

export interface CreateIncidentActionPayload {
  action: 'create_incident';
  title: string;
  service_id?: string;
  status: IncidentStatus;
  summary?: string;
  report_ids?: number[];
}

export interface PurgeExpiredActionPayload {
  action: 'purge_expired';
}

function asReportStatus(raw: unknown): ReportStatus {
  const s = String(raw || '').toLowerCase();
  if (s === 'investigating' || s === 'resolved' || s === 'dismissed') return s;
  return 'new';
}

function asIncidentStatus(raw: unknown): IncidentStatus {
  const s = String(raw || '').toLowerCase();
  if (s === 'investigating' || s === 'resolved' || s === 'dismissed') return s;
  return 'open';
}

export function normalizeReportsResponse(raw: any): ReportsResponse {
  const defaultSettings: ReportsSettings = {
    publish_enabled: false,
    intake_enabled: false,
    title_en: 'Service Status',
    title_fa: 'وضعیت سرویس‌ها',
    snapshot_ttl_seconds: 60,
    retention_days: 14,
    dedup_window_minutes: 30,
    services: [],
    maintenance: [],
  };
  const emptyCounts: ReportCounts = { new: 0, investigating: 0, resolved: 0, dismissed: 0, total: 0 };
  if (!raw || typeof raw !== 'object') {
    return {
      settings: defaultSettings,
      public_status_preview: null,
      counts: emptyCounts,
      reports: [],
      incidents: [],
      total: 0,
      available: false,
      reason: 'unavailable',
    };
  }
  const s = (raw.settings && typeof raw.settings === 'object') ? raw.settings : raw;
  const settings: ReportsSettings = {
    publish_enabled: Boolean(s.publish_enabled ?? s.public_status_enabled ?? false),
    intake_enabled: Boolean(s.intake_enabled ?? false),
    title_en: String(s.title_en ?? defaultSettings.title_en),
    title_fa: String(s.title_fa ?? defaultSettings.title_fa),
    snapshot_ttl_seconds: Number(s.snapshot_ttl_seconds) > 0 ? Math.floor(Number(s.snapshot_ttl_seconds)) : 60,
    retention_days: Number(s.retention_days) > 0 ? Math.floor(Number(s.retention_days)) : 14,
    dedup_window_minutes: Number(s.dedup_window_minutes) > 0 ? Math.floor(Number(s.dedup_window_minutes)) : 30,
    services: Array.isArray(s.services) ? s.services : [],
    maintenance: Array.isArray(s.maintenance) ? s.maintenance : [],
  };

  const rawReports = Array.isArray(raw.reports) ? raw.reports : Array.isArray(raw.items) ? raw.items : [];
  const reports: ReportItem[] = rawReports.map((r: any, idx: number) => ({
    id: Number(r.id) || (idx + 1),
    receipt: r.receipt ? String(r.receipt) : undefined,
    service_id: r.service_id ? String(r.service_id) : (r.service ? String(r.service) : undefined),
    hostname: r.hostname ? String(r.hostname) : (r.domain ? String(r.domain) : undefined),
    symptom: String(r.symptom ?? ''),
    occurred_at: r.occurred_at ? String(r.occurred_at) : (r.approx_time ? String(r.approx_time) : undefined),
    isp: r.isp ? String(r.isp) : undefined,
    device_class: r.device_class ? String(r.device_class) : undefined,
    notes: r.notes ? String(r.notes) : undefined,
    status: asReportStatus(r.status ?? r.state),
    report_count: Number(r.report_count ?? 1) || 1,
    incident_id: Number(r.incident_id) > 0 ? Number(r.incident_id) : undefined,
    review_note: r.review_note ? String(r.review_note) : '',
    reviewed_by: r.reviewed_by ? String(r.reviewed_by) : '',
    created_at: r.created_at,
    updated_at: r.updated_at,
    last_reported_at: r.last_reported_at,
    expires_at: r.expires_at,
    links: r.links && typeof r.links === 'object' ? r.links : undefined,
  }));

  const rawIncidents = Array.isArray(raw.incidents) ? raw.incidents : [];
  const incidents: ReportIncident[] = rawIncidents.map((inc: any, idx: number) => ({
    id: Number(inc.id) || (idx + 1),
    title: String(inc.title ?? ''),
    status: asIncidentStatus(inc.status),
    service_id: inc.service_id ? String(inc.service_id) : undefined,
    summary: inc.summary ? String(inc.summary) : undefined,
    report_ids: Array.isArray(inc.report_ids) ? inc.report_ids.map(Number).filter(Boolean) : [],
    report_count: Number(inc.report_count ?? 0) || 0,
    total_submissions: Number(inc.total_submissions ?? 0) || 0,
    created_at: inc.created_at ? String(inc.created_at) : undefined,
    updated_at: inc.updated_at ? String(inc.updated_at) : undefined,
    resolved_at: inc.resolved_at ?? null,
  }));

  const counts: ReportCounts = raw.counts && typeof raw.counts === 'object'
    ? {
      new: Number(raw.counts.new) || 0,
      investigating: Number(raw.counts.investigating) || 0,
      resolved: Number(raw.counts.resolved) || 0,
      dismissed: Number(raw.counts.dismissed) || 0,
      total: Number(raw.counts.total ?? reports.length) || 0,
    }
    : {
      new: reports.filter(x => x.status === 'new').length,
      investigating: reports.filter(x => x.status === 'investigating').length,
      resolved: reports.filter(x => x.status === 'resolved').length,
      dismissed: reports.filter(x => x.status === 'dismissed').length,
      total: reports.length,
    };

  return {
    settings,
    public_status_preview: raw.public_status_preview && typeof raw.public_status_preview === 'object'
      ? raw.public_status_preview as PublicStatusPreview
      : null,
    counts,
    reports,
    incidents,
    total: Number(raw.total ?? reports.length) || reports.length,
    available: raw.available !== false,
    reason: raw.reason ? String(raw.reason) : undefined,
  };
}

export const packetwayApi = {
  getRouting: async (): Promise<RoutingState> => {
    const raw = await packetwayFetch<any>('GET', 'routing');
    return {
      enabled: Boolean(raw?.enabled),
      mode: String(raw?.mode || 'shadow'),
      availability: String(raw?.availability || (raw?.available ? 'available' : 'unavailable')),
      reason: raw?.reason ? String(raw.reason) : undefined,
      hosts: raw?.hosts || {}, endpoint: raw?.endpoint || "", affinity: !!raw?.affinity, strict: !!raw?.strict,
      choices: Array.isArray(raw?.choices) ? raw.choices : [],
    };
  },
  putRouting: (payload: RoutingUpdatePayload): Promise<RoutingState> =>
    packetwayFetch<RoutingState>('PUT', 'routing', payload),

  getCosts: async (): Promise<CostsState> => {
    const raw = await packetwayFetch<any>('GET', 'costs');
    return {
      enabled: Boolean(raw?.enabled),
      available: Boolean(raw?.available),
      reason: raw?.reason ? String(raw.reason) : undefined,
      tariffs: raw?.tariffs || [],
      daily: Array.isArray(raw?.daily) ? raw.daily : [],
      forecasts: Array.isArray(raw?.forecasts) ? raw.forecasts : [],
    };
  },
  putCosts: (payload: CostsUpdatePayload): Promise<{ enabled: boolean }> =>
    packetwayFetch<{ enabled: boolean }>('PUT', 'costs', payload),

  getReports: async (params?: { status?: string; service_id?: string; incident_id?: number; limit?: number; offset?: number }): Promise<ReportsResponse> => {
    const qs = new URLSearchParams();
    if (params?.status) qs.set('status', params.status);
    if (params?.service_id) qs.set('service_id', params.service_id);
    if (params?.incident_id) qs.set('incident_id', String(params.incident_id));
    if (params?.limit) qs.set('limit', String(params.limit));
    if (params?.offset) qs.set('offset', String(params.offset));
    const suffix = qs.toString() ? 'reports?' + qs.toString() : 'reports';
    const raw = await packetwayFetch<any>('GET', suffix);
    return normalizeReportsResponse(raw);
  },
  putReportsSettings: async (payload: ReportsSettingsUpdatePayload): Promise<{ ok: boolean; settings: ReportsSettings }> =>
    packetwayFetch<{ ok: boolean; settings: ReportsSettings }>('PUT', 'reports', payload),

  postReportUpdate: (payload: UpdateReportActionPayload): Promise<{ ok: boolean; report?: ReportItem }> =>
    packetwayFetch<{ ok: boolean; report?: ReportItem }>('POST', 'reports', payload),

  postCreateIncident: (payload: CreateIncidentActionPayload): Promise<{ ok: boolean; incident?: ReportIncident }> =>
    packetwayFetch<{ ok: boolean; incident?: ReportIncident }>('POST', 'reports', payload),

  postPurgeExpired: (): Promise<{ ok: boolean; purged: number }> =>
    packetwayFetch<{ ok: boolean; purged: number }>('POST', 'reports', { action: 'purge_expired' } satisfies PurgeExpiredActionPayload),
};
