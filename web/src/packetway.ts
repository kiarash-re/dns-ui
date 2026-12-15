// PacketWay Phase A shared API client, validation, health v1 evaluation, and HTML renderers.
import { ApiError, esc, fmt, get, post, put } from './common';
import { getLang, t } from './i18n';

export type AdmissionMode = 'off' | 'observe' | 'enforce';
export type AbuseMode = 'report' | 'throttle' | 'block' | 'off';
export type HealthOutcome = 'pass' | 'fail' | 'unknown';
export type HealthDisplayState = 'pass' | 'fail' | 'unknown' | 'stale';

export interface PacketWayAdmissionSettings {
  mode: AdmissionMode;
  qps: number;
  burst: number;
  ceiling: number;
  exceptions: string[];
}

export interface PacketWayAbuseSettings {
  mode: AbuseMode;
  exclusions: string[];
}

export interface PacketWaySettings {
  revision: number;
  admission: PacketWayAdmissionSettings;
  abuse: PacketWayAbuseSettings;
  path: Record<string, unknown>;
}

export interface PacketWayAdmissionStat {
  resolver_id: number;
  protocol: string;
  allowed: number;
  would_limit: number;
  limited: number;
}

export interface PacketWayAbuseAction {
  id: string;
  subject: string;
  reason: string;
  action: string;
  issuer: string;
  expires_at: string;
  released_at?: string | null;
}

export interface PacketWayHealthV1 {
  schema_version: number;
  observed_at: string;
  expires_at: string;
  vantage_id: string;
  resolver_id: number;
  group_id: number;
  edge_id: number;
  hostname: string;
  protocol: string;
  stage: string;
  outcome: HealthOutcome | string;
  latency_ms: number;
  synthetic: boolean;
  policy_revision: string;
}

export interface PacketWayResponse {
  settings: PacketWaySettings;
  stats: PacketWayAdmissionStat[];
  actions: PacketWayAbuseAction[];
  health: PacketWayHealthV1[];
}

export interface PacketWayClient {
  fetchState: () => Promise<PacketWayResponse>;
  saveSettings: (settings: PacketWaySettings) => Promise<unknown>;
  releaseAction: (id: string) => Promise<unknown>;
}

export const PACKETWAY_PATH = 'packetway';
export const PACKETWAY_RELEASE_PATH = 'packetway/release';

export const ADMISSION_MODES: readonly AdmissionMode[] = ['off', 'observe', 'enforce'];
export const ABUSE_MODES: readonly AbuseMode[] = ['report', 'throttle', 'block', 'off'];

export const defaultPacketWayClient: PacketWayClient = {
  fetchState: async () => normalizePacketWayResponse(await get<unknown>(PACKETWAY_PATH)),
  saveSettings: (settings: PacketWaySettings) => put<unknown>(PACKETWAY_PATH, settings),
  releaseAction: (id: string) => post<unknown>(PACKETWAY_RELEASE_PATH, { id }),
};

/** Translates via existing i18n t(), falling back to English when keys are not yet integrated. */
export function pwT(key: string, fallback: string, vars?: Record<string, string | number>): string {
  const translated = t(key, vars);
  if (translated && translated !== key) return translated;
  let out = fallback;
  if (vars) {
    for (const k of Object.keys(vars)) {
      out = out.split('{' + k + '}').join(String(vars[k]));
    }
  }
  return out;
}

export function syncPacketWayI18n(root: ParentNode, fallbacks: Record<string, string>): void {
  root.querySelectorAll<HTMLElement>('[data-pw-i18n]').forEach(el => {
    const key = el.getAttribute('data-pw-i18n');
    if (key) el.textContent = pwT(key, fallbacks[key] ?? el.textContent ?? key);
  });
  root.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>('[data-pw-i18n-placeholder]').forEach(el => {
    const key = el.getAttribute('data-pw-i18n-placeholder');
    if (key) el.placeholder = pwT(key, fallbacks[key] ?? el.placeholder ?? '');
  });
  root.querySelectorAll<HTMLElement>('[data-pw-i18n-aria]').forEach(el => {
    const key = el.getAttribute('data-pw-i18n-aria');
    if (key) el.setAttribute('aria-label', pwT(key, fallbacks[key] ?? el.getAttribute('aria-label') ?? ''));
  });
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function asNonNegNumber(v: unknown, fallback = 0): number {
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

function asStringArray(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  return v.map(x => String(x ?? '').trim()).filter(Boolean);
}

export function normalizePacketWayResponse(raw: unknown): PacketWayResponse {
  const obj = isPlainObject(raw) ? raw : {};
  const rawSettings = isPlainObject(obj.settings) ? obj.settings : {};
  const rawAdmission = isPlainObject(rawSettings.admission) ? rawSettings.admission : {};
  const rawAbuse = isPlainObject(rawSettings.abuse) ? rawSettings.abuse : {};

  const admMode = String(rawAdmission.mode ?? 'off') as AdmissionMode;
  const abuseMode = String(rawAbuse.mode ?? 'report') as AbuseMode;

  const settings: PacketWaySettings = {
    revision: Number.isFinite(Number(rawSettings.revision)) ? Number(rawSettings.revision) : 0,
    admission: {
      mode: ADMISSION_MODES.includes(admMode) ? admMode : 'off',
      qps: asNonNegNumber(rawAdmission.qps, 0),
      burst: asNonNegNumber(rawAdmission.burst, 0),
      ceiling: asNonNegNumber(rawAdmission.ceiling, 0),
      exceptions: asStringArray(rawAdmission.exceptions),
    },
    abuse: {
      mode: ABUSE_MODES.includes(abuseMode) ? abuseMode : 'report',
      exclusions: asStringArray(rawAbuse.exclusions),
    },
    path: isPlainObject(rawSettings.path) ? structuredClone(rawSettings.path) : {},
  };

  const stats: PacketWayAdmissionStat[] = Array.isArray(obj.stats)
    ? obj.stats.filter(isPlainObject).map(row => ({
      resolver_id: Number(row.resolver_id) || 0,
      protocol: String(row.protocol ?? '').trim() || 'unknown',
      allowed: asNonNegNumber(row.allowed, 0),
      would_limit: asNonNegNumber(row.would_limit, 0),
      limited: asNonNegNumber(row.limited, 0),
    }))
    : [];

  const actions: PacketWayAbuseAction[] = Array.isArray(obj.actions)
    ? obj.actions.filter(isPlainObject).map(row => ({
      id: String(row.id ?? ''),
      subject: String(row.subject ?? ''),
      reason: String(row.reason ?? ''),
      action: String(row.action ?? ''),
      issuer: String(row.issuer ?? ''),
      expires_at: String(row.expires_at ?? ''),
      released_at: row.released_at ? String(row.released_at) : null,
    })).filter(a => a.id.length > 0)
    : [];

  const health: PacketWayHealthV1[] = Array.isArray(obj.health)
    ? obj.health.filter(isPlainObject).map(row => ({
      schema_version: Number(row.schema_version) || 0,
      observed_at: String(row.observed_at ?? ''),
      expires_at: String(row.expires_at ?? ''),
      vantage_id: String(row.vantage_id ?? ''),
      resolver_id: Number(row.resolver_id) || 0,
      group_id: Number(row.group_id) || 0,
      edge_id: Number(row.edge_id) || 0,
      hostname: String(row.hostname ?? ''),
      protocol: String(row.protocol ?? ''),
      stage: String(row.stage ?? ''),
      outcome: String(row.outcome ?? 'unknown'),
      latency_ms: Number.isFinite(Number(row.latency_ms)) ? Number(row.latency_ms) : 0,
      synthetic: Boolean(row.synthetic),
      policy_revision: String(row.policy_revision ?? ''),
    }))
    : [];

  return { settings, stats, actions, health };
}

export function parseStringList(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of text.split(/[\n,]+/)) {
    const item = part.trim();
    if (!item || seen.has(item)) continue;
    seen.add(item);
    out.push(item);
  }
  return out;
}

export function formatStringList(items: readonly string[]): string {
  return (items || []).join('\n');
}

export interface ValidationResult<T> {
  ok: boolean;
  value?: T;
  error?: string;
}

export function validateAdmission(input: {
  mode: string;
  qps: string | number;
  burst: string | number;
  ceiling: string | number;
  exceptionsText: string;
}): ValidationResult<PacketWayAdmissionSettings> {
  const mode = input.mode as AdmissionMode;
  if (!ADMISSION_MODES.includes(mode)) {
    return { ok: false, error: pwT('packetway.err_admission_mode', 'Invalid admission mode.') };
  }
  const qps = Number(input.qps);
  const burst = Number(input.burst);
  const ceiling = Number(input.ceiling);
  if (!Number.isInteger(qps) || qps < 0) {
    return { ok: false, error: pwT('packetway.err_qps', 'QPS must be a non-negative integer.') };
  }
  if (!Number.isInteger(burst) || burst < 0) {
    return { ok: false, error: pwT('packetway.err_burst', 'Burst must be a non-negative integer.') };
  }
  if (!Number.isInteger(ceiling) || ceiling < 0) {
    return { ok: false, error: pwT('packetway.err_ceiling', 'Node ceiling must be a non-negative integer.') };
  }
  if ((mode === 'observe' || mode === 'enforce') && (qps <= 0 || burst <= 0)) {
    return { ok: false, error: pwT('packetway.err_positive_limits', 'QPS and burst must be greater than 0 when admission mode is observe or enforce.') };
  }
  return {
    ok: true,
    value: {
      mode,
      qps,
      burst,
      ceiling,
      exceptions: parseStringList(input.exceptionsText),
    },
  };
}

export function validateAbuse(input: {
  mode: string;
  exclusionsText: string;
}): ValidationResult<PacketWayAbuseSettings> {
  const mode = input.mode as AbuseMode;
  if (!ABUSE_MODES.includes(mode)) {
    return { ok: false, error: pwT('packetway.err_abuse_mode', 'Invalid abuse control mode.') };
  }
  return {
    ok: true,
    value: {
      mode,
      exclusions: parseStringList(input.exclusionsText),
    },
  };
}

export function parsePathJson(text: string): ValidationResult<Record<string, unknown>> {
  const trimmed = text.trim();
  if (!trimmed) {
    return { ok: false, error: pwT('packetway.err_path_empty', 'Path JSON cannot be empty. Use {} for an empty configuration.') };
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (!isPlainObject(parsed)) {
      return { ok: false, error: pwT('packetway.err_path_object', 'Path configuration must be a JSON object ({ ... }).') };
    }
    return { ok: true, value: parsed };
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return { ok: false, error: pwT('packetway.err_path_json', 'Invalid JSON: {error}', { error: detail }) };
  }
}

export function formatPathJson(value: Record<string, unknown>): string {
  return JSON.stringify(value ?? {}, null, 2);
}

export function formatPacketWayError(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 409) {
      return pwT('packetway.conflict', 'Settings changed on the server. Refresh and review again.');
    }
    if (err.status === 403) {
      return pwT('packetway.denied', 'Superadministrator access is required.');
    }
    return pwT('packetway.error_detail', 'Request failed: {error}', { error: err.message });
  }
  const msg = err instanceof Error ? err.message : String(err);
  return pwT('packetway.error_detail', 'Request failed: {error}', { error: msg });
}

export function parseTimestampMs(raw: string): number | null {
  if (!raw) return null;
  const num = Number(raw);
  if (Number.isFinite(num) && num > 0) {
    return num > 1e12 ? num : num * 1000;
  }
  const parsed = Date.parse(raw);
  return Number.isNaN(parsed) ? null : parsed;
}

export function formatTimestamp(raw: string): string {
  const ms = parseTimestampMs(raw);
  if (ms === null) return raw || '—';
  const locale = getLang() === 'fa' ? 'fa-IR-u-ca-persian' : 'en';
  try {
    return new Date(ms).toLocaleString(locale);
  } catch {
    return new Date(ms).toISOString();
  }
}

export function formatRemaining(expiresAt: string, nowMs = Date.now()): { text: string; expired: boolean } {
  const ms = parseTimestampMs(expiresAt);
  if (ms === null) return { text: '—', expired: false };
  const diffSec = Math.floor((ms - nowMs) / 1000);
  if (diffSec <= 0) {
    return { text: pwT('packetway.expired', 'Expired'), expired: true };
  }
  const mins = Math.ceil(diffSec / 60);
  if (mins < 60) {
    return { text: pwT('packetway.remaining_min', '{n} min left', { n: mins }), expired: false };
  }
  const hours = Math.floor(mins / 60);
  const remMin = mins % 60;
  return {
    text: pwT('packetway.remaining_hm', '{h}h {m}m left', { h: hours, m: remMin }),
    expired: false,
  };
}

export interface EvaluatedHealthRecord {
  record: PacketWayHealthV1;
  state: HealthDisplayState;
  stale: boolean;
  schemaValid: boolean;
}

export interface HealthSummary {
  total: number;
  pass: number;
  fail: number;
  unknown: number;
  stale: number;
  vantages: string[];
  resolvers: number[];
  edges: number[];
  failingStages: string[];
  unavailable: boolean;
  records: EvaluatedHealthRecord[];
}

export function classifyHealthRecord(record: PacketWayHealthV1, nowMs = Date.now()): EvaluatedHealthRecord {
  const schemaValid = record.schema_version === 1;
  const expMs = parseTimestampMs(record.expires_at);
  const stale = expMs === null || expMs <= nowMs;
  let state: HealthDisplayState;
  if (!schemaValid) {
    state = 'unknown';
  } else if (stale) {
    state = 'stale';
  } else if (record.outcome === 'pass') {
    state = 'pass';
  } else if (record.outcome === 'fail') {
    state = 'fail';
  } else {
    state = 'unknown';
  }
  return { record, state, stale, schemaValid };
}

export function summarizeHealth(records: readonly PacketWayHealthV1[], nowMs = Date.now()): HealthSummary {
  const evaluated = records.map(r => classifyHealthRecord(r, nowMs));
  let pass = 0, fail = 0, unknown = 0, stale = 0;
  const vantages = new Set<string>();
  const resolvers = new Set<number>();
  const edges = new Set<number>();
  const failingStages = new Set<string>();

  for (const item of evaluated) {
    if (item.record.vantage_id) vantages.add(item.record.vantage_id);
    if (item.record.resolver_id > 0) resolvers.add(item.record.resolver_id);
    if (item.record.edge_id > 0) edges.add(item.record.edge_id);
    if (item.state === 'pass') pass += 1;
    else if (item.state === 'fail') {
      fail += 1;
      if (item.record.stage) failingStages.add(item.record.stage);
    } else if (item.state === 'stale') stale += 1;
    else unknown += 1;
  }

  const unavailable = evaluated.length === 0 || (pass === 0 && fail === 0);
  return {
    total: evaluated.length,
    pass,
    fail,
    unknown,
    stale,
    vantages: [...vantages].sort(),
    resolvers: [...resolvers].sort((a, b) => a - b),
    edges: [...edges].sort((a, b) => a - b),
    failingStages: [...failingStages].sort(),
    unavailable,
    records: evaluated,
  };
}

export function renderAdmissionStatsTable(stats: readonly PacketWayAdmissionStat[]): string {
  if (!stats.length) {
    return '<p class="pw-empty">' + esc(pwT('packetway.stats_empty', 'No admission counters reported yet.')) + '</p>';
  }
  let sumAllowed = 0, sumWould = 0, sumLimited = 0;
  const rows = stats.map(s => {
    sumAllowed += s.allowed;
    sumWould += s.would_limit;
    sumLimited += s.limited;
    return '<tr>'
      + '<td class="mono"><bdi>#' + esc(s.resolver_id) + '</bdi></td>'
      + '<td><span class="pill pill--off"><bdi class="mono">' + esc(s.protocol.toUpperCase()) + '</bdi></span></td>'
      + '<td class="r mono"><bdi>' + esc(fmt(s.allowed)) + '</bdi></td>'
      + '<td class="r mono">' + (s.would_limit > 0 ? '<span class="pill pill--warn"><bdi>' + esc(fmt(s.would_limit)) + '</bdi></span>' : '<bdi>' + esc(fmt(s.would_limit)) + '</bdi>') + '</td>'
      + '<td class="r mono">' + (s.limited > 0 ? '<span class="pill pill--error"><bdi>' + esc(fmt(s.limited)) + '</bdi></span>' : '<bdi>' + esc(fmt(s.limited)) + '</bdi>') + '</td>'
      + '</tr>';
  }).join('');

  return '<div class="tscroll"><table class="dt static pw-table">'
    + '<thead><tr>'
    + '<th>' + esc(pwT('packetway.col_resolver', 'Resolver')) + '</th>'
    + '<th>' + esc(pwT('packetway.col_protocol', 'Protocol')) + '</th>'
    + '<th class="r">' + esc(pwT('packetway.col_allowed', 'Allowed')) + '</th>'
    + '<th class="r">' + esc(pwT('packetway.col_would_limit', 'Would limit')) + '</th>'
    + '<th class="r">' + esc(pwT('packetway.col_limited', 'Limited')) + '</th>'
    + '</tr></thead>'
    + '<tbody>' + rows + '</tbody>'
    + '<tfoot><tr class="pw-total">'
    + '<td colspan="2"><b>' + esc(pwT('packetway.total', 'Total')) + '</b></td>'
    + '<td class="r mono"><b><bdi>' + esc(fmt(sumAllowed)) + '</bdi></b></td>'
    + '<td class="r mono"><b><bdi>' + esc(fmt(sumWould)) + '</bdi></b></td>'
    + '<td class="r mono"><b><bdi>' + esc(fmt(sumLimited)) + '</bdi></b></td>'
    + '</tr></tfoot>'
    + '</table></div>';
}

function healthStatePill(state: HealthDisplayState): string {
  if (state === 'pass') {
    return '<span class="pill pill--ok">' + esc(pwT('packetway.health_pass', 'Pass')) + '</span>';
  }
  if (state === 'fail') {
    return '<span class="pill pill--error">' + esc(pwT('packetway.health_fail', 'Fail')) + '</span>';
  }
  if (state === 'stale') {
    return '<span class="pill pill--warn">' + esc(pwT('packetway.health_stale', 'Stale')) + '</span>';
  }
  return '<span class="pill pill--off">' + esc(pwT('packetway.health_unknown', 'Unknown')) + '</span>';
}

export function renderHealthPanel(
  records: readonly PacketWayHealthV1[],
  opts: { outcomeFilter?: string; vantageFilter?: string; nowMs?: number } = {},
): string {
  const summary = summarizeHealth(records, opts.nowMs);
  const banner = summary.unavailable
    ? '<div class="pw-callout pw-callout--warn" role="status">'
      + esc(summary.total === 0
        ? pwT('packetway.health_unavailable', 'Path health telemetry is unavailable. Existing routing is preserved until fresh end-to-end samples arrive.')
        : pwT('packetway.health_stale_banner', 'All path health samples are stale or unknown. Coverage cannot be confirmed.'))
      + '</div>'
    : (summary.fail > 0
      ? '<div class="pw-callout pw-callout--err" role="alert">'
        + esc(pwT('packetway.health_failing_banner', 'Failing path stages detected: {stages}', { stages: summary.failingStages.join(', ') || '—' }))
        + '</div>'
      : '');

  const kpis = '<div class="pw-kpis">'
    + '<div class="pw-kpi"><span>' + esc(pwT('packetway.health_pass', 'Pass')) + '</span><b class="mono pw-ok">' + esc(fmt(summary.pass)) + '</b></div>'
    + '<div class="pw-kpi"><span>' + esc(pwT('packetway.health_fail', 'Fail')) + '</span><b class="mono pw-err">' + esc(fmt(summary.fail)) + '</b></div>'
    + '<div class="pw-kpi"><span>' + esc(pwT('packetway.health_unknown', 'Unknown')) + '</span><b class="mono">' + esc(fmt(summary.unknown)) + '</b></div>'
    + '<div class="pw-kpi"><span>' + esc(pwT('packetway.health_stale', 'Stale')) + '</span><b class="mono pw-warn">' + esc(fmt(summary.stale)) + '</b></div>'
    + '<div class="pw-kpi"><span>' + esc(pwT('packetway.health_vantages', 'Vantages')) + '</span><b class="mono">' + esc(fmt(summary.vantages.length)) + '</b></div>'
    + '</div>';

  const wantOutcome = (opts.outcomeFilter || '').trim();
  const wantVantage = (opts.vantageFilter || '').trim().toLowerCase();
  const filtered = summary.records.filter(item => {
    if (wantOutcome && item.state !== wantOutcome) return false;
    if (wantVantage && !item.record.vantage_id.toLowerCase().includes(wantVantage)) return false;
    return true;
  });

  if (!filtered.length) {
    return banner + kpis + '<p class="pw-empty">' + esc(
      summary.total === 0
        ? pwT('packetway.health_empty', 'No health observations recorded.')
        : pwT('packetway.health_no_match', 'No health observations match the current filter.'),
    ) + '</p>';
  }

  const rows = filtered.map(({ record: r, state, schemaValid }) => {
    const stageCell = state === 'fail'
      ? '<span class="pill pill--error"><bdi class="mono">' + esc(r.stage || '—') + '</bdi></span>'
      : '<span class="mono"><bdi>' + esc(r.stage || '—') + '</bdi></span>';
    const synthBadge = r.synthetic
      ? '<span class="pill pill--info">' + esc(pwT('packetway.synthetic', 'Synthetic')) + '</span>'
      : '<span class="pill pill--off">' + esc(pwT('packetway.passive', 'Observed')) + '</span>';
    const schemaNote = schemaValid ? '' : ' <span class="pill pill--warn">v' + esc(r.schema_version) + '</span>';
    const targetIds = 'R#' + r.resolver_id + ' · G#' + r.group_id + ' · E#' + r.edge_id;
    return '<tr>'
      + '<td class="mono" dir="ltr"><bdi>' + esc(r.vantage_id || '—') + '</bdi></td>'
      + '<td class="mono" dir="ltr"><bdi>' + esc(r.hostname || '—') + '</bdi>'
      + '<div class="pw-sub" dir="ltr">' + esc(targetIds) + (r.policy_revision ? ' · rev ' + esc(r.policy_revision) : '') + '</div></td>'
      + '<td class="mono"><bdi>' + esc((r.protocol || '—').toUpperCase()) + '</bdi></td>'
      + '<td>' + stageCell + '</td>'
      + '<td>' + healthStatePill(state) + schemaNote + '</td>'
      + '<td class="r mono"><bdi>' + esc(Math.round(r.latency_ms)) + ' ms</bdi></td>'
      + '<td>' + synthBadge + '</td>'
      + '<td class="mono pw-times" dir="ltr"><div>' + esc(formatTimestamp(r.observed_at)) + '</div><div class="pw-sub">' + esc(pwT('packetway.expires_short', 'exp')) + ': ' + esc(formatTimestamp(r.expires_at)) + '</div></td>'
      + '</tr>';
  }).join('');

  return banner + kpis
    + '<div class="tscroll"><table class="dt static pw-table">'
    + '<thead><tr>'
    + '<th>' + esc(pwT('packetway.col_vantage', 'Vantage')) + '</th>'
    + '<th>' + esc(pwT('packetway.col_target', 'Host / Path')) + '</th>'
    + '<th>' + esc(pwT('packetway.col_protocol', 'Protocol')) + '</th>'
    + '<th>' + esc(pwT('packetway.col_stage', 'Stage')) + '</th>'
    + '<th>' + esc(pwT('packetway.col_outcome', 'Outcome')) + '</th>'
    + '<th class="r">' + esc(pwT('packetway.col_latency', 'Latency')) + '</th>'
    + '<th>' + esc(pwT('packetway.col_source', 'Source')) + '</th>'
    + '<th>' + esc(pwT('packetway.col_observed', 'Observed / Expires')) + '</th>'
    + '</tr></thead>'
    + '<tbody>' + rows + '</tbody>'
    + '</table></div>';
}
