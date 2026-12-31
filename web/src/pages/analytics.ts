import { maySuggestDirect } from '../domain-workspace-data';
import { canOfferDirect } from '../bypass-guard';
import { domainDetailButton, exactDomain, probeLabel } from '../domain-detail';
import { $, busy, bytes, download, esc, fail, fmt, get, post, start, toast } from '../common';
import { AnalyticsChart, ChartSeries, chartColors } from '../analytics-chart';
import { getLang, t } from '../i18n';
import { openNodeStatsModal } from '../node-stats-modal';
import { BypassCandidateMeta, confidenceBadgeInfo, ensurePacketWayCStyles, formatSavingsAmount, pwT } from '../packetway-c';
import { runPolicyReviewFlow } from '../policy-review';
import { mountPacketWayAnalytics } from '../packetway-analytics';
import { mountPacketWayCosts } from '../packetway-costs';

interface Node { id: number; name: string; local?: boolean }
interface Volume { up: number; down: number; total: number }
interface System {
  node_id: number; cpu_pct: number; mem_pct: number; disk_pct: number; load1: number;
  uptime: number; rx_bps: number; tx_bps: number;
  cpus?: number; mem_used?: number; mem_total?: number; disk_used?: number; disk_total?: number;
}
interface HardwareTotals {
  cpus: number; mem_used: number; mem_total: number;
  disk_used: number; disk_total: number; nodes_reporting: number;
}
interface Live {
  system: System[];
  database: { timescaledb: boolean; pgbouncer: boolean; dropped: number };
  hardware_totals?: HardwareTotals;
}
interface DNS {
  ts: number; qps: number; p50: number; p95: number; p99?: number;
  hits: number; misses: number;
  servfail?: number; servfail_pct?: number;
  direct: number; l7: number; l4: number; udp: number; tcp: number; dot: number; doh: number;
}
interface Domain extends Volume {
  dest?: string;
  domain?: string;
  node_id: number;
  node_name?: string;
  group_id: number;
  group_name?: string;
  layer?: string;
  via_xray?: boolean;
  bypassed?: boolean;
  conns?: number;
  l7_conns?: number;
  l4_samples?: number;
  avg_bytes_per_conn?: number | null;
  cdn_suspect?: boolean;
  cdn_reasons?: string[];
  cdn_reason?: string;
  probe_status?: string;
}
interface DualVantageResult {
  domain: string;
  classification: 'open' | 'sanctioned' | 'filtered' | 'non_http' | 'unknown';
  reason?: string;
  bypass_candidate?: boolean;
  iran_latency_ms?: number | null;
  foreign_latency_ms?: number | null;
  checked_at: number;
}
interface DomainsResponse {
  domain_reachability?: Record<string, DualVantageResult>;
  rows?: Domain[];
  domains?: Domain[];
  items?: Domain[];
  total?: number;
  page?: number;
  limit?: number;
}
interface History { ts: number; node_id: number; cpu_pct: number; mem_pct: number }
const transports = ['direct', 'xray', 'wattunnel'] as const;
type Transport = typeof transports[number];
type TransportSummary = Partial<Record<`${Transport}_${'bytes' | 'conns' | 'up' | 'down'}`, number | null>>;
interface CostRow extends Volume { label: string; via_xray: boolean; transport?: Transport }
type OutboundPoint = { ts: number } & Partial<CostRow> & Partial<Record<Transport, number | null>>;
interface DomainBreakdownItem extends Volume { label: string; is_other: boolean }
interface ClientRow extends Volume { client_id: number; name: string; queries?: number }
interface ClientStatusPoint { ts: number; online: number; active: number; limited: number; expired: number }
interface BypassCandidate extends Volume, BypassCandidateMeta {
  dest: string; node_id: number; node_name?: string; group_id: number; group_name?: string;
  via_xray: boolean; conns: number; cdn_suspect: boolean; probe_status?: string;
}
interface CostROI {
  wattunnel_bytes?: number;
  expensive_bytes: number; direct_foreign_bytes: number; other_direct_bytes: number;
  expensive_pct: number; bypassed_domain_bytes: number;
  estimated_saved_bytes: number; measured_bypassed_bytes: number; potential_savings_bytes: number;
  bypass_candidates: BypassCandidate[];
}
interface ServiceRollup extends Volume {
  group_id: number; name: string; conns: number; failed_conns: number;
  reset_conns: number; timeout_conns: number; tls_fail_conns: number;
  failure_rate_pct: number; dns_queries: number; servfail_count: number; servfail_rate_pct: number;
}
interface EdgeQoE {
  node_id: number; node_name?: string; total_conns: number; closed_conns: number;
  failed_conns: number; refused_conns: number; reset_conns: number;
  timeout_conns: number; tls_fail_conns: number; failure_rate_pct: number;
}
interface DNSNodeQoE {
  node_id: number; node_name?: string; queries: number; hits: number;
  cache_hit_pct: number; servfail: number; servfail_rate_pct: number;
  p50: number; p95: number; p99: number;
}
interface AbuseReport {
  ip_hopping: {
    client_id: number; client_name: string; distinct_ips: number;
    max_devices: number; sample_ips: string[]; total_bytes: number;
  }[];
  spikes: {
    kind: string; entity_id: number; label: string;
    current_value: number; previous_value: number; ratio: number; unit: string;
  }[];
}
interface Comparison {
  prev_from: number; prev_to: number;
  total_bytes: number; prev_total_bytes: number; total_bytes_delta_pct: number | null;
  expensive_bytes: number; prev_expensive_bytes: number; expensive_delta_pct: number | null;
  dns_queries: number; prev_dns_queries: number; dns_queries_delta_pct: number | null;
  cache_hit_pct: number; prev_cache_hit_pct: number; cache_hit_delta_pct: number | null;
  servfail_pct: number; prev_servfail_pct: number; servfail_delta_pct: number | null;
  l7_failure_pct: number; prev_l7_failure_pct: number; l7_failure_delta_pct: number | null;
  active_clients: number; prev_active_clients: number; active_clients_delta_pct: number | null;
}
interface Analytics extends Live {
  from: number; to: number; period: string; nodes: Node[];
  traffic: (Volume & { ts: number; node_id: number })[];
  cost: CostRow[];
  transport_summary?: TransportSummary;
  domains: Domain[]; dns: DNS[];
  domain_reachability?: Record<string, DualVantageResult>;
  groups: (Volume & { group_id: number; name: string })[];
  clients: ClientRow[];
  clients_by_dns?: ClientRow[];
  client_status: Record<'online' | 'active' | 'limited' | 'expired', number>;
  client_status_history?: ClientStatusPoint[];
  history: History[];
  outbound_series?: OutboundPoint[];
  domain_breakdown?: DomainBreakdownItem[];
  cost_roi?: CostROI;
  services?: ServiceRollup[];
  edge_qoe?: EdgeQoE[];
  dns_node_qoe?: DNSNodeQoE[];
  abuse?: AbuseReport;
  comparison?: Comparison;
}

const L = (key: string) => t('analytics.' + key);
const select = (name: string) => $<HTMLSelectElement>('analytics-' + name);
const input = (name: string) => $<HTMLInputElement>('analytics-' + name);
const elem = (name: string) => $('analytics-' + name);
const num = (value: number, digits = 1) => new Intl.NumberFormat(getLang(), { maximumFractionDigits: digits }).format(value);
const gb = (value: number) => num(value / 1e9, 3) + ' GB';
const pct = (value: number) => num(value, 0) + '%';
const pct1 = (value: number) => num(value, 1) + '%';
const series = (labels: string[]): ChartSeries[] => labels.map((label, i) => ({ label, color: chartColors[i % chartColors.length] }));
const empty = () => '<p class="analytics-empty">' + esc(L('empty')) + '</p>';
const domainRule = (dest: string) => dest.includes('.') && !dest.includes(':') && !/^\d+(?:\.\d+){3}$/.test(dest);
const pad2 = (n: number) => (n < 10 ? '0' : '') + n;
const formatTime = (value: number, timeOnly?: boolean) => new Intl.DateTimeFormat(getLang() === 'fa' ? 'fa-IR-u-ca-persian' : 'en', {
  ...(timeOnly ? {} : { month: 'short', day: 'numeric' }), hour: '2-digit', minute: '2-digit',
}).format(new Date(value));

function rows<T>(entries: T[], extract: (entry: T) => { ts: number; index: number; values: number[] }, width: number) {
  const points = new Map<number, number[]>();
  for (const entry of entries) {
    const { ts, index, values } = extract(entry);
    if (index < 0) continue;
    if (!points.has(ts)) points.set(ts, Array<number>(width).fill(0));
    const point = points.get(ts)!;
    values.forEach((value, i) => { point[index + i] += value; });
  }
  return [...points].sort(([a], [b]) => a - b).map(([ts, values]) => ({ ts, values }));
}

function bars(items: { label: string; tag?: string; value: number | null; hint?: string; color?: string }[], format = bytes, denominator?: number | null): string {
  if (!items.length) return empty();
  const max = denominator === undefined ? items.reduce((largest, item) => Math.max(largest, item.value ?? 0), 0) : denominator;
  return '<div class="analytics-bars">' + items.map((item, i) => `<div>
    <div class="bar-label"><span>${esc(item.label)}${item.tag ? ` · <bdi dir="ltr">${esc(item.tag)}</bdi>` : ''}</span>
      <bdi dir="ltr" class="mono bar-value" title="${esc(item.hint || '')}">${item.value === null ? '—' : esc(format(item.value))}</bdi></div>
    <div class="bar-rail" aria-hidden="true">${max && item.value !== null
      ? `<i style="width:${100 * item.value / max}%;background:${esc(item.color || chartColors[i % chartColors.length])}"></i>` : ''}</div></div>`).join('') + '</div>';
}

// A single order and palette for the cards, canvas and cost rows.
const transportColors = { direct: '#28b879', xray: '#e68b45', wattunnel: '#9181f5' };
const directLabels = new Map([['Foreign Direct', 'foreign'], ['Iran Direct', 'iran_direct'], ['Other Direct', 'other_direct']]);
const measured = (n?: number | null): n is number => typeof n === 'number' && Number.isFinite(n) && n >= 0;
const measuredBytes = (n?: number | null) => measured(n) ? bytes(n) : '—';

const domName = (row: Domain) => row.domain || row.dest || '';
const domainKey = (name: string) => name.trim().toLowerCase().replace(/\.$/, '');

export function createReachability(redraw: () => void) {
  const pending = new Set<string>();
  const results = new Map<string, DualVantageResult>();
  // Both server endpoints send partial snapshots and may finish after a re-check.
  function merge(snapshot: Analytics['domain_reachability']) {
    for (const [name, result] of Object.entries(snapshot || {})) {
      const key = domainKey(name);
      if (!result?.domain || domainKey(result.domain) !== key) continue;
      if (result.checked_at > (results.get(key)?.checked_at ?? 0)) results.set(key, result);
    }
  }
  function acceptPage(page: DomainsResponse) {
    merge(page.domain_reachability);
    return page.rows || page.domains || page.items || [];
  }
  async function recheck(domain: string) {
    const key = domainKey(domain);
    if (!exactDomain(domain) || pending.has(key)) return;
    pending.add(key);
    redraw();
    try {
      const result = await post<DualVantageResult>('probes/dual-vantage', { domain });
      if (!result?.domain || domainKey(result.domain) !== key) throw new Error(t('reachability.error'));
      if ((results.get(key)?.checked_at ?? 0) <= result.checked_at) results.set(key, result);
    } catch (error) {
      fail(error);
    } finally {
      pending.delete(key);
      redraw();
    }
  }
  return { replace: merge, acceptPage, recheck, pending: (name: string) => pending.has(domainKey(name)), get: (name: string) => results.get(domainKey(name)) };
}

export function renderDomainIdentity(row: Domain, result?: DualVantageResult) {
  const name = domName(row);
  const probe = result?.domain && domainKey(result.domain) === domainKey(name) ? result : undefined;
  const iran = probe?.iran_latency_ms, foreign = probe?.foreign_latency_ms;
  const status = probe && measured(iran) && measured(foreign) && probe.checked_at > 0
    && ['open', 'sanctioned', 'filtered', 'non_http'].includes(probe.classification) ? probe.classification : 'unknown';
  const download = row.down > row.total / 2 && (row.cdn_suspect === true || row.down >= 0.8 * row.total);
  const candidate = !row.bypassed && canOfferDirect(row.probe_status) && measured(row.total) && row.total >= 1e9
    && probe?.bypass_candidate !== false && maySuggestDirect(name, status, download, row.down);
  const cdnTip = row.cdn_reasons?.join(' · ') || row.cdn_reason || t('reachability.cdn');
  const cdn = row.cdn_suspect ? `<span class="dom-b dom-b--cdn" title="${esc(cdnTip)}">CDN</span>` : '';
  const reasonKey = status === 'non_http' ? 'reachability.reason.tcp_443_80_unreachable_both_vantages'
    : probe?.reason ? 'reachability.reason.' + probe.reason : 'reachability.title';
  const translated = t(reasonKey);
  const reason = translated === reasonKey ? probe?.reason : translated;
  const badge = `<span class="dom-b dom-b--${status}" title="${esc(reason)}">${esc(t('reachability.' + status))}</span>`;
  const quality = canOfferDirect(row.probe_status) ? ''
    : `<span class="dom-b dom-b--sanctioned">${esc(probeLabel('degraded_direct'))}</span>`;
  const latency = (key: string, value?: number | null) => `<span>${esc(t(key))} <bdi class="mono" dir="ltr">${measured(value) ? esc(value) + ' ms' : '—'}</bdi></span>`;
  const timings = measured(iran) || measured(foreign)
    ? `<span class="dom-latency">${latency('reachability.iran', iran)}${latency('reachability.foreign', foreign)}</span>` : '';
  const hint = candidate ? `<span class="dom-hint">${esc(t('reachability.candidate'))}</span>` : '';
  const html = `<bdi class="mono" dir="ltr">${domainDetailButton(name, Number(row.group_id), Number(row.node_id))}</bdi>`
    + `<span class="dom-badges">${badge}${quality}${cdn}</span>${timings}${hint}`;
  return { html, candidate };
}

export function renderDomainTraffic(row: Domain) {
  const layerLabel = row.layer ? row.layer.toUpperCase() : (row.via_xray ? 'XRAY' : 'DIRECT');
  const badge = (label: string) => `<span class="analytics-badge"><bdi dir="ltr">${esc(label)}</bdi></span>`;
  const routeBadge = badge(layerLabel) + (row.via_xray && layerLabel !== 'XRAY' ? ' ' + badge(L('via_xray')) : '');
  const l7Conns = row.l7_conns ?? row.conns;
  const l4Samples = row.l4_samples;
  const connsCell = (l7Conns == null ? '—' : `<bdi dir="ltr">${fmt(l7Conns)}</bdi>`)
    + (l4Samples != null && l4Samples > 0 ? `<span class="dom-sub"><bdi dir="ltr">L4: ${fmt(l4Samples)}</bdi></span>` : '');
  const avgCell = l4Samples === 0 && l7Conns && row.avg_bytes_per_conn != null ? bytes(row.avg_bytes_per_conn) : '—';
  return { routeBadge, connsCell, avgCell };
}

const addMeasured = (sum: number | null, n: number | null) => sum === null || n === null ? null : sum + n;
function routeOf(row: Partial<CostRow>): Transport {
  if (row.transport && transports.includes(row.transport)) return row.transport;
  if (row.label === 'WatTunnel' || row.label?.startsWith('wt:')) return 'wattunnel';
  return row.via_xray ? 'xray' : 'direct';
}

function transportVolume(summary: TransportSummary | undefined, cost: CostRow[], route: Transport) {
  const count = summary?.[`${route}_bytes`];
  if (measured(count)) return count;
  // Never mix a partial or zero summary with a different set of legacy totals.
  if (summary) return null;
  const matching = cost.filter(item => routeOf(item) === route);
  return matching.length && matching.every(item => measured(item.total))
    ? matching.reduce((sum, item) => sum + item.total, 0) : null;
}

export function renderTransportCards({ transport_summary: summary, cost }: Pick<Analytics, 'transport_summary' | 'cost'>) {
  const entries = transports.map(route => ({
    route, volume: transportVolume(summary, cost || [], route), conns: summary?.[`${route}_conns`],
  }));
  const total = entries.reduce<number | null>((sum, { volume }) => addMeasured(sum, volume), 0);
  return entries.map(({ route, volume, conns }) => {
    const share = total && measured(volume) ? 100 * volume / total : null;
    return `<article class="transport-card" style="--transport:${transportColors[route]}">
      <div class="transport-row"><span class="transport-name">${esc(L(route))}</span>
        <bdi class="transport-pill" dir="ltr">${share === null ? '—' : esc(pct1(share))}</bdi></div>
      <bdi class="transport-value" dir="ltr">${esc(measuredBytes(volume))}</bdi>
      <div class="transport-track" aria-hidden="true">${share === null ? '' : `<i style="width:${share}%"></i>`}</div>
      <div class="transport-row">${esc(L('connections'))}<bdi class="mono" dir="ltr">${measured(conns) ? esc(num(conns, 0)) : '—'}</bdi></div>
    </article>`;
  }).join('');
}

export function transportPoints(list: OutboundPoint[]) {
  const buckets = new Map<number, Partial<Record<Transport, number | null>>>();
  for (const point of list) {
    const bucket = buckets.get(point.ts) ?? {};
    const split = transports.some(route => route in point);
    for (const route of split ? transports : [routeOf(point)]) {
      const value = split ? point[route] : point.total;
      const previous = bucket[route];
      // An incomplete split cannot be repaired by another row in the same bucket.
      bucket[route] = previous === null || !measured(value) ? null : (previous ?? 0) + value;
    }
    buckets.set(point.ts, bucket);
  }
  return [...buckets].sort(([a], [b]) => a - b)
    .map(([ts, bucket]) => ({ ts, values: transports.map(route => bucket[route] ?? null) }));
}

type OutboundView = 'transport' | 'tag';

type TaggedPoint = OutboundPoint & { label: string; total: number };
function tagTimeline(list: TaggedPoint[]) {
  const totals = new Map<string, { label: string; ltr: boolean; total: number }>();
  const entries = list.map(point => {
    const route = routeOf(point);
    const label = point.label;
    const other = label === 'Other' || (route === 'wattunnel' && label === 'WatTunnel');
    const key = other ? '' : `${route}:${label}`;
    const direct = route === 'direct' && directLabels.get(label);
    const tag = totals.get(key) ?? { label: direct ? L(direct) : label, ltr: !direct, total: 0 };
    tag.total += point.total;
    totals.set(key, tag);
    return { ts: point.ts, key, total: point.total };
  });
  const ranked = [...totals].filter(([key]) => key).sort((a, b) => b[1].total - a[1].total).slice(0, 8);
  const indices = new Map(ranked.map(([key], i) => [key, i]));
  const tags: ChartSeries[] = ranked.map(([, tag], i) => ({ label: tag.label, ltr: tag.ltr, color: chartColors[i] }));
  if (totals.size > ranked.length) tags.push({ label: L('other'), color: '#88939f' });
  return {
    series: tags,
    points: rows(entries, p => ({ ts: p.ts, index: indices.get(p.key) ?? ranked.length, values: [p.total] }), tags.length),
  };
}

export function outboundTimeline(list: OutboundPoint[], preferred?: OutboundView) {
  const canTag = list.length > 0 && list.every((p): p is TaggedPoint => Boolean(p.label) && measured(p.total));
  const complete = list.every(p => transports.every(route => measured(p[route])));
  const view = canTag ? preferred ?? (complete ? 'transport' : 'tag') : 'transport';
  if (canTag && view === 'tag') return { view, canTag, ...tagTimeline(list) };

  const points = transportPoints(list);
  const available = transports.filter((_, i) => points.some(p => p.values[i] !== null));
  return {
    view, canTag,
    series: available.map(route => ({ label: L(route), color: transportColors[route] })),
    points: available.length ? points.map(({ ts, values }) => ({
      ts, values: available.map(route => values[transports.indexOf(route)]),
    })) : [],
  };
}

export function renderTransportROI({ cost_roi: roi, transport_summary: summary, cost }: Pick<Analytics, 'cost_roi' | 'transport_summary' | 'cost'>) {
  if (!roi) return '';
  const xray = transportVolume(summary, cost || [], 'xray');
  const wat = measured(roi.wattunnel_bytes) ? roi.wattunnel_bytes : transportVolume(summary, cost || [], 'wattunnel');
  // expensive_bytes already includes both tunnels. Only the remainder is Iran direct.
  const explicitIran = cost?.find(item => routeOf(item) === 'direct' && item.label === 'Iran Direct')?.total;
  const iran = measured(explicitIran) ? explicitIran
    : measured(roi.expensive_bytes) && measured(xray) && measured(wat)
      ? Math.max(0, roi.expensive_bytes - xray - wat) : null;
  const items = [
    { label: L('foreign'), rate: '0x', value: roi.direct_foreign_bytes, color: transportColors.direct },
    { label: L('iran_direct'), rate: '1x', value: iran, color: 'var(--info)' },
    { label: L('xray'), rate: '1x', value: xray, color: transportColors.xray },
    { label: L('wattunnel'), rate: '1x', value: wat, color: transportColors.wattunnel },
  ];
  if (roi.other_direct_bytes > 0) items.push({ label: L('other_direct'), rate: '—', value: roi.other_direct_bytes, color: 'var(--text-3)' });
  const segments = items.every(item => measured(item.value)) ? items.filter(item => item.value).map(item =>
    `<i style="flex:${item.value};background:${item.color}"></i>`).join('') : '';
  return `<div class="transport-roi">
    ${segments ? `<div class="analytics-roi-bar" aria-hidden="true">${segments}</div>` : ''}
    ${items.map(item => `<div class="transport-row" style="--transport:${item.color}">
      <span class="transport-name">${esc(item.label)}</span><bdi class="transport-pill" dir="ltr">${esc(item.rate)}</bdi>
      <bdi class="mono" dir="ltr">${esc(measuredBytes(item.value))}</bdi>
    </div>`).join('')}
    <div class="transport-row transport-total">${esc(L('iran_tunnel'))}<bdi class="transport-pill" dir="ltr">1x</bdi>
      <bdi class="mono" dir="ltr">${measured(roi.expensive_bytes) ? esc(bytes(roi.expensive_bytes)) : '—'}${measured(roi.expensive_pct) ? ` (${esc(pct1(roi.expensive_pct))})` : ''}</bdi>
    </div>
  </div>`;
}

export function renderCostRows(cost: CostRow[]) {
  const items = cost.map(item => {
    const route = routeOf(item);
    const label = route === 'direct' ? L(directLabels.get(item.label) || 'other_direct')
      : item.label === 'Other' ? `${L(route)} · ${L('other')}` : L(route);
    const tag = route !== 'direct' && item.label !== 'Other' && item.label !== label ? item.label : undefined;
    return {
      label, tag, value: measured(item.total) ? item.total : null, color: transportColors[route],
      hint: `${L('up')} ${measuredBytes(item.up)} · ${L('down')} ${measuredBytes(item.down)}`,
    };
  });
  return bars(items, bytes, items.reduce<number | null>((sum, item) => addMeasured(sum, item.value), 0));
}

// ---------- Jalali & Gregorian Date Helpers & Calendar Picker ----------

const persianDateInput = new Intl.DateTimeFormat('fa-IR-u-ca-persian', {
  year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
  hourCycle: 'h23', numberingSystem: 'latn',
});
const persianDayUTC = new Intl.DateTimeFormat('en-u-ca-persian', {
  year: 'numeric', month: 'numeric', day: 'numeric', timeZone: 'UTC',
});
const dateParts = (format: Intl.DateTimeFormat, value: number) => Object.fromEntries(format.formatToParts(value).map(part => [part.type, part.value]));

const JALALI_MONTHS_FA = ['فروردین', 'اردیبهشت', 'خرداد', 'تیر', 'مرداد', 'شهریور', 'مهر', 'آبان', 'آذر', 'دی', 'بهمن', 'اسفند'];
const JALALI_MONTHS_EN = ['Farvardin', 'Ordibehesht', 'Khordad', 'Tir', 'Mordad', 'Shahrivar', 'Mehr', 'Aban', 'Azar', 'Dey', 'Bahman', 'Esfand'];
const GREG_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const DOW_JALALI_FA = ['ش', 'ی', 'د', 'س', 'چ', 'پ', 'ج'];
const DOW_JALALI_EN = ['Sa', 'Su', 'Mo', 'Tu', 'We', 'Th', 'Fr'];
const DOW_GREG = ['Su', 'Mo', 'Tu', 'We', 'Th', 'Fr', 'Sa'];

function jalaliDayToUTC(year: number, month: number, day: number): number {
  const wanted = year * 10000 + month * 100 + day;
  const days = 86400000;
  let first = Math.floor(Date.UTC(year + 620, 0, 1) / days);
  let last = Math.floor(Date.UTC(year + 623, 0, 1) / days);
  while (first <= last) {
    const midpoint = Math.floor((first + last) / 2);
    const part = dateParts(persianDayUTC, midpoint * days);
    const seen = Number(part.year) * 10000 + Number(part.month) * 100 + Number(part.day);
    if (seen < wanted) { first = midpoint + 1; continue; }
    if (seen > wanted) { last = midpoint - 1; continue; }
    return midpoint * days;
  }
  return NaN;
}

function jalaliMonthLength(year: number, month: number): number {
  if (month <= 6) return 31;
  if (month <= 11) return 30;
  return Number.isFinite(jalaliDayToUTC(year, 12, 30)) ? 30 : 29;
}

let calMode: 'jalali' | 'gregorian' = getLang() === 'fa' ? 'jalali' : 'gregorian';

function readInputDate(field: string): number {
  const raw = input(field).value.replace(/[۰-۹٠-٩]/g, digit => String(digit.charCodeAt(0) % 16)).trim();
  if (!raw) return NaN;
  const match = /^(\d{1,4})[/-](\d{1,2})[/-](\d{1,2})[\sT]+(\d{1,2}):(\d{2})$/.exec(raw);
  if (!match) return NaN;
  const [, year, month, day, hour, minute] = match.map(Number);
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59) return NaN;
  if (calMode === 'jalali') {
    if (year < 1 || year > 9377) return NaN;
    const utcMs = jalaliDayToUTC(year, month, day);
    if (!Number.isFinite(utcMs)) return NaN;
    const base = new Date(utcMs);
    const result = new Date(base.getUTCFullYear(), base.getUTCMonth(), base.getUTCDate(), hour, minute);
    return result.getHours() === hour && result.getMinutes() === minute ? result.getTime() : NaN;
  }
  const result = new Date(year, month - 1, day, hour, minute);
  if (result.getFullYear() !== year || result.getMonth() !== month - 1 || result.getDate() !== day) return NaN;
  return result.getTime();
}

function setInputDate(field: string, value: number) {
  if (!Number.isFinite(value)) return;
  if (calMode === 'jalali') {
    const part = dateParts(persianDateInput, value);
    input(field).value = `${part.year}/${part.month}/${part.day} ${part.hour}:${part.minute}`;
    return;
  }
  const d = new Date(value);
  input(field).value = `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}

function configureDateInputs(mode?: 'jalali' | 'gregorian') {
  const vals: Record<string, number> = { from: readInputDate('from'), to: readInputDate('to') };
  if (mode) calMode = mode;
  for (const field of ['from', 'to']) {
    const date = input(field);
    date.type = 'text';
    date.placeholder = calMode === 'jalali' ? L('jalali_format') : L('gregorian_format');
    date.title = date.placeholder;
    if (Number.isFinite(vals[field])) setInputDate(field, vals[field]);
  }
  elem('cal-mode').querySelectorAll<HTMLButtonElement>('[data-cal]').forEach(btn => {
    btn.classList.toggle('is-on', btn.dataset.cal === calMode);
  });
}

start(() => {
  ensurePacketWayCStyles();
  configureDateInputs(getLang() === 'fa' ? 'jalali' : 'gregorian');
  const traffic = new AnalyticsChart(elem('traffic'));
  const outboundChart = new AnalyticsChart(elem('outbound'));
  const pieCache = new AnalyticsChart(elem('pie-cache'));
  const pieLayer = new AnalyticsChart(elem('pie-layer'));
  const pieProto = new AnalyticsChart(elem('pie-proto'));
  const qps = new AnalyticsChart(elem('qps'));
  const latency = new AnalyticsChart(elem('latency'));
  const clientHistory = new AnalyticsChart(elem('client-history'));
  const resources = new AnalyticsChart(elem('resources'));

  let current: Analytics | undefined;
  let live: Live | undefined;
  let liveHistory: History[] = [];
  let custom: [number, number] | undefined;
  let zoomed: [number, number] | undefined;
  let generation = 0;
  let refreshing = false;
  let refreshingLive = false;
  let message = 'loading';
  let allGroups: { id: number; name: string }[] = [];
  let domPage = 1;
  let domSize = 20;
  let domTotal = 0;
  let domRows: Domain[] = [];
  const reachability = createReachability(drawDomainsTable);
  let domGen = 0;
  let clientTab: 'bw' | 'dns' = 'bw';
  let lastAppliedBypass: { domain: string; operation_id?: string; result?: { status: string; reason: string; rollback_offered: boolean; rollback_of?: string; measured_traffic?: { measured_total_delta_bytes: number } | null } } | null = null;

  async function recheckBypass(domain: string, operation_id?: string) {
    const result = await post<NonNullable<NonNullable<typeof lastAppliedBypass>['result']>>('analytics/bypass/recheck', { domain, ...(operation_id ? { operation_id } : {}) });
    lastAppliedBypass = { domain, operation_id, result };
    return result;
  }

  // Interactive Calendar Popover state
  let calTarget: 'from' | 'to' | null = null;
  let calYear = 0;
  let calMonth = 1;
  let calHour = 0;
  let calMin = 0;
  let calSelectedDay = 0;
  let calSelectedYear = 0;
  let calSelectedMonth = 0;

  function openCalendar(field: 'from' | 'to') {
    calTarget = field;
    const ts = readInputDate(field);
    const ref = Number.isFinite(ts) ? ts : Date.now();
    const d = new Date(ref);
    calHour = d.getHours();
    calMin = d.getMinutes();
    if (calMode === 'jalali') {
      const part = dateParts(persianDateInput, ref);
      calYear = calSelectedYear = Number(part.year);
      calMonth = calSelectedMonth = Number(part.month);
      calSelectedDay = Number(part.day);
    } else {
      calYear = calSelectedYear = d.getFullYear();
      calMonth = calSelectedMonth = d.getMonth() + 1;
      calSelectedDay = d.getDate();
    }
    renderCalendar();
    elem('cal-pop').hidden = false;
  }

  function renderCalendar() {
    const pop = elem('cal-pop');
    if (!calTarget) { pop.hidden = true; return; }
    const isJalali = calMode === 'jalali';
    const isFa = getLang() === 'fa';
    const monthNames = isJalali ? (isFa ? JALALI_MONTHS_FA : JALALI_MONTHS_EN) : GREG_MONTHS;
    const dows = isJalali ? (isFa ? DOW_JALALI_FA : DOW_JALALI_EN) : DOW_GREG;

    let firstDow = 0;
    let totalDays = 30;
    let todayY = 0, todayM = 0, todayD = 0;
    const now = new Date();
    if (isJalali) {
      const firstUtc = jalaliDayToUTC(calYear, calMonth, 1);
      // JS getUTCDay(): 0=Sun..6=Sat -> Jalali Sat=0..Fri=6
      firstDow = Number.isFinite(firstUtc) ? (new Date(firstUtc).getUTCDay() + 1) % 7 : 0;
      totalDays = jalaliMonthLength(calYear, calMonth);
      const tp = dateParts(persianDateInput, now.getTime());
      todayY = Number(tp.year); todayM = Number(tp.month); todayD = Number(tp.day);
    } else {
      firstDow = new Date(calYear, calMonth - 1, 1).getDay();
      totalDays = new Date(calYear, calMonth, 0).getDate();
      todayY = now.getFullYear(); todayM = now.getMonth() + 1; todayD = now.getDate();
    }

    let cells = dows.map(w => `<span class="analytics-cal-dow">${esc(w)}</span>`).join('');
    for (let i = 0; i < firstDow; i++) cells += '<span></span>';
    for (let day = 1; day <= totalDays; day++) {
      const isSel = calYear === calSelectedYear && calMonth === calSelectedMonth && day === calSelectedDay;
      const isToday = calYear === todayY && calMonth === todayM && day === todayD;
      const cls = ['analytics-cal-day', isSel ? 'is-selected' : '', isToday ? 'is-today' : ''].filter(Boolean).join(' ');
      cells += `<button type="button" class="${cls}" data-cal-day="${day}"><bdi>${day}</bdi></button>`;
    }

    pop.innerHTML = `<div class="analytics-cal-head" dir="ltr">
        <button type="button" class="btn" data-cal-nav="-1" aria-label="${esc(L('prev_month'))}">&lsaquo;</button>
        <span class="analytics-cal-title">${esc(monthNames[calMonth - 1])} <bdi>${calYear}</bdi></span>
        <button type="button" class="btn" data-cal-nav="1" aria-label="${esc(L('next_month'))}">&rsaquo;</button>
      </div>
      <div class="analytics-cal-grid">${cells}</div>
      <div class="analytics-cal-foot">
        <div class="analytics-cal-time" dir="ltr">
          <span>${esc(L('time'))}</span>
          <input type="number" id="analytics-cal-hh" min="0" max="23" value="${pad2(calHour)}" aria-label="${esc(L('hour_label'))}">
          <span>:</span>
          <input type="number" id="analytics-cal-mm" min="0" max="59" value="${pad2(calMin)}" aria-label="${esc(L('minute_label'))}">
        </div>
        <button type="button" class="btn" data-cal-today>${esc(L('today'))}</button>
      </div>`;
  }

  function applyCalSelection(year: number, month: number, day: number) {
    if (!calTarget) return;
    readCalendarTime();
    calSelectedYear = year; calSelectedMonth = month; calSelectedDay = day;
    let ms = NaN;
    if (calMode === 'jalali') {
      const utcMs = jalaliDayToUTC(year, month, day);
      if (Number.isFinite(utcMs)) {
        const base = new Date(utcMs);
        ms = new Date(base.getUTCFullYear(), base.getUTCMonth(), base.getUTCDate(), calHour, calMin).getTime();
      }
    } else {
      ms = new Date(year, month - 1, day, calHour, calMin).getTime();
    }
    if (Number.isFinite(ms)) setInputDate(calTarget, ms);
    elem('cal-pop').hidden = true;
    calTarget = null;
  }

  function readCalendarTime() {
    const hhEl = document.getElementById('analytics-cal-hh') as HTMLInputElement | null;
    const mmEl = document.getElementById('analytics-cal-mm') as HTMLInputElement | null;
    calHour = Math.max(0, Math.min(23, Number(hhEl?.value ?? calHour) || 0));
    calMin = Math.max(0, Math.min(59, Number(mmEl?.value ?? calMin) || 0));
  }

  const nodeName = (id: number) => {
    const node = current?.nodes.find(node => node.id === id);
    return node?.local ? L('panel') : node?.name || (id ? '#' + id : '—');
  };
  const nodeBtn = (id: number, fallbackName?: string) => {
    const label = fallbackName || nodeName(id);
    if (!id || id <= 0) return esc(label);
    return `<button type="button" class="analytics-node-btn" data-node-stats="${esc(String(id))}">${esc(label)}</button>`;
  };
  const groupName = (id: number, fallback?: string) => {
    if (fallback) return fallback;
    if (!id) return '—';
    const g = allGroups.find(x => x.id === id) || current?.groups.find(x => x.group_id === id);
    return g?.name || '#' + id;
  };
  const probeBadge = (status?: string): string => {
    const s = (status || '').toLowerCase();
    if (!s) return '';
    const clsMap: Record<string, string> = {
      open: 'dom-b--open',
      degraded_direct: 'dom-b--sanctioned',
      sanctioned: 'dom-b--sanctioned',
      filtered: 'dom-b--filtered',
      non_http: 'dom-b--inconclusive',
      inconclusive: 'dom-b--inconclusive',
    };
    const cls = clsMap[s] || 'dom-b--inconclusive';
    const title = s === 'non_http'
      ? ' title="Historical non-HTTP probe result — failed 80/443 probes are uncertain and do not identify protocol"'
      : '';
    return `<span class="dom-b ${cls}"${title}>${esc(probeLabel(status))}</span>`;
  };
  function drawGroupFilterOptions() {
    const sel = select('dom-group');
    const prev = sel.value;
    const map = new Map<number, string>();
    for (const g of allGroups) map.set(g.id, g.name);
    for (const g of current?.groups || []) if (g.group_id && !map.has(g.group_id)) map.set(g.group_id, g.name || '#' + g.group_id);
    const opts = [...map.entries()].sort((a, b) => a[1].localeCompare(b[1]));
    sel.replaceChildren(new Option(t('reachability.groups'), ''), ...opts.map(([id, name]) => new Option(name, String(id))));
    sel.value = opts.some(([id]) => String(id) === prev) ? prev : '';
  }
  get<{ id: number; name: string }[]>('groups').then(list => {
    allGroups = list || [];
    drawGroupFilterOptions();
    drawDomainsTable();
  }).catch(() => { /* optional */ });

  function drawDomainsTable() {
    const list = domRows;
    if (!list.length) {
      elem('domains').innerHTML = '<tr><td colspan="9" class="analytics-empty">' + esc(L('empty')) + '</td></tr>';
    } else {
      elem('domains').innerHTML = list.map(row => {
        const dest = domName(row);
        const isRule = exactDomain(dest);
        const offerDirect = canOfferDirect(row.probe_status);
        const identity = renderDomainIdentity(row, reachability.get(dest));
        const checking = reachability.pending(dest);
        const { routeBadge, connsCell, avgCell } = renderDomainTraffic(row);
        const actions = isRule
          ? `<div class="dom-acts">`
            + `<button type="button" class="btn" data-recheck="${esc(dest)}"${checking ? ' disabled aria-busy="true"' : ''}>${esc(t(checking ? 'reachability.checking' : 'reachability.recheck'))}</button>`
            + (offerDirect ? '<details><summary>' + esc(t('reachability.review')) + '</summary>' : '')
            + (offerDirect ? `<button type="button" class="btn" data-bypass="${esc(dest)}"${row.bypassed ? ' disabled' : ''}>${esc(L(row.bypassed ? 'bypassed' : 'bypass'))}</button>` : '')
            + (offerDirect && row.group_id > 0 ? `<button type="button" class="btn" data-exclude="${esc(dest)}" data-gid="${esc(String(row.group_id))}">${esc(t('policy.action_exclude_from_group'))}</button>` : '')
            + (offerDirect ? '</details>' : '') + `</div>`
          : '—';
        return `<tr${identity.candidate ? ' class="dom-open-hi"' : ''}>`
          + `<td>${identity.html}</td>`
          + `<td>${esc(groupName(row.group_id, row.group_name))}</td>`
          + `<td><div>${nodeBtn(row.node_id, row.node_name)}</div><div>${routeBadge}</div></td>`
          + `<td class="mono money"><bdi dir="ltr">${esc(measuredBytes(row.down))}</bdi></td>`
          + `<td class="mono money"><bdi dir="ltr">${esc(measuredBytes(row.up))}</bdi></td>`
          + `<td class="mono money"><bdi dir="ltr">${esc(measuredBytes(row.total))}</bdi></td>`
          + `<td class="mono money">${connsCell}</td>`
          + `<td class="mono money"><bdi dir="ltr">${esc(avgCell)}</bdi></td>`
          + `<td>${actions}</td>`
          + `</tr>`;
      }).join('');
    }
    const pages = Math.max(1, Math.ceil(domTotal / domSize));
    const from = domTotal ? (domPage - 1) * domSize + 1 : 0;
    const to = Math.min(domTotal, domPage * domSize);
    elem('dom-info').textContent = domTotal ? t('reachability.range', { from: fmt(from), to: fmt(to), total: fmt(domTotal) }) : L('empty');
    elem('dom-page').textContent = `${domPage} / ${pages}`;
    $<HTMLButtonElement>('analytics-dom-prev').disabled = domPage <= 1;
    $<HTMLButtonElement>('analytics-dom-next').disabled = domPage >= pages;
  }

  function drawDomainChart() {
    if (current?.domain_breakdown && current.domain_breakdown.length) {
      elem('domain-chart').innerHTML = bars(
        current.domain_breakdown.map(item => ({
          label: item.is_other ? L('other') : item.label,
          value: item.total,
          hint: `${L('down')} ${bytes(item.down)} · ${L('up')} ${bytes(item.up)}`,
        })),
        gb,
      );
      return;
    }
    const src = domRows.length ? domRows : current?.domains || [];
    elem('domain-chart').innerHTML = bars(src.slice(0, 8).map(item => ({ label: domName(item), value: item.total })), gb);
  }

  async function loadDomains(resetPage = false) {
    if (resetPage) domPage = 1;
    const params = filterParams();
    if (!params) return;
    const q = input('dom-q').value.trim();
    const gid = select('dom-group').value;
    const layer = select('dom-layer').value;
    if (q) params.set('q', q);
    if (gid) params.set('group_id', gid);
    if (layer) params.set('layer', layer);
    params.set('page', String(domPage));
    params.set('limit', String(domSize));
    params.set('offset', String((domPage - 1) * domSize));
    const stamp = ++domGen;
    try {
      const res = await get<DomainsResponse>('analytics/domains?' + params);
      if (stamp !== domGen) return;
      domRows = reachability.acceptPage(res);
      domTotal = res.total ?? domRows.length;
      if (domPage === 1 && !q && !gid && !layer) drawDomainChart();
      drawDomainsTable();
    } catch {
      if (stamp !== domGen) return;
      if (current?.domains) {
        domRows = current.domains;
        domTotal = current.domains.length;
        drawDomainChart();
        drawDomainsTable();
      }
    }
  }

  const activeRange = () => zoomed || (select('range').value === 'custom' ? custom : undefined);
  const query = () => {
    const params = new URLSearchParams();
    if (select('node').value) params.set('node_id', select('node').value);
    return params;
  };
  const filterParams = () => {
    const params = query();
    const selected = select('range').value;
    const fixed = activeRange();
    if (selected === 'custom' && !fixed) return null;
    if (fixed) { params.set('from', String(fixed[0])); params.set('to', String(fixed[1])); }
    else params.set('range', selected);
    return params;
  };

  const showMessage = () => {
    const fixed = activeRange();
    const from = fixed?.[0] ?? current?.from;
    const to = fixed?.[1] ?? current?.to;
    elem('status').textContent = message ? L(message) : from && to ? t('analytics.selection', {
      from: formatTime(from), to: formatTime(to), period: current?.period ?? select('period').value,
    }) : '';
  };
  const duration = (sec: number) => {
    const days = Math.floor(sec / 86400), hours = Math.floor(sec / 3600) % 24, minutes = Math.floor(sec / 60) % 60;
    return days ? `${num(days)} ${L('day')} ${num(hours)} ${L('hour')}` : `${num(hours)} ${L('hour')} ${num(minutes)} ${L('minute')}`;
  };
  const gauge = (label: string, value: string, progress?: number, detail?: string) => {
    const ring = progress === undefined ? '' : `<div class="analytics-gauge" aria-hidden="true" style="--progress:${Math.max(0, Math.min(100, progress))}%"></div>`;
    return `<article class="c-card analytics-kpi">${ring}<div><span class="label">${esc(label)}</span><bdi class="value">${esc(value)}</bdi>${detail ? `<small dir="auto"><bdi>${esc(detail)}</bdi></small>` : ''}</div></article>`;
  };

  function drawKPIs() {
    const c = current?.comparison;
    const wrap = elem('kpis');
    if (!c) { wrap.innerHTML = ''; wrap.hidden = true; return; }
    wrap.hidden = false;
    const deltaHtml = (delta: number | null | undefined, lowerIsBetter: boolean) => {
      if (delta === null || delta === undefined || !Number.isFinite(delta)) {
        return `<span class="kpi-delta kpi-delta--flat">—</span>`;
      }
      const rounded = Math.abs(delta) < 0.05 ? 0 : delta;
      const sign = rounded > 0 ? '+' : '';
      const cls = rounded === 0
        ? 'kpi-delta--flat'
        : (lowerIsBetter ? (rounded < 0 ? 'kpi-delta--good' : 'kpi-delta--bad') : (rounded > 0 ? 'kpi-delta--good' : 'kpi-delta--bad'));
      return `<span class="kpi-delta ${cls}"><bdi>${sign}${esc(num(rounded, 1))}%</bdi></span>`;
    };
    const card = (label: string, value: string, delta: number | null | undefined, lowerIsBetter = false) =>
      `<article class="c-card analytics-kpi-card"><span class="label">${esc(label)}</span><bdi class="value">${esc(value)}</bdi><div class="kpi-foot">${deltaHtml(delta, lowerIsBetter)}<span>${esc(L('vs_prev'))}</span></div></article>`;

    wrap.innerHTML = [
      card(L('kpi_total_traffic'), bytes(c.total_bytes || 0), c.total_bytes_delta_pct, false),
      card(L('kpi_expensive'), bytes(c.expensive_bytes || 0), c.expensive_delta_pct, true),
      card(L('kpi_dns_queries'), num(c.dns_queries || 0, 0), c.dns_queries_delta_pct, false),
      card(L('kpi_cache_hit'), pct1(c.cache_hit_pct || 0), c.cache_hit_delta_pct, false),
      card(L('kpi_servfail'), num(c.servfail_pct || 0, 2) + '%', c.servfail_delta_pct, true),
      card(L('kpi_l7_fail'), num(c.l7_failure_pct || 0, 2) + '%', c.l7_failure_delta_pct, true),
      card(L('kpi_active_clients'), num(c.active_clients || 0, 0), c.active_clients_delta_pct, false),
    ].join('');
  }

  function drawSystem() {
    if (!live) return;
    const data = live.system;
    const average = (field: 'cpu_pct' | 'mem_pct' | 'disk_pct') => data.reduce((sum, node) => sum + node[field], 0) / data.length;
    const speed = (sum: number) => `${num(sum * 8 / 1e6, 2)} Mbps · ${num(sum / 1e6, 2)} MB/s`;
    const db = live.database;

    const hw: HardwareTotals = live.hardware_totals || {
      cpus: data.reduce((s, x) => s + (x.cpus || 0), 0),
      mem_used: data.reduce((s, x) => s + (x.mem_used || 0), 0),
      mem_total: data.reduce((s, x) => s + (x.mem_total || 0), 0),
      disk_used: data.reduce((s, x) => s + (x.disk_used || 0), 0),
      disk_total: data.reduce((s, x) => s + (x.disk_total || 0), 0),
      nodes_reporting: data.length,
    };
    const cpuDetail = hw.cpus > 0
      ? t('analytics.cores', { count: num(hw.cpus, 0) }) + (hw.nodes_reporting > 1 ? ' · ' + t('analytics.nodes_reporting', { count: num(hw.nodes_reporting, 0) }) : '')
      : undefined;
    const ramDetail = hw.mem_total > 0 ? `${bytes(hw.mem_used)} / ${bytes(hw.mem_total)}` : undefined;
    const diskDetail = hw.disk_total > 0 ? `${bytes(hw.disk_used)} / ${bytes(hw.disk_total)}` : undefined;

    elem('system').innerHTML = (data.length ? [
      gauge(L('cpu'), pct(average('cpu_pct')), average('cpu_pct'), cpuDetail),
      gauge(L('ram'), pct(average('mem_pct')), average('mem_pct'), ramDetail),
      gauge(L('disk'), pct(average('disk_pct')), average('disk_pct'), diskDetail),
      gauge(L('uptime'), duration(Math.min(...data.map(x => x.uptime)))),
      gauge(L('up'), speed(data.reduce((sum, x) => sum + x.tx_bps, 0))),
      gauge(L('down'), speed(data.reduce((sum, x) => sum + x.rx_bps, 0))),
    ].join('') : `<p class="analytics-empty">${esc(L('no_system'))}</p>`) +
      gauge(L('db'), db.timescaledb ? 'TimescaleDB' : 'PostgreSQL', undefined, db.pgbouncer ? 'PgBouncer' : undefined) +
      gauge(L('dropped'), num(db.dropped, 0));
  }

  function drawNodeSplit() {
    const a = current;
    if (!a || !a.traffic.length) { elem('node-split').innerHTML = empty(); return; }
    const byNode = new Map<number, Volume>();
    for (const row of a.traffic) {
      const cur = byNode.get(row.node_id) || { up: 0, down: 0, total: 0 };
      cur.up += row.up; cur.down += row.down; cur.total += row.total;
      byNode.set(row.node_id, cur);
    }
    const list = [...byNode.entries()].sort((x, y) => y[1].total - x[1].total);
    const maxTotal = list[0]?.[1].total || 1;
    elem('node-split').innerHTML = '<div class="analytics-split-list">' + list.map(([id, v]) => {
      const downPct = Math.max(0, Math.min(100, (v.down / maxTotal) * 100));
      const upPct = Math.max(0, Math.min(100 - downPct, (v.up / maxTotal) * 100));
      return `<div class="analytics-split-row">
        <div class="analytics-split-head">
          ${nodeBtn(id)}
          <div class="analytics-split-vals mono">
            <span title="${esc(L('down'))}">↓ <bdi>${esc(bytes(v.down))}</bdi></span>
            <span title="${esc(L('up'))}">↑ <bdi>${esc(bytes(v.up))}</bdi></span>
          </div>
        </div>
        <div class="analytics-split-bar" aria-hidden="true">
          <i class="analytics-split-down" style="width:${downPct}%"></i>
          <i class="analytics-split-up" style="width:${upPct}%"></i>
        </div>
      </div>`;
    }).join('') + '</div>';
  }

  let outboundView: OutboundView | undefined;
  const outboundButtons = elem('outbound-group').querySelectorAll<HTMLButtonElement>('[data-view]');
  function drawOutboundSeries() {
    const timeline = outboundTimeline(current?.outbound_series || [], outboundView);
    outboundButtons.forEach(button => {
      const active = button.dataset.view === timeline.view;
      button.classList.toggle('is-on', active);
      button.setAttribute('aria-pressed', String(active));
      button.disabled = button.dataset.view === 'tag' && !timeline.canTag;
    });
    outboundChart.render({
      title: L('outbound_series'),
      series: timeline.series,
      points: timeline.points,
      mode: select('outbound-mode').value as 'area' | 'bar',
      stack: true,
      format: bytes,
      time: formatTime,
      empty: L('empty'),
    });
  }

  function drawCostAndROI() {
    const a = current;
    if (!a) return;
    const roi = a.cost_roi;
    if (roi) {
      const metrics = `<div class="analytics-roi-metrics">
        <div class="analytics-roi-box"><small>${esc(pwT('packetway_c.c1.bypassed'))} · ${esc(pwT('packetway_c.c1.measured_badge'))}</small><b class="mono"><bdi dir="ltr">${esc(bytes(roi.measured_bypassed_bytes || 0))}</bdi></b></div>
        <div class="analytics-roi-box"><small>${esc(L('potential_savings'))} · ${esc(pwT('packetway_c.c1.forecast_badge'))}</small><b class="mono"><bdi dir="ltr">${esc(bytes(roi.potential_savings_bytes || 0))}</bdi></b></div>
      </div>
      <p class="pw-c1-note">${esc(pwT('packetway_c.c1.forecast_note'))}</p>`;
      const appliedBanner = lastAppliedBypass
        ? `<div class="pw-c1-banner" role="status">
            <span>${esc(pwT(lastAppliedBypass.operation_id ? 'packetway_c.c1.applied_banner' : 'packetway_c.c1.checked_banner', { domain: lastAppliedBypass.domain }))}${lastAppliedBypass.result ? `<br>${esc(lastAppliedBypass.result.status)}: ${esc(lastAppliedBypass.result.reason)}${lastAppliedBypass.result.measured_traffic ? ` · ${esc(pwT('packetway_c.c1.col_measured'))}: ${esc(bytes(lastAppliedBypass.result.measured_traffic.measured_total_delta_bytes))}` : ''}` : ''}</span>
            <div class="pw-c1-banner-acts">
              <button type="button" class="btn" data-roi-recheck="${esc(lastAppliedBypass.domain)}">${esc(pwT('packetway_c.c1.recheck'))}</button>
              ${lastAppliedBypass.operation_id && lastAppliedBypass.result?.rollback_offered ? `<button type="button" class="btn btn--danger" data-roi-rollback="${esc(lastAppliedBypass.result.rollback_of || lastAppliedBypass.operation_id)}" data-roi-domain="${esc(lastAppliedBypass.domain)}">${esc(pwT('packetway_c.c1.rollback'))}</button>` : ''}
              <button type="button" class="btn btn--ghost" data-roi-dismiss>${esc(pwT('packetway_c.c1.dismiss'))}</button>
            </div>
          </div>`
        : '';
      const cands = roi.bypass_candidates || [];
      const candHtml = cands.length
        ? `<h3>${esc(L('bypass_candidates'))}</h3><div class="analytics-table-wrap"><table class="analytics-table">
            <thead><tr>
              <th>${esc(L('domain'))}</th>
              <th>${esc(pwT('packetway_c.c1.col_confidence'))}</th>
              <th>${esc(pwT('packetway_c.c1.col_measured'))}</th>
              <th>${esc(pwT('packetway_c.c1.col_savings'))}</th>
              <th>${esc(L('action'))}</th>
            </tr></thead>
            <tbody>${cands.slice(0, 10).map(c => {
              const isSuppressed = !maySuggestDirect(c.dest, c.probe_status || '', c.eligible === true && c.cdn_suspect, c.down);
              const eligBadge = isSuppressed
                ? `<span class="pill pill--off" title="${esc(pwT('packetway_c.c1.suppressed_tip'))}">${esc(pwT('packetway_c.c1.suppressed'))}</span>`
                : c.eligible === true
                  ? `<span class="pill pill--ok">${esc(pwT('packetway_c.c1.eligible'))}</span>`
                  : '';
              const badges = (c.cdn_suspect ? '<span class="dom-b dom-b--cdn">CDN</span>' : '') + probeBadge(c.probe_status) + eligBadge;
              const groupIds = Array.isArray(c.impacted_groups) && c.impacted_groups.length > 0
                ? c.impacted_groups
                : (c.group_id > 0 ? [c.group_id] : []);
              const groupsHtml = groupIds.length
                ? `<div class="pw-c1-groups" title="${esc(pwT('packetway_c.c1.col_groups'))}">${groupIds.map(gid => `<span class="dtag sm">${esc(groupName(gid, gid === c.group_id ? c.group_name : undefined))}</span>`).join('')}</div>`
                : '';
              const evidenceHtml = c.evidence
                ? `<span class="pw-c1-ev" title="${esc(c.evidence)}">${esc(c.evidence)}</span>`
                : '';
              const conf = confidenceBadgeInfo(c.confidence);
              const downPct = c.total > 0 && c.down >= 0 ? Math.round((100 * c.down) / c.total) : null;
              const savingsStr = formatSavingsAmount(c.estimated_savings, c.currency);
              const savingsHtml = savingsStr
                ? `<bdi class="mono">${esc(savingsStr)}</bdi><span class="pw-c1-sub">${esc(pwT('packetway_c.c1.forecast_badge'))}</span>`
                : `<span class="dim">${esc(pwT('packetway_c.c1.savings_unavailable'))}</span>`;
              const canRule = domainRule(c.dest);
              const actsHtml = canRule
                ? `<div class="pw-c1-acts">
                    <button type="button" class="btn" data-roi-bypass="${esc(c.dest)}"${isSuppressed ? ` disabled title="${esc(pwT('packetway_c.c1.suppressed_tip'))}"` : ''}>${esc(L('bypass'))}</button>
                    <button type="button" class="btn" data-roi-recheck="${esc(c.dest)}">${esc(pwT('packetway_c.c1.recheck'))}</button>
                  </div>`
                : '—';
              return `<tr${isSuppressed ? ' class="pw-c1-row-suppressed"' : ''}>
                <td><span class="mono" dir="ltr"><bdi>${esc(c.dest)}</bdi></span>${badges ? ` <span class="dom-badges">${badges}</span>` : ''}${evidenceHtml}${groupsHtml}</td>
                <td><span class="pill ${conf.cls}">${esc(conf.label)}</span></td>
                <td class="mono money"><bdi>${esc(bytes(c.total))}</bdi>${downPct !== null ? `<span class="pw-c1-sub">${esc(pwT('packetway_c.c1.down_share', { pct: downPct }))}</span>` : ''}</td>
                <td class="money">${savingsHtml}</td>
                <td>${actsHtml}</td>
              </tr>`;
            }).join('')}</tbody>
          </table></div>`
        : '';
      elem('roi').innerHTML = renderTransportROI(a) + metrics + appliedBanner + candHtml;
    } else {
      elem('roi').innerHTML = '';
    }

    elem('cost').innerHTML = renderCostRows(a.cost || []);
  }

  function drawDNSPies() {
    const d = current?.dns || [];
    const sumField = (field: keyof Omit<DNS, 'ts'>) => d.reduce((s, r) => s + (Number(r[field]) || 0), 0);
    const renderPie = (chart: AnalyticsChart, title: string, items: [string, number][], colors: string[]) => {
      const total = items.reduce((s, [, v]) => s + v, 0);
      chart.render({
        title,
        series: items.map(([label], i) => ({ label, color: colors[i % colors.length] })),
        points: total > 0 ? [{ ts: 0, values: items.map(([, v]) => v) }] : [],
        mode: 'pie',
        format: v => num(v, 0),
        time: formatTime,
        empty: L('empty'),
      });
    };
    renderPie(pieCache, L('cache'), [[L('hits'), sumField('hits')], [L('misses'), sumField('misses')]], ['#4b9b5b', '#cf6f31']);
    renderPie(pieLayer, L('layer'), [[L('direct'), sumField('direct')], ['L7', sumField('l7')], ['L4', sumField('l4')]], ['#4378dd', '#955ccc', '#168f93']);
    renderPie(pieProto, L('protocol'), [['UDP', sumField('udp')], ['TCP', sumField('tcp')], ['DoT', sumField('dot')], ['DoH', sumField('doh')]], ['#4378dd', '#168f93', '#d34d86', '#a0792b']);
  }

  function drawDNSQoETable() {
    const list = current?.dns_node_qoe || [];
    const wrap = elem('dns-qoe');
    if (!list.length) { wrap.innerHTML = empty(); return; }
    wrap.innerHTML = `<table class="analytics-table">
      <thead><tr>
        <th>${esc(L('server'))}</th>
        <th>${esc(L('queries'))}</th>
        <th>${esc(L('cache_hit_pct'))}</th>
        <th>p50</th>
        <th>p95</th>
        <th>p99</th>
        <th>${esc(L('servfail_rate'))}</th>
      </tr></thead>
      <tbody>${list.map(r => {
        const sfCls = r.servfail_rate_pct >= 5 ? 'analytics-badge--err' : r.servfail_rate_pct >= 1 ? 'analytics-badge--warn' : 'analytics-badge--ok';
        return `<tr>
          <td>${nodeBtn(r.node_id, r.node_name)}</td>
          <td class="mono money"><bdi>${esc(num(r.queries, 0))}</bdi></td>
          <td class="mono money"><bdi>${esc(pct1(r.cache_hit_pct))}</bdi></td>
          <td class="mono money"><bdi>${esc(num(r.p50, 1))} ms</bdi></td>
          <td class="mono money"><bdi>${esc(num(r.p95, 1))} ms</bdi></td>
          <td class="mono money"><bdi>${esc(num(r.p99, 1))} ms</bdi></td>
          <td class="mono money"><span class="analytics-badge ${sfCls}"><bdi>${esc(num(r.servfail_rate_pct, 2))}%</bdi></span></td>
        </tr>`;
      }).join('')}</tbody>
    </table>`;
  }

  function drawServicesTable() {
    const list = current?.services || [];
    const wrap = elem('services');
    if (!list.length) { wrap.innerHTML = empty(); return; }
    wrap.innerHTML = `<table class="analytics-table">
      <thead><tr>
        <th>${esc(L('service_group'))}</th>
        <th>${esc(L('down'))}</th>
        <th>${esc(L('up'))}</th>
        <th>${esc(L('total'))}</th>
        <th>${esc(L('conns'))}</th>
        <th>${esc(L('l7_fail_pct'))}</th>
        <th>${esc(L('reset_timeout_tls'))}</th>
        <th>${esc(L('dns_queries'))}</th>
        <th>${esc(L('servfail_rate'))}</th>
      </tr></thead>
      <tbody>${list.map(r => {
        const failCls = r.failure_rate_pct >= 5 ? 'analytics-badge--err' : r.failure_rate_pct >= 1 ? 'analytics-badge--warn' : 'analytics-badge--ok';
        return `<tr>
          <td>${esc(r.name || '#' + r.group_id)}</td>
          <td class="mono money"><bdi>${esc(bytes(r.down))}</bdi></td>
          <td class="mono money"><bdi>${esc(bytes(r.up))}</bdi></td>
          <td class="mono money"><bdi>${esc(bytes(r.total))}</bdi></td>
          <td class="mono money"><bdi>${esc(num(r.conns, 0))}</bdi></td>
          <td class="mono money"><span class="analytics-badge ${failCls}"><bdi>${esc(num(r.failure_rate_pct, 2))}%</bdi></span></td>
          <td class="mono money"><bdi>${esc(num(r.reset_conns, 0))} / ${esc(num(r.timeout_conns, 0))} / ${esc(num(r.tls_fail_conns, 0))}</bdi></td>
          <td class="mono money"><bdi>${esc(num(r.dns_queries, 0))}</bdi></td>
          <td class="mono money"><bdi>${esc(num(r.servfail_rate_pct, 2))}%</bdi></td>
        </tr>`;
      }).join('')}</tbody>
    </table>`;
  }

  function drawEdgeQoETable() {
    const list = current?.edge_qoe || [];
    const wrap = elem('edge-qoe');
    if (!list.length) { wrap.innerHTML = empty(); return; }
    wrap.innerHTML = `<table class="analytics-table">
      <thead><tr>
        <th>${esc(L('edge_node'))}</th>
        <th>${esc(L('total_conns'))}</th>
        <th>${esc(L('closed'))}</th>
        <th>${esc(L('failed'))}</th>
        <th>${esc(L('refused'))}</th>
        <th>${esc(L('reset'))}</th>
        <th>${esc(L('timeout'))}</th>
        <th>${esc(L('tls_fail'))}</th>
        <th>${esc(L('failure_rate'))}</th>
      </tr></thead>
      <tbody>${list.map(r => {
        const failCls = r.failure_rate_pct >= 5 ? 'analytics-badge--err' : r.failure_rate_pct >= 1 ? 'analytics-badge--warn' : 'analytics-badge--ok';
        return `<tr>
          <td>${nodeBtn(r.node_id, r.node_name)}</td>
          <td class="mono money"><bdi>${esc(num(r.total_conns, 0))}</bdi></td>
          <td class="mono money"><bdi>${esc(num(r.closed_conns, 0))}</bdi></td>
          <td class="mono money"><bdi>${esc(num(r.failed_conns, 0))}</bdi></td>
          <td class="mono money"><bdi>${esc(num(r.refused_conns, 0))}</bdi></td>
          <td class="mono money"><bdi>${esc(num(r.reset_conns, 0))}</bdi></td>
          <td class="mono money"><bdi>${esc(num(r.timeout_conns, 0))}</bdi></td>
          <td class="mono money"><bdi>${esc(num(r.tls_fail_conns, 0))}</bdi></td>
          <td class="mono money"><span class="analytics-badge ${failCls}"><bdi>${esc(num(r.failure_rate_pct, 2))}%</bdi></span></td>
        </tr>`;
      }).join('')}</tbody>
    </table>`;
  }

  function drawClients() {
    const a = current;
    if (!a) return;
    if (clientTab === 'dns') {
      const list = a.clients_by_dns && a.clients_by_dns.length
        ? a.clients_by_dns
        : [...a.clients].filter(c => (c.queries || 0) > 0).sort((x, y) => (y.queries || 0) - (x.queries || 0));
      elem('clients').innerHTML = bars(
        list.slice(0, 10).map(r => ({
          label: r.name || '#' + r.client_id,
          value: r.queries || 0,
          hint: r.total ? bytes(r.total) : undefined,
        })),
        v => num(v, 0),
      );
    } else {
      elem('clients').innerHTML = bars(
        a.clients.slice(0, 10).map(r => ({
          label: r.name || '#' + r.client_id,
          value: r.total,
          hint: r.queries ? `${num(r.queries, 0)} ${L('queries')}` : undefined,
        })),
        gb,
      );
    }
    const hist = a.client_status_history || [];
    clientHistory.render({
      title: L('client_status_history'),
      series: [
        { label: L('online'), color: '#4b9b5b' },
        { label: L('active'), color: '#4378dd' },
        { label: L('limited'), color: '#cf6f31' },
        { label: L('expired'), color: '#d34d86' },
      ],
      points: hist.map(p => ({ ts: p.ts, values: [p.online, p.active, p.limited, p.expired] })),
      mode: 'area',
      stack: true,
      format: v => num(v, 0),
      time: formatTime,
      empty: L('empty'),
    });
    elem('client-status').innerHTML = Object.entries(a.client_status).map(([status, value]) => `<strong>${esc(L(status))} <bdi>${esc(num(value, 0))}</bdi></strong>`).join('');
  }

  function drawAbuse() {
    const ab = current?.abuse;
    const hopEl = elem('abuse-hopping');
    const spkEl = elem('abuse-spikes');
    const hops = ab?.ip_hopping || [];
    if (!hops.length) {
      hopEl.innerHTML = `<p class="analytics-empty">${esc(L('no_abuse'))}</p>`;
    } else {
      hopEl.innerHTML = `<table class="analytics-table">
        <thead><tr>
          <th>${esc(L('client'))}</th>
          <th>${esc(L('distinct_ips'))}</th>
          <th>${esc(L('sample_ips'))}</th>
          <th>${esc(L('total'))}</th>
        </tr></thead>
        <tbody>${hops.map(h => `<tr>
          <td>${esc(h.client_name || '#' + h.client_id)}</td>
          <td class="mono money"><span class="analytics-badge analytics-badge--err"><bdi>${esc(num(h.distinct_ips, 0))} / ${esc(num(h.max_devices, 0))}</bdi></span></td>
          <td class="mono" dir="ltr"><bdi>${esc((h.sample_ips || []).slice(0, 4).join(', '))}</bdi></td>
          <td class="mono money"><bdi>${esc(bytes(h.total_bytes || 0))}</bdi></td>
        </tr>`).join('')}</tbody>
      </table>`;
    }
    const spikes = ab?.spikes || [];
    if (!spikes.length) {
      spkEl.innerHTML = `<p class="analytics-empty">${esc(L('no_abuse'))}</p>`;
    } else {
      const fmtVal = (v: number, unit: string) => unit === 'bytes' ? bytes(v) : `${num(v, 1)}${unit ? ' ' + (unit === 'queries' ? L('queries') : unit) : ''}`;
      spkEl.innerHTML = `<table class="analytics-table">
        <thead><tr>
          <th>${esc(L('spike_type'))}</th>
          <th>${esc(L('spike_target'))}</th>
          <th>${esc(L('spike_current'))}</th>
          <th>${esc(L('spike_prev'))}</th>
          <th>${esc(L('spike_ratio'))}</th>
        </tr></thead>
        <tbody>${spikes.map(s => `<tr>
          <td><span class="analytics-badge analytics-badge--warn">${esc(L(s.kind))}</span></td>
          <td><bdi>${esc(s.label)}</bdi></td>
          <td class="mono money"><bdi>${esc(fmtVal(s.current_value, s.unit))}</bdi></td>
          <td class="mono money"><bdi>${esc(fmtVal(s.previous_value, s.unit))}</bdi></td>
          <td class="mono money"><span class="analytics-badge analytics-badge--err"><bdi>${esc(num(s.ratio, 1))}×</bdi></span></td>
        </tr>`).join('')}</tbody>
      </table>`;
    }
  }

  function drawResources() {
    const history = select('history-mode').value === 'live' ? liveHistory : current?.history || [];
    const ids = [...new Set(history.map(item => item.node_id))];
    const labels = ids.flatMap(id => [`${nodeName(id)} · ${L('cpu')}`, `${nodeName(id)} · ${L('ram')}`]);
    resources.render({
      title: L('resources'),
      points: rows(history, r => ({ ts: r.ts, index: 2 * ids.indexOf(r.node_id), values: [r.cpu_pct, r.mem_pct] }), labels.length),
      series: series(labels),
      mode: 'area',
      format: pct,
      time: formatTime,
      empty: L('empty'),
    });
  }

  function draw() {
    showMessage();
    drawKPIs();
    drawSystem();
    drawResources();
    if (!current) return;
    const a = current;
    const ids = [...new Set(a.traffic.map(item => item.node_id))];
    const mode = select('mode').value as 'bar' | 'area' | 'pie';
    traffic.render({
      title: L('traffic'),
      series: series(ids.map(nodeName)),
      points: rows(a.traffic, r => ({ ts: r.ts, index: ids.indexOf(r.node_id), values: [r.total] }), ids.length),
      mode,
      format: bytes,
      time: formatTime,
      empty: L('empty'),
      stack: true,
      onSeriesClick: i => { const id = ids[i]; if (id) void openNodeStatsModal(id); },
      brush: (from, to) => {
        const bucket = a.period === '1d' ? 86400000 : a.period === '1h' ? 3600000 : 300000;
        zoomed = [Math.max(a.from, from), Math.min(a.to, to + bucket)];
        elem('reset').hidden = false;
        void load();
      },
    });
    elem('transport').innerHTML = renderTransportCards(a);
    drawNodeSplit();
    drawOutboundSeries();
    drawCostAndROI();
    drawDNSPies();
    drawGroupFilterOptions();
    drawDomainChart();

    const d = a.dns;
    qps.render({ title: L('qps'), series: series([L('qps')]), points: d.map(p => ({ ts: p.ts, values: [p.qps] })), mode: 'area', format: v => num(v) + ' q/s', time: formatTime, empty: L('empty') });
    latency.render({
      title: L('latency'),
      series: series(['p50', 'p95', 'p99']),
      points: d.map(p => ({ ts: p.ts, values: [p.p50, p.p95, p.p99 ?? 0] })),
      mode: 'area',
      format: v => num(v) + ' ms',
      time: formatTime,
      empty: L('empty'),
    });
    const sfBadge = elem('servfail-badge');
    const totalHitsMisses = d.reduce((s, r) => s + r.hits + r.misses, 0);
    const totalServfail = d.reduce((s, r) => s + (r.servfail || 0), 0);
    const sfPct = a.comparison ? a.comparison.servfail_pct : (totalHitsMisses > 0 ? (100 * totalServfail / totalHitsMisses) : null);
    if (sfPct !== null && Number.isFinite(sfPct)) {
      sfBadge.hidden = false;
      sfBadge.className = 'analytics-badge ' + (sfPct >= 5 ? 'analytics-badge--err' : sfPct >= 1 ? 'analytics-badge--warn' : 'analytics-badge--ok');
      sfBadge.innerHTML = `${esc(L('servfail_rate'))}: <bdi class="mono">${esc(num(sfPct, 2))}%</bdi>`;
    } else {
      sfBadge.hidden = true;
    }

    drawDNSQoETable();
    drawServicesTable();
    drawEdgeQoETable();
    elem('groups').innerHTML = bars(a.groups.map(r => ({ label: r.name || '#' + r.group_id, value: r.total })));
    drawClients();
    drawAbuse();
  }

  function acceptLive(data: Live) {
    live = data;
    const stamp = Date.now();
    liveHistory = liveHistory.filter(sample => sample.ts > stamp - 5 * 60000);
    for (const s of data.system) liveHistory.push({ ts: stamp, node_id: s.node_id, cpu_pct: s.cpu_pct, mem_pct: s.mem_pct });
  }
  function drawNodeOptions() {
    if (!current) return;
    const picker = select('node');
    const previous = picker.value;
    picker.replaceChildren(new Option(L('all_fleet'), ''), ...current.nodes.map(n => new Option(nodeName(n.id), String(n.id))));
    picker.value = current.nodes.some(n => String(n.id) === previous) ? previous : '';
  }
  async function load(background = false) {
    const params = filterParams();
    if (!params) return;
    if (refreshing && background) return;
    params.set('period', select('period').value);
    const stamp = ++generation;
    refreshing = true;
    if (!background) { message = 'loading'; showMessage(); }
    try {
      const data = await get<Analytics>('analytics?' + params);
      if (stamp !== generation) return;
      current = data;
      reachability.replace(data.domain_reachability);
      acceptLive(data);
      drawNodeOptions();
      message = '';
      draw();
      void loadDomains(false);
    } catch (error) {
      if (stamp !== generation) return;
      message = 'error'; showMessage();
      if (!background) toast(String((error as Error).message), 'err');
    } finally { if (stamp === generation) refreshing = false; }
  }
  async function loadLive() {
    if (document.hidden || refreshingLive || refreshing || !current) return;
    const stamp = generation;
    refreshingLive = true;
    try {
      const data = await get<Live>('analytics/live?' + query());
      if (stamp !== generation) return;
      acceptLive(data);
      drawSystem();
      if (select('history-mode').value === 'live') drawResources();
    } catch { /* full poll owns error status */ }
    finally { refreshingLive = false; }
  }

  async function exportCSV(table: string, btn: HTMLElement) {
    const params = filterParams();
    if (!params) return;
    params.set('table', table);
    await busy(btn, async () => {
      const res = await fetch('api/v1/analytics/export?' + params, {
        headers: { 'X-DNS-UI': '1' },
        credentials: 'same-origin',
      });
      if (res.status === 401) { location.href = 'login'; return; }
      if (!res.ok) {
        const problem = await res.json().catch(() => null);
        throw new Error(problem?.error || res.statusText);
      }
      download(`analytics-${table}.csv`, await res.blob(), 'text/csv;charset=utf-8');
    }).catch(fail);
  }

  const unzoom = () => { zoomed = undefined; elem('reset').hidden = true; };

  select('range').addEventListener('change', () => {
    unzoom();
    elem('custom').hidden = select('range').value !== 'custom';
    elem('cal-pop').hidden = true;
    if (select('range').value === 'custom' && !custom && current) { setInputDate('from', current.from); setInputDate('to', current.to); }
    void load();
  });
  elem('custom').addEventListener('submit', event => {
    event.preventDefault();
    elem('cal-pop').hidden = true;
    const from = readInputDate('from'), to = readInputDate('to');
    if (!Number.isFinite(from) || !Number.isFinite(to) || from >= to) { message = 'dates_invalid'; showMessage(); return; }
    custom = [from, to]; unzoom(); void load();
  });

  // Calendar mode & popover events
  elem('cal-mode').addEventListener('click', e => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-cal]');
    if (!btn) return;
    const next = btn.dataset.cal as 'jalali' | 'gregorian';
    if (next === calMode) return;
    configureDateInputs(next);
    if (calTarget) openCalendar(calTarget);
  });
  elem('custom').addEventListener('click', e => {
    const openBtn = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-cal-open]');
    if (openBtn) {
      const field = openBtn.dataset.calOpen as 'from' | 'to';
      if (calTarget === field && !elem('cal-pop').hidden) { elem('cal-pop').hidden = true; calTarget = null; }
      else openCalendar(field);
    }
  });
  elem('cal-pop').addEventListener('click', e => {
    const target = e.target as HTMLElement;
    const nav = target.closest<HTMLButtonElement>('[data-cal-nav]');
    if (nav) {
      readCalendarTime();
      const delta = Number(nav.dataset.calNav);
      calMonth += delta;
      if (calMonth < 1) { calMonth = 12; calYear -= 1; }
      else if (calMonth > 12) { calMonth = 1; calYear += 1; }
      renderCalendar();
      return;
    }
    const dayBtn = target.closest<HTMLButtonElement>('[data-cal-day]');
    if (dayBtn) {
      applyCalSelection(calYear, calMonth, Number(dayBtn.dataset.calDay));
      return;
    }
    if (target.closest('[data-cal-today]')) {
      const now = new Date();
      if (calTarget) setInputDate(calTarget, now.getTime());
      elem('cal-pop').hidden = true;
      calTarget = null;
    }
  });
  document.addEventListener('click', e => {
    const pop = elem('cal-pop');
    if (pop.hidden) return;
    const target = e.target as HTMLElement;
    if (!e.composedPath().includes(pop) && !target.closest('[data-cal-open], [data-cal]')) {
      pop.hidden = true;
      calTarget = null;
    }
  });

  // Send Telegram Digest
  elem('send-digest').addEventListener('click', e => {
    const period = select('digest-period').value as 'daily' | 'weekly';
    void busy(e.currentTarget as HTMLElement, async () => {
      await post('analytics/digest/send', { period });
      toast(L('digest_sent'));
    }).catch(fail);
  });

  // Client tab toggle
  elem('client-tab').addEventListener('click', e => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-ctab]');
    if (!btn) return;
    clientTab = btn.dataset.ctab as 'bw' | 'dns';
    elem('client-tab').querySelectorAll<HTMLButtonElement>('[data-ctab]').forEach(b => b.classList.toggle('is-on', b.dataset.ctab === clientTab));
    drawClients();
  });

  // Delegated handlers for NodeStatsModal, CSV Export, and ROI Bypass
  document.querySelector('.analytics')?.addEventListener('click', async e => {
    const target = e.target as HTMLElement;
    const nodeLink = target.closest<HTMLButtonElement>('[data-node-stats]');
    if (nodeLink) {
      const id = Number(nodeLink.dataset.nodeStats);
      if (id > 0) void openNodeStatsModal(id);
      return;
    }
    const exportBtn = target.closest<HTMLButtonElement>('[data-export]');
    if (exportBtn && exportBtn.dataset.export) {
      void exportCSV(exportBtn.dataset.export, exportBtn);
      return;
    }
    const roiBypass = target.closest<HTMLButtonElement>('[data-roi-bypass]');
    if (roiBypass && roiBypass.dataset.roiBypass && !roiBypass.disabled) {
      const domain = roiBypass.dataset.roiBypass;
      await busy(roiBypass, async () => {
        const res = await runPolicyReviewFlow({ action: 'global_bypass', domain, pattern: domain });
        if (res) {
          if (res.applied || res.persisted) {
            lastAppliedBypass = { domain, operation_id: res.operation_id };
            try { await recheckBypass(domain, res.operation_id); } catch (e) { fail(e); }
          }
          await load();
        }
      }).catch(fail);
      return;
    }
    const roiRecheck = target.closest<HTMLButtonElement>('[data-roi-recheck]');
    if (roiRecheck && roiRecheck.dataset.roiRecheck) {
      const domain = roiRecheck.dataset.roiRecheck;
      await busy(roiRecheck, async () => {
        const res = await recheckBypass(domain, lastAppliedBypass?.domain === domain ? lastAppliedBypass.operation_id : undefined);
        toast(domain + ': ' + res.status + (res.reason ? ' — ' + res.reason : ''));
        await load();
      }).catch(fail);
      return;
    }
    const roiRollback = target.closest<HTMLButtonElement>('[data-roi-rollback]');
    if (roiRollback && roiRollback.dataset.roiRollback) {
      const opId = roiRollback.dataset.roiRollback;
      const domain = roiRollback.dataset.roiDomain || '';
      await busy(roiRollback, async () => {
        const res = await runPolicyReviewFlow({ action: 'global_bypass', domain, rollback_of: opId });
        if (res) {
          lastAppliedBypass = null;
          await load();
        }
      }).catch(fail);
      return;
    }
    if (target.closest('[data-roi-dismiss]')) {
      lastAppliedBypass = null;
      drawCostAndROI();
    }
  });

  select('node').addEventListener('change', () => { liveHistory = []; void load(); });
  select('period').addEventListener('change', () => { void load(); });
  select('mode').addEventListener('change', draw);
  outboundButtons.forEach(button => button.addEventListener('click', () => {
    outboundView = button.dataset.view as OutboundView;
    drawOutboundSeries();
  }));
  select('outbound-mode').addEventListener('change', drawOutboundSeries);
  select('history-mode').addEventListener('change', drawResources);
  elem('reset').addEventListener('click', () => { unzoom(); void load(); });
  const requestedDomain = new URLSearchParams(location.search).get("q");
  if (requestedDomain) input('dom-q').value = requestedDomain;
  let domSearchTimer = 0;
  input('dom-q').addEventListener('input', () => {
    clearTimeout(domSearchTimer);
    domSearchTimer = window.setTimeout(() => { void loadDomains(true); }, 250);
  });
  select('dom-group').addEventListener('change', () => { void loadDomains(true); });
  select('dom-layer').addEventListener('change', () => { void loadDomains(true); });
  select('dom-size').addEventListener('change', () => {
    domSize = +select('dom-size').value || 20;
    void loadDomains(true);
  });
  elem('dom-prev').addEventListener('click', () => {
    if (domPage > 1) { domPage -= 1; void loadDomains(false); }
  });
  elem('dom-next').addEventListener('click', () => {
    const pages = Math.max(1, Math.ceil(domTotal / domSize));
    if (domPage < pages) { domPage += 1; void loadDomains(false); }
  });
  elem('domains').addEventListener('click', async event => {
    const target = event.target as HTMLElement;
    const recheckBtn = target.closest<HTMLButtonElement>('[data-recheck]');
    if (recheckBtn) {
      if (recheckBtn.dataset.recheck) await reachability.recheck(recheckBtn.dataset.recheck);
      return;
    }
    const excludeBtn = target.closest<HTMLButtonElement>('[data-exclude]');
    if (excludeBtn) {
      const domain = excludeBtn.dataset.exclude;
      const group_id = +(excludeBtn.dataset.gid || 0);
      if (!domain || !group_id) return;
      await busy(excludeBtn, async () => {
        const res = await runPolicyReviewFlow({ action: 'exclude_from_group', group_id, domain, pattern: domain });
        if (res) await loadDomains(false);
      }).catch(fail);
      return;
    }
    const button = target.closest<HTMLButtonElement>('[data-bypass]');
    const domain = button?.dataset.bypass;
    if (!button || !domain || button.disabled) return;
    await busy(button, async () => {
      const res = await runPolicyReviewFlow({ action: 'global_bypass', domain, pattern: domain });
      if (res) await loadDomains(false);
    }).catch(fail);
  });
  window.addEventListener('dns-ui:lang', () => {
    configureDateInputs(getLang() === 'fa' ? 'jalali' : 'gregorian');
    if (calTarget && !elem('cal-pop').hidden) renderCalendar();
    drawNodeOptions();
    drawDomainsTable();
    draw();
  });
  new MutationObserver(draw).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme', 'style'] });
  mountPacketWayCosts();
  void load();
  mountPacketWayAnalytics();
  window.setInterval(() => { if (!document.hidden) void load(true); }, 60000);
  window.setInterval(() => { void loadLive(); }, 5000);
});
