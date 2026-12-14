import { $, busy, bytes, confirmBox, esc, fail, fmt, get, post, start, toast } from '../common';
import { AnalyticsChart, ChartSeries, chartColors } from '../analytics-chart';
import { getLang, t } from '../i18n';

interface Node { id: number; name: string; local?: boolean }
interface Volume { up: number; down: number; total: number }
interface System {
  node_id: number; cpu_pct: number; mem_pct: number; disk_pct: number; load1: number;
  uptime: number; rx_bps: number; tx_bps: number;
}
interface Live { system: System[]; database: { timescaledb: boolean; pgbouncer: boolean; dropped: number } }
interface DNS {
  ts: number; qps: number; p50: number; p95: number; hits: number; misses: number;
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
interface DomainsResponse {
  rows?: Domain[];
  domains?: Domain[];
  items?: Domain[];
  total?: number;
  page?: number;
  limit?: number;
}
interface History { ts: number; node_id: number; cpu_pct: number; mem_pct: number }
interface Analytics extends Live {
  from: number; to: number; period: string; nodes: Node[];
  traffic: (Volume & { ts: number; node_id: number })[];
  cost: (Volume & { label: string; via_xray: boolean })[];
  domains: Domain[]; dns: DNS[];
  groups: (Volume & { group_id: number; name: string })[];
  clients: (Volume & { client_id: number; name: string })[];
  client_status: Record<'online' | 'active' | 'limited' | 'expired', number>;
  history: History[];
}

const L = (key: string) => t('analytics.' + key);
const select = (name: string) => $<HTMLSelectElement>('analytics-' + name);
const input = (name: string) => $<HTMLInputElement>('analytics-' + name);
const elem = (name: string) => $('analytics-' + name);
const num = (value: number, digits = 1) => new Intl.NumberFormat(getLang(), { maximumFractionDigits: digits }).format(value);
const gb = (value: number) => num(value / 1e9, 3) + ' GB';
const pct = (value: number) => num(value, 0) + '%';
const series = (labels: string[]): ChartSeries[] => labels.map((label, i) => ({ label, color: chartColors[i % chartColors.length] }));
const empty = () => '<p class="analytics-empty">' + esc(L('empty')) + '</p>';
const domainRule = (dest: string) => dest.includes('.') && !dest.includes(':') && !/^\d+(?:\.\d+){3}$/.test(dest);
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

function bars(items: { label: string; value: number; hint?: string }[], format = bytes, denominator = 0): string {
  if (!items.length) return empty();
  const max = denominator || items.reduce((largest, item) => Math.max(largest, item.value), 0) || 1;
  return '<div class="analytics-bars">' + items.map((item, i) => `<div>
    <div class="bar-label"><span>${esc(item.label)}</span><bdi class="mono bar-value" title="${esc(item.hint || '')}">${esc(format(item.value))}</bdi></div>
    <div class="bar-rail" aria-hidden="true"><i style="width:${100 * item.value / max}%;background:${chartColors[i % chartColors.length]}"></i></div></div>`).join('') + '</div>';
}

const persianDateInput = new Intl.DateTimeFormat('fa-IR-u-ca-persian', {
  year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
  hourCycle: 'h23', numberingSystem: 'latn',
});
const persianDayUTC = new Intl.DateTimeFormat('en-u-ca-persian', {
  year: 'numeric', month: 'numeric', day: 'numeric', timeZone: 'UTC',
});
const dateParts = (format: Intl.DateTimeFormat, value: number) => Object.fromEntries(format.formatToParts(value).map(part => [part.type, part.value]));

function readInputDate(field: string) {
  const date = input(field);
  if (date.type !== 'text') return new Date(date.value).getTime();
  const digits = date.value.replace(/[۰-۹٠-٩]/g, digit => String(digit.charCodeAt(0) % 16));
  const match = /^(\d{1,4})[/-](\d{1,2})[/-](\d{1,2})\s+(\d{1,2}):(\d{2})$/.exec(digits.trim());
  if (!match) return NaN;
  const [, year, month, day, hour, minute] = match.map(Number);
  if (year < 1 || year > 9377 || month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59) return NaN;
  const wanted = year * 10000 + month * 100 + day;
  const days = 86400000;
  let first = Date.UTC(year + 620, 0, 1) / days;
  let last = Date.UTC(year + 623, 0, 1) / days;
  while (first <= last) {
    const midpoint = Math.floor((first + last) / 2);
    const part = dateParts(persianDayUTC, midpoint * days);
    const seen = Number(part.year) * 10000 + Number(part.month) * 100 + Number(part.day);
    if (seen < wanted) { first = midpoint + 1; continue; }
    if (seen > wanted) { last = midpoint - 1; continue; }
    const base = new Date(midpoint * days);
    const result = new Date(base.getUTCFullYear(), base.getUTCMonth(), base.getUTCDate(), hour, minute);
    return result.getHours() === hour && result.getMinutes() === minute ? result.getTime() : NaN;
  }
  return NaN;
}

function setInputDate(field: string, value: number) {
  if (!Number.isFinite(value)) return;
  if (input(field).type === 'text') {
    const part = dateParts(persianDateInput, value);
    input(field).value = `${part.year}/${part.month}/${part.day} ${part.hour}:${part.minute}`;
    return;
  }
  const local = new Date(value - new Date(value).getTimezoneOffset() * 60000);
  input(field).value = local.toISOString().slice(0, 16);
}

function configureDateInputs() {
  const persian = getLang() === 'fa';
  for (const field of ['from', 'to']) {
    const date = input(field);
    const value = readInputDate(field);
    date.type = persian ? 'text' : 'datetime-local';
    date.placeholder = persian ? L('jalali_format') : '';
    date.title = date.placeholder;
    date.value = '';
    setInputDate(field, value);
  }
}

start(() => {
  configureDateInputs();
  const traffic = new AnalyticsChart(elem('traffic'));
  const qps = new AnalyticsChart(elem('qps'));
  const latency = new AnalyticsChart(elem('latency'));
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
  let domGen = 0;

  const nodeName = (id: number) => {
    const node = current?.nodes.find(node => node.id === id);
    return node?.local ? L('panel') : node?.name || (id ? '#' + id : '—');
  };
  const groupName = (id: number, fallback?: string) => {
    if (fallback) return fallback;
    if (!id) return '—';
    const g = allGroups.find(x => x.id === id) || current?.groups.find(x => x.group_id === id);
    return g?.name || '#' + id;
  };
  const domName = (row: Domain) => row.domain || row.dest || '';
  const probeBadge = (status?: string): string => {
    const s = (status || '').toLowerCase();
    if (!s) return '';
    const map: Record<string, [string, string]> = {
      open: ['Open', 'dom-b--open'],
      sanctioned: ['Sanctioned', 'dom-b--sanctioned'],
      filtered: ['Filtered', 'dom-b--filtered'],
      non_http: ['Non-HTTP', 'dom-b--non_http'],
      inconclusive: ['Inconclusive', 'dom-b--inconclusive'],
    };
    const [label, cls] = map[s] || [status!, 'dom-b--inconclusive'];
    return `<span class="dom-b ${cls}">${esc(label)}</span>`;
  };
  function drawGroupFilterOptions() {
    const sel = select('dom-group');
    const prev = sel.value;
    const map = new Map<number, string>();
    for (const g of allGroups) map.set(g.id, g.name);
    for (const g of current?.groups || []) if (g.group_id && !map.has(g.group_id)) map.set(g.group_id, g.name || '#' + g.group_id);
    const opts = [...map.entries()].sort((a, b) => a[1].localeCompare(b[1]));
    sel.replaceChildren(new Option('All groups', ''), ...opts.map(([id, name]) => new Option(name, String(id))));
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
      elem('domains').innerHTML = list.map((row, idx) => {
        const dest = domName(row);
        const isRule = domainRule(dest);
        const status = (row.probe_status || '').toLowerCase();
        const highBwOpen = status === 'open' && !row.bypassed && row.total >= 50 * 1000 * 1000;
        const cdnTip = (row.cdn_reasons && row.cdn_reasons.length ? row.cdn_reasons.join('; ') : row.cdn_reason) || 'High average bytes per connection or download CDN pattern — bypassing saves proxy bandwidth.';
        const cdnBadge = row.cdn_suspect ? `<span class="dom-b dom-b--cdn" title="${esc(cdnTip)}">CDN</span>` : '';
        const pBadge = probeBadge(row.probe_status);
        const badges = (cdnBadge || pBadge) ? `<span class="dom-badges">${cdnBadge}${pBadge}</span>` : '';
        const openHint = highBwOpen ? '<span class="dom-hint">Open from Iran — safe to bypass</span>' : '';
        const layerLabel = row.layer ? row.layer.toUpperCase() : (row.via_xray ? 'XRAY' : 'DIRECT');
        const routeBadge = `<span class="analytics-badge">${esc(layerLabel)}</span>` + (row.via_xray && row.layer && row.layer.toLowerCase() !== 'xray' ? ` <span class="analytics-badge">${esc(L('via_xray'))}</span>` : '');
        const l7Conns = row.l7_conns ?? row.conns ?? 0;
        const l4Samples = row.l4_samples ?? 0;
        const connsCell = fmt(l7Conns) + (l4Samples > 0 ? `<span class="dom-sub">L4: ${fmt(l4Samples)}</span>` : '');
        const avgCell = row.avg_bytes_per_conn != null ? bytes(row.avg_bytes_per_conn) : '—';
        const actions = isRule
          ? `<div class="dom-acts">`
            + `<button type="button" class="btn" data-recheck="${idx}" data-domain="${esc(dest)}">Re-check</button>`
            + `<button type="button" class="btn" data-bypass="${esc(dest)}"${row.bypassed ? ' disabled' : ''}>${esc(L(row.bypassed ? 'bypassed' : 'bypass'))}</button>`
            + (row.group_id > 0 ? `<button type="button" class="btn" data-exclude="${esc(dest)}" data-gid="${row.group_id}">Exclude</button>` : '')
            + `</div>`
          : '—';
        return `<tr class="${highBwOpen ? 'dom-open-hi' : ''}">`
          + `<td class="mono" dir="ltr"><span>${esc(dest)}</span>${badges}${openHint}</td>`
          + `<td>${esc(groupName(row.group_id, row.group_name))}</td>`
          + `<td><div>${esc(row.node_name || nodeName(row.node_id))}</div><div>${routeBadge}</div></td>`
          + `<td class="mono money"><bdi>${esc(bytes(row.down))}</bdi></td>`
          + `<td class="mono money"><bdi>${esc(bytes(row.up))}</bdi></td>`
          + `<td class="mono money"><bdi>${esc(bytes(row.total))}</bdi></td>`
          + `<td class="mono money">${connsCell}</td>`
          + `<td class="mono money"><bdi>${esc(avgCell)}</bdi></td>`
          + `<td>${actions}</td>`
          + `</tr>`;
      }).join('');
    }
    const pages = Math.max(1, Math.ceil(domTotal / domSize));
    const from = domTotal ? (domPage - 1) * domSize + 1 : 0;
    const to = Math.min(domTotal, domPage * domSize);
    elem('dom-info').textContent = domTotal ? `${fmt(from)}–${fmt(to)} of ${fmt(domTotal)} domains` : '0 domains';
    elem('dom-page').textContent = `${domPage} / ${pages}`;
    $<HTMLButtonElement>('analytics-dom-prev').disabled = domPage <= 1;
    $<HTMLButtonElement>('analytics-dom-next').disabled = domPage >= pages;
  }

  async function loadDomains(resetPage = false) {
    if (resetPage) domPage = 1;
    const params = query();
    const selected = select('range').value;
    const fixed = activeRange();
    if (selected === 'custom' && !fixed) return;
    if (fixed) { params.set('from', String(fixed[0])); params.set('to', String(fixed[1])); }
    else params.set('range', selected);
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
      domRows = res.rows || res.domains || res.items || [];
      domTotal = res.total ?? domRows.length;
      if (domPage === 1 && !q && !gid && !layer) {
        elem('domain-chart').innerHTML = bars(domRows.slice(0, 8).map(item => ({ label: domName(item), value: item.total })), gb);
      }
      drawDomainsTable();
    } catch {
      if (stamp !== domGen) return;
      // Fallback to analytics.domains if /analytics/domains is unavailable
      if (current?.domains) {
        domRows = current.domains;
        domTotal = current.domains.length;
        elem('domain-chart').innerHTML = bars(domRows.slice(0, 8).map(item => ({ label: domName(item), value: item.total })), gb);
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
    return `<article class="c-card analytics-kpi">${ring}<div><span class="label">${esc(label)}</span><bdi class="value">${esc(value)}</bdi>${detail ? `<small dir="auto">${esc(detail)}</small>` : ''}</div></article>`;
  };
  function drawSystem() {
    if (!live) return;
    const data = live.system;
    const average = (field: 'cpu_pct' | 'mem_pct' | 'disk_pct') => data.reduce((sum, node) => sum + node[field], 0) / data.length;
    const speed = (sum: number) => `${num(sum * 8 / 1e6, 2)} Mbps · ${num(sum / 1e6, 2)} MB/s`;
    const db = live.database;
    elem('system').innerHTML = (data.length ? [
      gauge(L('cpu'), pct(average('cpu_pct')), average('cpu_pct')),
      gauge(L('ram'), pct(average('mem_pct')), average('mem_pct')),
      gauge(L('disk'), pct(average('disk_pct')), average('disk_pct')),
      gauge(L('uptime'), duration(Math.min(...data.map(x => x.uptime)))),
      gauge(L('up'), speed(data.reduce((sum, x) => sum + x.tx_bps, 0))),
      gauge(L('down'), speed(data.reduce((sum, x) => sum + x.rx_bps, 0))),
    ].join('') : `<p class="analytics-empty">${esc(L('no_system'))}</p>`) +
      gauge(L('db'), db.timescaledb ? 'TimescaleDB' : 'PostgreSQL', undefined, db.pgbouncer ? 'PgBouncer' : undefined) +
      gauge(L('dropped'), num(db.dropped, 0));
  }
  function drawResources() {
    const history = select('history-mode').value === 'live' ? liveHistory : current?.history || [];
    const ids = [...new Set(history.map(item => item.node_id))];
    const labels = ids.flatMap(id => [`${nodeName(id)} · ${L('cpu')}`, `${nodeName(id)} · ${L('ram')}`]);
    resources.render({ title: L('resources'), points: rows(history, r => ({ ts: r.ts, index: 2 * ids.indexOf(r.node_id), values: [r.cpu_pct, r.mem_pct] }), labels.length),
      series: series(labels), mode: 'area', format: pct, time: formatTime, empty: L('empty') });
  }
  function draw() {
    showMessage();
    drawSystem();
    drawResources();
    if (!current) return;
    const a = current;
    const ids = [...new Set(a.traffic.map(item => item.node_id))];
    const mode = select('mode').value as 'bar' | 'area' | 'pie';
    traffic.render({ title: L('traffic'), series: series(ids.map(nodeName)), points: rows(a.traffic, r => ({ ts: r.ts, index: ids.indexOf(r.node_id), values: [r.total] }), ids.length),
      mode, format: bytes, time: formatTime, empty: L('empty'), stack: true,
      brush: (from, to) => {
        const bucket = a.period === '1d' ? 86400000 : a.period === '1h' ? 3600000 : 300000;
        zoomed = [Math.max(a.from, from), Math.min(a.to, to + bucket)];
        elem('reset').hidden = false;
        void load();
      },
    });
    const costLabels: Record<string, string> = { 'Foreign Direct': 'foreign', 'Iran Direct': 'iran_direct', 'Other Direct': 'other_direct' };
    const cost = a.cost.map(item => ({
      label: item.via_xray ? (item.label === 'Other' ? L('other') : item.label || L('tunnel')) : L(costLabels[item.label] || 'other_direct'),
      value: item.total, hint: `${L('up')} ${bytes(item.up)} · ${L('down')} ${bytes(item.down)}`,
    }));
    const costTotal = cost.reduce((sum, item) => sum + item.value, 0);
    const costStrip = costTotal ? '<div class="analytics-cost-strip" aria-hidden="true">' + cost.map((item, i) =>
      `<i style="flex:${item.value};background:${chartColors[i % chartColors.length]}"></i>`).join('') + '</div>' : '';
    elem('cost').innerHTML = costStrip + bars(cost, bytes, costTotal);
    drawGroupFilterOptions();
    if (!domRows.length && a.domains.length) {
      elem('domain-chart').innerHTML = bars(a.domains.slice(0, 8).map(item => ({ label: domName(item), value: item.total })), gb);
    }
    const d = a.dns;
    qps.render({ title: L('qps'), series: series([L('qps')]), points: d.map(p => ({ ts: p.ts, values: [p.qps] })), mode: 'area', format: v => num(v) + ' q/s', time: formatTime, empty: L('empty') });
    latency.render({ title: L('latency'), series: series(['p50', 'p95']), points: d.map(p => ({ ts: p.ts, values: [p.p50, p.p95] })), mode: 'area', format: v => num(v) + ' ms', time: formatTime, empty: L('empty') });
    const breakdown = (key: string, entries: [string, keyof Omit<DNS, 'ts'>][]) => {
      const items = entries.map(([label, field]) => ({ label, value: d.reduce((sum, row) => sum + row[field], 0) }));
      const total = items.reduce((sum, item) => sum + item.value, 0);
      return `<div class="analytics-breakdown"><h3>${esc(L(key))}</h3>${total ? bars(items, v => `${pct(100 * v / total)} · ${num(v, 0)}`, total) : empty()}</div>`;
    };
    elem('distribution').innerHTML = d.length ? breakdown('cache', [[L('hits'), 'hits'], [L('misses'), 'misses']]) + breakdown('layer', [[L('direct'), 'direct'], ['L7', 'l7'], ['L4', 'l4']]) + breakdown('protocol', [['UDP', 'udp'], ['TCP', 'tcp'], ['DoT', 'dot'], ['DoH', 'doh']]) : empty();
    elem('groups').innerHTML = bars(a.groups.map(r => ({ label: r.name || '#' + r.group_id, value: r.total })));
    elem('clients').innerHTML = bars(a.clients.map(r => ({ label: r.name || '#' + r.client_id, value: r.total })));
    elem('client-status').innerHTML = Object.entries(a.client_status).map(([status, value]) => `<strong>${esc(L(status))} <bdi>${esc(num(value, 0))}</bdi></strong>`).join('');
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
    const params = query();
    const selected = select('range').value;
    const fixed = activeRange();
    if (selected === 'custom' && !fixed) return;
    if (refreshing && background) return;
    if (fixed) { params.set('from', String(fixed[0])); params.set('to', String(fixed[1])); }
    else params.set('range', selected);
    params.set('period', select('period').value);
    const stamp = ++generation;
    refreshing = true;
    if (!background) { message = 'loading'; showMessage(); }
    try {
      const data = await get<Analytics>('analytics?' + params);
      if (stamp !== generation) return;
      current = data;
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
  const unzoom = () => { zoomed = undefined; elem('reset').hidden = true; };
  select('range').addEventListener('change', () => {
    unzoom();
    elem('custom').hidden = select('range').value !== 'custom';
    if (select('range').value === 'custom' && !custom && current) { setInputDate('from', current.from); setInputDate('to', current.to); }
    void load();
  });
  elem('custom').addEventListener('submit', event => {
    event.preventDefault();
    const from = readInputDate('from'), to = readInputDate('to');
    if (!Number.isFinite(from) || !Number.isFinite(to) || from >= to) { message = 'dates_invalid'; showMessage(); return; }
    custom = [from, to]; unzoom(); void load();
  });
  select('node').addEventListener('change', () => { liveHistory = []; void load(); });
  select('period').addEventListener('change', () => { void load(); });
  select('mode').addEventListener('change', draw);
  select('history-mode').addEventListener('change', drawResources);
  elem('reset').addEventListener('click', () => { unzoom(); void load(); });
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
      const idx = +(recheckBtn.dataset.recheck || -1);
      const domain = recheckBtn.dataset.domain;
      if (!domain) return;
      await busy(recheckBtn, async () => {
        const res = await post<{ classification?: string; probe_status?: string; status?: string }>('discovery/probe', { domain, save: true });
        const st = res.classification || res.probe_status || res.status || '';
        if (idx >= 0 && domRows[idx]) {
          domRows[idx].probe_status = st || domRows[idx].probe_status;
          drawDomainsTable();
        }
        toast(domain + (st ? ': ' + st : ' probed'));
      }).catch(fail);
      return;
    }
    const excludeBtn = target.closest<HTMLButtonElement>('[data-exclude]');
    if (excludeBtn) {
      const domain = excludeBtn.dataset.exclude;
      const group_id = +(excludeBtn.dataset.gid || 0);
      if (!domain || !group_id) return;
      if (!await confirmBox('Exclude ' + domain + '?', 'Add ' + domain + ' to the exclusion list of ' + groupName(group_id) + ' so it resolves DIRECT.', 'Exclude', false)) return;
      await busy(excludeBtn, async () => {
        await post('discovery/review', { action: 'exclude_from_group', group_id, domain });
        toast('Excluded ' + domain + ' from ' + groupName(group_id));
        await loadDomains(false);
      }).catch(fail);
      return;
    }
    const button = target.closest<HTMLButtonElement>('[data-bypass]');
    const domain = button?.dataset.bypass;
    if (!button || !domain || button.disabled) return;
    if (!await confirmBox(t('analytics.bypass_confirm', { domain }), L('bypass_desc'), L('bypass'), false)) return;
    button.disabled = true;
    try {
      await post('discovery/review', { action: 'global_bypass', domain });
      toast(L('bypass_done'));
      await loadDomains(false);
    } catch (error) {
      button.disabled = false;
      fail(error);
    }
  });
  window.addEventListener('dns-ui:lang', () => {
    configureDateInputs();
    drawNodeOptions();
    draw();
  });
  new MutationObserver(draw).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme', 'style'] });
  void load();
  window.setInterval(() => { if (!document.hidden) void load(true); }, 60000);
  window.setInterval(() => { void loadLive(); }, 5000);
});
