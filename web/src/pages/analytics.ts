import { $, bytes, confirmBox, esc, get, post, start, toast } from '../common';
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
interface Domain extends Volume { dest: string; node_id: number; group_id: number; via_xray: boolean; bypassed: boolean }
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

  const nodeName = (id: number) => {
    const node = current?.nodes.find(node => node.id === id);
    return node?.local ? L('panel') : node?.name || '#' + id;
  };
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
    elem('domain-chart').innerHTML = bars(a.domains.slice(0, 8).map(item => ({ label: item.dest, value: item.total })), gb);
    elem('domains').innerHTML = a.domains.map(row => `<tr><td class="mono" dir="ltr">${esc(row.dest)}</td><td>${esc(nodeName(row.node_id))}</td>
      <td class="mono money"><bdi>${esc(gb(row.up))}</bdi></td><td class="mono money"><bdi>${esc(gb(row.down))}</bdi></td><td class="mono money"><bdi>${esc(gb(row.total))}</bdi></td>
      <td><span class="analytics-badge">${esc(L(row.via_xray ? 'via_xray' : 'direct'))}</span></td>
      <td>${domainRule(row.dest) ? `<button type="button" class="btn" data-bypass="${esc(row.dest)}"${row.bypassed ? ' disabled' : ''}>${esc(L(row.bypassed ? 'bypassed' : 'bypass'))}</button>` : '—'}</td></tr>`).join('');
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
  elem('domains').addEventListener('click', async event => {
    const button = (event.target as HTMLElement).closest<HTMLButtonElement>('[data-bypass]');
    const domain = button?.dataset.bypass;
    if (!button || !domain || button.disabled) return;
    if (!await confirmBox(t('analytics.bypass_confirm', { domain }), L('bypass_desc'), L('bypass'), false)) return;
    button.disabled = true;
    try { await post('analytics/bypass', { domain }); toast(L('bypass_done')); await load(); }
    catch (error) { button.disabled = false; toast(String((error as Error).message), 'err'); }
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
