import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const path = rel => fileURLToPath(new URL(rel, import.meta.url));
const bundle = await build({
  stdin: {
    resolveDir: path('../src/'),
    contents: `export * from './pages/analytics';
      export { AnalyticsChart } from './analytics-chart';
      export { en } from './i18n/en';
      export { fa } from './i18n/fa';
      export { setLang } from './i18n';`,
  },
  bundle: true, write: false, format: 'esm', platform: 'neutral', target: 'es2020',
});
// Leave the page waiting for DOMContentLoaded. Exercise its real renderers and dictionaries.
Object.defineProperty(globalThis, 'localStorage', { value: { getItem() { return null; }, setItem() {} }, configurable: true });
globalThis.document = {
  readyState: 'loading', addEventListener() {}, querySelectorAll: () => [], getElementById: () => null,
  documentElement: { style: { removeProperty() {}, setProperty() {} }, setAttribute() {} },
};
globalThis.window = { matchMedia: () => ({ addEventListener() {} }), addEventListener() {}, dispatchEvent() {} };
globalThis.CustomEvent ??= class extends Event {};
const ui = await import('data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].text).toString('base64'));
const plain = html => html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();

// Give the real chart a canvas and keyboard focus without a browser.
function chartAtFirstPoint(t, data, mode = 'area') {
  const draws = [];
  const ctx = new Proxy({}, { get: (_, method) => (...args) => draws.push([method, ...args]) });
  const nodes = [];
  document.createElement = () => Object.assign(new EventTarget(), {
    style: {}, clientWidth: 400, clientHeight: 180, setAttribute() {}, toggleAttribute() {}, getContext: () => ctx,
  });
  globalThis.ResizeObserver = class { observe() {} };
  globalThis.getComputedStyle = () => ({ getPropertyValue: () => '' });
  t.after(() => { delete document.createElement; delete globalThis.ResizeObserver; delete globalThis.getComputedStyle; });
  const chart = new ui.AnalyticsChart({ replaceChildren: (...children) => nodes.push(...children) });
  chart.render({ ...data, mode, stack: true, format: n => n + ' B', time: () => '12:00', title: '', empty: '' });
  const [canvas, tooltip, legend] = nodes;
  draws.length = 0;
  canvas.dispatchEvent(Object.assign(new Event('keydown'), { key: 'ArrowRight' }));
  return { tooltip: tooltip.innerHTML, legend: legend.innerHTML, draws };
}

const transport_summary = {
  direct_bytes: 300, direct_up: 100, direct_down: 200, direct_conns: 7,
  xray_bytes: 200, xray_conns: 0, wattunnel_bytes: 500, wattunnel_conns: 18,
};
const cost = [
  { label: 'Foreign Direct', via_xray: false, total: 240 },
  { label: 'Iran Direct', via_xray: false, total: 60 },
  { label: 'edge', via_xray: true, total: 200 },
  { label: '"><img src=x onerror=alert(1)>', transport: 'wattunnel', via_xray: true, total: 500 },
];

test('transport cards use summary bytes, percentages and measured connection counts', () => {
  const html = ui.renderTransportCards({ transport_summary, cost: [] });
  assert.match(plain(html), /Direct 30% 300 B .*7\b.*Xray 20% 200 B .*0\b.*WatTunnel 50% 500 B .*18\b/);
  assert.match(html, /dir="ltr">50%/);
});

test('legacy cost rows aggregate by via_xray unless explicit transport takes precedence', () => {
  const html = ui.renderTransportCards({ cost });
  assert.match(plain(html), /Direct 30% 300 B .*—.*Xray 20% 200 B .*—.*WatTunnel 50% 500 B .*—/);
  assert.doesNotMatch(html, /<img/);
});

test('empty payloads and measured zero traffic never invent a positive share', () => {
  for (const data of [{}, { transport_summary: {} }, { transport_summary: { direct_bytes: 0, direct_conns: 0 }, cost }]) {
    const html = ui.renderTransportCards(data);
    assert.doesNotMatch(html, /NaN|Infinity|undefined|[1-9]\d*%|[1-9]\d* B/);
    assert.match(plain(html), /Direct.*Xray.*WatTunnel/);
  }
  assert.match(plain(ui.renderTransportCards({ transport_summary: {} })), /—/);
});

test('legacy Direct and Xray costs leave WatTunnel unknown and suppress all shares', () => {
  const cost = [{ label: 'Foreign Direct', via_xray: false, total: 700 }, { label: 'edge', via_xray: true, total: 300 }];
  const cards = plain(ui.renderTransportCards({ cost }));
  assert.match(cards, /Direct — 700 B .*Xray — 300 B .*WatTunnel — —/);
  assert.doesNotMatch(cards, /%/);
  assert.match(plain(ui.renderTransportROI({ cost, cost_roi: { expensive_bytes: 300 } })), /Iran direct 1x — .*WatTunnel 1x —/i);
});

test('partial summaries suppress shares without concealing measured bytes', () => {
  const data = { transport_summary: { direct_bytes: 200, xray_bytes: 100, wattunnel_bytes: null } };
  assert.match(plain(ui.renderTransportCards(data)), /Direct — 200 B .*Xray — 100 B .*WatTunnel — —/);
});

test('partial summaries require measured tunnel bytes for Iran direct unless the row is explicit', () => {
  const partial = { direct_bytes: 200, xray_bytes: 100, wattunnel_bytes: null };
  const data = { transport_summary: partial, cost_roi: { expensive_bytes: 500 } };
  assert.match(plain(ui.renderTransportROI(data)), /Iran direct 1x — .*Xray 1x 100 B .*WatTunnel 1x —/i);
  assert.match(plain(ui.renderTransportROI({ ...data, cost: [cost[1]] })), /Iran direct 1x 60 B/i);
  const zero = { ...data, transport_summary: { ...partial, wattunnel_bytes: 0 } };
  assert.match(plain(ui.renderTransportCards(zero)), /WatTunnel 0% 0 B/);
  assert.match(plain(ui.renderTransportROI(zero)), /Iran direct 1x 400 B/i);
  assert.match(plain(ui.renderTransportROI({ ...zero, cost: [cost[1]] })), /Iran direct 1x 60 B/i);
});

test('missing samples show a dash and leave gaps in stacked bars and areas', t => {
  const data = {
    series: [{ label: 'WatTunnel', color: '#000' }],
    points: [{ ts: 1, values: [null] }, { ts: 2, values: [40] }, { ts: 3, values: [50] }],
  };
  const bar = chartAtFirstPoint(t, data, 'bar');
  assert.match(plain(bar.tooltip), /WatTunnel · —/);
  assert.equal(bar.draws.filter(([name]) => name === 'fillRect').length, 2);
  const area = chartAtFirstPoint(t, data);
  assert.match(plain(area.tooltip), /WatTunnel · —/);
  const stroke = area.draws.findIndex(([name]) => name === 'closePath');
  const start = area.draws.slice(0, stroke).findLast(([name]) => name === 'moveTo');
  assert.ok(start[1] > 100, 'the filled area should begin at the second timestamp');
});

test('outbound timeline orders buckets and distinguishes missing measurements from zero', () => {
  assert.deepEqual(ui.transportPoints([
    { ts: 3, direct: 3, xray: 4, wattunnel: 5 }, { ts: 2, direct: 7, xray: 6 },
    { ts: 1, via_xray: true, total: 20 }, { ts: 1, via_xray: false, total: 8 },
    { ts: 1, via_xray: true, total: 4 }, { ts: 4, direct: 0, xray: 1, wattunnel: null },
  ]), [
    { ts: 1, values: [8, 24, null] }, { ts: 2, values: [7, 6, null] }, { ts: 3, values: [3, 4, 5] },
    { ts: 4, values: [0, 1, null] },
  ]);
});

test('outbound views share buckets and group the same labeled samples by transport or tag', () => {
  const list = [
    { ts: 2, label: 'wt:edge', transport: 'wattunnel', direct: 0, xray: 0, wattunnel: 40, total: 40 },
    { ts: 1, label: 'Iran Direct', transport: 'direct', direct: 10, xray: 0, wattunnel: 0, total: 10 },
    { ts: 1, label: 'edge-1', transport: 'xray', direct: 0, xray: 30, wattunnel: 0, total: 30 },
    { ts: 1, label: 'edge-2', transport: 'xray', direct: 0, xray: 20, wattunnel: 0, total: 20 },
  ];
  const split = ui.outboundTimeline(list);
  assert.equal(split.view, 'transport');
  assert.deepEqual(split.series.map(s => s.label), ['Direct', 'Xray', 'WatTunnel']);
  assert.deepEqual(split.points, [{ ts: 1, values: [10, 50, 0] }, { ts: 2, values: [0, 0, 40] }]);
  const tags = ui.outboundTimeline(list, 'tag');
  assert.equal(tags.view, 'tag');
  assert.deepEqual(tags.series.map(s => s.label), ['wt:edge', 'edge-1', 'edge-2', 'Iran direct']);
  assert.deepEqual(tags.points, [{ ts: 1, values: [0, 30, 20, 10] }, { ts: 2, values: [40, 0, 0, 0] }]);
});

test('legacy timelines default to tags, with no synthetic WatTunnel series in either view', () => {
  const list = [{ ts: 1, via_xray: true, label: 'eu-1', total: 300 }, { ts: 1, via_xray: false, label: 'Foreign Direct', total: 700 }];
  const tags = ui.outboundTimeline(list);
  assert.equal(tags.view, 'tag');
  assert.deepEqual(tags.series.map(s => s.label), ['Foreign direct', 'eu-1']);
  const split = ui.outboundTimeline(list, 'transport');
  assert.deepEqual(split.series.map(s => s.label), ['Direct', 'Xray']);
  assert.deepEqual(split.points, [{ ts: 1, values: [700, 300] }]);
  const anonymous = ui.outboundTimeline([{ ts: 1, direct: 0, xray: 4, wattunnel: null }], 'tag');
  assert.equal(anonymous.view, 'transport');
  assert.equal(anonymous.canTag, false);
  assert.deepEqual(anonymous.points, [{ ts: 1, values: [0, 4] }]);
});

test('tag ranking uses range totals and merges overflow with the server Other bucket', () => {
  const list = Array.from({ length: 10 }, (_, i) => ({ ts: 1, via_xray: true, label: 'tag-' + i, total: i + 1 }));
  list.push({ ts: 2, via_xray: true, label: 'tag-0', total: 20 }, { ts: 2, via_xray: true, label: 'Other', total: 100 });
  const tags = ui.outboundTimeline(list, 'tag');
  assert.deepEqual(tags.series.map(s => s.label), ['tag-0', 'tag-9', 'tag-8', 'tag-7', 'tag-6', 'tag-5', 'tag-4', 'tag-3', 'Other']);
  assert.deepEqual(tags.points, [{ ts: 1, values: [1, 10, 9, 8, 7, 6, 5, 4, 5] }, { ts: 2, values: [20, 0, 0, 0, 0, 0, 0, 0, 100] }]);
});

test('ROI separates both direct rates, Xray and WatTunnel without double counting', () => {
  const cost_roi = { expensive_bytes: 760, expensive_pct: 76, direct_foreign_bytes: 240, wattunnel_bytes: 500 };
  const rendered = plain(ui.renderTransportROI({ cost_roi, cost, transport_summary }));
  assert.match(rendered, /Foreign direct 0x 240 B/i);
  assert.match(rendered, /Iran direct 1x 60 B/i);
  assert.match(rendered, /Xray 1x 200 B/);
  assert.match(rendered, /WatTunnel 1x 500 B/);
  assert.match(rendered, /760 B.*76%/);
  const legacy = plain(ui.renderTransportROI({ cost: cost.slice(0, 3), cost_roi: { expensive_bytes: 260, direct_foreign_bytes: 240 } }));
  assert.match(legacy, /Xray 1x 200 B/);
  assert.doesNotMatch(legacy, /NaN|undefined|Infinity/);
});

test('missing cost bytes stay unknown in rows, directional hints and relative bars', () => {
  const html = ui.renderCostRows([cost[0], { label: 'wt:edge', total: null, up: 0, down: null }]);
  assert.match(plain(html), /Foreign direct 240 B WatTunnel · wt:edge —/);
  assert.match(html, /Upload 0 B · Download —/);
  assert.doesNotMatch(html, /width:100%/);
});

test('cost labels remain escaped and arbitrary values cannot enter style attributes', () => {
  const html = ui.renderCostRows([...cost, { label: 'bad', total: '1"><svg onload=alert(1)>' }]);
  assert.match(html, /&lt;img/);
  assert.doesNotMatch(html, /<img|<svg|NaN|undefined/);
});

test('Persian cost rows isolate escaped outbound tags separately from transport labels', () => {
  try {
    ui.setLang('fa');
    const html = ui.renderCostRows([
      { label: 'wt:eu-1/<test>', transport: 'wattunnel', total: 40 },
      { label: 'exit:01/gb', transport: 'xray', total: 80 },
    ]);
    assert.match(html, /WatTunnel · <bdi dir="ltr">wt:eu-1\/&lt;test&gt;<\/bdi>/);
    assert.match(html, /Xray · <bdi dir="ltr">exit:01\/gb<\/bdi>/);
  } finally { ui.setLang('en'); }
});

test('Persian outbound legends and tooltips isolate technical tags and numeric units', t => {
  try {
    ui.setLang('fa');
    const data = ui.outboundTimeline([
      { ts: 1, label: 'wt:edge-1/<eu>', transport: 'wattunnel', total: 54 },
      { ts: 1, label: 'Iran Direct', transport: 'direct', total: 20 },
    ], 'tag');
    const { legend, tooltip } = chartAtFirstPoint(t, data);
    for (const html of [legend, tooltip]) {
      assert.match(html, /<bdi dir="ltr">wt:edge-1\/&lt;eu&gt;<\/bdi>/);
      assert.match(html, /مستقیم ایران/);
      assert.doesNotMatch(html, /dir="ltr">مستقیم/);
    }
    assert.match(tooltip, /<bdi dir="ltr">54 B<\/bdi>/);
    assert.match(tooltip, /<bdi dir="ltr">20 B<\/bdi>/);
  } finally { ui.setLang('en'); }
});

test('transport tooltip byte counts use explicit LTR isolation', t => {
  const data = ui.outboundTimeline([{ ts: 1, direct: 100, xray: 0, wattunnel: 50 }]);
  const { tooltip } = chartAtFirstPoint(t, data);
  assert.match(tooltip, /<bdi dir="ltr">100 B<\/bdi>/);
  assert.match(tooltip, /<bdi dir="ltr">0 B<\/bdi>/);
});

test('EN and FA have matching keys and placeholders, with RTL cards and LTR numbers', () => {
  assert.ok(ui.en['analytics.transport_split']);
  for (const key of ['outbound_group', 'outbound_transport', 'outbound_tag', 'outbound_transport_hint', 'outbound_tag_hint']) {
    assert.ok(ui.en['analytics.' + key] && ui.fa['analytics.' + key]);
  }
  assert.deepEqual(Object.keys(ui.en).sort(), Object.keys(ui.fa).sort());
  const placeholders = value => (value.match(/\{[\w]+\}/g) || []).sort();
  for (const [key, value] of Object.entries(ui.en)) {
    assert.deepEqual(placeholders(value), placeholders(ui.fa[key]), key);
    if (key.startsWith('analytics.')) assert.ok(value.trim() && ui.fa[key].trim(), key);
  }
  try {
    ui.setLang('fa');
    assert.equal(document.documentElement.dir, 'rtl');
    const html = ui.renderTransportCards({ transport_summary });
    assert.match(html, /مستقیم/);
    assert.match(html, /dir="ltr">500 B/);
    assert.doesNotMatch(html, /analytics\./);
  } finally { ui.setLang('en'); }
});

test('dashboard exposes four WatTunnel metrics and a 180 second handshake threshold', () => {
  const { panels } = JSON.parse(readFileSync(path('../../deploy/grafana/dns-ui-dashboard.json'), 'utf8'));
  assert.equal(new Set(panels.map(p => p.id)).size, panels.length);
  assert.ok(panels.some(p => p.type === 'row' && p.title === 'WatTunnel Observability'));
  for (const name of ['up', 'rtt_ms', 'loss_pct', 'wg_handshake_age_sec']) {
    const panel = panels.find(p => p.targets?.some(t => t.expr === 'dnsui_wattunnel_' + name));
    assert.equal(panel?.type, name === 'up' ? 'stat' : 'timeseries', name);
    if (name === 'wg_handshake_age_sec') assert.ok(panel.fieldConfig.defaults.thresholds.steps.some(s => s.value === 180));
  }
});

test('hardening dry run is read-only and repeat application preserves unrelated options', t => {
  const script = path('../../deploy/harden-monitoring.sh');
  assert.ok(existsSync(script));
  const root = mkdtempSync(tmpdir() + '/dnsui-monitor-');
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const dir of ['default', 'grafana']) mkdirSync(root + '/etc/' + dir, { recursive: true });
  const prom = root + '/etc/default/prometheus';
  const graf = root + '/etc/grafana/grafana.ini';
  writeFileSync(prom, 'ARGS="--config.file=/srv/prom.yml --web.listen-address=:9090 --storage.tsdb.retention.time 7d"\n');
  writeFileSync(graf, '[server]\nhttp_addr = 0.0.0.0\n;http_port = 4000\n[users]\nallow_sign_up = true\n[auth]\nenabled = true\n');
  const read = () => [prom, graf].map(f => readFileSync(f, 'utf8'));
  const run = (...args) => execFileSync('bash', [script, '--offline-root', root, ...args], { encoding: 'utf8' });
  const before = read();
  assert.match(run('--dry-run'), /127\.0\.0\.1:9090/);
  assert.deepEqual(read(), before);
  run();
  const after = read();
  assert.match(after[0], /--config.file=\/srv\/prom.yml/);
  assert.match(after[0], /--web.listen-address=127\.0\.0\.1:9090/);
  assert.match(after[0], /--storage.tsdb.retention.time=30d/);
  assert.match(after[0], /--storage.tsdb.retention.size=5GB/);
  assert.doesNotMatch(after[0], /7d|=:9090/);
  assert.match(after[1], /http_addr = 127\.0\.0\.1/);
  assert.match(after[1], /^http_port = 3000$/m);
  assert.match(after[1], /allow_sign_up = false/);
  assert.match(after[1], /\[auth\]\nenabled = true/);
  run();
  assert.deepEqual(read(), after);
});

test('Telegram routing covers all eight alert conditions, including down and stale tunnels', () => {
  const file = path('../../deploy/grafana/telegram-alerts.yml');
  assert.ok(existsSync(file));
  const spec = readFileSync(file, 'utf8');
  const expressions = [...spec.matchAll(/^\s+expr: (.*)$/gm)].map(m => m[1]);
  assert.equal(expressions.length, 8);
  for (const query of [
    'dnsui_node_up == 0', 'dnsui_node_cpu_percent > 85', 'dnsui_node_ram_percent > 85',
    'dnsui_node_disk_percent > 85', 'increase(dnsui_logs_dropped_total[5m]) > 0',
    'dnsui_pgxpool_acquired_conns / dnsui_pgxpool_max_conns > 0.85',
    'dnsui_wattunnel_up == 0', 'dnsui_wattunnel_wg_handshake_age_sec > 180',
  ]) assert.ok(expressions.some(expr => expr.includes(query)), query);
  assert.match(spec, /telegram/i);
});

test('unsafe defaults abort before either file changes and never execute shell input', t => {
  const script = path('../../deploy/harden-monitoring.sh');
  assert.ok(existsSync(script));
  const root = mkdtempSync(tmpdir() + '/dnsui-invalid-');
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const dir of ['default', 'grafana']) mkdirSync(root + '/etc/' + dir, { recursive: true });
  const prom = root + '/etc/default/prometheus';
  const graf = root + '/etc/grafana/grafana.ini';
  const config = 'ARGS="$(touch ' + root + '/unexpected)"\n';
  writeFileSync(prom, config);
  writeFileSync(graf, '[users]\n');
  assert.throws(() => execFileSync('bash', [script, '--offline-root', root], { stdio: 'pipe' }));
  assert.equal(existsSync(root + '/unexpected'), false);
  assert.equal(readFileSync(prom, 'utf8'), config);
  assert.equal(readFileSync(graf, 'utf8'), '[users]\n');
});

test('mixed-version buckets prefer split values and legacy WatTunnel tags keep their own share', () => {
  assert.deepEqual(ui.transportPoints([{ ts: 1, total: 60, direct: 10, xray: 20, wattunnel: 30 }]),
    [{ ts: 1, values: [10, 20, 30] }]);
  const cards = ui.renderTransportCards({ cost: [
    { label: 'Foreign Direct', via_xray: false, total: 0 },
    { label: 'wt:edge', via_xray: true, total: 30 },
    { label: 'WatTunnel', via_xray: false, total: 20 },
    { label: 'wt:other', transport: 'xray', via_xray: true, total: 50 },
  ] });
  assert.match(plain(cards), /Xray 50% 50 B.*WatTunnel 50% 50 B/);
});
