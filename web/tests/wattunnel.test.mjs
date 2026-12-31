import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const read = rel => readFileSync(new URL(rel, import.meta.url), 'utf8');

// Bundle the real WatTunnel helpers and i18n dictionaries.
const bundle = await build({
  stdin: {
    resolveDir: fileURLToPath(new URL('../src/', import.meta.url)),
    contents: `export * from './pages/wattunnel';
      export { setLang, t } from './i18n';
      export { wattunnelEn, wattunnelFa } from './i18n/wattunnel';`,
  },
  bundle: true,
  write: false,
  format: 'esm',
  platform: 'neutral',
  target: 'es2020',
});

const root = { style: { removeProperty() {}, setProperty() {} }, setAttribute() {} };
Object.defineProperty(globalThis, 'localStorage', {
  value: { getItem() { return null; }, setItem() {}, removeItem() {} },
  configurable: true,
});
globalThis.document = {
  documentElement: root,
  getElementById: () => null,
  querySelectorAll: () => [],
};
globalThis.window = {
  matchMedia: () => ({ addEventListener() {} }),
  addEventListener() {},
  dispatchEvent() {},
};
globalThis.CustomEvent ??= class extends Event {};

const wt = await import('data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].text).toString('base64'));

test('i18n key parity, non-empty values, and placeholder parity between EN and FA', () => {
  const enKeys = Object.keys(wt.wattunnelEn).sort();
  const faKeys = Object.keys(wt.wattunnelFa).sort();
  assert.deepEqual(enKeys, faKeys, 'EN and FA must define the exact same WatTunnel keys');
  assert.ok(enKeys.length > 180, 'WatTunnel i18n dictionary should be comprehensive');
  assert.equal(wt.wattunnelEn['nav.wattunnel'], 'WatTunnel');
  assert.equal(wt.wattunnelFa['nav.wattunnel'], 'WatTunnel');

  const placeholders = str => [...str.matchAll(/\{([a-z0-9_]+)\}/gi)].map(m => m[1]).sort();
  for (const k of enKeys) {
    assert.ok(wt.wattunnelEn[k].trim().length > 0, `empty EN value for ${k}`);
    assert.ok(wt.wattunnelFa[k].trim().length > 0, `empty FA value for ${k}`);
    assert.deepEqual(placeholders(wt.wattunnelEn[k]), placeholders(wt.wattunnelFa[k]), `placeholder mismatch for ${k}`);
  }

  // Every data-i18n key used in wattunnel.html exists in the merged dictionaries.
  const html = read('../pages/wattunnel.html');
  const commonEn = read('../src/i18n/en.ts');
  for (const m of html.matchAll(/data-i18n(?:-\w+)?="([^"]+)"/g)) {
    const key = m[1];
    assert.ok(
      Object.prototype.hasOwnProperty.call(wt.wattunnelEn, key) || commonEn.includes(`'${key}'`),
      `missing i18n key referenced in wattunnel.html: ${key}`,
    );
  }
});

test('unavailable and unmeasured metrics never fabricate numbers', () => {
  try {
    wt.setLang('en');
    assert.equal(wt.formatLatencyMs(null), '—');
    assert.equal(wt.formatLatencyMs(undefined), '—');
    assert.equal(wt.formatLatencyMs(0), '—');
    assert.equal(wt.formatLatencyMs(-5), '—');
    assert.equal(wt.formatLatencyMs(42, false), '—');
    assert.equal(wt.formatLatencyMs(42.4, true), '42 ms');
    assert.equal(wt.formatLatencyMs(4.25, true), '4.3 ms');

    assert.equal(wt.formatPacketLoss(0, false), '—');
    assert.equal(wt.formatPacketLoss(null, true), '—');
    assert.equal(wt.formatPacketLoss(-1, true), '—');
    assert.equal(wt.formatPacketLoss(0, true), '0.0%');
    assert.equal(wt.formatPacketLoss(0.05, true), '0.05%');
    assert.equal(wt.formatPacketLoss(1.4, true), '1.4%');

    assert.equal(wt.formatThroughputBps(0, false), '—');
    assert.equal(wt.formatThroughputBps(null, true), '—');
    assert.equal(wt.formatThroughputBps(-10, true), '—');
    assert.equal(wt.formatThroughputBps(1500000, true), '1.5 MB/s');

    assert.equal(wt.formatTrafficPair(null, null, true), '—');
    assert.equal(wt.formatTrafficPair(100, 200, false), '—');
    assert.equal(wt.formatTrafficPair(2000, 5000, true), '↑ 2.0 KB / ↓ 5.0 KB');

    assert.deepEqual(wt.formatExitIP(''), { value: 'Unavailable', available: false });
    assert.deepEqual(wt.formatExitIP(undefined), { value: 'Unavailable', available: false });
    assert.deepEqual(wt.formatExitIP(' 203.0.113.5 '), { value: '203.0.113.5', available: true });

    assert.equal(wt.formatCpuRam(null), '—');
    assert.equal(wt.formatCpuRam({ cpu_pct: 12, mem_used: 0, mem_total: 0 }), '—');
    assert.equal(wt.formatCpuRam({ cpu_pct: 24.6, mem_used: 512, mem_total: 1024 }), '25% / 50%');

    wt.setLang('fa');
    assert.equal(root.dir, 'rtl');
    assert.deepEqual(wt.formatExitIP(''), { value: 'ناموجود', available: false });
  } finally {
    wt.setLang('en');
  }
});

test('sparkline SVG never fabricates values when fewer than 2 real samples exist', () => {
  for (const input of [null, undefined, [], [42], [0, -5, Number.NaN, Infinity]]) {
    const svg = wt.renderSparklineSVG(input);
    assert.match(svg, /data-spark-empty="1"/, `expected empty sparkline indicator for ${JSON.stringify(input)}`);
    assert.doesNotMatch(svg, /<path /, 'must not draw a fabricated data path');
  }

  const liveSvg = wt.renderSparklineSVG([38, 44, 41, 52]);
  assert.match(liveSvg, /data-spark-points="4"/);
  assert.match(liveSvg, /<path d="M0 /);
  assert.match(liveSvg, /<circle /);
  assert.doesNotMatch(liveSvg, /data-spark-empty/);

  // Filters invalid readings out of mixed arrays; only 1 valid -> empty indicator
  const filteredSingle = wt.renderSparklineSVG([0, -1, 25, Number.NaN]);
  assert.match(filteredSingle, /data-spark-empty="1"/);
});

test('quick-switch payload preserves all existing tunnel settings and advanced options', () => {
  const existingTunnel = {
    id: 7,
    name: 'Tehran-DE',
    purpose: 'edge_traffic',
    enabled: true,
    entry_node_id: 2,
    exit_node_id: 5,
    carrier: 'wss',
    reverse_mode: true,
    bond_mode: 'adaptive',
    transport_port: 8443,
    local_bind_port: 18080,
    metrics_port: 19090,
    wg_listen_port: 51821,
    wg_mtu: 1380,
    advanced: {
      preset: 'mci',
      sni: 'cdn.example.com',
      host: 'ws.example.com',
      path: '/stream',
      fingerprint: 'chrome',
      fake_sni: 'mci.ir',
      custom_flag: 'keep-me',
    },
  };

  // Switching preset preserves carrier and all other advanced keys
  const presetSwitch = wt.buildQuickSwitchPayload(existingTunnel, { preset: 'blackout' });
  assert.equal(presetSwitch.carrier, 'wss');
  assert.equal(presetSwitch.reverse_mode, true);
  assert.equal(presetSwitch.bond_mode, 'adaptive');
  assert.equal(presetSwitch.transport_port, 8443);
  assert.equal(presetSwitch.wg_mtu, 1380);
  assert.deepEqual(presetSwitch.advanced, {
    preset: 'blackout',
    sni: 'cdn.example.com',
    host: 'ws.example.com',
    path: '/stream',
    fingerprint: 'chrome',
    fake_sni: 'mci.ir',
    custom_flag: 'keep-me',
  });

  // Clearing preset removes only preset while preserving all other advanced options
  const clearPreset = wt.buildQuickSwitchPayload(existingTunnel, { preset: '' });
  assert.equal('preset' in clearPreset.advanced, false);
  assert.equal(clearPreset.advanced.sni, 'cdn.example.com');
  assert.equal(clearPreset.advanced.custom_flag, 'keep-me');

  // Switching carrier preserves preset and all advanced options
  const carrierSwitch = wt.buildQuickSwitchPayload(existingTunnel, { carrier: 'grpc' });
  assert.equal(carrierSwitch.carrier, 'grpc');
  assert.equal(carrierSwitch.advanced.preset, 'mci');
  assert.equal(carrierSwitch.advanced.path, '/stream');
  assert.equal(carrierSwitch.advanced.fingerprint, 'chrome');

  // Management tunnel quick-switch locks entry_node_id to 0, clears bond_mode, and omits wg_mtu
  const mgmtTunnel = {
    ...existingTunnel,
    purpose: 'mgmt',
    entry_node_id: 99,
    bond_mode: 'balanced',
  };
  const mgmtSwitch = wt.buildQuickSwitchPayload(mgmtTunnel, { carrier: 'tls' });
  assert.equal(mgmtSwitch.entry_node_id, 0);
  assert.equal(mgmtSwitch.bond_mode, '');
  assert.equal('wg_mtu' in mgmtSwitch, false);
  assert.equal(mgmtSwitch.carrier, 'tls');
  assert.equal(mgmtSwitch.advanced.sni, 'cdn.example.com');
});

test('speedtest parser, preflight fix helper, handshake age, and log filter behave strictly', () => {
  wt.setLang('en');
  assert.equal(wt.parseSpeedtestResult(null).ok, false);
  assert.equal(wt.parseSpeedtestResult({ error: 'timed out' }).ok, false);
  assert.equal(wt.parseSpeedtestResult({ error: 'timed out' }).error, 'timed out');

  const sp = wt.parseSpeedtestResult({ mbps: 84.5, duration_ms: 1200, bytes: 12582912, dir: 'down' });
  assert.equal(sp.ok, true);
  assert.equal(sp.mbps, 84.5);
  assert.equal(sp.durationMs, 1200);
  assert.equal(sp.bytesTotal, 12582912);

  // Derived Mbps from real bytes + duration_s when mbps field omitted
  const derived = wt.parseSpeedtestResult({ bytes: 10_000_000, duration_s: 2, dir: 'up' });
  assert.equal(derived.ok, true);
  assert.equal(derived.mbps, 40);
  assert.equal(derived.durationMs, 2000);

  assert.equal(wt.needsPreflightFix({ ok: true, has_wg: true, has_ip: true, has_nft: true }), false);
  assert.equal(wt.needsPreflightFix({ ok: false, has_wg: false }), true);
  assert.equal(wt.needsPreflightFix({ ok: false, errors: ['wg unavailable'] }), true);
  assert.match(wt.WG_PREFLIGHT_FIX_CMD, /wireguard-tools/);

  assert.equal(wt.formatHandshakeAge(-1, 0), 'Never');
  assert.equal(wt.formatHandshakeAge(45, 1700000000), '45 s ago');

  const lines = [
    { ts: 1000, tunnel: 'dnswt0', line: 'connected via wss' },
    { ts: 2000, tunnel: 'dnswt0', line: 'retrans timeout on peer' },
  ];
  assert.equal(wt.filterLogLines(lines, '').length, 2);
  assert.equal(wt.filterLogLines(lines, 'WSS').length, 1);
  assert.equal(wt.filterLogLines(lines, 'missing').length, 0);

  assert.equal(wt.formatCheckDetail(null), '');
  assert.equal(wt.formatCheckDetail('ok'), 'ok');
  assert.equal(wt.formatCheckDetail({ installed: true, version: 'v5.0.2' }), 'installed=true · version=v5.0.2');
  assert.doesNotMatch(wt.formatCheckDetail({ nested: { ok: true } }), /\[object Object\]/);
});

test('tunnel payload builder enforces backend API contract for edge_traffic and mgmt', () => {
  const edgePayload = wt.buildTunnelPayload({
    name: '  Tehran-Germany ',
    enabled: true,
    purpose: 'edge_traffic',
    entry_node_id: 2,
    exit_node_id: 5,
    carrier: 'wss',
    reverse_mode: true,
    bond_mode: 'adaptive',
    transport_port: 8443,
    wg_mtu: 1360,
    preset: 'mci',
    sni: 'cdn.example.com',
    host: '',
    path: '/tunnel',
    fingerprint: 'chrome',
    fake_sni: 'mci.ir',
    auto_enable_roles: true,
  });
  assert.deepEqual(edgePayload, {
    name: 'Tehran-Germany',
    enabled: true,
    purpose: 'edge_traffic',
    entry_node_id: 2,
    exit_node_id: 5,
    carrier: 'wss',
    reverse_mode: true,
    bond_mode: 'adaptive',
    transport_port: 8443,
    wg_mtu: 1360,
    auto_enable_roles: true,
    advanced: {
      preset: 'mci',
      sni: 'cdn.example.com',
      path: '/tunnel',
      fingerprint: 'chrome',
      fake_sni: 'mci.ir',
    },
  });

  // Management tunnels must lock entry_node_id to 0, clear bond_mode, and omit wg_mtu.
  const mgmtPayload = wt.buildTunnelPayload({
    name: 'Mgmt-DE',
    enabled: true,
    purpose: 'mgmt',
    entry_node_id: 99,
    exit_node_id: 5,
    carrier: 'tls',
    reverse_mode: false,
    bond_mode: 'balanced',
    transport_port: 0,
    wg_mtu: 1380,
    preset: '',
    sni: '',
    host: '',
    path: '',
    fingerprint: '',
    fake_sni: '',
  });
  assert.deepEqual(mgmtPayload, {
    name: 'Mgmt-DE',
    enabled: true,
    purpose: 'mgmt',
    entry_node_id: 0,
    exit_node_id: 5,
    carrier: 'tls',
    reverse_mode: false,
    bond_mode: '',
    transport_port: 0,
    advanced: {},
  });
  assert.equal('wg_mtu' in mgmtPayload, false);
});

test('deploy stages renderer displays real stages, escapes errors, and provides recovery hints', () => {
  const html = wt.renderDeployStagesHTML(
    [
      { stage: 'validate_nodes', status: 'ok', duration_ms: 12 },
      { stage: 'wg_handshake', status: 'failed', duration_ms: 25010, message: '<no handshake>' },
      { stage: 'rollback', status: 'ok', duration_ms: 180 },
    ],
    'wg_handshake: <timeout>',
  );
  assert.match(html, /Validate Nodes &amp; Roles/);
  assert.match(html, /Verify WireGuard Handshake/);
  assert.match(html, /Automatic Rollback/);
  assert.match(html, /25010 ms/);
  assert.match(html, /&lt;no handshake&gt;/);
  assert.match(html, /&lt;timeout&gt;/);
  assert.doesNotMatch(html, /<no handshake>|<timeout>/);
  assert.match(html, /Recovery Hint/);
  assert.match(html, /WireGuard UDP forwarding/);
});

test('WatTunnel route, navigation, HTML structure, and build output are wired properly', () => {
  const webGo = read('../../internal/panel/web.go');
  assert.match(webGo, /"\/wattunnel":\s*"wattunnel\.html"/);
  assert.match(webGo, /"\/wattunnel":\s*true/);

  const commonTs = read('../src/common.ts');
  assert.match(commonTs, /\['wattunnel',\s*'i-wattunnel',\s*'wattunnel'\]/);
  assert.match(commonTs, /id="i-wattunnel"/);

  const html = read('../pages/wattunnel.html');
  assert.match(html, /data-rail="wattunnel"/);
  assert.match(html, /assets\/js\/wattunnel\.js/);
  for (const tab of ['overview', 'tunnels', 'exits', 'diagnostics', 'core']) {
    assert.ok(html.includes(`data-tab="${tab}"`), `tab ${tab} present`);
    assert.ok(html.includes(`data-pane="${tab}"`), `pane ${tab} present`);
  }
  for (const id of [
    'wt-kpi-ribbon',
    'ov-tunnels-grid',
    'wt-qs-pop',
    'm-inspect',
    'ins-tabs',
    'd-full-run',
    'd-speed-run',
    'c-install-all',
  ]) {
    assert.ok(html.includes(`id="${id}"`), `Ops Console element #${id} present`);
  }

  // Verify mixed-L7 WatTunnel filtering in dns.ts
  const dnsTs = read('../src/pages/dns.ts');
  assert.match(dnsTs, /targetSet\.has\(t\.entry_node_id\)/);

  const distHtmlPath = fileURLToPath(new URL('../../internal/webui/dist/wattunnel.html', import.meta.url));
  assert.ok(existsSync(distHtmlPath), 'npm run build must generate internal/webui/dist/wattunnel.html');
  const distHtml = readFileSync(distHtmlPath, 'utf8');
  assert.match(distHtml, /type="module" src="assets\/versioned\/wattunnel-[^"]+\.js"/);
});

test('i18n defines EN and FA keys for history sparkline, bonded leg toggle, and transport benchmark', () => {
  const requiredKeys = [
    'wt.card.spark_unavailable',
    'wt.legs.title',
    'wt.legs.ports_label',
    'wt.legs.active',
    'wt.legs.muted',
    'wt.legs.mute',
    'wt.legs.unmute',
    'wt.legs.toast_muted',
    'wt.legs.toast_unmuted',
    'wt.diag.bench_title',
    'wt.diag.bench_subtitle',
    'wt.diag.bench_node',
    'wt.diag.bench_tunnel',
    'wt.diag.bench_tunnel_auto',
    'wt.diag.bench_mb',
    'wt.diag.bench_run',
    'wt.diag.bench_running',
    'wt.diag.bench_empty',
    'wt.diag.bench_no_nodes',
    'wt.diag.bench_col_transport',
    'wt.diag.bench_col_status',
    'wt.diag.bench_col_rtt',
    'wt.diag.bench_col_throughput',
    'wt.diag.bench_col_exit_ip',
    'wt.diag.bench_col_notes',
    'wt.diag.bench_available',
    'wt.diag.bench_unavailable',
    'wt.diag.bench_meta',
  ];
  for (const k of requiredKeys) {
    assert.ok(Object.prototype.hasOwnProperty.call(wt.wattunnelEn, k), `missing EN key ${k}`);
    assert.ok(Object.prototype.hasOwnProperty.call(wt.wattunnelFa, k), `missing FA key ${k}`);
  }
});

test('Diagnostics tab HTML includes Transport Benchmark section and controls', () => {
  const html = read('../pages/wattunnel.html');
  const diagStart = html.indexOf('data-pane="diagnostics"');
  const coreStart = html.indexOf('data-pane="core"');
  assert.ok(diagStart > 0 && coreStart > diagStart, 'diagnostics pane should precede core pane');
  const diagHtml = html.slice(diagStart, coreStart);
  for (const id of [
    'd-bench-sec',
    'd-bench-node',
    'd-bench-tunnel',
    'd-bench-mb',
    'd-bench-run',
    'd-bench-pill',
    'd-bench-body',
  ]) {
    assert.ok(diagHtml.includes(`id="${id}"`), `Diagnostics tab must contain #${id}`);
  }
});

test('history sparkline seeding uses real /history samples and never fabricates points', () => {
  assert.equal(typeof wt.extractHistoryRttSamples, 'function');
  assert.equal(typeof wt.mergeHistorySamples, 'function');

  // Empty or invalid responses produce zero points (never synthetic placeholders)
  assert.deepEqual(wt.extractHistoryRttSamples(null), []);
  assert.deepEqual(wt.extractHistoryRttSamples(undefined), []);
  assert.deepEqual(wt.extractHistoryRttSamples({ tunnel_id: 1, name: 'dnswt1', samples: [] }), []);
  assert.deepEqual(
    wt.extractHistoryRttSamples({
      tunnel_id: 1,
      name: 'dnswt1',
      samples: [
        { ts: 1700000000, alive: false, srtt_ms: 15.2 },
        { ts: 1700000005, alive: true, srtt_ms: 0 },
        { ts: 1700000010, alive: true, srtt_ms: -4 },
      ],
    }),
    [],
  );

  // Real samples are extracted in order and render a real SVG path
  const extracted = wt.extractHistoryRttSamples({
    tunnel_id: 1,
    name: 'dnswt1',
    samples: [
      { ts: 1700000000, alive: true, srtt_ms: 12.5, min_rtt_ms: 9.1, rate_bps: 1048576, loss_pct: 0.25 },
      { ts: 1700000005, alive: true, srtt_ms: 18.0, min_rtt_ms: 9.1, rate_bps: 2097152, loss_pct: 0.1 },
      { ts: 1700000010, alive: false, srtt_ms: 999 },
      { ts: 1700000015, alive: true, srtt_ms: 14.2 },
    ],
  });
  assert.deepEqual(extracted, [12.5, 18.0, 14.2]);

  const seededSvg = wt.renderSparklineSVG(extracted);
  assert.match(seededSvg, /data-spark-points="3"/);
  assert.match(seededSvg, /<path /);

  // Empty history renders honest empty sparkline
  const emptyMerged = wt.mergeHistorySamples([], []);
  assert.deepEqual(emptyMerged, []);
  const emptySvg = wt.renderSparklineSVG(emptyMerged);
  assert.match(emptySvg, /data-spark-empty="1"/);
  assert.doesNotMatch(emptySvg, /<path /);

  // Merging caps to maxSamples preserving most recent points
  const capped = wt.mergeHistorySamples([10, 20, 30, 40], [50], 3);
  assert.deepEqual(capped, [30, 40, 50]);

  // Verify wattunnel.ts wires GET wattunnel/tunnels/${id}/history
  const src = read('../src/pages/wattunnel.ts');
  assert.match(src, /wattunnel\/tunnels\/\$\{[^}]+\}\/history/);
});

test('bonded carrier leg extraction, per_leg_ports formatting, and carrier-toggle rendering', () => {
  wt.setLang('en');
  assert.equal(typeof wt.extractBondedLegs, 'function');
  assert.equal(typeof wt.formatPerLegPorts, 'function');
  assert.equal(typeof wt.renderBondedLegsHTML, 'function');

  // Single carriers are not bonded
  assert.deepEqual(wt.extractBondedLegs(''), []);
  assert.deepEqual(wt.extractBondedLegs('auto'), []);
  assert.deepEqual(wt.extractBondedLegs('tls'), []);

  // Bonded expressions expand cleanly
  assert.deepEqual(wt.extractBondedLegs('fortress'), ['icmp', 'tcp', 'tls', 'wss', 'udp']);
  assert.deepEqual(wt.extractBondedLegs('tcp+tls'), ['tcp', 'tls']);
  assert.deepEqual(wt.extractBondedLegs('tls+wss'), ['tls', 'wss']);
  assert.deepEqual(wt.extractBondedLegs('tcp:up+udp:down'), ['tcp:up', 'udp:down']);

  // per_leg_ports filters invalid ports and keeps valid numeric ports
  assert.deepEqual(
    wt.formatPerLegPorts({ tcp: 24001, tls: 24002, zero: 0, bad: -5 }),
    [
      { carrier: 'tcp', port: 24001 },
      { carrier: 'tls', port: 24002 },
    ],
  );

  // Render bonded legs with unknown mute state: must show neutral Toggle, NOT false Active/Mute
  const unknownHtml = wt.renderBondedLegsHTML({
    tunnelId: 7,
    carrier: 'tcp+tls',
    enabled: true,
    perLegPorts: { tcp: 24001, tls: 24002 },
    togglingLegs: new Set(['7:tcp']),
  });
  assert.match(unknownHtml, /dir="ltr"/);
  assert.match(unknownHtml, /tcp:24001/);
  assert.match(unknownHtml, /tls:24002/);
  assert.match(unknownHtml, /data-wt-leg-toggle="7"/);
  assert.match(unknownHtml, /data-leg-carrier="tcp"/);
  assert.match(unknownHtml, /data-leg-carrier="tls"/);
  assert.match(unknownHtml, /data-leg-state="unknown"/);
  assert.match(unknownHtml, />Toggle</);
  assert.doesNotMatch(unknownHtml, />Mute</);
  assert.doesNotMatch(unknownHtml, />Unmute</);
  assert.doesNotMatch(unknownHtml, /data-leg-state="active"/);
  // In-flight tcp leg button is disabled
  assert.match(unknownHtml, /data-leg-carrier="tcp"[^>]*disabled/);

  // Non-bonded tunnel renders empty string
  assert.equal(
    wt.renderBondedLegsHTML({ tunnelId: 8, carrier: 'tls', enabled: true }),
    '',
  );

  // Verify wattunnel.ts wires POST wattunnel/tunnels/${id}/carrier-toggle
  const src = read('../src/pages/wattunnel.ts');
  assert.match(src, /wattunnel\/tunnels\/\$\{[^}]+\}\/carrier-toggle/);
});

test('I4: sparkline store deduplicates repeated snapshots, enforces 5-minute window, and handles nullable metrics', () => {
  assert.equal(typeof wt.createSparklineStore, 'function');
  assert.equal(typeof wt.extractHistorySparklineSamples, 'function');
  assert.equal(wt.SPARKLINE_WINDOW_SEC, 300);

  let now = 1700001000;
  const store = wt.createSparklineStore({ nowSec: () => now });

  // History outside 5-minute window (300s) is dropped; duplicate timestamps are deduplicated;
  // nullable min_rtt_ms and loss_pct are handled gracefully.
  store.applyHistorySuccess(1, {
    tunnel_id: 1,
    name: 'dnswt1',
    samples: [
      { ts: now - 400, alive: true, srtt_ms: 99, min_rtt_ms: null, loss_pct: null },
      { ts: now - 200, alive: true, srtt_ms: 20, min_rtt_ms: null, loss_pct: null },
      { ts: now - 200, alive: true, srtt_ms: 21, min_rtt_ms: undefined, loss_pct: undefined },
      { ts: now - 60, alive: true, srtt_ms: 25, min_rtt_ms: 15, loss_pct: 0.2 },
    ],
  });
  assert.deepEqual(store.getSamples(1), [
    { ts: now - 200, rtt: 21 },
    { ts: now - 60, rtt: 25 },
  ]);

  const snapshotAt = new Date((now - 10) * 1000).toISOString();
  const tunnel = {
    id: 1,
    enabled: true,
    updated_at: snapshotAt,
    health_state: { connected: true, latency_ms: 42 },
    stats_snapshot: { alive: true, srtt_ms: 30, min_rtt_ms: null, loss_pct: null },
  };

  // First new observation timestamp appends once
  assert.equal(store.recordSnapshot(tunnel), true);
  assert.deepEqual(store.getRttValues(1), [21, 25, 30]);

  // Repeated 10s polls with unchanged updated_at MUST NOT append duplicate points
  now += 10;
  assert.equal(store.recordSnapshot(tunnel), false);
  now += 10;
  assert.equal(store.recordSnapshot(tunnel), false);
  assert.deepEqual(store.getRttValues(1), [21, 25, 30]);

  // Snapshot without updated_at MUST NOT manufacture points
  assert.equal(
    store.recordSnapshot({ ...tunnel, updated_at: '' }),
    false,
  );
  assert.deepEqual(store.getRttValues(1), [21, 25, 30]);

  // Snapshot without live srtt_ms (only cached health_state.latency_ms) MUST NOT append
  now += 60;
  assert.equal(
    store.recordSnapshot({
      ...tunnel,
      updated_at: new Date(now * 1000).toISOString(),
      stats_snapshot: { alive: true, srtt_ms: null, min_rtt_ms: null, loss_pct: null },
    }),
    false,
  );
  assert.deepEqual(store.getRttValues(1), [21, 25, 30]);

  // Advancing past 5 minutes prunes old points and accepts genuinely newer live snapshot
  now += 200; // now = 1700001280; old point at 1700000800 is 480s old (> 300s)
  assert.equal(
    store.recordSnapshot({
      ...tunnel,
      updated_at: new Date(now * 1000).toISOString(),
      stats_snapshot: { alive: true, srtt_ms: 34, min_rtt_ms: null, loss_pct: null },
    }),
    true,
  );
  assert.deepEqual(store.getSamples(1), [
    { ts: 1700000990, rtt: 30 },
    { ts: now, rtt: 34 },
  ]);
});

test('I4: failed /history stays retryable and empty /history clears stale points', () => {
  let now = 1700002000;
  const store = wt.createSparklineStore({ nowSec: () => now });
  const tun = {
    id: 9,
    enabled: true,
    updated_at: new Date(now * 1000).toISOString(),
    health_state: { connected: true, latency_ms: 50 },
    stats_snapshot: { alive: true, srtt_ms: 48 },
  };

  assert.equal(store.needsHistorySeed(9), true);

  // Failed /history MUST NOT mark tunnel as seeded and MUST NOT allow synthetic snapshot points
  store.applyHistoryFailure(9);
  assert.equal(store.needsHistorySeed(9), true, 'failed /history fetch must remain retryable');
  assert.equal(store.hasHistoryFailed(9), true);
  assert.equal(store.recordSnapshot(tun), false);
  assert.deepEqual(store.getRttValues(9), []);

  // Retry succeeds with real samples
  store.applyHistorySuccess(9, {
    tunnel_id: 9,
    name: 'dnswt9',
    samples: [
      { ts: now - 20, alive: true, srtt_ms: 40 },
      { ts: now - 10, alive: true, srtt_ms: 45 },
    ],
  });
  assert.equal(store.needsHistorySeed(9), false);
  assert.equal(store.hasHistoryFailed(9), false);
  assert.deepEqual(store.getRttValues(9), [40, 45]);

  // Empty /history on refresh/restart clears stale points instead of leaving outdated ones
  store.applyHistorySuccess(9, { tunnel_id: 9, name: 'dnswt9', samples: [] }, { force: true });
  assert.equal(store.hasHistoryFailed(9), false);
  assert.deepEqual(store.getRttValues(9), []);

  // Repeated poll with the same unchanged snapshot stays empty
  assert.equal(store.recordSnapshot(tun), false);
  assert.deepEqual(store.getRttValues(9), []);

  // Non-forced empty /history also clears stale points
  store.applyHistorySuccess(9, {
    tunnel_id: 9,
    name: 'dnswt9',
    samples: [
      { ts: now - 15, alive: true, srtt_ms: 31 },
      { ts: now - 5, alive: true, srtt_ms: 33 },
    ],
  });
  assert.deepEqual(store.getRttValues(9), [31, 33]);
  store.applyHistorySuccess(9, { tunnel_id: 9, name: 'dnswt9', samples: [] });
  assert.deepEqual(store.getRttValues(9), []);
});

test('I5: bonded leg mute controls respect live stats, confirmed toggles, and stay neutral when unknown', () => {
  try {
    wt.setLang('en');
    assert.equal(typeof wt.resolveLegMuteState, 'function');

    // Unknown when neither live stats nor session toggle state exists
    assert.equal(wt.resolveLegMuteState('tcp', {}), 'unknown');
    assert.equal(wt.resolveLegMuteState('tls', { liveStats: { alive: true } }), 'unknown');

    // Live stats muted_carriers reports exact muted/active states
    const statsWithMutedList = { alive: true, muted_carriers: ['tls'] };
    assert.equal(wt.resolveLegMuteState('tls', { liveStats: statsWithMutedList }), 'muted');
    assert.equal(wt.resolveLegMuteState('tcp', { liveStats: statsWithMutedList }), 'active');

    const liveHtml = wt.renderBondedLegsHTML({
      tunnelId: 3,
      carrier: 'tcp+tls',
      enabled: true,
      liveStats: statsWithMutedList,
    });
    assert.match(liveHtml, /data-leg-state="muted"[^>]*>.*Muted.*Unmute/s);
    assert.match(liveHtml, /data-leg-state="active"[^>]*>.*Active.*Mute/s);

    // Live stats carrier_states supports string and object shapes
    assert.equal(
      wt.resolveLegMuteState('tls', { liveStats: { carrier_states: { tls: 'muted', tcp: 'active' } } }),
      'muted',
    );
    assert.equal(
      wt.resolveLegMuteState('tcp', { liveStats: { carrier_states: { tls: { muted: true }, tcp: { muted: false } } } }),
      'active',
    );

    // Partial session toggle: toggled leg shows exact state, untouched leg stays neutral Toggle
    const partialHtml = wt.renderBondedLegsHTML({
      tunnelId: 4,
      carrier: 'tcp+tls',
      enabled: true,
      legStates: new Map([['tls', true]]),
    });
    assert.match(partialHtml, /data-leg-state="muted"/);
    assert.match(partialHtml, />Unmute</);
    assert.match(partialHtml, /data-leg-state="unknown"/);
    assert.match(partialHtml, />Toggle</);
    assert.doesNotMatch(partialHtml, /data-leg-state="active"/);

    // Confirmed active after unmute toggle shows Active + Mute
    const confirmedHtml = wt.renderBondedLegsHTML({
      tunnelId: 4,
      carrier: 'tcp+tls',
      enabled: true,
      legStates: new Map([['tls', false]]),
    });
    assert.match(confirmedHtml, /data-leg-state="active"/);
    assert.match(confirmedHtml, />Active</);
    assert.match(confirmedHtml, />Mute</);

    // Persian localization uses neutral تغییر وضعیت when unknown
    wt.setLang('fa');
    const faUnknownHtml = wt.renderBondedLegsHTML({
      tunnelId: 5,
      carrier: 'tcp+tls',
      enabled: true,
    });
    assert.match(faUnknownHtml, /تغییر وضعیت/);
    assert.equal(wt.wattunnelEn['wt.legs.toggle'], 'Toggle');
    assert.equal(wt.wattunnelFa['wt.legs.toggle'], 'تغییر وضعیت');
  } finally {
    wt.setLang('en');
  }
});

test('I6: benchmark renderer labels WatTunnel engine throughput and latency-only paths honestly', () => {
  try {
    wt.setLang('en');
    const sample = {
      edge_node_id: 3,
      edge_node_name: 'edge-pars-01',
      tunnel_id: 1,
      tunnel_name: 'pars-to-gcore-tr',
      measured_at: 1700000000,
      paths: [
        { transport: 'direct', label: 'Direct', available: true, latency_ms: 42, throughput_scope: 'latency_only' },
        { transport: 'xray', label: 'Xray', available: true, latency_ms: 51 },
        {
          transport: 'wattunnel',
          label: 'WatTunnel (WG)',
          available: true,
          latency_ms: 58,
          throughput_mbps: 95.2,
          throughput_scope: 'wattunnel_engine',
          exit_ip: '95.85.76.14',
        },
      ],
    };

    const enHtml = wt.renderBenchmarkResultHTML(sample);
    assert.match(enHtml, /data-throughput-scope="wattunnel_engine"/);
    assert.match(enHtml, /95\.2 Mbps/);
    assert.match(enHtml, /\(Engine\)/);
    assert.match(enHtml, /data-throughput-scope="latency_only"/);
    assert.match(enHtml, /— \(latency only\)/);

    wt.setLang('fa');
    const faHtml = wt.renderBenchmarkResultHTML(sample);
    assert.match(faHtml, /95\.2 Mbps/);
    assert.match(faHtml, /\(موتور\)/);
    assert.match(faHtml, /— \(فقط تأخیر\)/);

    // Benchmark subtitle must not misleadingly claim Direct/Xray measure throughput equally
    assert.match(wt.wattunnelEn['wt.diag.bench_subtitle'], /latency only/i);
    assert.match(wt.wattunnelEn['wt.diag.bench_subtitle'], /engine/i);
    assert.ok(wt.wattunnelEn['wt.diag.bench_scope_engine']);
    assert.ok(wt.wattunnelFa['wt.diag.bench_scope_engine']);
    assert.ok(wt.wattunnelEn['wt.diag.bench_latency_only']);
    assert.ok(wt.wattunnelFa['wt.diag.bench_latency_only']);

    const html = read('../pages/wattunnel.html');
    assert.match(html, /latency only/i);
  } finally {
    wt.setLang('en');
  }
});

test('transport benchmark request builder and result renderer handle available and unavailable paths honestly', () => {
  wt.setLang('en');
  assert.equal(typeof wt.buildBenchmarkRequest, 'function');
  assert.equal(typeof wt.renderBenchmarkResultHTML, 'function');

  assert.deepEqual(
    wt.buildBenchmarkRequest({ edgeNodeId: 3, tunnelId: 1, mb: 8 }),
    { edge_node_id: 3, tunnel_id: 1, bytes: 8 * 1024 * 1024 },
  );
  assert.deepEqual(
    wt.buildBenchmarkRequest({ edgeNodeId: 3, tunnelId: 0, mb: 500 }),
    { edge_node_id: 3, bytes: 256 * 1024 * 1024 },
  );
  assert.deepEqual(
    wt.buildBenchmarkRequest({ edgeNodeId: 3, mb: 0 }),
    { edge_node_id: 3, bytes: 1 * 1024 * 1024 },
  );

  const html = wt.renderBenchmarkResultHTML({
    edge_node_id: 3,
    edge_node_name: 'edge-pars-01',
    tunnel_id: 1,
    tunnel_name: 'pars-to-gcore-tr',
    measured_at: 1700000000,
    paths: [
      { transport: 'direct', label: 'Direct', available: true, latency_ms: 42 },
      { transport: 'xray', label: 'Xray', available: false, reason: 'no xray outbound configured <edge>' },
      {
        transport: 'wattunnel',
        label: 'WatTunnel (WG)',
        available: true,
        latency_ms: 58,
        throughput_mbps: 95.2,
        exit_ip: '95.85.76.14',
      },
    ],
  });

  assert.match(html, /edge-pars-01/);
  assert.match(html, /pars-to-gcore-tr/);
  assert.match(html, /Direct/);
  assert.match(html, /42 ms/);
  assert.match(html, /Xray/);
  assert.match(html, /Unavailable/);
  assert.match(html, /no xray outbound configured &lt;edge&gt;/);
  assert.doesNotMatch(html, /<edge>/);
  assert.match(html, /WatTunnel \(WG\)/);
  assert.match(html, /58 ms/);
  assert.match(html, /95\.2 Mbps/);
  assert.match(html, /95\.85\.76\.14/);

  // Error rendering escapes HTML and does not fabricate rows
  const errHtml = wt.renderBenchmarkResultHTML(null, 'benchmark <failed>');
  assert.match(errHtml, /benchmark &lt;failed&gt;/);
  assert.doesNotMatch(errHtml, /<failed>/);

  // Verify wattunnel.ts wires POST wattunnel/benchmark
  const src = read('../src/pages/wattunnel.ts');
  assert.match(src, /wattunnel\/benchmark/);
});
