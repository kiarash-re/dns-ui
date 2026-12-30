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
  assert.ok(enKeys.length > 100, 'WatTunnel i18n dictionary should be comprehensive');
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

  const distHtmlPath = fileURLToPath(new URL('../../internal/webui/dist/wattunnel.html', import.meta.url));
  assert.ok(existsSync(distHtmlPath), 'npm run build must generate internal/webui/dist/wattunnel.html');
  const distHtml = readFileSync(distHtmlPath, 'utf8');
  assert.match(distHtml, /type="module" src="assets\/versioned\/wattunnel-[^"]+\.js"/);
});
