import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

// Bundle the real API, modal helpers and dictionaries from either repo or web cwd.
const bundle = await build({
  stdin: {
    resolveDir: fileURLToPath(new URL('../src/', import.meta.url)),
    contents: `export * from './node-dns-upstreams';
      export { setLang } from './i18n';
      export * from './i18n/dns-upstreams';`,
  },
  bundle: true, write: false, format: 'esm', platform: 'neutral', target: 'es2020',
});
const root = { style: { removeProperty() {}, setProperty() {} }, setAttribute() {} };
Object.defineProperty(globalThis, 'localStorage', { value: { getItem() {}, setItem() {} }, configurable: true });
globalThis.document = { documentElement: root, querySelectorAll: () => [] };
globalThis.window = { matchMedia: () => ({ addEventListener() {} }), addEventListener() {}, dispatchEvent() {} };
globalThis.CustomEvent ??= class extends Event {};
const dns = await import('data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].text).toString('base64'));

const globalList = ['1.1.1.1', '9.9.9.9'];
const custom = ['tls://dns.example:853', 'https://dns.example/dns-query'];
const engine = ['tcp://[2001:db8::1]:53'];
const config = { mode: 'custom', upstreams: custom, engine: { mode: 'custom', upstreams: engine } };
const preview = cfg => dns.computeLocalEffectivePreview(globalList, cfg);
const node = { node_id: 7, node_name: 'node.example', configured: config, effective: preview(config) };
const timestamp = 1700000000;
const success = {
  status: 'healthy', timestamp, execution_origin: 'node.example', selected_upstream: custom[1],
  cache_bypassed: true, latency_ms: 12.25, domain: 'example.com', qtype: 'A',
  results: [{ upstream: custom[1], status: 'healthy', latency_ms: 12.25, rcode: 'NOERROR',
    a_records: ['192.0.2.1'], aaaa_records: ['2001:db8::1'], cname_records: ['example.net.'],
    truncated: true, tcp_retry: true, cache_bypassed: true }],
};
const timeout = { status: 'timeout', timestamp, execution_origin: 'node.example', latency_ms: 1500,
  error: '<timeout>', results: [{ upstream: custom[0], timeout: true, status: 'unreachable', latency_ms: 1500 }] };

test('inherit, node custom and independent engine override resolve in order', () => {
  for (const [mode, engineMode, values, engineValues, source, engineSource] of [
    ['inherit', 'inherit', globalList, globalList, 'global', 'global'],
    ['inherit', 'custom', globalList, engine, 'global', 'engine_custom'],
    ['custom', 'inherit', custom, custom, 'node_custom', 'node_custom'],
    ['custom', 'custom', custom, engine, 'node_custom', 'engine_custom'],
  ]) {
    const p = preview({ ...config, mode, engine: { ...config.engine, mode: engineMode } });
    assert.deepEqual(p.effective_dns_upstreams, values);
    assert.deepEqual(p.effective_engine_upstreams, engineValues);
    assert.equal(p.dns_source, source);
    assert.equal(p.engine_source, engineSource);
  }
  assert.deepEqual(preview({}).effective_engine_upstreams, globalList);
  assert.deepEqual(preview({ mode: 'custom' }).effective_dns_upstreams, []);
});

test('moving an upstream preserves all entries and respects list boundaries', () => {
  const values = ['a', 'b', 'c'];
  assert.deepEqual(dns.reorderList(values, 0, 2), ['b', 'c', 'a']);
  assert.deepEqual(dns.reorderList(values, 2, 1), ['a', 'c', 'b']);
  assert.deepEqual(dns.reorderList(values, 0, -1), values);
  assert.deepEqual(dns.reorderList(values, 2, 3), values);
  assert.deepEqual(values, ['a', 'b', 'c']);
});

test('protocol detection and validation accept plain IPv4, IPv6, named and encrypted endpoints', () => {
  for (const [address, protocol] of [
    ['1.1.1.1', 'UDP'], ['udp://resolver.example:53', 'UDP'], ['2001:db8::2', 'UDP'],
    [engine[0], 'TCP'], [custom[0], 'DoT'], [custom[1], 'DoH'], ['https://[::1]:8443/dns-query?a=b', 'DoH'],
  ]) {
    assert.equal(dns.detectUpstreamProtocol(address), protocol);
    assert.equal(dns.validateUpstreamInput(' ' + address + ' '), '', address);
  }
  for (const bad of ['', ' ', 'http://dns.test', 'udp://', 'tcp://host/path', 'dns..test', 'foo bar', '-bad.test',
    '999.1.1.1', '1.2.3', '1.1.1.1:0', 'dns:65536', 'dns:x', 'dns:', 'https://user@host', '[::g]', 'https:///dns', '<script>']) {
    assert.equal(dns.validateUpstreamInput(bad), 'ndns.diag_empty_error', bad);
  }
  assert.equal(dns.validateUpstreamInput(' tls://DNS.example:853 ', custom), 'ndns.diag_duplicate_error');
});

test('card distinguishes stale health from pending runtime sync and escapes endpoints', () => {
  assert.equal(dns.isHealthStale(timestamp, timestamp * 1000 + 86400000), false);
  assert.equal(dns.isHealthStale(timestamp * 1000, timestamp * 1000 + 86400001), true);
  assert.equal(dns.isHealthStale(undefined), false);
  const html = dns.renderNodeDNSCard({ id: 7, effective_dns_upstreams: node.effective,
    dns_upstreams_sync_status: 'pending', dns_upstreams_health: { status: 'healthy', latency_ms: 8, tested_at: timestamp } });
  for (const text of ['Custom', 'Engine Override', custom.join(', '), 'Healthy', 'Stale', 'Pending Sync',
    'Test DNS', 'Configure DNS', 'ago', '8 ms']) assert.ok(html.includes(text), text);
  const empty = dns.renderNodeDNSCard({ id: 9, effective_dns_upstreams: ['<bad>'] });
  assert.match(empty, /Not tested yet/);
  assert.match(empty, /Runtime Unknown/);
  assert.doesNotMatch(empty, /<bad>/);
});

test('diagnostics show the winning resolver, record types, stale hint, retry, and timeout errors', () => {
  const html = dns.renderDNSResults(success);
  for (const text of ['ndns-selected', 'Selected Upstream', 'node.example', 'Cache Bypassed', '12.25 ms', 'NOERROR',
    'A 192.0.2.1', 'AAAA 2001:db8::1', 'CNAME example.net.', 'Truncated → TCP Retry', 'Result may be outdated']) {
    assert.ok(html.includes(text), text);
  }
  const failed = dns.renderDNSResults(timeout);
  assert.match(failed, /pill--error">Timeout/);
  assert.match(failed, /role="alert"/);
  assert.match(failed, /&lt;timeout&gt;/);
  assert.doesNotMatch(failed, /ndns-selected|<timeout>/);
  assert.equal(dns.classifyStatusTone('failed'), 'error');
  assert.equal(dns.classifyStatusTone('applied'), 'ok');
  assert.equal(dns.classifyStatusTone('degraded'), 'warn');
  assert.equal(dns.classifyStatusTone('offline'), 'off');
});

const overview = { inheriting_count: 1, custom_count: 1, nodes: [node,
  { node_id: 8, node_name: 'global.example', configured: {}, effective: preview({}) }] };

test('EN and FA markup keeps IPs, domains, URLs, and inputs in LTR monospace isolates', () => {
  assert.deepEqual(Object.keys(dns.dnsUpstreamsEn).sort(), Object.keys(dns.dnsUpstreamsFa).sort());
  try {
    for (const [lang, dict] of [['fa', dns.dnsUpstreamsFa], ['en', dns.dnsUpstreamsEn]]) {
      dns.setLang(lang);
      assert.equal(root.dir, lang === 'fa' ? 'rtl' : 'ltr');
      const editor = dns.renderDNSEditor(node);
      const summary = dns.renderDNSOverview(overview);
      const card = dns.renderNodeDNSCard({ id: 7, effective_dns_upstreams: node.effective });
      const html = summary + card + dns.renderDNSResults(success) + editor;
      for (const key of ['reset_confirm', 'advanced_engine', 'test_all', 'diag_selected', 'configure', 'global_affected_hint']) {
        assert.ok(html.includes(dict['ndns.' + key]), lang + ' ' + key);
      }
      assert.doesNotMatch(html, /ndns\.\w+/);
      assert.match(editor, /<details><summary>/);
      const inputs = editor.match(/<input [^>]+>/g);
      assert.equal(inputs.length, 3);
      for (const input of inputs) {
        assert.match(input, /class="[^"]*\bmono\b/);
        assert.match(input, /dir="ltr"/);
      }
      assert.match(card, /class="ndns-clip mono" dir="ltr"/);
      for (const address of ['global.example', custom.join(', '), 'A 192.0.2.1', 'AAAA 2001:db8::1', 'CNAME example.net.']) {
        assert.ok(html.includes('<bdi class="mono" dir="ltr">' + address + '</bdi>'), address);
      }
      const hint = summary.split('class="ndns-hint">')[1].split('</div>')[0];
      assert.match(hint, /global\.example/);
      assert.doesNotMatch(hint, /node\.example/);
    }
  } finally { dns.setLang('en'); }
});

function mockAPI(t, responses) {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    calls.push([init.method, path, init.body && JSON.parse(init.body)]);
    const response = responses.shift();
    return response instanceof Response ? response : Response.json(response);
  });
  return calls;
}

test('test API separates draft probes from active DNS health and engine testing', async t => {
  const calls = mockAPI(t, [success, timeout, success]);
  const path = 'api/v1/nodes/7/dns-upstreams/test';
  assert.deepEqual(await dns.testNodeDNS(7, 'individual', 'candidate', 'example.com', 'A', custom), success);
  assert.deepEqual(await dns.testNodeDNS(7, 'effective', 'dns', 'example.net', 'AAAA', custom), timeout);
  await dns.testNodeDNS(7, 'effective', 'engine', 'example.com', 'A');
  assert.deepEqual(calls, [
    ['POST', path, { mode: 'individual', target: 'candidate', domain: 'example.com', qtype: 'A', upstreams: custom, save_health: false }],
    ['POST', path, { mode: 'effective', target: 'dns', domain: 'example.net', qtype: 'AAAA', save_health: true }],
    ['POST', path, { mode: 'effective', target: 'engine', domain: 'example.com', qtype: 'A', save_health: false }],
  ]);
});

test('PUT clears hidden overrides, DELETE resets to global, and API errors reach the caller', async t => {
  const reset = { ...node, configured: {}, effective: preview({}) };
  const calls = mockAPI(t, [node, reset, reset, Response.json({ error: 'invalid endpoint' }, { status: 400 })]);
  const path = 'api/v1/nodes/7/dns-upstreams';
  await dns.saveNodeDNS(7, config);
  await dns.saveNodeDNS(7, { mode: 'inherit', upstreams: custom, engine: { mode: 'inherit', upstreams: engine } });
  assert.deepEqual((await dns.saveNodeDNS(7, null)).effective.effective_dns_upstreams, globalList);
  assert.deepEqual(calls, [['PUT', path, config],
    ['PUT', path, { mode: 'inherit', upstreams: [], engine: { mode: 'inherit', upstreams: [] } }],
    ['DELETE', path, undefined]]);
  await assert.rejects(dns.saveNodeDNS(7, config), /invalid endpoint/);
});

test('settings mounts beside global input, refreshes the counts and renders no-node state', async t => {
  const calls = mockAPI(t, [overview, { inheriting_count: 0, custom_count: 0, nodes: [] }]);
  let box;
  document.createElement = () => ({});
  const input = { closest: selector => {
    assert.equal(selector, '.set-row');
    return { after: el => { box = el; } };
  } };
  const refresh = dns.mountDNSOverview(input);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(input.dir, 'ltr');
  assert.match(box.innerHTML, /Inheriting Global · 1/);
  assert.match(box.innerHTML, /Custom Override · 1/);
  await refresh();
  assert.match(box.innerHTML, /No nodes registered/);
  assert.deepEqual(calls.map(c => c.slice(0, 2)), Array(2).fill(['GET', 'api/v1/dns/upstreams/overview']));
});

test('canonical equivalents cannot be added twice, distinct transports remain independent', () => {
  for (const [a, b] of [
    ['1.1.1.1', 'udp://1.1.1.1:53'], ['2001:db8::1', '[2001:0db8::1]:53'],
    ['tls://DNS.example', 'tls://dns.example:853'], ['https://dns.example', 'https://DNS.example:443/'],
  ]) assert.equal(dns.validateUpstreamInput(a, [b]), 'ndns.diag_duplicate_error');
  assert.equal(dns.validateUpstreamInput('tcp://1.1.1.1', ['1.1.1.1']), '');
  assert.equal(dns.validateUpstreamInput('https://host/dns-query#fragment'), 'ndns.diag_empty_error');
});

// A small DOM fixture drives the installed handlers without a browser dependency.
test('modal switches both layers, validates edits, tests draft order and confirms reset', async t => {
  function element() {
    const children = new Map();
    const modes = ['inherit', 'custom'].map(mode => ({
      dataset: { mode }, classList: { toggle() {} }, setAttribute(key, value) { this[key] = value; },
    }));
    return {
      classList: { contains: () => false, remove() {} }, children: [], value: '',
      focus() {}, scrollIntoView() {}, insertAdjacentHTML() {}, dispatchEvent() {},
      setAttribute() {}, removeAttribute() {}, reportValidity: () => true,
      querySelector(key) {
        if (!children.has(key)) children.set(key, element());
        return children.get(key);
      },
      querySelectorAll: key => key === '[data-mode]' ? modes : [],
    };
  }
  const dialog = element();
  const find = key => dialog.querySelector(key);
  document.createElement = () => dialog;
  document.getElementById = () => dialog;
  document.body = { style: {}, appendChild() {} };
  globalThis.MutationObserver = class { observe() {} };
  const initial = { ...node, configured: {}, effective: preview({}) };
  const calls = mockAPI(t, [initial, success, Response.json({ error: 'offline' }, { status: 503 })]);
  await dns.openNodeDNS(7, false, async () => {});
  assert.deepEqual(calls[0], ['GET', 'api/v1/nodes/7/dns-upstreams', undefined]);
  const layer = name => find('[data-layer="' + name + '"]');
  const resolver = layer('dns'), override = layer('engine');
  const [inherit, customMode] = resolver.querySelectorAll('[data-mode]');
  customMode.onclick();
  assert.equal(customMode['aria-pressed'], 'true');
  await find('[data-save]').onclick();
  assert.equal(resolver.querySelector('[data-validation]').hidden, false);
  assert.equal(calls.length, 1);
  function add(section, value) {
    section.querySelector('input').value = value;
    section.querySelector('form').onsubmit({ preventDefault() {} });
  }
  for (const value of custom) add(resolver, value);
  add(resolver, custom[0]);
  assert.match(resolver.querySelector('[data-validation]').textContent, /Duplicate/);
  const rows = resolver.querySelector('[data-list]');
  const edit = (action, i) => rows.onclick({ target: { closest: () => ({
    dataset: { ndnsEdit: action }, closest: () => ({ dataset: { index: String(i) } }),
  }) } });
  edit('move_up', 1);
  assert.ok(rows.innerHTML.indexOf(custom[1]) < rows.innerHTML.indexOf(custom[0]));
  assert.match(rows.innerHTML, /DoH/);
  assert.match(rows.innerHTML, /DoT/);
  edit('test_one', 0);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(calls[1][2].upstreams, [custom[1]]);
  assert.equal(calls[1][2].target, 'candidate');
  assert.match(find('[data-results]').innerHTML, /Selected Upstream/);
  override.querySelectorAll('[data-mode]')[1].onclick();
  add(override, engine[0]);
  inherit.onclick();
  assert.equal(resolver.querySelector('[data-custom]').hidden, true);
  assert.ok(find('[data-preview]').innerHTML.includes(globalList.join(', ')));
  assert.ok(find('[data-preview]').innerHTML.includes(engine[0]));
  customMode.onclick();
  assert.ok(find('[data-preview]').innerHTML.includes(custom.slice().reverse().join(', ')));
  edit('remove', 1);
  assert.doesNotMatch(rows.innerHTML, /DoT/);
  find('[data-reset]').onclick();
  assert.equal(find('[data-confirm]').hidden, false);
  find('[data-back]').onclick();
  assert.equal(find('[data-confirm]').hidden, true);
  assert.equal(calls.length, 2);
  find('[data-reset]').onclick();
  await find('[data-delete]').onclick();
  assert.deepEqual(calls[2], ['DELETE', 'api/v1/nodes/7/dns-upstreams', undefined]);
  assert.match(find('[data-error]').innerHTML, /offline/);
  assert.equal(find('[data-body]').inert, false);
});
