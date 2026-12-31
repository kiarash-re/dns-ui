import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const read = rel => readFileSync(new URL(rel, import.meta.url), 'utf8');
const result = await build({
  stdin: {
    resolveDir: fileURLToPath(new URL('../src/', import.meta.url)),
    contents: `export * from './pages/federation';
      export * from './wattunnel/payload';
      export { renderExternalSnippet } from './wattunnel/inspect';
      export { renderNetworkDetails } from './wattunnel/cards';
      export { parseWatURI, externalSnippet } from './wattunnel/api';
      export { en } from './i18n/en';
      export { fa } from './i18n/fa';
      export { wattunnelEn, wattunnelFa } from './i18n/wattunnel';
      export { setLang } from './i18n';`,
  },
  bundle: true, write: false, format: 'esm', platform: 'neutral',
});
globalThis.document = {
  documentElement: { style: { removeProperty() {}, setProperty() {} }, setAttribute() {} },
  getElementById: () => null, querySelectorAll: () => [],
};
globalThis.window = {
  matchMedia: () => ({ addEventListener() {} }), addEventListener() {}, dispatchEvent() {},
};
globalThis.CustomEvent ??= class extends Event {};
const ui = await import('data:text/javascript;base64,' + Buffer.from(result.outputFiles[0].text).toString('base64'));

test('Phase 7 translations have matching keys and placeholders, including markup references', () => {
  const keys = dict => Object.keys(dict).filter(k => /^(wt\.|fed\.|nav\.federation$)/.test(k)).sort();
  const en = { ...ui.en, ...ui.wattunnelEn };
  const fa = { ...ui.fa, ...ui.wattunnelFa };
  assert.deepEqual(keys(en), keys(fa));
  assert.ok(keys(en).includes('fed.provision') && keys(en).includes('wt.modal.exit_mode'));
  const vars = v => (v.match(/\{\w+\}/g) || []).sort();
  for (const key of keys(en)) {
    assert.ok(en[key].trim() && fa[key].trim(), key);
    assert.deepEqual(vars(en[key]), vars(fa[key]), key);
  }
  for (const name of ['federation', 'wattunnel']) {
    for (const [, key] of read('../pages/' + name + '.html').matchAll(/data-i18n(?:-\w+)?="([^"]+)"/g)) {
      assert.ok(en[key] && fa[key], key);
    }
  }
});

const edge = {
  name: ' Test ', purpose: 'edge_traffic', enabled: true, entry_node_id: 3, exit_node_id: 7,
  carrier: 'tls', exit_mode: 'external', external_endpoint: ' [2001:db8::1]:443 ', external_wg_pub: ' pub= ',
  ipv6_enabled: true, ipv6_subnet: ' fd14:214:1::/126 ',
};

test('external payload clears the node and sends only the selected credential, never during quick switch', () => {
  const payload = ui.buildTunnelPayload({ ...edge, psk: ' stale ', wat1_uri: ' wat1:sample ' });
  assert.equal(payload.exit_mode, 'external');
  assert.equal(payload.exit_node_id, 0);
  assert.equal(payload.external_endpoint, '[2001:db8::1]:443');
  assert.equal(payload.external_wg_pub, 'pub=');
  assert.equal(payload.wat1_uri, 'wat1:sample');
  assert.ok(!('psk' in payload));
  const manual = ui.buildTunnelPayload({ ...edge, psk: ' manual+/= ' });
  assert.ok(!('psk' in manual));
  assert.match(manual.wat1_uri, /^wat1:endpoint=/);
  const fields = new URLSearchParams(manual.wat1_uri.slice(5));
  assert.equal(fields.get('endpoint'), payload.external_endpoint);
  assert.equal(fields.get('psk'), 'manual+/=');
  const quick = ui.buildQuickSwitchPayload({ ...edge, psk: 'secret', wat1_uri: 'private' }, { carrier: 'wss' });
  for (const key of ['exit_mode', 'external_endpoint', 'external_wg_pub', 'exit_node_id', 'ipv6_enabled', 'ipv6_subnet']) {
    assert.equal(quick[key], payload[key], key);
  }
  assert.ok(!('psk' in quick || 'wat1_uri' in quick));
});

test('manual IPv6 CIDR, automatic allocation, disabling and managed/management mode transitions', () => {
  assert.equal(ui.buildTunnelPayload(edge).ipv6_subnet, 'fd14:214:1::/126');
  const auto = ui.buildTunnelPayload({ ...edge, ipv6_subnet: ' ' });
  assert.equal(auto.ipv6_enabled, true);
  assert.equal(auto.ipv6_subnet, '');
  const managed = ui.buildTunnelPayload({ ...edge, exit_mode: 'managed', psk: 'old', wat1_uri: 'old', ipv6_enabled: false });
  assert.equal(managed.exit_node_id, 7);
  assert.equal(managed.exit_mode, 'managed');
  assert.equal(managed.ipv6_enabled, false);
  assert.doesNotMatch(JSON.stringify(managed), /external_|psk|wat1_uri|ipv6_subnet/);
  const mgmt = ui.buildTunnelPayload({ ...edge, purpose: 'mgmt', psk: 'old' });
  assert.doesNotMatch(JSON.stringify(mgmt), /exit_mode|external_|psk|ipv6_/);
});

test('URI and setup requests use the panel-relative API and keep credentials out of URLs', async t => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, opts) => {
    calls.push([url, opts.method, opts.body]);
    return new Response('{}');
  });
  await ui.parseWatURI('wat1:example');
  await ui.externalSnippet(42);
  assert.deepEqual(calls, [
    ['api/v1/wattunnel/parse-uri', 'POST', '{"uri":"wat1:example"}'],
    ['api/v1/wattunnel/tunnels/42/external-snippet', 'GET', undefined],
  ]);
});

const attack = '"><img src=x onerror=alert(1)>&';
function escaped(html) {
  assert.doesNotMatch(html, /<img|<script|<\/pre><|"\s+onerror=/i);
  assert.match(html, /&quot;&gt;&lt;img src=x onerror=alert\(1\)&gt;&amp;/);
}

test('copy targets are LTR, escaped and confined to the command and WireGuard config', () => {
  const html = ui.renderExternalSnippet({
    wattunnel_command: 'wt ' + attack + ' <YOUR_WATTUNNEL_PSK>', wireguard_config: '[Interface]\n' + attack, psk: 'not-for-display',
  });
  assert.doesNotMatch(html, /<img|not-for-display/);
  assert.equal(html.match(/&lt;img/g).length, 2);
  assert.match(html, /&lt;YOUR_WATTUNNEL_PSK&gt;/);
  for (const id of ['ins-command', 'ins-wg-config']) {
    assert.ok(html.includes('data-copy-cfg="' + id + '"'));
    assert.ok(html.includes('dir="ltr" id="' + id + '"'));
  }
});

test('external endpoints and IPv6 addresses are escaped and isolated in both languages', () => {
  for (const lang of ['fa', 'en']) {
    ui.setLang(lang);
    const html = ui.renderNetworkDetails({ ...edge, external_endpoint: attack, wg_entry_ip6: 'fd14::2', wg_exit_ip6: 'fd14::1' });
    escaped(html);
    assert.match(html, /<bdi dir="ltr">fd14::2 → fd14::1<\/bdi>/);
    assert.match(html, /IPv6/);
    assert.match(html, lang === 'fa' ? /خارجی/ : /EXTERNAL/);
  }
  assert.equal(ui.renderNetworkDetails({ exit_mode: 'managed' }), '');
});

test('federation summary renders four metrics and shard health, escaping all server text', () => {
  const overview = ui.renderOverview({ total_shards: 4, healthy_shards: 3, total_clients: 8200, headroom: 1800 });
  for (const n of ['4', '3', '8,200', '1,800']) assert.ok(overview.includes('>' + n + '</strong>'));
  const html = ui.renderShard({
    id: 8, name: attack, base_url: attack, region: attack, enabled: true, last_status: 'down', stale: true,
    last_latency_ms: 12, last_clients: 201, max_clients: 200, last_version: attack, last_error: attack, api_token: 'secret',
  });
  escaped(html);
  assert.doesNotMatch(html, /secret/);
  assert.match(html, /<bdi dir="ltr" class="fed-url mono">/);
  assert.match(html, /value="100" max="100"/);
  assert.match(html, /Unreachable/);
  assert.match(html, /Last known values/);
  for (const action of ['test', 'edit', 'delete']) assert.ok(html.includes('data-action="' + action + '"'));
});

test('directory escapes shard, external ID, username, plan and status and offers appropriate actions', () => {
  const client = { external_id: attack, username: attack, plan_name: attack, status: attack };
  const html = ui.renderClient(client, { name: attack });
  escaped(html);
  assert.equal(html.match(/&lt;img/g).length, 6);
  for (const status of ['active', 'suspended']) {
    const row = ui.renderClient({ ...client, status });
    for (const action of ['usage', 'renew', status === 'active' ? 'suspend' : 'unsuspend']) {
      assert.ok(row.includes('data-action="' + action + '"'));
    }
    assert.ok(!row.includes('data-action="' + (status === 'active' ? 'unsuspend' : 'suspend') + '"'));
  }
  assert.doesNotMatch(ui.renderClient({ ...client, status: 'pending' }), /data-action/);
});

test('federation is restricted to the admin rail and all secret and network fields have safe presentation', () => {
  const panel = read('../../internal/panel/web.go');
  assert.match(panel, /"\/federation":\s*"federation\.html"/);
  assert.match(panel, /var superadminPages = map\[string\]bool\{[^}]*"\/federation":\s*true/);
  const common = read('../src/common.ts');
  assert.match(common, /\['federation',\s*'i-server',\s*'federation'\]/);
  const publicNav = common.match(/superAdmin \|\| \[([^\]]+)\]\.includes\(key\)/);
  assert.ok(publicNav);
  assert.doesNotMatch(publicNav[1], /federation/);
  const html = read('../pages/wattunnel.html') + read('../pages/federation.html');
  for (const id of ['t-endpoint', 't-subnet', 't-wg-pub', 't-uri', 't-psk', 'sh-url', 'sh-token']) {
    const input = html.match(new RegExp('<input[^>]*id="' + id + '"[^>]*>'))?.[0];
    assert.ok(input?.includes('dir="ltr"'), id);
    if (['t-uri', 't-psk', 'sh-token'].includes(id)) assert.match(input, /type="password"/);
  }
});
