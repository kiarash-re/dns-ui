import test from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';

const bundle = await build({
  stdin: {
    resolveDir: fileURLToPath(new URL('../src/', import.meta.url)),
    contents: `export * from './pages/analytics';
      export * from './probes';
      export { mountPacketWayMonitoring } from './packetway-monitoring';
      export { mountPacketWayDNS } from './packetway-dns';
      export { renderAbuseQueueTable } from './packetway-analytics';
      export { pwReason } from './i18n/packetway';
      export { en } from './i18n/en';
      export { fa } from './i18n/fa';
      export { setLang } from './i18n';`,
  },
  bundle: true, write: false, format: 'esm', platform: 'neutral',
});
Object.defineProperty(globalThis, 'localStorage', { value: { getItem() { return null; }, setItem() {} }, configurable: true });
globalThis.document = {
  readyState: 'loading', addEventListener() {}, querySelectorAll: () => [], getElementById: () => null,
  documentElement: { style: { removeProperty() {}, setProperty() {} }, setAttribute() {} },
};
globalThis.window = { matchMedia: () => ({ addEventListener() {} }), addEventListener() {}, dispatchEvent() {} };
globalThis.CustomEvent ??= class extends Event {};
const ui = await import('data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].text).toString('base64'));
const plain = html => html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
const domain = 'cdn.example.org';
const row = { dest: domain, total: 4e9, down: 3e9, cdn_suspect: true, probe_status: 'open' };
const result = { domain, classification: 'open', checked_at: 300, iran_latency_ms: 0, foreign_latency_ms: 84, bypass_candidate: true };

test('Top Domains shows only dual-vantage classifications, including measured zero and missing data', t => {
  t.after(() => ui.setLang('en'));
  assert.ok(ui.renderDomainIdentity, 'missing reachability renderer');
  for (const [status, en, fa] of [
    ['open', 'Open', 'باز'], ['sanctioned', 'Sanctioned', 'تحریم'], ['filtered', 'Filtered', 'فیلتر'],
    ['non_http', 'TCP 443/80 Unreachable', 'TCP 443/80 غیرقابل دسترس'], ['unknown', 'Unknown', 'نامشخص'],
  ]) {
    for (const [lang, label] of [['en', en], ['fa', fa]]) {
      ui.setLang(lang);
      const { html } = ui.renderDomainIdentity(row, { ...result, classification: status });
      assert.ok(plain(html).includes(label), plain(html));
      assert.match(html, /dir="ltr">0 ms</);
      assert.match(html, /dir="ltr">84 ms</);
    }
  }
  ui.setLang('en');
  for (const value of [undefined, { ...result, classification: 'bogus' }, { ...result, domain: 'other.net' },
    { ...result, iran_latency_ms: null }, { ...result, foreign_latency_ms: undefined }]) {
    const { html, candidate } = ui.renderDomainIdentity(row, value);
    assert.match(plain(html), /Unknown/);
    assert.equal(candidate, false);
  }
});

test('failed TCP probes leave the application protocol unconfirmed even without a reason code', t => {
  t.after(() => ui.setLang('en'));
  for (const [lang, explanation] of [['en', /protocol is unconfirmed/i], ['fa', /پروتکل مشخص نیست/]]) {
    ui.setLang(lang);
    for (const reason of [undefined, 'tcp_443_80_unreachable_both_vantages']) {
      const { html } = ui.renderDomainIdentity(row, { ...result, classification: 'non_http', reason });
      assert.match(html.match(/dom-b--non_http" title="([^"]*)"/)?.[1] ?? '', explanation);
    }
  }
});

test('open upload-heavy applications never get a download hint, even with a CDN hostname signal', () => {
  for (const cdn_suspect of [false, true]) {
    const upload = { ...row, cdn_suspect, down: 12e6, up: 3988e6 };
    const { html, candidate } = ui.renderDomainIdentity(upload, result);
    assert.equal(candidate, false);
    assert.doesNotMatch(html, /dom-hint/);
  }
  assert.equal(ui.renderDomainIdentity({ ...row, cdn_suspect: false, down: 3.9e9 }, result).candidate, true);
});

test('only high-volume open download candidates get a bypass hint, respecting direct quality and policy', () => {
  assert.ok(ui.renderDomainIdentity, 'missing bypass hint');
  const good = ui.renderDomainIdentity(row, result);
  assert.equal(good.candidate, true);
  assert.match(plain(good.html), /bypass candidate/i);
  for (const [change, probe] of [
    [{ total: 999, down: 900 }, {}], [{ bypassed: true }, {}], [{ probe_status: 'degraded_direct' }, {}],
    [{}, { classification: 'sanctioned' }], [{}, { bypass_candidate: false }],
    [{ dest: 'login.example.org' }, { domain: 'login.example.org' }],
  ]) assert.equal(ui.renderDomainIdentity({ ...row, ...change }, { ...result, ...probe }).candidate, false);
});

test('domain, reason and CDN hints are escaped in text and quoted attributes', () => {
  assert.ok(ui.renderDomainIdentity, 'missing reachability renderer');
  const attack = '"><img src=x onerror=alert(1)>';
  const { html } = ui.renderDomainIdentity({ ...row, dest: attack, cdn_reason: attack }, { ...result, domain: attack, reason: attack });
  assert.doesNotMatch(html, /<img|"><img/);
  assert.equal(html.match(/&quot;&gt;&lt;img/g)?.length, 3);
});

test('Persian badges explain missing probes and retain the independent slow direct warning', t => {
  ui.setLang('fa');
  t.after(() => ui.setLang('en'));
  const { html } = ui.renderDomainIdentity({ ...row, probe_status: 'degraded_direct' },
    { domain, classification: 'unknown', checked_at: 300, reason: 'missing_iran_vantage' });
  assert.match(html, /title="[^"]*ایران/);
  assert.doesNotMatch(html, /missing_iran_vantage/);
  assert.match(plain(html), /مسیر مستقیم کند/);
});

function element() {
  const handlers = {};
  return {
    addEventListener(type, fn) { handlers[type] = fn; }, querySelectorAll: () => [],
    fire(type, target) { return handlers[type]({ target, preventDefault() {} }); },
    classList: { add() {}, remove() {} }, setAttribute() {}, innerHTML: '', value: '', dataset: {},
  };
}
function feedback(t) {
  const messages = [];
  t.mock.method(document, 'getElementById', id => id === 'pr-styles' ? {} : null);
  document.createElement = element;
  document.querySelector = () => ({ appendChild: el => messages.push(el.innerHTML) });
  t.mock.method(globalThis, 'setTimeout', () => 0);
  return messages;
}

test('recheck deduplicates pending probes, updates live results and restores controls on error', async t => {
  assert.ok(ui.createReachability, 'missing dual-vantage recheck');
  const messages = feedback(t);
  const requests = [];
  let respond;
  t.mock.method(globalThis, 'fetch', (url, opts) => {
    requests.push([url, opts.method, JSON.parse(opts.body)]);
    return new Promise(resolve => { respond = resolve; });
  });
  const draws = [];
  const checks = ui.createReachability(() => draws.push(checks.pending(domain)));
  checks.replace({ [domain]: { ...result, checked_at: 100, classification: 'filtered' } });
  assert.equal(checks.get(domain).classification, 'filtered');
  const first = checks.recheck(domain);
  const duplicate = checks.recheck(domain);
  assert.equal(draws.at(-1), true);
  assert.deepEqual(requests, [['api/v1/probes/dual-vantage', 'POST', { domain }]]);
  respond(Response.json(result));
  await Promise.all([first, duplicate]);
  assert.equal(draws.at(-1), false);
  assert.deepEqual(checks.get(domain), result);
  checks.replace({ [domain]: { ...result, checked_at: 100, classification: 'filtered' } });
  assert.deepEqual(checks.get('CDN.Example.org.'), result);
  const retry = checks.recheck(domain);
  respond(Response.json({ error: '<offline>' }, { status: 503 }));
  await retry;
  assert.equal(draws.at(-1), false);
  assert.deepEqual(checks.get(domain), result);
  assert.match(messages.at(-1), /&lt;offline&gt;/);
});

test('partial analytics refreshes preserve rechecks until newer data, including unknown, supersedes them', async t => {
  t.mock.method(globalThis, 'fetch', async () => Response.json(result));
  const checks = ui.createReachability(() => {});
  await checks.recheck(domain);
  const other = 'other.example.org';
  checks.replace({ [other]: { ...result, domain: other } });
  checks.replace(undefined);
  assert.deepEqual(checks.get(domain), result);
  const unknown = { domain, classification: 'unknown', checked_at: 401, reason: 'missing_iran_vantage' };
  checks.replace({ [domain]: unknown });
  checks.replace({ [domain]: result });
  await checks.recheck(domain);
  assert.deepEqual(checks.get(domain), unknown);
  assert.equal(ui.renderDomainIdentity(row, checks.get(domain)).candidate, false);
});

test('paginated domain items use their own reachability without overwriting newer results', () => {
  const checks = ui.createReachability(() => {});
  assert.ok(checks.acceptPage, 'missing domain page handling');
  const page = { items: [row], total: 21, offset: 20, limit: 20, domain_reachability: { [domain]: result } };
  const rows = checks.acceptPage(page);
  assert.deepEqual(rows, [row]);
  assert.match(plain(ui.renderDomainIdentity(rows[0], checks.get(domain)).html), /Open/);
  const unknown = { domain, classification: 'unknown', checked_at: 301 };
  checks.acceptPage({ ...page, domain_reachability: { [domain.toUpperCase()]: unknown } });
  checks.acceptPage(page);
  assert.deepEqual(checks.get(domain), unknown);
});

test('Persian Top Domains isolates route labels and L4 samples from surrounding text', t => {
  ui.setLang('fa');
  t.after(() => ui.setLang('en'));
  assert.ok(ui.renderDomainTraffic, 'missing Top Domains traffic renderer');
  const { routeBadge, connsCell } = ui.renderDomainTraffic({ ...row, layer: 'l4', via_xray: true, l4_samples: 1234 });
  assert.match(routeBadge, /<bdi dir="ltr">L4<\/bdi>/);
  assert.match(routeBadge, /<bdi dir="ltr">از طریق Xray<\/bdi>/);
  assert.match(connsCell, /<bdi dir="ltr">L4: 1,234<\/bdi>/);
});

const finding = {
  domain: 'play.blaze.ea.com', category: 'l7_no_conn', group_id: 7, group_name: 'Games', tcp_unreachable: true,
  suggested_wildcard: '*.blaze.ea.com', fallthrough_groups: ['Next <img>', 'شرق'],
  recommended_actions: ['exclude_l7', 'move_l4', 'dismiss'],
};
const groups = [{ id: 8, name: 'UDP', enabled: true, layer: 'L4' }, { id: 9, name: 'Disabled', enabled: false, layer: 'L4' }];

async function evidence(t, findings, stale = false, groupList = groups) {
  assert.ok(ui.mountL7Evidence, 'missing L7 evidence UI');
  feedback(t);
  const requests = [];
  t.mock.method(globalThis, 'fetch', async (url, opts) => {
    if (url === 'api/v1/probes/evidence') return Response.json({ findings, stale });
    if (url === 'api/v1/groups') return groupList ? Response.json(groupList) : new Response('', { status: 503 });
    requests.push([url, opts.method, JSON.parse(opts.body)]);
    // Stop at the real M5 preview boundary, before any confirmation or policy write.
    return Response.json({ error: 'preview unavailable' }, { status: 503 });
  });
  const root = element();
  await ui.mountL7Evidence(root, async () => {})();
  return { root, requests };
}

test('L7 evidence isolates wildcard and escaped fallthrough names and filters unrelated findings', async t => {
  const { root } = await evidence(t, [finding, { ...finding, domain: 'other.test', category: 'l7_failed' },
    { ...finding, domain: 'reachable.test', tcp_unreachable: false }]);
  assert.match(root.innerHTML, /dir="ltr">\*\.blaze\.ea\.com</);
  assert.match(root.innerHTML, /pill--warn/);
  assert.match(root.innerHTML, /Next &lt;img&gt;.*شرق/s);
  assert.doesNotMatch(root.innerHTML, /<img|other\.test|reachable\.test|Disabled/);
  assert.match(plain(root.innerHTML), /Exclude from L7.*Move to L4.*Dismiss/);
});

test('all three L7 actions start exact-domain M5 previews, never automatically broadening to the wildcard', async t => {
  const { root, requests } = await evidence(t, [finding]);
  const { domain, group_id } = finding;
  for (const [action, expected] of [
    ['exclude_l7', { action: 'exclude_from_group', group_id, domain, pattern: domain }],
    ['move_l4', { action: 'move_to_l4', group_id, target_group_id: 8, domain, pattern: domain }],
    ['dismiss', { action: 'ignore', domain }],
  ]) {
    assert.ok(root.innerHTML.includes(`data-l7-action="${action}"`));
    const button = { ...element(), dataset: { l7Action: action, l7Index: '0' } };
    button.closest = selector => selector === 'li' ? { querySelector: () => ({ value: '8' }) } : button;
    await root.fire('click', button);
    assert.deepEqual(requests.shift(), ['api/v1/discovery/review', 'POST', { ...expected, mode: 'preview' }]);
  }
  assert.equal(requests.length, 0);
});

test('L7 respects restricted recommendations and does not expose stale actions', async t => {
  const { root } = await evidence(t, [{ ...finding, recommended_actions: ['dismiss'], suggested_wildcard: '*.<svg>', fallthrough_groups: [] }]);
  assert.match(root.innerHTML, /\*\.&lt;svg&gt;/);
  assert.doesNotMatch(root.innerHTML, /pill--warn|exclude_l7|move_l4/);
  assert.match(root.innerHTML, /data-l7-action="dismiss"/);
  const stale = await evidence(t, [finding], true);
  assert.doesNotMatch(stale.root.innerHTML, /data-l7-action/);
});

test('an active long-lived L7 stream rules out a blackhole recommendation', async t => {
  const { root } = await evidence(t, [{ ...finding, l7_active_conns: 1, recommended_actions: undefined }]);
  assert.doesNotMatch(root.innerHTML, /play\.blaze|data-l7-action/);
});

test('absent, empty or malformed recommendations authorize neither L7 controls nor preview requests', async t => {
  for (const recommended_actions of [undefined, [], null, 'exclude_l7,move_l4,dismiss']) {
    const { root, requests } = await evidence(t, [{ ...finding, recommended_actions }]);
    assert.match(root.innerHTML, /play\.blaze/);
    assert.doesNotMatch(root.innerHTML, /data-l7-action|<select/);
    for (const l7Action of ['exclude_l7', 'move_l4', 'dismiss']) {
      const button = { ...element(), dataset: { l7Action, l7Index: '0' } };
      button.closest = selector => selector === 'li' ? { querySelector: () => ({ value: '8' }) } : button;
      await root.fire('click', button);
    }
    assert.deepEqual(requests, []);
  }
});

test('PacketWay explains drained and single-edge routing in English and Persian', () => {
  assert.match(ui.pwReason('all_drained', 'en'), /all .*drained/i);
  assert.match(ui.pwReason('all_drained', 'fa'), /تخلیه/);
  assert.match(ui.pwReason('single_eligible_edge', 'en'), /only one .*eligible/i);
  assert.match(ui.pwReason('single_eligible_edge', 'fa'), /فقط یک لبه/);
});

test('a failed groups request keeps the evidence and distinguishes unavailable targets from zero groups', async t => {
  const { root } = await evidence(t, [finding], false, null);
  assert.match(plain(root.innerHTML), /L4 groups are unavailable/);
  assert.match(root.innerHTML, /data-l7-action="move_l4"[^>]*disabled/);
  assert.match(root.innerHTML, /data-l7-action="exclude_l7"/);
  assert.match(root.innerHTML, /data-l7-action="dismiss"/);
});

test('PacketWay monitoring saves B2 country settings alongside B1 mode without rewriting service mappings', async t => {
  feedback(t);
  const root = element();
  const inputs = {
    '#pw-routing-enabled': { checked: true }, '#pw-routing-mode': { value: 'active' },
    '#pw-routing-affinity': { checked: true }, '#pw-routing-strict': { checked: true },
    '#pw-routing-endpoint': { value: 'https://country.example.org/' },
  };
  root.querySelector = id => inputs[id] || null;
  document.getElementById = id => id === 'packetway-monitoring' ? root : null;
  const routing = { mode: 'shadow', availability: 'available', choices: [
    { service_id: 'svc.a', current_edge_id: 1, proposed_edge_id: 2, sample_size: 4, evidence_at: Date.now() },
    { service_id: 'svc.b', current_edge_id: 1, proposed_edge_id: 0, sample_size: 0, evidence_at: '0001-01-01T00:00:00Z' },
  ] };
  let saved;
  t.mock.method(globalThis, 'fetch', async (url, opts) => {
    if (opts.method === 'PUT') saved = JSON.parse(opts.body);
    return Response.json(url.endsWith('/routing') ? { ...routing, ...saved } : {});
  });
  await ui.mountPacketWayMonitoring().reload();
  assert.match(root.innerHTML, /dir="ltr">svc\.a</);
  assert.match(plain(root.innerHTML), /#1.*#2.*Switch proposed/);
  for (const id of Object.keys(inputs)) assert.ok(root.innerHTML.includes(`id="${id.slice(1)}"`), id);
  await root.fire('submit', { closest: () => true });
  assert.deepEqual(saved, { enabled: true, mode: 'active', affinity: true, strict: true, endpoint: 'https://country.example.org/' });
  const unmeasured = root.innerHTML.split('svc.b')[1].split('</tr>')[0];
  assert.match(plain(unmeasured), /Unknown/);
  assert.doesNotMatch(unmeasured, /Normal|0001-01-01/);
  await root.fire('change', { id: 'pw-routing-affinity', checked: false });
  assert.equal(inputs['#pw-routing-strict'].disabled, true);
  assert.equal(inputs['#pw-routing-endpoint'].required, false);
});

test('PacketWay admission numbers and queue identifiers remain LTR in Persian', t => {
  ui.setLang('fa');
  t.after(() => ui.setLang('en'));
  const fields = new Map();
  const root = { querySelector(id) {
    if (!fields.has(id)) fields.set(id, element());
    return fields.get(id);
  } };
  ui.mountPacketWayDNS({ root });
  for (const key of ['qps', 'burst', 'ceiling']) assert.equal(fields.get('#pw-adm-' + key).dir, 'ltr');
  const html = ui.renderAbuseQueueTable([{ id: 'item-1', action: 'block', subject: '2001:db8::1', reason: 'حد', issuer: 'admin', expires_at: '', released_at: '2026-01-01T10:00:00Z' }]);
  assert.match(html, /dir="ltr">item-1</);
  assert.match(html, /dir="ltr">2001:db8::1</);
  assert.match(html, /dir="ltr">block</);
});

test('all Phase 3 dictionary entries have matching English and Persian placeholders', () => {
  const keys = dict => Object.keys(dict).filter(k => /^(reachability|blackhole)\./.test(k)).sort();
  const vars = s => s.match(/\{\w+\}/g)?.sort() || [];
  assert.ok(keys(ui.en).includes('reachability.unknown'));
  assert.ok(keys(ui.en).includes('blackhole.fallthrough'));
  assert.deepEqual(keys(ui.fa), keys(ui.en));
  for (const key of keys(ui.en)) {
    assert.ok(ui.en[key].trim());
    assert.match(ui.fa[key], /[\u0600-\u06ff]/, key);
    assert.deepEqual(vars(ui.en[key]), vars(ui.fa[key]), key);
  }
});
