import test from 'node:test';
import assert from 'node:assert/strict';
import { resolveObjectURL } from 'node:buffer';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';
import { build } from 'esbuild';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const portal = read('../pages/portal.html');
const publicPage = read('../../internal/panel/packetway_public.html');
const bundle = await build({
  stdin: { resolveDir: fileURLToPath(new URL('../src/', import.meta.url)),
    contents: "import './pages/portal'; export { en } from './i18n/en'; export { fa } from './i18n/fa';" },
  format: 'iife', globalName: 'translations', bundle: true, write: false,
});
const attack = '"><img src=x onerror=alert(1)>';
const settle = () => new Promise(resolve => setImmediate(resolve));

// Run the page entry points against the actual IDs in each template, with controlled network responses.
class Element {
  children = [];
  style = {};
  value = '';
  listeners = {};
  attrs = {};
  classList = {
    add: name => this.className = name,
    remove: name => { if (this.className === name) this.className = ''; },
  };
  get firstChild() { return this.children[0]; }
  get textContent() { return (this.text || '') + this.children.map(c => c.textContent).join(''); }
  set textContent(value) { this.text = value; this.children = []; }
  appendChild(child) { this.children.push(child); child.parentNode = this; return child; }
  remove() { this.parentNode?.removeChild(this); }
  removeChild(child) { this.children.splice(this.children.indexOf(child), 1); }
  setAttribute(name, value) { this.attrs[name] = value; }
  getAttribute(name) { return this.attrs[name]; }
  removeAttribute(name) { delete this.attrs[name]; delete this[name]; }
  addEventListener(event, fn) { this.listeners[event] = fn; }
  async fire(event = 'click') {
    assert.ok(this.listeners[event], 'missing ' + event + ' handler');
    await this.listeners[event]({ preventDefault() {} });
    await settle();
  }
  reset() {}
  focus() {}
}

async function mount(html, responses) {
  const elements = {};
  for (const [, tag, id] of html.matchAll(/<([\w-]+\b[^>]*?\bid="([^"]+)"[^>]*)>/g)) {
    const el = elements[id] = new Element();
    el.tagName = tag.split(/\s/)[0].toUpperCase();
    el.href = tag.match(/\shref="(.*?)"/)?.[1];
    el.hidden = /\shidden\b/.test(tag);
    el.dir = tag.match(/dir="(.*?)"/)?.[1];
    el.className = tag.match(/class="(.*?)"/)?.[1];
  }
  const downloads = [], timeouts = [];
  const document = { documentElement: new Element(), body: new Element(), getElementById: id => elements[id],
    createElement(tag) {
      const el = new Element();
      if (tag === 'a') el.click = () => downloads.push({ href: el.href, filename: el.download, blob: resolveObjectURL(el.href) });
      return el;
    }, readyState: 'complete',
    querySelectorAll: selector => Object.values(elements).filter(el => el.getAttribute(selector.slice(1, -1))),
  };
  const requests = [], copies = [], timers = [];
  const context = {
    document, location: { hash: '#TestKey' }, history: { replaceState() {} },
    localStorage: { getItem() {}, setItem() {}, removeItem() {} },
    window: { setTimeout(fn) { timeouts.push(fn); }, matchMedia: () => ({ matches: false }), addEventListener() {}, dispatchEvent() {} },
    navigator: { clipboard: { async writeText(value) { copies.push(value); } } },
    CustomEvent: class {}, URL,
    setInterval(fn, ms) { timers.push({ fn, ms }); },
    async fetch(path, options) {
      requests.push({ path, ...options, body: options.body && JSON.parse(options.body) });
      const data = responses[path];
      if (data instanceof Response || data instanceof Promise) return data;
      return { ok: !!data, status: data ? 200 : 503, text: async () => JSON.stringify(data), json: async () => data };
    },
  };
  runInNewContext(html === portal ? bundle.outputFiles[0].text : html.match(/<script>([\s\S]*?)<\/script>/)[1], context);
  await settle();
  return { elements, requests, copies, timers, document, downloads, timeouts, ...context.translations };
}

const account = {
  enabled: true, blocked: false, matched: true, name: attack, current_ip: '192.0.2.1', registered_ip: '192.0.2.1',
  used_bytes: 8e9, limit_gb: 10, expires: '2027-01-01', dns_servers: [
    { label: 'Primary DNS', ip: '192.0.2.2' }, { label: 'Secondary DNS', ip: '192.0.2.3' },
    { label: attack, ip: '1.2.3.4; reboot' },
  ], dot_enabled: true, dot_domain: 'example.org', doh_enabled: true, doh_base: 'https://dns.example.org/dns-query/',
  mobileconfig_available: true,
};
const connected = { status: 'connected', ip_matched: true, dns_active: true, edge_active: true,
  resolver_label: attack, edge_label: 'Edge 2', checked_at: 1700000000000, hints: [] };
const connect = (extra = {}) => mount(portal, { 'api/status': account, 'api/check': connected, ...extra });

test('connection state comes from check, with escaped resolver and edge labels and localized hints', async () => {
  const result = { ...connected };
  const { elements: el, requests, document } = await connect({ 'api/check': result });
  assert.equal(el['p-badge'].textContent, 'Connected');
  assert.equal(requests[1]?.path, 'api/check');
  assert.equal(requests[1].method, 'POST');
  assert.equal(requests[1].headers['X-DNS-UI'], '1');
  assert.deepEqual(requests[1].body, { key: 'TestKey' });
  assert.ok(el['p-resolver'].textContent.includes(attack));
  assert.match(el['p-edge'].textContent, /Edge 2/);
  assert.doesNotMatch(read('../src/pages/portal.ts'), /\.innerHTML\s*=|insertAdjacentHTML/);
  Object.assign(result, { status: 'partial', edge_active: false, hints: ['ip_not_registered', attack] });
  await el['p-check'].fire();
  assert.equal(el['p-badge'].textContent, 'Partial');
  assert.doesNotMatch(el['p-edge'].textContent, /Edge 2/);
  assert.match(el['p-hints'].textContent, /IP/);
  assert.ok(!el['p-hints'].textContent.includes(attack));
  await el['p-lang'].fire();
  assert.equal(document.documentElement.dir, 'rtl');
  assert.match(el['p-hints'].textContent, /[آ-ی]/);
  await el['p-lang'].fire();
  Object.assign(result, { status: 'not_detected', dns_active: false, hints: ['no_recent_dns_queries'] });
  await el['p-check'].fire();
  assert.equal(el['p-badge'].textContent, 'Not Detected');
  assert.match(el['p-hints'].textContent, /DNS/);
});

test('checked_at is milliseconds and valid notes up to 400 characters are accepted', async () => {
  const { elements: el, requests } = await connect({ 'api/report': { receipt: 'ABC', status: 'new', domain: 'game.example' } });
  assert.ok(el['p-checked'].textContent.includes(new Date(1700000000000).toLocaleTimeString('en-US')));
  el['p-domain'].value = 'game.example';
  el['p-symptom'].value = 'slow';
  el['p-device'].value = 'desktop';
  el['p-note'].value = 'x'.repeat(401);
  await el['p-report-form'].fire('submit');
  assert.equal(requests.length, 2);
  el['p-note'].value = 'x'.repeat(400);
  await el['p-report-form'].fire('submit');
  assert.equal(requests.at(-1).body.note?.length, 400);
});

test('failed diagnostics do not imply connection from IP registration or hide account controls', async () => {
  const { elements: el, requests } = await connect({ 'api/check': null, 'api/register': account });
  assert.match(el['p-badge'].textContent, /unavailable/i);
  assert.equal(el['p-bar-fill'].style.width, '80.0%');
  await el['p-reg-btn'].fire();
  assert.deepEqual(requests.find(r => r.path === 'api/register').body, { key: 'TestKey' });
  assert.equal(el['v-main'].hidden, false);
});

test('all eight guides select distinct instructions, with an Apple profile and safe copyable commands', async () => {
  const { elements: el, copies } = await connect();
  const instructions = new Set();
  for (const platform of ['windows', 'macos', 'android', 'ios', 'ps5', 'xbox', 'mikrotik', 'openwrt']) {
    const tab = el['p-guide-' + platform];
    assert.ok(tab, platform);
    await tab.fire();
    assert.equal(tab.getAttribute('aria-pressed'), 'true');
    instructions.add(el['p-guide-text'].textContent);
    if (platform === 'android') assert.match(el['p-guide-text'].textContent, /Private DNS/);
    if (platform === 'ios') {
      assert.equal(el['p-mc-wrap'].hidden, false);
      assert.equal(el['p-mc-btn'].tagName, 'BUTTON');
      assert.ok(!el['p-mc-btn'].href);
    }
    if (platform === 'mikrotik' || platform === 'openwrt') {
      assert.equal(el['p-command'].dir, 'ltr');
      await el['p-command-copy'].fire();
      assert.match(copies.at(-1), platform === 'mikrotik' ? /\/ip dns set servers=192\.0\.2\.2,192\.0\.2\.3/ : /uci .*network\.wan\.dns.*192\.0\.2\.2/);
      assert.doesNotMatch(copies.at(-1), /reboot/);
    }
  }
  assert.equal(instructions.size, 8);
  const dns = el['p-dns-list'].firstChild;
  assert.equal(dns.firstChild.children[1].dir, 'ltr');
  await dns.children[1].fire();
  assert.equal(copies.at(-1), '192.0.2.2');
  await el['p-doh-copy'].fire();
  await el['p-dot-copy'].fire();
  assert.deepEqual(copies.slice(-2), ['https://dns.example.org/dns-query/TestKey', 'testkey.example.org']);
  const plain = await connect({ 'api/status': { ...account, mobileconfig_available: false, dns_servers: [account.dns_servers[2]] } });
  await plain.elements['p-guide-ios'].fire();
  assert.equal(plain.elements['p-mc-wrap'].hidden, true);
  await plain.elements['p-guide-openwrt'].fire();
  assert.equal(plain.elements['p-command-wrap'].hidden, true);
});

test('Apple profiles use a keyed POST and a temporary blob URL, never a key in a URL', async () => {
  const path = 'api/profile.mobileconfig';
  const { elements: el, requests, downloads, document, timeouts } = await connect({ [path]: new Response('<plist/>') });
  await el['p-guide-macos'].fire();
  for (const element of Object.values(el)) assert.doesNotMatch(element.href || '', /[?&]key=|TestKey/);
  await el['p-mc-btn'].fire();
  for (const request of requests) assert.doesNotMatch(request.path, /[?&]key=|TestKey/);
  const post = requests.at(-1);
  assert.equal(post.path, path);
  assert.equal(post.method, 'POST');
  assert.equal(post.headers['X-DNS-UI'], '1');
  assert.equal(post.headers['Content-Type'], 'application/json');
  assert.deepEqual(post.body, { key: 'TestKey' });
  assert.equal(downloads.length, 1);
  const [file] = downloads;
  assert.match(file.href, /^blob:/);
  assert.doesNotMatch(file.href, /[?&]key=|TestKey/);
  assert.equal(file.filename, 'dns-ui-dns.mobileconfig');
  assert.equal(await file.blob.text(), '<plist/>');
  timeouts.forEach(fn => fn());
  assert.equal(resolveObjectURL(file.href), undefined);
  assert.equal(document.body.children.length, 0);
});

test('failed Apple downloads show a localized error and allow retry', async () => {
  const { elements: el, downloads } = await connect();
  await el['p-guide-ios'].fire();
  await el['p-mc-btn'].fire();
  assert.equal(downloads.length, 0);
  assert.equal(el['p-mc-btn'].disabled, false);
  assert.match(el['p-msg'].textContent, /profile/i);
  await el['p-lang'].fire();
  assert.match(el['p-msg'].textContent, /پروفایل/);
});

test('forgetting the account discards an in-flight Apple download', async () => {
  const pending = Promise.withResolvers();
  const { elements: el, downloads } = await connect({ 'api/profile.mobileconfig': pending.promise });
  await el['p-guide-ios'].fire();
  const downloading = el['p-mc-btn'].fire();
  await el['p-forget'].fire();
  pending.resolve(new Response('<plist/>'));
  await downloading;
  assert.equal(downloads.length, 0);
});

test('reports reject invalid domains, send the authenticated payload, and display only a text receipt', async () => {
  const { elements: el, requests } = await connect({ 'api/report': { receipt: attack, status: 'new', domain: 'game.example' } });
  const form = el['p-report-form'];
  assert.ok(form, 'report form missing');
  el['p-symptom'].value = 'game_disconnect';
  el['p-device'].value = 'console';
  el['p-note'].value = ' timeout ';
  for (const invalid of ['', 'bad domain', 'https://host.example/path', 'bad..example', '-bad.example', 'router.local', '192.168.1.1', attack]) {
    el['p-domain'].value = invalid;
    await form.fire('submit');
    assert.ok(el['p-report-error'].textContent);
  }
  assert.equal(requests.filter(r => r.path === 'api/report').length, 0);
  el['p-domain'].value = ' Game.Example ';
  await form.fire('submit');
  const report = requests.at(-1);
  assert.equal(report.path, 'api/report');
  assert.equal(report.method, 'POST');
  assert.equal(report.headers['X-DNS-UI'], '1');
  assert.deepEqual(report.body, { key: 'TestKey', domain: 'game.example', symptom: 'game_disconnect', device: 'console', note: 'timeout' });
  assert.equal(el['p-receipt'].textContent, attack);
  assert.equal(el['p-receipt'].dir, 'ltr');
  await el['p-forget'].fire();
  assert.equal(el['p-receipt'].textContent, '');
});

test('a language switch also translates visible validation messages without clearing the report', async () => {
  const { elements: el } = await connect();
  el['p-domain'].value = 'bad host';
  await el['p-report-form'].fire('submit');
  assert.match(el['p-report-error'].textContent, /domain/i);
  await el['p-lang'].fire();
  assert.match(el['p-report-error'].textContent, /دامنه/);
  assert.equal(el['p-domain'].value, 'bad host');
});

test('quota, UTC expiry and days stay isolated in the Persian layout', async () => {
  const { elements: el } = await connect({ 'api/status': { ...account, remaining_days: 14 } });
  await el['p-lang'].fire();
  assert.match(el['p-rem'].textContent, /2\.0 GB/);
  assert.equal(el['p-exp'].textContent, '2027-01-01');
  for (const id of ['p-exp', 'p-days', 'p-rem']) assert.equal(el[id]?.dir, 'ltr', id);
});

test('plan name and localized backend days appear beside the UTC expiry', async () => {
  const status = { ...account, plan_name: attack, plan: 'legacy', remaining_days: 14 };
  const { elements: el } = await connect({ 'api/status': status });
  assert.equal(el['p-plan-row'].hidden, false);
  assert.equal(el['p-plan'].textContent, attack);
  assert.equal(el['p-exp'].textContent, '2027-01-01');
  assert.equal(el['p-days']?.textContent, '14 days left');
  await el['p-lang'].fire();
  assert.equal(el['p-days'].textContent, '۱۴ روز باقی‌مانده');
});

test('days distinguish singular, expired and absent values across status refreshes', async () => {
  const status = { ...account, remaining_days: 1 };
  const { elements: el } = await connect({ 'api/status': status });
  assert.equal(el['p-days']?.textContent, '1 day left');
  status.remaining_days = 0;
  await el['p-refresh'].fire();
  assert.equal(el['p-days'].textContent, 'Expired');
  await el['p-lang'].fire();
  assert.equal(el['p-days'].textContent, 'منقضی شده');
  for (const days of [null, undefined, -1]) {
    status.remaining_days = days;
    await el['p-refresh'].fire();
    assert.equal(el['p-days'].textContent, '');
    assert.equal(el['p-days'].hidden, true);
  }
});

test('blocked accounts retain the plan and localized reasons but cannot register or download a profile', async () => {
  const { elements: el } = await connect({
    'api/status': { ...account, plan_name: 'Standard', blocked: true },
    'api/check': { ...connected, status: 'not_detected', hints: ['account_expired', 'quota_exceeded'] },
  });
  assert.equal(el['p-plan'].textContent, 'Standard');
  assert.equal(el['p-reg-btn'].disabled, true);
  assert.equal(el['p-hints'].children.length, 2);
  await el['p-guide-ios'].fire();
  assert.equal(el['p-mc-wrap'].hidden, true);
  assert.ok(!el['p-mc-btn'].href);
});

test('both standalone pages support the obsidian palette, pill controls and responsive cards', () => {
  for (const html of [portal + read('../css/base.css'), publicPage]) {
    for (const token of ['#0a0a0b', '#141416', '#1b1b1e', 'Geist Mono', '20px', '999px', 'prefers-color-scheme: dark']) {
      assert.ok(html.includes(token), token);
    }
    assert.match(html, /@media\s*\((min|max)-width/);
  }
});

function publishedStatus() {
  return { title_en: attack, overall_state: 'healthy', generated_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 60000).toISOString(), intake_enabled: true,
    services: [{ id: 'game', state: 'healthy', label_en: attack }], maintenance: [{ title_en: attack }] };
}

test('public snapshot expires on the timer, hides maintenance, switches RTL and retains private intake', async () => {
  const snapshot = publishedStatus();
  const { elements: el, requests, timers, document } = await mount(publicPage, { './status': snapshot, './reports': { receipt: attack } });
  assert.equal(requests[0].cache, 'no-store');
  assert.equal(requests[0].credentials, 'omit');
  assert.equal(el['page-title'].textContent, attack);
  assert.ok(el['maint-list'].textContent.includes(attack));
  assert.equal(el['overall-badge'].textContent, 'Healthy');
  await el['lang-btn'].fire();
  assert.equal(document.documentElement.dir, 'rtl');
  assert.equal(timers[0].ms, 1000);
  snapshot.expires_at = '2020-01-01T00:00:00Z';
  timers[0].fn();
  assert.match(el['stale-alert'].textContent, /منقضی/);
  assert.match(el['maintenance-section'].className, /hidden/);
  assert.match(el['overall-badge'].className, /stale/);
  el['rep-host'].value = 'game.example';
  await el['report-form'].fire('submit');
  const report = requests.find(r => r.path === './reports');
  assert.equal(report.method, 'POST');
  assert.equal(report.credentials, 'omit');
  assert.equal(report.body.hostname, 'game.example');
  assert.ok(el['form-result'].textContent.includes(attack));
  assert.equal(el['rep-host'].dir, 'ltr');
  assert.equal(el['form-result'].firstChild.dir, 'ltr');
  assert.doesNotMatch(publicPage, /\.innerHTML\s*=|insertAdjacentHTML/);
});

test('a public 404 clears published content and intake until a successful refresh', async () => {
  const responses = { './status': publishedStatus() };
  const { elements: el, timers, requests, document } = await mount(publicPage, responses);
  assert.ok(el['service-list'].textContent.includes(attack));
  assert.ok(el['rep-service'].textContent.includes(attack));
  responses['./status'] = new Response(null, { status: 404 });
  await el['refresh-btn'].fire();
  for (const id of ['service-list', 'maint-list', 'rep-service', 'snapshot-timestamps', 'expiry-countdown']) {
    assert.equal(el[id].textContent, '', id);
  }
  assert.notEqual(document.title, attack);
  assert.match(el['main-content'].className, /hidden/);
  assert.match(el['intake-section'].className, /hidden/);
  assert.match(el['overall-badge'].textContent, /unavailable/i);
  await el['report-form'].fire('submit');
  assert.ok(!requests.some(r => r.path === './reports'));
  await el['lang-btn'].fire();
  timers[0].fn();
  assert.match(el['overall-badge'].textContent, /دسترس نیست/);
  assert.equal(el['service-list'].textContent, '');
  responses['./status'] = publishedStatus();
  await el['refresh-btn'].fire();
  assert.doesNotMatch(el['main-content'].className, /hidden/);
  assert.doesNotMatch(el['intake-section'].className, /hidden/);
  assert.ok(el['service-list'].textContent.includes(attack));
});

test('a status response from before revocation cannot restore the snapshot', async () => {
  const pending = Promise.withResolvers();
  const responses = { './status': pending.promise };
  const { elements: el } = await mount(publicPage, responses);
  responses['./status'] = new Response(null, { status: 404 });
  await el['refresh-btn'].fire();
  pending.resolve(Response.json(publishedStatus()));
  await settle();
  assert.ok(!el['service-list'].textContent.includes(attack));
  assert.match(el['overall-badge'].textContent, /unavailable/i);
});

test('the public countdown switches seconds and digits with the language', async () => {
  const { elements: el, timers } = await mount(publicPage, { './status': publishedStatus() });
  assert.match(el['expiry-countdown'].textContent, /\d+s$/);
  await el['lang-btn'].fire();
  timers[0].fn();
  assert.match(el['expiry-countdown'].textContent, /[۰-۹]+ ثانیه$/);
});

test('public report errors switch to Persian and never expose an English API error in Persian', async () => {
  const responses = { './status': publishedStatus(), './reports': Response.json({ error: 'invalid hostname' }, { status: 400 }) };
  const { elements: el } = await mount(publicPage, responses);
  const result = el['form-result'];
  await el['report-form'].fire('submit');
  assert.match(result.textContent, /hostname/i);
  await el['lang-btn'].fire();
  assert.match(result.textContent, /دامنه/);
  assert.doesNotMatch(result.textContent, /[a-z]/i);
  for (const [status, message] of [[500, /گزارش/], [429, /درخواست/]]) {
    responses['./reports'] = Response.json({ error: 'unexpected English API message' }, { status });
    await el['report-form'].fire('submit');
    assert.match(result.textContent, message);
    assert.doesNotMatch(result.textContent, /[a-z]/i);
  }
});

test('English and Persian dictionaries have identical keys and placeholders, including every portal reference', async () => {
  const { en, fa } = await connect();
  assert.deepEqual(Object.keys(en).sort(), Object.keys(fa).sort());
  const placeholders = s => (s.match(/\{[\w]+\}/g) || []).sort();
  for (const key of Object.keys(en)) assert.deepEqual(placeholders(en[key]), placeholders(fa[key]), key);
  for (const [, key] of (portal + read('../src/pages/portal.ts')).matchAll(/['"](portal\.[\w.]+)['"]/g)) {
    assert.ok(en[key] && fa[key], key);
  }
  assert.ok(fa['portal.recheck'] && fa['portal.report_title']);
});
