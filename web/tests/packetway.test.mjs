// Isolated unit, contract, i18n, and DOM interaction tests for PacketWay Phase A web UI.
import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import * as esbuild from 'esbuild';

const WEB_DIR = resolve(import.meta.dirname, '..');
const REPO_DIR = resolve(WEB_DIR, '..');

// Minimal isolated DOM harness sufficient to mount packetway-dns.ts and packetway-analytics.ts without external deps.
class FakeElement {
  constructor(tag, id = '') {
    this.tagName = tag.toUpperCase();
    this.id = id;
    this.className = '';
    this.textContent = '';
    this.innerHTML = '';
    this.value = '';
    this.placeholder = '';
    this.disabled = false;
    this.hidden = false;
    this.open = false;
    this.attributes = new Map();
    this.dataset = {};
    this.listeners = new Map();
    this.classList = {
      _set: new Set(),
      add: (...cls) => { cls.forEach(c => this.classList._set.add(c)); },
      remove: (...cls) => { cls.forEach(c => this.classList._set.delete(c)); },
      contains: c => this.classList._set.has(c),
    };
    this._children = [];
  }
  setAttribute(name, val) {
    this.attributes.set(name, String(val));
    if (name.startsWith('data-')) {
      const camel = name.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
      this.dataset[camel] = String(val);
    }
  }
  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }
  addEventListener(type, fn) {
    const arr = this.listeners.get(type) || [];
    arr.push(fn);
    this.listeners.set(type, arr);
  }
  dispatchEvent(evt) {
    const arr = this.listeners.get(evt.type) || [];
    for (const fn of arr) fn(evt);
  }
  click() {
    if (this.disabled) return;
    this.dispatchEvent({ type: 'click', target: this, currentTarget: this });
  }
  closest(selector) {
    if (selector === '[data-pw-release-id]' && this.dataset.pwReleaseId) return this;
    return null;
  }
  querySelectorAll(selector) {
    const attrMatch = /^\[([a-z0-9-]+)\]$/.exec(selector);
    if (!attrMatch) return [];
    const attr = attrMatch[1];
    return this._children.filter(el => el.attributes.has(attr));
  }
  querySelector(selector) {
    if (selector.startsWith('#')) {
      const targetId = selector.slice(1);
      if (this.id === targetId) return this;
      return this._children.find(el => el.id === targetId) || null;
    }
    return null;
  }
}

function createFakeRoot(ids) {
  const byId = new Map();
  const root = new FakeElement('div', 'root');
  for (const [id, tag] of Object.entries(ids)) {
    const el = new FakeElement(tag, id);
    byId.set(id, el);
    root._children.push(el);
  }
  return {
    root,
    get: id => byId.get(id),
  };
}

function flushMicrotasks() {
  return new Promise(resolveFn => setTimeout(resolveFn, 0));
}

let tempDir;
let pwCore;
let pwDns;
let pwAnalytics;
let commonMod;
let i18nMod;
const windowListeners = new Map();

function setupGlobals() {
  const docEl = {
    lang: 'en',
    dir: 'ltr',
    style: {
      setProperty() {},
      removeProperty() {},
    },
    setAttribute() {},
  };
  globalThis.document = {
    documentElement: docEl,
    querySelectorAll: () => [],
    getElementById: () => null,
  };
  globalThis.localStorage = {
    _store: new Map(),
    getItem(k) { return this._store.has(k) ? this._store.get(k) : null; },
    setItem(k, v) { this._store.set(k, String(v)); },
  };
  globalThis.window = {
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    addEventListener(type, fn) {
      const arr = windowListeners.get(type) || [];
      arr.push(fn);
      windowListeners.set(type, arr);
    },
    dispatchEvent(evt) {
      const arr = windowListeners.get(evt.type) || [];
      for (const fn of arr) fn(evt);
    },
  };
  globalThis.CustomEvent = class CustomEvent {
    constructor(type, init) {
      this.type = type;
      this.detail = init?.detail;
    }
  };
  globalThis.location = { pathname: '/dns', href: '' };
}

before(async () => {
  setupGlobals();
  tempDir = await mkdtemp(join(tmpdir(), 'packetway-ui-test-'));
  await esbuild.build({
    entryPoints: [
      join(WEB_DIR, 'src/packetway.ts'),
      join(WEB_DIR, 'src/packetway-dns.ts'),
      join(WEB_DIR, 'src/packetway-analytics.ts'),
      join(WEB_DIR, 'src/common.ts'),
      join(WEB_DIR, 'src/i18n/index.ts'),
    ],
    outdir: tempDir,
    bundle: true,
    splitting: true,
    format: 'esm',
    target: ['es2022'],
    logLevel: 'silent',
  });
  pwCore = await import(pathToFileURL(join(tempDir, 'packetway.js')).href);
  pwDns = await import(pathToFileURL(join(tempDir, 'packetway-dns.js')).href);
  pwAnalytics = await import(pathToFileURL(join(tempDir, 'packetway-analytics.js')).href);
  commonMod = await import(pathToFileURL(join(tempDir, 'common.js')).href);
  i18nMod = await import(pathToFileURL(join(tempDir, 'i18n/index.js')).href);
});

after(async () => {
  if (tempDir) await rm(tempDir, { recursive: true, force: true });
});

describe('PacketWay Phase A translations & HTML templates', () => {
  it('maintains 100% EN/FA key & placeholder parity in web/src/i18n/admission.ts', async () => {
    const raw = await readFile(join(REPO_DIR, 'web/src/i18n/admission.ts'), 'utf8');
    const parsed = JSON.parse(raw.slice(raw.indexOf("{"),raw.lastIndexOf("}")+1));
    assert.ok(parsed.en && typeof parsed.en === 'object');
    assert.ok(parsed.fa && typeof parsed.fa === 'object');

    const enKeys = Object.keys(parsed.en).sort();
    const faKeys = Object.keys(parsed.fa).sort();
    assert.deepEqual(faKeys, enKeys, 'EN and FA key sets must match identically');

    const placeholders = str => [...str.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map(m => m[1]).sort();
    for (const k of enKeys) {
      assert.ok(parsed.en[k].trim().length > 0, `empty EN string for ${k}`);
      assert.ok(parsed.fa[k].trim().length > 0, `empty FA string for ${k}`);
      assert.deepEqual(placeholders(parsed.fa[k]), placeholders(parsed.en[k]), `placeholder mismatch for ${k}`);
    }

    const sources = await Promise.all([
      readFile(join(WEB_DIR, 'src/packetway.ts'), 'utf8'),
      readFile(join(WEB_DIR, 'src/packetway-dns.ts'), 'utf8'),
      readFile(join(WEB_DIR, 'src/packetway-analytics.ts'), 'utf8'),
      readFile(join(WEB_DIR, 'pages/dns.html'), 'utf8'),
      readFile(join(WEB_DIR, 'pages/analytics.html'), 'utf8'),
    ]);
    const usedKeys = new Set();
    for (const src of sources) {
      for (const m of src.matchAll(/['"](packetway\.[a-z0-9_]+)['"]/g)) {
        usedKeys.add(m[1]);
      }
    }
    assert.ok(usedKeys.size >= 40, 'expected packetway.* keys to be scanned');
    for (const key of usedKeys) {
      assert.ok(key in parsed.en, `missing EN translation for ${key}`);
      assert.ok(key in parsed.fa, `missing FA translation for ${key}`);
    }
  });

  it('contains all required mount IDs and LTR isolation markers in dns.html and analytics.html', async () => {
    const dnsHtml = await readFile(join(WEB_DIR, 'pages/dns.html'), 'utf8');
    const dnsIds = [
      'pw-settings', 'pw-rev', 'pw-dns-status', 'pw-adm-mode', 'pw-adm-qps',
      'pw-adm-burst', 'pw-adm-ceiling', 'pw-adm-exceptions', 'pw-path-json',
      'pw-path-status', 'pw-path-format', 'pw-path-reset', 'pw-save',
      'pw-disable-adm', 'pw-refresh', 'pw-dns-stats', 'pw-dns-health',
      'pw-dns-health-outcome', 'pw-dns-health-vantage',
    ];
    for (const id of dnsIds) {
      assert.ok(dnsHtml.includes(`id="${id}"`), `dns.html missing id="${id}"`);
    }
    assert.match(dnsHtml, /id="pw-path-json"[^>]*dir="ltr"/);
    assert.match(dnsHtml, /id="pw-adm-exceptions"[^>]*dir="ltr"/);

    const anHtml = await readFile(join(WEB_DIR, 'pages/analytics.html'), 'utf8');
    const anIds = [
      'pw-analytics-abuse', 'pw-analytics-observability', 'pw-an-rev', 'pw-an-status',
      'pw-an-refresh', 'pw-abuse-mode', 'pw-abuse-exclusions', 'pw-abuse-save',
      'pw-abuse-disable', 'pw-queue-q', 'pw-queue-wrap', 'pw-an-stats',
      'pw-an-health', 'pw-an-health-outcome', 'pw-an-health-vantage',
    ];
    for (const id of anIds) {
      assert.ok(anHtml.includes(`id="${id}"`), `analytics.html missing id="${id}"`);
    }
    assert.match(anHtml, /id="pw-abuse-exclusions"[^>]*dir="ltr"/);
    assert.match(anHtml, /id="pw-queue-q"[^>]*dir="ltr"/);
  });
});

describe('PacketWay core API client, validation, JSON editor & health v1', () => {
  it('normalizes nullable/partial API responses without fabricating healthy state', () => {
    const empty = pwCore.normalizePacketWayResponse(null);
    assert.deepEqual(empty, {
      settings: {
        revision: 0,
        admission: { mode: 'off', qps: 0, burst: 0, ceiling: 0, exceptions: [] },
        abuse: { mode: 'report', exclusions: [] },
        path: {},
      },
      stats: [],
      actions: [],
      health: [],
    });

    const partial = pwCore.normalizePacketWayResponse({
      settings: {
        revision: 4,
        admission: { mode: 'invalid-mode', qps: -5, burst: 10, ceiling: 100, exceptions: [' 1.1.1.1 ', ''] },
        abuse: { mode: 'throttle', exclusions: null },
        path: ['not-an-object'],
      },
      stats: null,
      actions: [{ id: '', subject: 'drop-empty-id' }, { id: 'act-1', subject: '198.51.100.7', reason: 'spike', action: 'throttle', issuer: 'panel', expires_at: '2026-12-15T20:00:00Z' }],
      health: null,
    });
    assert.equal(partial.settings.revision, 4);
    assert.equal(partial.settings.admission.mode, 'off');
    assert.equal(partial.settings.admission.qps, 0);
    assert.deepEqual(partial.settings.admission.exceptions, ['1.1.1.1']);
    assert.deepEqual(partial.settings.path, {});
    assert.equal(partial.actions.length, 1);
    assert.equal(partial.actions[0].id, 'act-1');
  });

  it('calls api/v1/packetway and api/v1/packetway/release via common fetch client', async () => {
    const calls = [];
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => {
      calls.push({ url, method: init.method, headers: init.headers, body: init.body });
      return {
        ok: true,
        status: 200,
        statusText: 'OK',
        text: async () => JSON.stringify({
          settings: { revision: 2, admission: { mode: 'observe', qps: 20, burst: 40, ceiling: 500, exceptions: [] }, abuse: { mode: 'report', exclusions: [] }, path: {} },
          stats: [],
          actions: [],
          health: [],
        }),
      };
    };
    try {
      const state = await pwCore.defaultPacketWayClient.fetchState();
      assert.equal(state.settings.revision, 2);
      await pwCore.defaultPacketWayClient.saveSettings(state.settings);
      await pwCore.defaultPacketWayClient.releaseAction('act-99');

      assert.equal(calls.length, 3);
      assert.equal(calls[0].method, 'GET');
      assert.equal(calls[0].url, 'api/v1/packetway');
      assert.equal(calls[0].headers['X-DNS-UI'], '1');
      assert.equal(calls[1].method, 'PUT');
      assert.equal(calls[1].url, 'api/v1/packetway');
      assert.deepEqual(JSON.parse(calls[1].body), state.settings);
      assert.equal(calls[2].method, 'POST');
      assert.equal(calls[2].url, 'api/v1/packetway/release');
      assert.deepEqual(JSON.parse(calls[2].body), { id: 'act-99' });
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('validates A1 admission settings and parses deduplicated exception lists', () => {
    assert.equal(pwCore.validateAdmission({ mode: 'off', qps: 0, burst: 0, ceiling: 0, exceptionsText: '' }).ok, true);
    assert.equal(pwCore.validateAdmission({ mode: 'enforce', qps: 0, burst: 10, ceiling: 100, exceptionsText: '' }).ok, false);
    assert.equal(pwCore.validateAdmission({ mode: 'observe', qps: 10, burst: 0, ceiling: 100, exceptionsText: '' }).ok, false);
    assert.equal(pwCore.validateAdmission({ mode: 'enforce', qps: 12.5, burst: 20, ceiling: 100, exceptionsText: '' }).ok, false);
    assert.equal(pwCore.validateAdmission({ mode: 'enforce', qps: 10, burst: 20, ceiling: -1, exceptionsText: '' }).ok, false);
    assert.equal(pwCore.validateAdmission({ mode: 'bogus', qps: 10, burst: 20, ceiling: 100, exceptionsText: '' }).ok, false);

    const ok = pwCore.validateAdmission({
      mode: 'enforce',
      qps: '25',
      burst: '50',
      ceiling: '1000',
      exceptionsText: '198.51.100.1\n203.0.113.0/24, 198.51.100.1\n\n',
    });
    assert.equal(ok.ok, true);
    assert.deepEqual(ok.value, {
      mode: 'enforce',
      qps: 25,
      burst: 50,
      ceiling: 1000,
      exceptions: ['198.51.100.1', '203.0.113.0/24'],
    });
  });

  it('validates A3 path advanced JSON editor strictly for plain objects', () => {
    assert.equal(pwCore.parsePathJson('').ok, false);
    assert.equal(pwCore.parsePathJson('{bad').ok, false);
    assert.equal(pwCore.parsePathJson('[]').ok, false);
    assert.equal(pwCore.parsePathJson('null').ok, false);
    assert.equal(pwCore.parsePathJson('"hello"').ok, false);
    const valid = pwCore.parsePathJson('{"vantages":["ir-mci","ir-irancell"],"timeout_ms":4000}');
    assert.equal(valid.ok, true);
    assert.deepEqual(valid.value, { vantages: ['ir-mci', 'ir-irancell'], timeout_ms: 4000 });
    assert.equal(pwCore.formatPathJson(valid.value), '{\n  "vantages": [\n    "ir-mci",\n    "ir-irancell"\n  ],\n  "timeout_ms": 4000\n}');
  });

  it('classifies A3 health v1 pass, fail, unknown, stale, schema mismatch, and unavailable states', () => {
    const now = Date.parse('2026-12-15T16:00:00Z');
    const base = {
      schema_version: 1,
      observed_at: '2026-12-15T15:58:00Z',
      expires_at: '2026-12-15T16:10:00Z',
      vantage_id: 'ir-mci-1',
      resolver_id: 1,
      group_id: 2,
      edge_id: 3,
      hostname: 'app.example.com',
      protocol: 'tcp',
      stage: 'app',
      outcome: 'pass',
      latency_ms: 82,
      synthetic: true,
      policy_revision: 'rev-42',
    };

    const emptySummary = pwCore.summarizeHealth([], now);
    assert.equal(emptySummary.unavailable, true);
    assert.match(pwCore.renderHealthPanel([], { nowMs: now }), /unavailable/i);

    const allStale = pwCore.summarizeHealth([
      { ...base, expires_at: '2026-12-15T15:59:59Z', outcome: 'pass' },
    ], now);
    assert.equal(allStale.pass, 0, 'expired pass must never be counted as healthy');
    assert.equal(allStale.stale, 1);
    assert.equal(allStale.unavailable, true);

    const mixed = pwCore.summarizeHealth([
      base,
      { ...base, vantage_id: 'ir-irancell-1', stage: 'tls', outcome: 'fail', hostname: '<img onerror=alert(1)>' },
      { ...base, vantage_id: 'ir-mci-2', stage: 'dns', outcome: 'unknown' },
      { ...base, expires_at: '2026-12-15T15:50:00Z', outcome: 'pass' },
      { ...base, schema_version: 2, outcome: 'pass' },
    ], now);
    assert.equal(mixed.pass, 1);
    assert.equal(mixed.fail, 1);
    assert.equal(mixed.unknown, 2);
    assert.equal(mixed.stale, 1);
    assert.deepEqual(mixed.failingStages, ['tls']);
    assert.equal(mixed.unavailable, false);

    const html = pwCore.renderHealthPanel(mixed.records.map(r => r.record), { nowMs: now });
    assert.match(html, /Failing path stages detected: tls/);
    assert.ok(!html.includes('<img onerror=alert(1)>'), 'XSS payload must be escaped');
    assert.ok(html.includes('&lt;img onerror=alert(1)&gt;'));
  });
});

describe('PacketWay DNS UI (A1 settings/stats + A3 JSON editor & health)', () => {
  function makeDnsDom() {
    const dom = createFakeRoot({
      'pw-settings': 'details',
      'pw-rev': 'b',
      'pw-dns-status': 'div',
      'pw-adm-mode': 'select',
      'pw-adm-qps': 'input',
      'pw-adm-burst': 'input',
      'pw-adm-ceiling': 'input',
      'pw-adm-exceptions': 'textarea',
      'pw-path-json': 'textarea',
      'pw-path-status': 'div',
      'pw-path-format': 'button',
      'pw-path-reset': 'button',
      'pw-save': 'button',
      'pw-disable-adm': 'button',
      'pw-refresh': 'button',
      'pw-dns-stats': 'div',
      'pw-dns-health': 'div',
      'pw-dns-health-outcome': 'select',
      'pw-dns-health-vantage': 'input',
    });
    return dom;
  }

  it('loads on toggle, validates JSON live, saves full settings preserving abuse, and disables enforcement', async () => {
    const dom = makeDnsDom();
    let current = {
      settings: {
        revision: 7,
        admission: { mode: 'observe', qps: 30, burst: 60, ceiling: 1000, exceptions: ['198.51.100.1'] },
        abuse: { mode: 'throttle', exclusions: ['203.0.113.5'] },
        path: { interval_sec: 60, vantages: ['ir-1', 'ir-2'] },
      },
      stats: [
        { resolver_id: 1, protocol: 'udp', allowed: 1200, would_limit: 15, limited: 0 },
        { resolver_id: 1, protocol: 'doh', allowed: 300, would_limit: 0, limited: 4 },
      ],
      actions: [],
      health: [
        {
          schema_version: 1,
          observed_at: '2026-12-15T15:59:00Z',
          expires_at: '2026-12-15T16:15:00Z',
          vantage_id: 'ir-1',
          resolver_id: 1,
          group_id: 2,
          edge_id: 4,
          hostname: 'example.com',
          protocol: 'udp',
          stage: 'dns',
          outcome: 'fail',
          latency_ms: 140,
          synthetic: true,
          policy_revision: 'r7',
        },
      ],
    };
    const savedPayloads = [];
    const toasts = [];
    let confirmAnswer = true;

    const client = {
      fetchState: async () => structuredClone(current),
      saveSettings: async s => {
        savedPayloads.push(structuredClone(s));
        current = { ...current, settings: { ...structuredClone(s), revision: s.revision + 1 } };
      },
      releaseAction: async () => { throw new Error('unexpected'); },
    };

    pwDns.mountPacketWayDNS({
      root: dom.root,
      client,
      confirm: async () => confirmAnswer,
      toast: msg => toasts.push(msg),
      fail: () => {},
      now: () => Date.parse('2026-12-15T16:00:00Z'),
    });

    assert.equal(dom.get('pw-save').disabled, true, 'save stays disabled before state loads');
    dom.get('pw-settings').open = true;
    dom.get('pw-settings').dispatchEvent({ type: 'toggle' });
    await flushMicrotasks();

    assert.equal(dom.get('pw-rev').textContent, '#7');
    assert.equal(dom.get('pw-adm-mode').value, 'observe');
    assert.equal(dom.get('pw-adm-qps').value, '30');
    assert.equal(dom.get('pw-save').disabled, false);
    assert.match(dom.get('pw-dns-stats').innerHTML, /1,200/);
    assert.match(dom.get('pw-dns-stats').innerHTML, /DOH/);
    assert.match(dom.get('pw-dns-health').innerHTML, /Failing path stages detected: dns/);

    // Invalid JSON in advanced editor blocks saving
    dom.get('pw-path-json').value = '{"broken": ';
    dom.get('pw-path-json').dispatchEvent({ type: 'input' });
    assert.equal(dom.get('pw-path-json').getAttribute('aria-invalid'), 'true');
    assert.equal(dom.get('pw-save').disabled, true);

    // Reset restores saved JSON
    dom.get('pw-path-reset').click();
    assert.equal(dom.get('pw-path-json').getAttribute('aria-invalid'), 'false');
    assert.equal(dom.get('pw-save').disabled, false);

    // Format + update admission & path, then save
    dom.get('pw-adm-mode').value = 'enforce';
    dom.get('pw-adm-qps').value = '40';
    dom.get('pw-adm-burst').value = '80';
    dom.get('pw-adm-ceiling').value = '2000';
    dom.get('pw-adm-exceptions').value = '198.51.100.1\n198.51.100.0/24';
    dom.get('pw-path-json').value = '{"interval_sec":30,"control":"direct.example"}';
    dom.get('pw-path-format').click();
    assert.ok(dom.get('pw-path-json').value.includes('\n  "interval_sec": 30'));

    dom.get('pw-save').click();
    await flushMicrotasks();
    assert.equal(savedPayloads.length, 1);
    assert.deepEqual(savedPayloads[0], {
      revision: 7,
      admission: { mode: 'enforce', qps: 40, burst: 80, ceiling: 2000, exceptions: ['198.51.100.1', '198.51.100.0/24'] },
      abuse: { mode: 'throttle', exclusions: ['203.0.113.5'] },
      path: { interval_sec: 30, control: 'direct.example' },
    });
    assert.equal(dom.get('pw-rev').textContent, '#8');
    assert.equal(toasts.length, 1);

    // Language switch preserves unsaved user edits
    dom.get('pw-adm-qps').value = '99';
    i18nMod.setLang('fa');
    assert.equal(globalThis.document.documentElement.dir, 'rtl');
    assert.equal(dom.get('pw-adm-qps').value, '99', 'unsaved form value must survive language switch');
    i18nMod.setLang('en');

    // Emergency disable enforcement: cancelled first, then confirmed
    confirmAnswer = false;
    dom.get('pw-disable-adm').click();
    await flushMicrotasks();
    assert.equal(savedPayloads.length, 1);

    confirmAnswer = true;
    dom.get('pw-disable-adm').click();
    await flushMicrotasks();
    assert.equal(savedPayloads.length, 2);
    assert.equal(savedPayloads[1].admission.mode, 'off');
    assert.equal(savedPayloads[1].revision, 8);
    assert.equal(dom.get('pw-disable-adm').disabled, true);
  });

  it('handles 409 revision conflicts and initial unavailable errors explicitly', async () => {
    const dom = makeDnsDom();
    const errors = [];
    const client = {
      fetchState: async () => { throw new commonMod.ApiError(503, 'service unavailable'); },
      saveSettings: async () => { throw new commonMod.ApiError(409, 'revision mismatch'); },
      releaseAction: async () => {},
    };
    const mounted = pwDns.mountPacketWayDNS({
      root: dom.root,
      client,
      fail: err => errors.push(err),
    });
    await mounted.reload(true);
    assert.equal(dom.get('pw-save').disabled, true);
    assert.equal(dom.get('pw-disable-adm').disabled, true);
    assert.match(dom.get('pw-dns-status').textContent, /service unavailable/i);
    assert.match(dom.get('pw-dns-health').innerHTML, /unavailable/i);
    assert.equal(errors.length, 1);

    assert.match(pwCore.formatPacketWayError(new commonMod.ApiError(409, 'stale')), /changed on the server/i);
    assert.match(pwCore.formatPacketWayError(new commonMod.ApiError(403, 'forbidden')), /Superadministrator/i);
  });
});

describe('PacketWay Analytics UI (A2 abuse policy & review/release + A1/A3 observability)', () => {
  function makeAnalyticsDom() {
    return createFakeRoot({
      'pw-analytics-abuse': 'section',
      'pw-analytics-observability': 'section',
      'pw-an-rev': 'b',
      'pw-an-status': 'div',
      'pw-an-refresh': 'button',
      'pw-abuse-mode': 'select',
      'pw-abuse-exclusions': 'textarea',
      'pw-abuse-save': 'button',
      'pw-abuse-disable': 'button',
      'pw-queue-q': 'input',
      'pw-queue-wrap': 'div',
      'pw-an-stats': 'div',
      'pw-an-health': 'div',
      'pw-an-health-outcome': 'select',
      'pw-an-health-vantage': 'input',
    });
  }

  it('renders review queue, filters actions, confirms & releases action, saves policy, and emergency disables', async () => {
    const dom = makeAnalyticsDom();
    let current = {
      settings: {
        revision: 11,
        admission: { mode: 'enforce', qps: 50, burst: 100, ceiling: 2000, exceptions: [] },
        abuse: { mode: 'throttle', exclusions: ['198.51.100.9'] },
        path: { enabled: true },
      },
      stats: [{ resolver_id: 2, protocol: 'dot', allowed: 800, would_limit: 5, limited: 2 }],
      actions: [
        {
          id: 'act-1',
          subject: 'client:<script>x</script>',
          reason: '2x 5m spike + A1 saturation',
          action: 'throttle',
          issuer: 'panel-detector',
          expires_at: '2026-12-15T16:30:00Z',
        },
        {
          id: 'act-2',
          subject: 'client:already-free',
          reason: 'ip-hopping',
          action: 'block',
          issuer: 'panel-detector',
          expires_at: '2026-12-15T16:45:00Z',
          released_at: '2026-12-15T15:55:00Z',
        },
      ],
      health: [],
    };
    const released = [];
    const saved = [];
    const confirmCalls = [];
    let confirmAnswer = true;

    const client = {
      fetchState: async () => structuredClone(current),
      saveSettings: async s => {
        saved.push(structuredClone(s));
        current = { ...current, settings: { ...structuredClone(s), revision: s.revision + 1 } };
      },
      releaseAction: async id => {
        released.push(id);
        current = {
          ...current,
          actions: current.actions.map(a => (a.id === id ? { ...a, released_at: '2026-12-15T16:00:00Z' } : a)),
        };
      },
    };

    pwAnalytics.mountPacketWayAnalytics({
      root: dom.root,
      client,
      confirm: async (title, body) => {
        confirmCalls.push({ title, body });
        return confirmAnswer;
      },
      toast: () => {},
      fail: () => {},
      now: () => Date.parse('2026-12-15T16:00:00Z'),
    });
    await flushMicrotasks();

    assert.equal(dom.get('pw-an-rev').textContent, '#11');
    assert.equal(dom.get('pw-abuse-mode').value, 'throttle');
    const qHtml = dom.get('pw-queue-wrap').innerHTML;
    assert.ok(!qHtml.includes('<script>x</script>'), 'XSS in subject must be escaped');
    assert.ok(qHtml.includes('&lt;script&gt;x&lt;/script&gt;'));
    assert.ok(qHtml.includes('data-pw-release-id="act-1"'), 'active action has release button');
    assert.ok(!qHtml.includes('data-pw-release-id="act-2"'), 'already released action does not show release button');
    assert.match(dom.get('pw-an-stats').innerHTML, /DOT/);
    assert.match(dom.get('pw-an-health').innerHTML, /unavailable/i);

    // Search filter works
    dom.get('pw-queue-q').value = 'nonexistent-subject';
    dom.get('pw-queue-q').dispatchEvent({ type: 'input' });
    assert.match(dom.get('pw-queue-wrap').innerHTML, /match the current filter/i);
    dom.get('pw-queue-q').value = '';
    dom.get('pw-queue-q').dispatchEvent({ type: 'input' });

    // Trigger release on act-1 (cancelled first, then confirmed)
    const fakeReleaseBtn = new FakeElement('button');
    fakeReleaseBtn.setAttribute('data-pw-release-id', 'act-1');

    confirmAnswer = false;
    dom.get('pw-queue-wrap').dispatchEvent({ type: 'click', target: fakeReleaseBtn });
    await flushMicrotasks();
    assert.equal(released.length, 0);
    assert.ok(!confirmCalls[0].body.includes('<script>'), 'confirmation body must escape HTML');

    confirmAnswer = true;
    dom.get('pw-queue-wrap').dispatchEvent({ type: 'click', target: fakeReleaseBtn });
    await flushMicrotasks();
    assert.deepEqual(released, ['act-1']);
    assert.ok(!dom.get('pw-queue-wrap').innerHTML.includes('data-pw-release-id="act-1"'));

    // Save abuse policy preserves admission and path
    dom.get('pw-abuse-mode').value = 'block';
    dom.get('pw-abuse-exclusions').value = '198.51.100.9\n203.0.113.0/24';
    dom.get('pw-abuse-save').click();
    await flushMicrotasks();
    assert.equal(saved.length, 1);
    assert.deepEqual(saved[0], {
      revision: 11,
      admission: { mode: 'enforce', qps: 50, burst: 100, ceiling: 2000, exceptions: [] },
      abuse: { mode: 'block', exclusions: ['198.51.100.9', '203.0.113.0/24'] },
      path: { enabled: true },
    });

    // Emergency disable sets abuse.mode = 'off' preserving admission, path, exclusions
    dom.get('pw-abuse-disable').click();
    await flushMicrotasks();
    assert.equal(saved.length, 2);
    assert.equal(saved[1].abuse.mode, 'off');
    assert.deepEqual(saved[1].abuse.exclusions, ['198.51.100.9', '203.0.113.0/24']);
    assert.deepEqual(saved[1].admission, current.settings.admission);
    assert.equal(dom.get('pw-abuse-disable').disabled, true);
  });
});
