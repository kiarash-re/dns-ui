// Isolated headless Chrome interaction, RTL, and accessibility test for PacketWay Phase B (B1–B5) admin UI.
// Uses only Node.js built-ins (http + WebSocket CDP) against a local ephemeral server serving ../internal/webui/dist.
// Run after `npm run build`: node tests/packetway-a11y.mjs (from web/)
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { extname, join, resolve } from 'node:path';

const CHROME_CANDIDATES = [
  process.env.CHROME_PATH,
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/Applications/Chromium.app/Contents/MacOS/Chromium',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome',
].filter(Boolean);

const chromePath = CHROME_CANDIDATES.find(p => existsSync(p));
if (!chromePath) {
  console.error('No Chrome/Chromium binary found; set CHROME_PATH to run packetway-a11y.mjs');
  process.exit(1);
}

const distDir = resolve('../internal/webui/dist');
const mimeTypes = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json',
};

let currentRole = 'superadmin';
const apiCalls = [];

const mockState = {
  routing: {
    enabled: false,
    mode: 'shadow',
    availability: 'unavailable',
    reason: 'service routing and country affinity are not connected',
    choices: [
      {
        resolver_id: 1,
        group_id: 3,
        service_id: 'streaming',
        current_edge_id: 2,
        proposed_edge_id: 5,
        current_edge_name: 'edge-nl-1',
        proposed_edge_name: 'edge-de-2',
        sample_size: 42,
        evidence_at: new Date(Date.now() - 180_000).toISOString(),
        reason: 'sustained_advantage',
        degraded: false,
        country: 'DE',
      },
      {
        resolver_id: 1,
        group_id: 4,
        service_id: 'gaming',
        current_edge_id: 2,
        proposed_edge_id: 2,
        current_edge_name: 'edge-nl-1',
        proposed_edge_name: 'edge-nl-1',
        sample_size: 18,
        evidence_at: new Date(Date.now() - 60_000).toISOString(),
        reason: 'all_unhealthy',
        degraded: true,
        country: 'NL',
      },
    ],
  },
  costs: {
    enabled: false,
    available: false,
    reason: 'forecast_disabled',
    daily: [],
    forecasts: [],
  },
  reports: {
    settings: {
      publish_enabled: false,
      intake_enabled: false,
      title_en: 'Service Status',
      title_fa: 'وضعیت سرویس‌ها',
      snapshot_ttl_seconds: 60,
      retention_days: 14,
      dedup_window_minutes: 30,
      services: [
        { id: 'gaming', label_en: 'Gaming', label_fa: 'بازی', group_ids: [3], hostnames: ['game.example.com'] },
      ],
      maintenance: [],
    },
    public_status_preview: {
      title_en: 'Service Status',
      title_fa: 'وضعیت سرویس‌ها',
      overall_state: 'degraded',
      generated_at: '2026-12-15T16:00:00Z',
      expires_at: '2026-12-15T16:01:00Z',
      intake_enabled: false,
      services: [
        { id: 'gaming', label_en: 'Gaming', label_fa: 'بازی', state: 'degraded', last_observed_at: '2026-12-15T15:59:00Z', coverage: 'partial' },
      ],
      maintenance: [],
    },
    counts: { new: 1, investigating: 1, resolved: 0, dismissed: 0, total: 2 },
    reports: [
      {
        id: 10,
        receipt: 'pw-0123456789abcdef01234567',
        service_id: 'gaming',
        hostname: 'game.example.com',
        symptom: 'game_disconnect',
        occurred_at: '2026-12-15T18:00:00Z',
        isp: '<script>window.__xss=1</script>همراه اول',
        device_class: 'console',
        notes: '<img src=x onerror=alert(1)> Matchmaking timeout on EU server',
        status: 'new',
        report_count: 3,
        incident_id: 2,
        review_note: '',
        reviewed_by: '',
        created_at: '2026-12-15T18:10:00Z',
        updated_at: '2026-12-15T18:10:00Z',
        expires_at: '2026-12-29T18:10:00Z',
        links: {
          domain: 'game.example.com',
          m6_domain_detail: '/api/v1/domains/detail?domain=game.example.com',
          m6_evidence: '/api/v1/probes/evidence',
          m5_preview: { endpoint: '/api/v1/discovery/review', method: 'POST', payload: { mode: 'preview', domain: 'game.example.com' } },
        },
      },
      {
        id: 11,
        receipt: 'pw-fedcba9876543210fedcba98',
        service_id: 'voice',
        hostname: 'voice.example.net',
        symptom: 'slow',
        occurred_at: '2026-12-15T17:30:00Z',
        isp: 'Shatel',
        device_class: 'desktop',
        notes: 'High packet loss',
        status: 'investigating',
        report_count: 1,
        incident_id: 0,
        review_note: '',
        reviewed_by: '',
        created_at: '2026-12-15T17:40:00Z',
        updated_at: '2026-12-15T17:40:00Z',
        expires_at: '2026-12-29T17:40:00Z',
      },
    ],
    incidents: [
      {
        id: 2,
        title: 'EU gaming disconnects',
        status: 'investigating',
        service_id: 'gaming',
        summary: 'Correlating console reports',
        report_ids: [10],
        report_count: 1,
        total_submissions: 3,
        created_at: '2026-12-15T18:15:00Z',
        updated_at: '2026-12-15T18:15:00Z',
        resolved_at: null,
      },
    ],
    total: 2,
    limit: 50,
    offset: 0,
  },
};

function recomputeCounts() {
  const rs = mockState.reports.reports;
  mockState.reports.counts = {
    new: rs.filter(r => r.status === 'new').length,
    investigating: rs.filter(r => r.status === 'investigating').length,
    resolved: rs.filter(r => r.status === 'resolved').length,
    dismissed: rs.filter(r => r.status === 'dismissed').length,
    total: rs.length,
  };
}

function readBody(req) {
  return new Promise(resolveBody => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      try { resolveBody(raw ? JSON.parse(raw) : null); } catch { resolveBody(raw); }
    });
  });
}

function sendJson(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  const p = url.pathname;
  const body = (req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH') ? await readBody(req) : null;

  if (p.startsWith('/api/v1/packetway/')) {
    const ep = p.slice('/api/v1/packetway/'.length);
    apiCalls.push({ method: req.method, path: p, body });
    if (ep === 'edge-quality' && req.method === 'GET') {
      const config = { mode:'observe', p95_ms:250, jitter_ms:100, error_percent:5, min_samples:2, bad_windows:3, good_windows:5, cooldown_seconds:300, failback_seconds:600 };
      return sendJson(res,200,{ config, revision:'test', observed_at:Math.floor(Date.now()/1000), resolvers:[1,2].map(id => ({
        resolver_id:id, resolver_name:'DNS-0'+id, preferred_edge_id:1, proposed_edge_id:id===1?2:0,
        reason:id===1?'failover':'healthy', edges:[1,2].map(edge_id=>{
          const bad=id===1 && edge_id===1;
          return {edge_id, edge_name:edge_id===1?'FRA':'AMS', eligible:true, samples:3, p95_ms:bad?412:83, jitter_ms:15,
            error_percent:bad?6:0, state:bad?'degraded':'healthy',bad_windows:bad?3:0,good_windows:bad?0:4};
        })
      }))});
    }
    if (ep === 'routing') {
      if (req.method === 'GET') return sendJson(res, 200, mockState.routing);
      if (req.method === 'PUT') {
        if (body && body.enabled) {
          res.writeHead(503, { 'Content-Type': 'text/plain' });
          return res.end('routing dependencies unavailable');
        }
        mockState.routing.enabled = Boolean(body?.enabled);
        mockState.routing.mode = body?.mode || 'shadow';
        return sendJson(res, 200, mockState.routing);
      }
    }
    if (ep === 'costs') {
      if (req.method === 'GET') return sendJson(res, 200, mockState.costs);
      if (req.method === 'PUT') {
        mockState.costs.enabled = Boolean(body?.enabled);
        if (mockState.costs.enabled) {
          mockState.costs.available = true;
          mockState.costs.reason = '';
          mockState.costs.forecasts = [
            {
              provider: 'Hetzner',
              path: 'eu-de-direct',
              currency: 'USD',
              cycle_start: '2026-12-01',
              daily: { '2026-12-13': 10_000_000_000, '2026-12-14': 10_000_000_000, '2026-12-15': 3_500_000_000 },
              today_bytes: 3_500_000_000,
              actual_bytes: 103_500_000_000,
              remaining_bytes: '96500000000',
              projected_bytes: '300000000000',
              charge: '10.00',
              budget_alert: true,
            },
            {
              provider: 'OVH',
              path: 'eu-fr-xray',
              currency: 'EUR',
              cycle_start: '2026-12-01',
              daily: { '2026-12-14': 4_000_000_000 },
              today_bytes: 500_000_000,
              actual_bytes: 4_500_000_000,
              remaining_bytes: '195500000000',
              budget_alert: false,
              reason: 'insufficient_coverage',
            },
          ];
        } else {
          mockState.costs.available = false;
          mockState.costs.reason = 'forecast_disabled';
          mockState.costs.forecasts = [];
          mockState.costs.daily = [];
        }
        return sendJson(res, 200, { enabled: mockState.costs.enabled });
      }
    }
    if (ep === 'reports') {
      if (req.method === 'GET') return sendJson(res, 200, mockState.reports);
      if (req.method === 'PUT') {
        const allowed = new Set(['publish_enabled', 'intake_enabled', 'title_en', 'title_fa', 'snapshot_ttl_seconds', 'retention_days', 'dedup_window_minutes', 'services', 'maintenance']);
        for (const k of Object.keys(body || {})) {
          if (!allowed.has(k)) return sendJson(res, 400, { error: 'unknown field: ' + k });
        }
        mockState.reports.settings = { ...mockState.reports.settings, ...body };
        return sendJson(res, 200, { ok: true, settings: mockState.reports.settings });
      }
      if (req.method === 'POST') {
        if (body?.action === 'update_report') {
          const it = mockState.reports.reports.find(x => x.id === body.report_id);
          if (!it) return sendJson(res, 404, { error: 'report not found' });
          if (body.status) it.status = body.status;
          if (body.review_note !== undefined) it.review_note = body.review_note;
          if (body.incident_id !== undefined) it.incident_id = body.incident_id;
          recomputeCounts();
          return sendJson(res, 200, { ok: true, report: it });
        }
        if (body?.action === 'create_incident') {
          const inc = {
            id: mockState.reports.incidents.length + 10,
            title: body.title,
            status: body.status || 'investigating',
            service_id: body.service_id || '',
            summary: body.summary || '',
            report_ids: body.report_ids || [],
            report_count: (body.report_ids || []).length,
            total_submissions: 0,
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
            resolved_at: null,
          };
          mockState.reports.incidents.push(inc);
          return sendJson(res, 201, { ok: true, incident: inc });
        }
        if (body?.action === 'purge_expired') {
          return sendJson(res, 200, { ok: true, purged: 2 });
        }
        return sendJson(res, 400, { error: 'unknown action' });
      }
    }
    return sendJson(res, 404, { error: 'not found' });
  }

  if (p.startsWith('/api/v1/')) {
    const name = p.slice('/api/v1/'.length);
    apiCalls.push({ method: req.method, path: p, query: url.search, body });
    if (name === 'me') return sendJson(res, 200, { id: 1, username: 'admin', role: currentRole, totp: false });
    if (name === 'status') return sendJson(res, 200, { version: 'v1.0.0', latest: 'v1.0.0', update: false, whitelist: true, general_revision: 'r1', host: 'panel-test', arch: 'arm64', nodes: { total: 2, ok: 2, warn: 0, down: 0 }, dns: { running: true, since: 1700000000 }, time: Math.floor(Date.now() / 1000) });
    if (name === 'groups') return sendJson(res, 200, [{ id: 3, name: 'Gaming', enabled: true, position: 1, domains: ['game.example.com'], geosite: [], layer: 'L7', node_id: 2, pool_ip: '', pool_auto: false, ports: [], queries_24h: 120 }]);
    if (name === 'nodes') return sendJson(res, 200, [{ id: 2, name: 'edge-nl-1', local: false, enabled: true, l7: true, l4: true, dns: false, xray: false, pool: [], cc: 'NL', joined: true }]);
    if (name === 'xray/outbounds') return sendJson(res, 200, []);
    if (name === 'domains/detail') {
      return sendJson(res, 200, {
        domain: url.searchParams.get('domain') || 'game.example.com',
        checked_at: Math.floor(Date.now() / 1000),
        partial: false, stale: false, warnings: [], limit: 25, offset: 0, has_more: false,
        events: [{ kind: 'dns', ts: Date.now(), client: '198.51.100.1', group_id: 3, node_id: 2, layer: 'L7', rcode: 0, answer: '203.0.113.11' }],
        traffic: [], diagnostics: [],
        route: { group_id: 3, group_name: 'Gaming', layer: 'L7', rules: ['game.example.com'] },
      });
    }
    if (name === 'discovery/review') {
      return sendJson(res, 200, {
        ok: true,
        domain: body?.domain || 'game.example.com',
        action: body?.action || 'global_bypass',
        pattern: body?.pattern || 'game.example.com',
        mode: body?.mode || 'preview',
        revision: 'rev-pw-1',
        scope: 'global',
        before: { group_id: 3, group_name: 'Gaming', layer: 'L7', rules: ['game.example.com'] },
        after: { group_id: 0, group_name: '', layer: 'DIRECT', rules: [] },
        warnings: ['Affects all groups globally'],
        requires_confirm_global: true,
        persisted: false, applied: false, partial: false,
      });
    }
    if (name === 'analytics') {
      return sendJson(res, 200, {
        from: Date.now() - 86400_000, to: Date.now(), period: '1h',
        nodes: [{ id: 2, name: 'edge-nl-1' }],
        system: [], database: { timescaledb: false, pgbouncer: false, dropped: 0 },
        traffic: [], cost: [], domains: [], dns: [], groups: [], clients: [],
        client_status: { online: 1, active: 1, limited: 0, expired: 0 }, history: [],
      });
    }
    if (name === 'analytics/live') return sendJson(res, 200, { system: [], database: { timescaledb: false, pgbouncer: false, dropped: 0 } });
    if (name === 'analytics/domains') return sendJson(res, 200, { items: [], total: 0 });
    if (name === 'settings') {
      return sendJson(res, 200, {
        general_revision: 'r1',
        general: { listen_ip: '0.0.0.0', port: 2053, path: '/', domain: 'panel.test', whitelist: true, public_limit_gb: 0, public_speed_mbps: 0, retention: true, client_portal: false, portal_path: '/connect' },
        ssl: { method: 'none', email: '', http_port: 80, cf_token: '', cert_path: '', key_path: '', auto_renew: false },
        cert: { domain: '', issuer: '', expires: 0, days: 0, valid: false, short: false },
        dns: { panel_dns: true, listeners: [], upstreams: ['1.1.1.1'], cache: true, ttl: 60 },
        geo: { interval_h: 24 },
        telegram: { enabled: false, token: '', chat_id: '', via: 0, notify: { login: false, failed_login: false, node_down: false, cert_expiry: false }, backup: false, backup_interval_h: 24, backup_password: '' },
        api: { enabled: false, mcp_enabled: false, mcp_read_only: true },
        update: { nodes_too: false, check_daily: false, last_check: 0, latest: 'v1.0.0', latest_date: '', notes: [] },
        account: { username: 'admin', totp: false },
        base_url: 'http://127.0.0.1/', server_ip: '127.0.0.1', version: 'v1.0.0', built: '2026-12-15',
      });
    }
    if (name === 'tokens' || name === 'webhooks' || name === 'admins') return sendJson(res, 200, []);
    if (name === 'logs/info') return sendJson(res, 200, { retention: true, size: 1024, free: 1024 * 1024, per_month: 512 });
    if (name === 'dns/status') return sendJson(res, 200, { running: true, since: 1700000000 });
    if (name === 'geo') return sendJson(res, 200, { version: '2026', bundled: '2026', geosite: { size: 1, groups: 1 }, geoip: { size: 1, countries: 1 } });
    if (name === 'update') return sendJson(res, 200, { current: 'v1.0.0', built: '2026-12-15', settings: { nodes_too: false, check_daily: false, last_check: 0, latest: 'v1.0.0', latest_date: '', notes: [] }, available: false, docker: false });
    return sendJson(res, 200, {});
  }

  const pageMap = { '/dns': 'dns.html', '/analytics': 'analytics.html', '/settings': 'settings.html', '/': 'index.html' };
  const file = pageMap[p] || p.replace(/^\//, '');
  try {
    const data = await readFile(resolve(distDir, file));
    if (file.endsWith('.html')) {
      const profile = JSON.stringify({ id: 1, username: 'admin', role: currentRole, totp: false }).replace(/"/g, '&quot;');
      const html = data.toString('utf8').replace('</head>', `<meta name="dns-ui-profile" content="${profile}"></head>`);
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'",
      });
      return res.end(html);
    }
    res.writeHead(200, { 'Content-Type': mimeTypes[extname(file)] || 'application/octet-stream' });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end('not found');
  }
});

class CDP {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    ws.addEventListener('message', ev => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve: res, reject: rej } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) rej(new Error(msg.error.message));
        else res(msg.result);
      }
    });
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((res, rej) => {
      this.pending.set(id, { resolve: res, reject: rej });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expression) {
    const r = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) {
      throw new Error('Page eval error: ' + (r.exceptionDetails.exception?.description || r.exceptionDetails.text));
    }
    return r.result?.value;
  }
  async waitFor(fnExpr, timeoutMs = 8000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const ok = await this.eval(`Boolean((${fnExpr})())`);
      if (ok) return;
      await new Promise(r => setTimeout(r, 60));
    }
    throw new Error('Timed out waiting for condition: ' + fnExpr);
  }
  async navigate(url) {
    await this.send('Page.navigate', { url });
    await this.waitFor(() => document.readyState === 'complete');
  }
  async setViewport(width, height) {
    await this.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 600 });
  }
  close() { this.ws.close(); }
}

async function launchChrome() {
  const userDataDir = await mkdtemp(join(tmpdir(), 'pw-chrome-'));
  const proc = spawn(chromePath, [
    '--headless=new',
    '--no-sandbox',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--remote-debugging-port=0',
    '--user-data-dir=' + userDataDir,
    'about:blank',
  ], { stdio: ['ignore', 'pipe', 'pipe'] });

  const wsUrl = await new Promise((res, rej) => {
    let buf = '';
    const timer = setTimeout(() => rej(new Error('Chrome DevTools did not start: ' + buf)), 10000);
    proc.stderr.on('data', chunk => {
      buf += chunk.toString('utf8');
      const m = buf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) { clearTimeout(timer); res(m[1]); }
    });
    proc.on('exit', code => { clearTimeout(timer); rej(new Error('Chrome exited early: ' + code + ' ' + buf)); });
  });

  const port = new URL(wsUrl).port;
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const pageTarget = targets.find(t => t.type === 'page') || targets[0];
  const ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.addEventListener('open', res, { once: true }); ws.addEventListener('error', rej, { once: true }); });
  const cdp = new CDP(ws);
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  return {
    cdp,
    async cleanup() {
      cdp.close();
      proc.kill('SIGTERM');
      await new Promise(r => setTimeout(r, 200));
      await rm(userDataDir, { recursive: true, force: true });
    },
  };
}

async function runA11yAudit(cdp, rootSelector, label) {
  const audit = await cdp.eval(`(() => {
    const root = document.querySelector(${JSON.stringify(rootSelector)});
    if (!root) return { ok: false, error: 'root missing' };
    const visible = el => {
      const st = getComputedStyle(el);
      return st.display !== 'none' && st.visibility !== 'hidden' && !el.closest('[hidden]');
    };
    const controls = [...root.querySelectorAll('input, select, textarea')].filter(visible);
    const unlabeledControls = [];
    for (const c of controls) {
      const hasLabel = Boolean(
        c.getAttribute('aria-label')?.trim() ||
        c.getAttribute('aria-labelledby')?.trim() ||
        (c.id && document.querySelector('label[for="' + CSS.escape(c.id) + '"]')) ||
        c.closest('label')
      );
      if (!hasLabel) unlabeledControls.push(c.outerHTML.slice(0, 120));
    }
    const buttons = [...root.querySelectorAll('button, a')].filter(visible);
    const unnamedButtons = buttons
      .filter(b => !(b.textContent?.trim() || b.getAttribute('aria-label')?.trim()))
      .map(b => b.outerHTML.slice(0, 120));
    const missingKeyLeak = /\\bpw\\.[a-z0-9_.]+\\b/.test(root.innerText);
    const overflow = document.documentElement.scrollWidth - document.documentElement.clientWidth;
    const hasMain = Boolean(document.querySelector('main'));
    const hasHeader = Boolean(document.querySelector('header'));
    const hasNav = Boolean(document.querySelector('nav'));
    const liveRegions = root.querySelectorAll('[role="status"], [role="alert"], [aria-live]').length;
    return { ok: true, unlabeledControls, unnamedButtons, missingKeyLeak, overflow, hasMain, hasHeader, hasNav, liveRegions };
  })()`);
  assert.equal(audit.ok, true, `${label}: root missing`);
  assert.deepEqual(audit.unlabeledControls, [], `${label}: unlabeled form controls found`);
  assert.deepEqual(audit.unnamedButtons, [], `${label}: unnamed buttons/links found`);
  assert.equal(audit.missingKeyLeak, false, `${label}: raw i18n key leaked into UI`);
  assert.ok(audit.overflow <= 2, `${label}: horizontal overflow detected (${audit.overflow}px)`);
  assert.equal(audit.hasMain && audit.hasHeader && audit.hasNav, true, `${label}: missing page landmarks`);
  assert.ok(audit.liveRegions >= 1, `${label}: expected at least one status/alert live region`);
}

await new Promise(res => server.listen(0, '127.0.0.1', res));
const baseUrl = `http://127.0.0.1:${server.address().port}`;
const chrome = await launchChrome();
const { cdp } = chrome;

try {
  // ---- 1. Settings > PacketWay (Desktop LTR + strict backend contracts + 503 handling) ----
  await cdp.setViewport(1280, 800);
  await cdp.navigate(`${baseUrl}/settings#alerts`);
  await cdp.waitFor(() => document.querySelector('#alert-summary')?.innerText.includes('0 / 0'));
  assert.match(await cdp.eval("document.querySelector('#alert-summary').innerText"),/Telegram · Disabled/);
  await cdp.eval("document.querySelector('#tg-on').checked = true");
  assert.match(await cdp.eval("document.querySelector('#alert-summary').innerText"),/Telegram · Disabled/);
  await cdp.eval("document.querySelector('[data-tab=packetway]').click()");
  await cdp.waitFor(() => document.querySelector('#packetway-settings.on'));
  await cdp.waitFor(() => document.querySelector('#pws-routing-save') && document.querySelector('#pws-costs-save') && document.querySelector('#pws-reports-save'));
  await runA11yAudit(cdp, '#packetway-settings', 'settings-desktop-ltr');

  // B1: Attempt to enable routing -> backend returns 503; verify exact payload keys & alert role
  await cdp.eval(`(() => { document.querySelector('#pws-routing-on').checked = true; document.querySelector('#pws-routing-save').click(); })()`);
  await cdp.waitFor(() => document.querySelector('#pws-routing-msg')?.getAttribute('role') === 'alert' && document.querySelector('#pws-routing-msg')?.textContent.includes('unavailable'));
  const routingPut = apiCalls.filter(c => c.method === 'PUT' && c.path === '/api/v1/packetway/routing').at(-1);
  assert.deepEqual(Object.keys(routingPut.body).sort(), ['enabled', 'mode']);

  // B3: Enable costs -> exact payload { enabled: true }
  await cdp.eval(`(() => { document.querySelector('#pws-costs-on').checked = true; document.querySelector('#pws-costs-save').click(); })()`);
  await cdp.waitFor(() => document.querySelector('#pws-costs-msg')?.textContent.includes('saved'));
  const costsPut = apiCalls.filter(c => c.method === 'PUT' && c.path === '/api/v1/packetway/costs').at(-1);
  assert.deepEqual(Object.keys(costsPut.body), ['enabled']);
  assert.equal(costsPut.body.enabled, true);

  // B4/B5: Save public status & reports settings per the reports API
  await cdp.eval(`(() => {
    document.querySelector('#pws-status-on').checked = true;
    document.querySelector('#pws-intake-on').checked = false;
    document.querySelector('#pws-ttl').value = '90';
    document.querySelector('#pws-retention').value = '21';
    document.querySelector('#pws-dedup').value = '45';
    document.querySelector('#pws-reports-save').click();
  })()`);
  await cdp.waitFor(() => document.querySelector('#pws-reports-msg')?.textContent.includes('saved'));
  const reportsPut = apiCalls.filter(c => c.method === 'PUT' && c.path === '/api/v1/packetway/reports').at(-1);
  assert.equal(reportsPut.body.publish_enabled, true);
  assert.equal(reportsPut.body.intake_enabled, false);
  assert.equal(reportsPut.body.snapshot_ttl_seconds, 90);
  assert.equal(reportsPut.body.retention_days, 21);
  assert.equal(reportsPut.body.dedup_window_minutes, 45);

  // ---- 2. Analytics > PacketWay B3 Cost Forecasts (multi-currency + alerts + disable) ----
  await cdp.navigate(`${baseUrl}/analytics`);
  await cdp.waitFor(() => document.querySelector('#packetway-costs [data-currency="USD"]') && document.querySelector('#packetway-costs [data-currency="EUR"]'));
  await runA11yAudit(cdp, '#packetway-costs', 'analytics-desktop-ltr');

  const analyticsChecks = await cdp.eval(`(() => {
    const root = document.querySelector('#packetway-costs');
    const txt = root.innerText;
    return {
      hasUsd: Boolean(root.querySelector('[data-currency="USD"]')),
      hasEur: Boolean(root.querySelector('[data-currency="EUR"]')),
      alerts: root.querySelectorAll('[role="alert"]').length,
      hasBudgetText: txt.includes('10.00 USD'),
      hasTodayPartial: txt.includes('Today (partial)'),
      hasUnavailableEur: txt.includes('Forecast unavailable') && txt.includes('Insufficient complete-day coverage'),
      dailyRows: root.querySelectorAll('tbody tr').length,
      rawAnalyticsPresent: Boolean(document.querySelector('#analytics-traffic')),
    };
  })()`);
  assert.equal(analyticsChecks.hasUsd && analyticsChecks.hasEur, true);
  assert.equal(analyticsChecks.alerts, 1);
  assert.equal(analyticsChecks.hasBudgetText, true);
  assert.equal(analyticsChecks.hasTodayPartial, true);
  assert.equal(analyticsChecks.hasUnavailableEur, true);
  assert.ok(analyticsChecks.dailyRows >= 3);
  assert.equal(analyticsChecks.rawAnalyticsPresent, true);

  // Disable forecasts -> explicit unavailable state while raw analytics stays intact
  await cdp.eval(`(() => { const cb = document.querySelector('#pw-costs-enabled'); cb.checked = false; cb.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await cdp.waitFor(() => document.querySelector('#packetway-costs')?.innerText.includes('Cost forecasts are disabled'));
  assert.equal(await cdp.eval(`Boolean(document.querySelector('#analytics-traffic'))`), true);

  // ---- 3. DNS > PacketWay Monitoring (B1/B2 choices + B5 queue + incidents + XSS + M6 + M5) ----
  await cdp.navigate(`${baseUrl}/dns#monitoring`);
  await cdp.waitFor(() => document.querySelector('#packetway-monitoring .pw-report-card') && document.querySelector('#packetway-monitoring table'));
  await cdp.waitFor(() => document.querySelectorAll('#edge-quality [data-resolver-key]').length === 2);
  assert.match(await cdp.eval("document.querySelector('#edge-quality table').innerText"),/412/);
  await cdp.eval("(() => { const input=document.querySelector('#edge-quality [name=p95_ms]'); input.value='377'; input.dispatchEvent(new Event('input',{bubbles:true})); })()");
  await cdp.eval("document.querySelectorAll('#edge-quality [data-resolver-key]')[1].click()");
  assert.equal(await cdp.eval("document.querySelector('#edge-quality [name=p95_ms]').value"),'377');
  assert.doesNotMatch(await cdp.eval("document.querySelector('#edge-quality table').innerText"),/412/);
  await cdp.eval("document.querySelector('#edge-quality [data-toggle-tables]').click()");
  assert.equal(await cdp.eval("document.querySelectorAll('#edge-quality table').length"),2);
  await runA11yAudit(cdp, '#edge-quality', 'resolver-map-desktop');
  await runA11yAudit(cdp, '#packetway-monitoring', 'dns-monitoring-desktop-ltr');

  const monChecks = await cdp.eval(`(() => {
    const root = document.querySelector('#packetway-monitoring');
    const txt = root.innerText;
    return {
      choiceRows: root.querySelectorAll('tbody tr').length,
      hasDegraded: txt.includes('Degraded coverage'),
      hasB2Limitations: txt.includes('Shared resolver, NAT') && txt.includes('Selection precedence'),
      hasIntakeClosedPreserved: txt.includes('Public intake closed (private queue preserved)'),
      hasIncidentAndCount: txt.includes('EU gaming disconnects') && txt.includes('3 reports'),
      xssImgCount: root.querySelectorAll('img[src="x"]').length,
      xssExecuted: Boolean(window.__xss),
      escapedSymptomVisible: txt.includes('<img src=x onerror=alert(1)>'),
    };
  })()`);
  assert.equal(monChecks.choiceRows, 2);
  assert.equal(monChecks.hasDegraded, true);
  assert.equal(monChecks.hasB2Limitations, true);
  assert.equal(monChecks.hasIntakeClosedPreserved, true);
  assert.equal(monChecks.hasIncidentAndCount, true);
  assert.equal(monChecks.xssImgCount, 0, 'XSS <img> must never be parsed as DOM');
  assert.equal(monChecks.xssExecuted, false, 'XSS <script> must never execute');
  assert.equal(monChecks.escapedSymptomVisible, true);

  // Update report state via POST /api/v1/packetway/reports (action: update_report)
  await cdp.eval(`(() => {
    document.querySelector('[data-pw-state-select="10"]').value = 'resolved';
    document.querySelector('[data-pw-note-input="10"]').value = 'Verified in M6';
    document.querySelector('[data-pw-state-save="10"]').click();
  })()`);
  await cdp.waitFor(() => document.querySelector('#pw-queue-status')?.textContent.includes('updated'));
  const statePost = apiCalls.filter(c => c.method === 'POST' && c.path === '/api/v1/packetway/reports').at(-1);
  assert.deepEqual(statePost.body, {
    action: 'update_report',
    report_id: 10,
    status: 'resolved',
    review_note: 'Verified in M6',
    incident_id: 2,
  });

  // Create a new private incident via POST /api/v1/packetway/reports (action: create_incident)
  await cdp.eval(`(() => {
    document.querySelector('#pw-inc-title').value = 'Voice packet loss spike';
    document.querySelector('#pw-inc-create').click();
  })()`);
  await cdp.waitFor(() => document.querySelector('#packetway-monitoring')?.innerText.includes('Voice packet loss spike'));
  const incPost = apiCalls.filter(c => c.method === 'POST' && c.path === '/api/v1/packetway/reports' && c.body?.action === 'create_incident').at(-1);
  assert.equal(incPost.body.title, 'Voice packet loss spike');

  // Trigger purge_expired via POST /api/v1/packetway/reports
  await cdp.eval(`(() => { document.querySelector('#pw-queue-purge').click(); })()`);
  await cdp.waitFor(() => document.querySelector('#pw-queue-status')?.textContent.includes('2'));
  const purgePost = apiCalls.filter(c => c.method === 'POST' && c.path === '/api/v1/packetway/reports' && c.body?.action === 'purge_expired').at(-1);
  assert.deepEqual(purgePost.body, { action: 'purge_expired' });

  // Filter queue by status = investigating -> only report 11 visible
  await cdp.eval(`(() => {
    const f = document.querySelector('#pw-queue-filter');
    f.value = 'investigating';
    f.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
  await cdp.waitFor(() => document.querySelectorAll('#packetway-monitoring .pw-report-card').length === 1);
  assert.equal(await cdp.eval(`document.querySelector('#packetway-monitoring .pw-report-card').dataset.reportId`), '11');

  // Reset filter to all
  await cdp.eval(`(() => {
    const f = document.querySelector('#pw-queue-filter');
    f.value = '';
    f.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
  await cdp.waitFor(() => document.querySelectorAll('#packetway-monitoring .pw-report-card').length === 2);

  // Click M6 Domain Evidence link -> opens #dd-form dialog and fetches /api/v1/domains/detail
  await cdp.eval(`(() => { document.querySelector('[data-pw-m6="game.example.com"]').click(); })()`);
  await cdp.waitFor(() => document.querySelector('dialog[open] #dd-domain')?.value === 'game.example.com' && document.querySelector('#dd-content')?.innerText.includes('Gaming'));
  assert.ok(apiCalls.some(c => c.path === '/api/v1/domains/detail' && c.query.includes('domain=game.example.com')));
  await cdp.eval(`(() => { document.querySelector('#dd-close').click(); })()`);
  await cdp.waitFor(() => !document.querySelector('dialog[open]'));

  // Click M5 Policy Preview link -> opens #m-policy-review modal and calls POST /api/v1/discovery/review with mode=preview
  await cdp.eval(`(() => { document.querySelector('[data-pw-m5="game.example.com"]').click(); })()`);
  await cdp.waitFor(() => document.querySelector('#m-policy-review:not([hidden])') && document.querySelector('#m-policy-review').innerText.includes('DIRECT'));
  const m5Call = apiCalls.filter(c => c.path === '/api/v1/discovery/review').at(-1);
  assert.equal(m5Call.body.domain, 'game.example.com');
  assert.equal(m5Call.body.mode, 'preview');
  await cdp.eval(`(() => { document.querySelector('#m-policy-review [data-pr-close]').click(); })()`);
  await cdp.waitFor(() => document.querySelector('#m-policy-review')?.hidden === true);

  // ---- 4. Persian RTL + Mobile 390x844 Accessibility Audit across all 3 pages ----
  await cdp.setViewport(390, 844);
  await cdp.eval(`(() => { document.querySelector('[data-lang-toggle]').click(); })()`);
  await cdp.waitFor(() => document.documentElement.dir === 'rtl' && document.documentElement.lang === 'fa');
  assert.match(await cdp.eval(`document.querySelector('#packetway-monitoring').innerText`), /مسیریابی مبتنی بر کیفیت سرویس/);
  assert.match(await cdp.eval(`document.querySelector('#packetway-monitoring').innerText`), /قطعی بازی/);
  await runA11yAudit(cdp, '#edge-quality', 'resolver-map-mobile-rtl');
  await runA11yAudit(cdp, '#packetway-monitoring', 'dns-monitoring-mobile-rtl');

  await cdp.navigate(`${baseUrl}/analytics`);
  await cdp.waitFor(() => document.documentElement.dir === 'rtl' && document.querySelector('#packetway-costs h2'));
  assert.match(await cdp.eval(`document.querySelector('#packetway-costs').innerText`), /پیش‌بینی هزینه/);
  await runA11yAudit(cdp, '#packetway-costs', 'analytics-mobile-rtl');

  await cdp.navigate(`${baseUrl}/settings#packetway`);
  await cdp.waitFor(() => document.documentElement.dir === 'rtl' && document.querySelector('#pws-reports-save'));
  assert.match(await cdp.eval(`document.querySelector('#packetway-settings').innerText`), /صفحهٔ عمومی وضعیت سرویس/);
  await runA11yAudit(cdp, '#packetway-settings', 'settings-mobile-rtl');

  // ---- 5. RBAC negative check: reseller must NOT see PacketWay tab or call /api/v1/packetway/* ----
  currentRole = 'reseller';
  const beforeResellerCalls = apiCalls.length;
  await cdp.navigate(`${baseUrl}/settings?rbac=reseller#packetway`);
  await cdp.waitFor(() => document.querySelector('[data-tab="packetway"]')?.hidden === true);
  const resellerPwCalls = apiCalls.slice(beforeResellerCalls).filter(c => c.path.startsWith('/api/v1/packetway/'));
  assert.deepEqual(resellerPwCalls, [], 'Reseller must not invoke /api/v1/packetway/*');

  console.log('packetway-a11y: B1-B5 settings, multi-currency forecasts, monitoring choices, XSS-safe queue, incidents, M6/M5 links, Persian RTL, mobile a11y, and RBAC passed');
} finally {
  await chrome.cleanup();
  server.close();
}
