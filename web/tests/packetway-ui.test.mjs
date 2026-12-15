// Isolated Node.js unit & static contract tests for PacketWay Phase B (B1–B5) admin UI.
// Run: node --test tests/packetway-ui.test.mjs (from web/)
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import * as esbuild from 'esbuild';

async function loadTsModule(relPath) {
  const res = await esbuild.build({
    entryPoints: [resolve(relPath)],
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'neutral',
    target: 'es2020',
  });
  const code = res.outputFiles[0].text;
  return import('data:text/javascript;base64,' + Buffer.from(code).toString('base64'));
}

test('EN and FA local PacketWay dictionaries have complete 1:1 key and placeholder parity', async () => {
  const mod = await loadTsModule('src/i18n/packetway.ts');
  const enKeys = Object.keys(mod.packetwayEn).sort();
  const faKeys = Object.keys(mod.packetwayFa).sort();
  assert.deepEqual(faKeys, enKeys, 'EN and FA keys must match exactly');
  assert.ok(enKeys.length >= 120, `expected rich dictionary, got ${enKeys.length} keys`);

  for (const key of enKeys) {
    const enVal = mod.packetwayEn[key];
    const faVal = mod.packetwayFa[key];
    assert.ok(enVal.trim().length > 0, `empty EN value for ${key}`);
    assert.ok(faVal.trim().length > 0, `empty FA value for ${key}`);
    const enVars = [...enVal.matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort();
    const faVars = [...faVal.matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort();
    assert.deepEqual(faVars, enVars, `placeholder mismatch for ${key}`);
  }

  // Verify Persian script is actually used in FA translations (excluding punctuation-only keys like pw.none)
  const persianCount = faKeys.filter(k => /[\u0600-\u06FF]/.test(mod.packetwayFa[k])).length;
  assert.ok(persianCount >= enKeys.length - 2, 'FA dictionary must contain Persian translations');

  // Verify interpolation, enums & reason translation
  assert.equal(mod.pwt('pw.queue.reports_count', { n: 4 }, 'en'), '4 reports');
  assert.equal(mod.pwt('pw.queue.reports_count', { n: 4 }, 'fa'), '4 گزارش');
  assert.equal(mod.pwSymptomLabel('game_disconnect', 'en'), 'Game disconnect');
  assert.equal(mod.pwSymptomLabel('game_disconnect', 'fa'), 'قطعی بازی');
  assert.equal(mod.pwDeviceLabel('console', 'fa'), 'کنسول');
  assert.match(mod.pwReason('provider_reconciliation_unavailable', 'en'), /reconciled/i);
  assert.match(mod.pwReason('provider_reconciliation_unavailable', 'fa'), /تطبیق/);
  assert.match(mod.pwReason('service routing and country affinity are not connected', 'fa'), /متصل/);
  assert.equal(mod.pwEvidenceAge(Date.now() - 125_000, Date.now(), 'en'), '2m ago');
  assert.equal(mod.pwEvidenceAge(Date.now() - 125_000, Date.now(), 'fa'), '2 دقیقه پیش');
});

test('packetway-api normalizes the reports API contract payloads cleanly', async () => {
  const api = await loadTsModule('src/packetway-api.ts');

  const empty = api.normalizeReportsResponse(null);
  assert.equal(empty.available, false);
  assert.equal(empty.settings.publish_enabled, false);
  assert.equal(empty.settings.intake_enabled, false);
  assert.deepEqual(empty.reports, []);
  assert.deepEqual(empty.incidents, []);

  const populated = api.normalizeReportsResponse({
    settings: {
      publish_enabled: true,
      intake_enabled: false,
      title_en: 'Service Status',
      title_fa: 'وضعیت سرویس‌ها',
      snapshot_ttl_seconds: 90,
      retention_days: 14,
      dedup_window_minutes: 30,
      services: [{ id: 'streaming', label_en: 'Streaming', label_fa: 'استریم', group_ids: [1], hostnames: ['stream.example.com'] }],
      maintenance: [],
    },
    public_status_preview: {
      title_en: 'Service Status',
      title_fa: 'وضعیت سرویس‌ها',
      overall_state: 'degraded',
      generated_at: '2026-12-15T16:00:00Z',
      expires_at: '2026-12-15T16:01:30Z',
      intake_enabled: false,
      services: [{ id: 'streaming', label_en: 'Streaming', label_fa: 'استریم', state: 'degraded', last_observed_at: null, coverage: 'partial' }],
      maintenance: [],
    },
    counts: { new: 1, investigating: 1, resolved: 0, dismissed: 0, total: 2 },
    reports: [
      {
        id: 10,
        receipt: 'pw-0123456789abcdef01234567',
        service_id: 'streaming',
        hostname: 'stream.example.com',
        symptom: 'unreachable',
        occurred_at: '2026-12-15T15:50:00Z',
        isp: 'همراه اول',
        device_class: 'mobile',
        notes: '<script>alert(1)</script> Cannot load video',
        status: 'investigating',
        report_count: 3,
        incident_id: 2,
      },
      {
        id: 11,
        service_id: 'voice',
        symptom: 'slow',
        status: 'invalid_state',
      },
    ],
    incidents: [
      { id: 2, title: 'Streaming playback failures', status: 'investigating', service_id: 'streaming', report_ids: [10], report_count: 1, total_submissions: 3 },
    ],
    total: 2,
  });

  assert.equal(populated.available, true);
  assert.equal(populated.settings.publish_enabled, true);
  assert.equal(populated.settings.intake_enabled, false);
  assert.equal(populated.settings.snapshot_ttl_seconds, 90);
  assert.equal(populated.settings.retention_days, 14);
  assert.equal(populated.public_status_preview?.overall_state, 'degraded');
  assert.equal(populated.counts.investigating, 1);
  assert.equal(populated.reports.length, 2);
  assert.equal(populated.reports[0].id, 10);
  assert.equal(populated.reports[0].hostname, 'stream.example.com');
  assert.equal(populated.reports[0].status, 'investigating');
  assert.equal(populated.reports[0].report_count, 3);
  assert.equal(populated.reports[0].incident_id, 2);
  assert.equal(populated.reports[1].status, 'new');
  assert.equal(populated.incidents.length, 1);
  assert.equal(populated.incidents[0].id, 2);
});

test('built HTML pages include PacketWay containers, styles, ARIA roles, and remain CSP-safe', async () => {
  const dist = resolve('../internal/webui/dist');
  const [dnsHtml, analyticsHtml, settingsHtml] = await Promise.all([
    readFile(resolve(dist, 'dns.html'), 'utf8'),
    readFile(resolve(dist, 'analytics.html'), 'utf8'),
    readFile(resolve(dist, 'settings.html'), 'utf8'),
  ]);

  for (const [name, html] of [['dns.html', dnsHtml], ['analytics.html', analyticsHtml], ['settings.html', settingsHtml]]) {
    assert.match(html, /assets\/versioned\/packetway-[A-Z0-9]+\.css/i, `${name} must link versioned packetway.css`);
    assert.doesNotMatch(html, /\son(?:click|change|input|submit|load|error)=/i, `${name} must not contain inline event handlers (CSP)`);
  }

  assert.match(dnsHtml, /data-t="monitoring"/);
  assert.match(dnsHtml, /id="packetway-monitoring"/);
  assert.match(dnsHtml, /role="tabpanel"/);
  assert.match(analyticsHtml, /id="packetway-costs"/);
  assert.match(settingsHtml, /data-tab="packetway"/);
  assert.match(settingsHtml, /id="packetway-settings"/);
});
