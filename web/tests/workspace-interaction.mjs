// Run from web/ after npm run build, with the same Playwright setup as automation-interaction.mjs.
import { createRequire } from 'node:module';
import { readFile } from 'node:fs/promises';
import { resolve, extname } from 'node:path';
import assert from 'node:assert/strict';
const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT_PATH || 'playwright');
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
const overview = {
  servers: [], kpi: {}, throttled: 0, hist: [], mix: { total: 1, p95: 25, p50: 12, l4: 0, l7: 1, direct: 0, nx: 0 },
  dns: { running: true, since: 1, listeners: [] }, host: { name: 'local', cpu: 1, ram_used: 0, disk_used: 0, net_bps: 0 }, top_sni: [],
};
const service = { id: 'media', label_en: 'Stream', label_fa: 'پخش', hostnames: ['cdn.example.test'] };
try {
  for (const width of [390, 768, 1440]) {
    const page = await browser.newPage({ viewport: { width, height: 900 } });
    page.setDefaultTimeout(4500);
    const errors = [], calls = [];
    let role = 'superadmin', partial = false;
    page.on('pageerror', e => errors.push(e.message));
    await page.route('**/*', async route => {
      const req = route.request(), url = new URL(req.url());
      if (url.origin !== 'http://workspace.test' || !url.pathname.startsWith('/prefix/') || (req.method() !== 'GET' && !(url.pathname === '/prefix/api/v1/discovery/probe' && req.method() === 'POST' && req.postDataJSON().save === false))) {
        errors.push(req.method() + ' ' + url.pathname);
        return route.abort();
      }
      const file = url.pathname.slice('/prefix/'.length);
      if (!file.startsWith('api/v1/')) {
        const name = file === 'clients' ? 'clients.html' : file || 'index.html';
        const contentType = { '.js':'text/javascript', '.css':'text/css', '.svg':'image/svg+xml', '.html':'text/html' }[extname(name)];
        return route.fulfill({ contentType, body: await readFile(resolve('../internal/webui/dist', name)) });
      }
      const path = file.slice('api/v1/'.length);
      calls.push(path);
      if (path === 'diagnostics/client' && (url.searchParams.get('client') !== '192.0.2.1' || url.searchParams.get('minutes') !== '10')) errors.push('Incorrect diagnosis scope');
      if (partial && path === 'packetway/edge-quality') return route.fulfill({ status:503, json:{} });
      const json = {
        me: { username:'operator', role }, status: { nodes:{ total:1, ok:1 }, whitelist:true, host:'panel', version:'test' },
        overview: role !== 'reseller' ? overview : { client_count:0, allocated_gb:0, used_bytes:0 },
        nodes: [{ id:2, name:'Edge 2', addr:'192.0.2.2' }], groups: [], 'logs/live': [], 'logs/audit': { rows:[{ ts:123, event:'Rule changed' }] },
        'packetway/reports': { settings:{ services:[service] }, public_status_preview:{ services:[{ ...service, state:'degraded', coverage:'partial', last_observed_at:'2026-01-03T11:00:00Z' }] } },
        'packetway/edge-quality': { config:{mode:'observe'}, observed_at:123, resolvers:[{reason:'cooldown',resolver_id:1,resolver_name:'DNS-01', preferred_edge_id:2, edges:[{ edge_id:2, edge_name:'FRA-1', samples:4, state:'degraded', p95_ms:412, jitter_ms:68, error_percent:6 }]}] },
        templates:[],
        clients:{ total:1,items:[{id:1,name:'Customer',ips:['192.0.2.1'],enabled:true,ccs:[''],groups:[],all_groups:true,used_bytes:123,limit_gb:1}] },
        'diagnostics/client':{client:'192.0.2.1',window_minutes:10,domains:[{domain:'app.example.test',node_id:2,category:'l7_failed',layer:'L7',dns_queries:2,l7_failed:2}] },
        'analytics/domains': { limit:Number(url.searchParams.get('limit')),offset:0,total:3,items:[
          {dest:'cdn.example.test',node_id:2,group_id:1,via_xray:false,down:84e9,up:4e9,l4_samples:1,conns:8000,cdn_suspect:true},
          {dest:'cdn.example.test',node_id:3,group_id:1,via_xray:true,down:36e9,up:2e9,l4_samples:0,conns:4600,cdn_suspect:true},
          {dest:'store.example.test',node_id:2,group_id:1,via_xray:true,down:60e9,up:3e9,conns:6500,probe_status:'degraded_direct'},
        ] },
        'discovery/probe': {status:'degraded_direct',ir_result:{http_status:200,latency_ms:777},foreign_result:{http_status:200,latency_ms:320}},
        'domains/detail': { domain:'cdn.example.test', events:[], traffic:[], diagnostics:[], route:{group_name:'Media',layer:'L7',rules:['cdn.example.test']} },
      }[path];
      if (!json) errors.push('Unexpected request ' + path);
      return route.fulfill({ json: json || {} });
    });
    await page.goto('http://workspace.test/prefix/');
    await page.locator('#wd-health summary').waitFor();
    assert.match(await page.innerText('#wd-health'), /412 ms/);
    assert.match(await page.innerText('#wd-health'), /Stale/);
    assert.doesNotMatch(await page.innerText('#wd-alerts'), /Poor paths/);
    await page.click('#wd-health summary');
    assert.match(await page.innerText('#wd-health'), /Actual traffic path unknown/);
    assert.match(await page.innerText('#wd-health'), /Observe only/);
    for (const href of ['nodes?role=dns','nodes?role=edge','dns#monitoring']) assert.equal(await page.locator('.rail a[href="'+href+'"]').count(),1);
    assert.match(await page.innerText('#wd-alerts'), /Stream/);
    await page.click('#wd-services summary');
    await page.click('[data-domain-detail]');
    await page.locator('#dd-content').getByText(/Media/).first().waitFor();
    await page.click('#dd-retest');
    await page.locator('#dd-check-result').getByText(/777 ms/).waitFor();
    assert.match(await page.innerText('#dd-check-result'), /320 ms/);
    assert.match(await page.innerText('#dd-check-result'), /HTTP 200 alone/);
    await page.keyboard.press('Escape');
    await page.locator('#wd-services [data-domain-detail]:focus').waitFor();
    await page.click('[data-lang-toggle]');
    assert.equal(await page.getAttribute('html','dir'),'rtl');
    await page.getByText('پخش', { exact:true }).first().waitFor();
    if (process.env.WORKSPACE_SHOTS) await page.screenshot({path:resolve(process.env.WORKSPACE_SHOTS, 'dashboard-' + width + '.png')});
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'RTL overflow at ' + width);
    await page.locator('[data-style-open]:visible').first().click();
    await page.locator('#te:not([hidden])').waitFor();
    await page.keyboard.press('Control+k');
    assert.equal(await page.locator('dialog[open]').count(), 0);
    await page.keyboard.press('Escape');
    await page.click('[data-workspace-search]');
    const input = page.locator('dialog[open] input').first();
    await input.fill('cdn');
    await page.locator('dialog[open]').getByText(/cdn.example.test/).first().waitFor();
    await page.locator('dialog[open] a[href="./?service=media"]').waitFor();
    await page.keyboard.press('Escape');
    await page.locator('[data-workspace-search]:focus').waitFor();
    partial = true;
    await page.click('#wd-refresh');
    await page.locator('#wd-health .wd-note').getByText(/ناموفق/).waitFor();
    assert.match(await page.innerText('#wd-services'), /پخش/);
    await page.click('#wd-alerts a[href*="downloads"]');
    await page.locator('.ex-row').first().waitFor();
    assert.equal(await page.locator('.ex-row').count(),1);
    await page.click('.ex-row summary');
    assert.match(await page.innerText('.ex-row tfoot'),/120 GB/);
    assert.match(await page.innerText('.ex-row tfoot'),/126 GB/);
    assert.equal(await page.innerText('.ex-row tfoot td:last-child'),'—');
    await page.click('#ex-download');
    assert.equal(await page.locator('.ex-row').count(),2);
    await page.click('[data-retest="store.example.test"]');
    await page.locator('.ex-row [role=status]').getByText(/777.*320/).waitFor();
    await page.selectOption('#ex-range','6h');
    await page.click('[data-domain-detail="cdn.example.test"]');
    await page.locator('#dd-content').getByText(/Media/).first().waitFor();
    await page.keyboard.press('Escape');
    assert.equal(await page.inputValue('#ex-range'),'6h');
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.click('a[href="./?view=services"]');
    await page.locator('.ex-host button').first().waitFor();
    assert.match(await page.innerText('#ex-results'),/cdn.example.test/);
    await page.goto('about:blank');
    await page.goto('http://workspace.test/prefix/clients?q=Customer');
    await page.click('[data-diagnose]');
    await page.locator('#cd-dialog').getByText(/app.example.test/).first().waitFor();
    assert(await page.evaluate(() => document.querySelector('#cd-dialog').scrollWidth <= innerWidth));
    await page.keyboard.press('Escape');
    await page.locator('[data-diagnose]:focus').waitFor();
    await page.goto('about:blank');
    role = 'reseller';
    calls.length = 0;
    await page.goto('http://workspace.test/prefix/');
    await page.locator('#ribbon .rb').first().waitFor();
    assert.equal(await page.locator('.rail a[href="nodes"]').count(),0);
    await page.keyboard.press('Control+k');
    await input.fill('Customer');
    await page.locator('dialog[open]').getByText(/Customer/).first().waitFor();
    assert.deepEqual(calls.filter(p => !['me','status','overview','clients'].includes(p)),[]);
    if (width === 1440) {
      role = '';
      partial = false;
      await page.reload();
      await page.locator('#wd-health summary').waitFor();
      await page.goto('about:blank');
      role = undefined;
      calls.length = 0;
      await page.goto('http://workspace.test/prefix/');
      await page.locator('#ribbon').getByText(/نقش کاربری/).waitFor();
      assert.deepEqual(calls.filter(p => !['me','status'].includes(p)),[]);
    }
    assert.deepEqual(errors,[]);
    await page.close();
    console.log('workspace integration passed', width);
  }
} finally { await browser.close(); }
