// Run after npm run build; set PLAYWRIGHT_PATH and CHROME_PATH when not installed locally.
import { createRequire } from 'node:module';
import { readFile } from 'node:fs/promises';
import { resolve, extname } from 'node:path';
import assert from 'node:assert/strict';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_PATH || 'playwright');
const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROME_PATH });
const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
const calls = [];
const group = { mode:'manual', allow_exclude:true, allow_add:false, allow_move:false, notify:false, min_observations:3, interval_minutes:5, window_minutes:30, valid_minutes:60, cooldown_minutes:1440, temporary_minutes:360, hourly_limit:3, active_limit:10, post_check_minutes:30 };
const config = { version:3, emergency:false, global_hourly_limit:10, scan_minutes:5, default:group, groups:{} };
const status = { healthy:true, last_evaluation:0, pending:1, active:0, failed:0, rollbacks:0 };
const record = { id:'item/1', version:7, domain:'example.com', state:'pending_approval', action:'exclude_from_group', group_id:1, node_id:2, reason:'evidence', confidence:'high', observations:3, first_seen:1, last_seen:2, owned:false, auto_eligible:false, actor:'admin', updated_at:2, evidence:{sample:1}, preview:null, result:null };
const preview = { ok:true, revision:'rev1', before:{group_id:1,group_name:'A',layer:'L7',rules:['example.com']}, after:{group_id:0,group_name:'',layer:'DIRECT',rules:[]}, warnings:[] };
let active = false, releaseConfigure = null, markConfigureStarted = null;
const configureStarted = new Promise(resolve => { markConfigureStarted = resolve; });
await page.route('http://test/**', async route => {
 const req = route.request(), url = new URL(req.url()), path = url.pathname;
 if (path.startsWith('/api/v1/')) {
  const name = path.slice('/api/v1/'.length), body = req.postDataJSON(); calls.push({name, url, body});
  let response = {};
  if (name === 'me') response = {username:'admin',role:'superadmin'};
  else if (name === 'status') response = {nodes:{total:0,ok:0,warn:0,down:0},whitelist:true};
  else if (name === 'automation/config') response = {config};
  else if (name === 'automation/status') response = {status};
  else if (['automation/recommendations','automation/active','automation/history'].includes(name)) response = {items:[record],total:1};
  else if (name === 'automation/detail') response = {record};
  else if (name === 'automation/preview') response = {record, preview};
  else if (name === 'automation/approve') { record.state='applied'; record.owned=true; record.version++; active = true; response = {record}; }
  else if (name === 'automation/rollback') response = {record};
  else if (name === 'automation/configure') {
    if (body.config.default.mode === 'auto') return route.fulfill({ status:409, json:{error:'conflict'} });
    if (body.config.global_hourly_limit === 9) {
      await new Promise(resolve => { releaseConfigure = resolve; markConfigureStarted(); });
    }
    response = {config:{...body.config, version:(body.config.version || 0) + 1}};
  }
  await route.fulfill({json:response}); return;
 }
 const file = path === '/automation' ? 'automation.html' : path.slice(1);
 try { const data = await readFile(resolve('../internal/webui/dist', file)); const type = {'.html':'text/html','.js':'application/javascript','.css':'text/css','.svg':'image/svg+xml'}[extname(file)] || 'application/octet-stream'; await route.fulfill({body:data,contentType:type}); } catch { await route.fulfill({status:404}); }
});
try {
 await page.goto('http://test/automation');
 await page.getByText('example.com', {exact:true}).first().waitFor();
 await page.locator('#a-domain').fill('example.com'); await page.locator('#a-filters button').click();
 await page.waitForFunction(() => document.querySelector('#a-status')?.textContent === '');
 const list = calls.filter(c => c.name === 'automation/recommendations').at(-1); assert.equal(list.url.searchParams.get('domain'),'example.com'); assert.equal(list.url.searchParams.get('offset'),'0');
 const detailResponse = page.waitForResponse(r => r.url().includes('automation/detail?')); await page.locator('[data-detail]').click(); await detailResponse;
 assert.equal(calls.find(c => c.name === 'automation/detail').url.searchParams.get('id'),'item/1');
 await page.locator('[data-action=preview]').click(); await page.locator('dialog[open]').waitFor();
 assert.match(await page.locator('dialog').innerText(),/DIRECT/);
 await page.locator('dialog [data-confirm]').click(); await page.waitForFunction(() => !document.querySelector('dialog[open]'));
 assert.equal(active,true); const approval = calls.find(c => c.name === 'automation/approve').body;
 assert.equal(approval.version,7); assert.equal(approval.expected_revision,'rev1'); assert.ok(approval.operation_id);
 await page.locator('[data-action=preview]').click(); await page.locator('dialog[open]').waitFor(); await page.locator('dialog [data-confirm]').click();
 await page.waitForFunction(() => !document.querySelector('dialog[open]')); assert.equal(calls.find(c => c.name === 'automation/rollback').body.expected_revision,'rev1');
 await page.locator('#a-c-global_hourly_limit').fill('8'); await page.locator('#a-config button[type=submit], #a-config > .a-actions button').click();
 await page.waitForFunction(() => document.querySelector('#a-status')?.textContent.includes('Configuration saved'));
 assert.equal(calls.find(c => c.name === 'automation/configure').body.config.version,3); assert.equal(calls.find(c => c.name === 'automation/configure').body.config.global_hourly_limit,8);
 await page.locator('#a-c-global_hourly_limit').fill('9');
 await page.locator('#a-config > .a-actions button').first().click();
 await configureStarted;
 await page.locator('#a-c-global_hourly_limit').fill('11');
 releaseConfigure();
 await page.waitForFunction(() => document.querySelector('#a-config > .a-actions button')?.disabled === false);
 assert.equal(await page.inputValue('#a-c-global_hourly_limit'),'11');
 assert.equal(await page.getAttribute('#a-config','data-dirty'),'true');
 assert.match(await page.innerText('#a-overview'),/\b9\b/);
 await page.locator('#a-config > .a-actions button').first().click();
 await page.waitForFunction(() => document.querySelector('#a-config')?.getAttribute('data-dirty') === 'false');
 const followUp = calls.filter(c => c.name === 'automation/configure').at(-1);
 assert.equal(followUp.body.config.global_hourly_limit,11);
 assert.equal(followUp.body.config.version,5);
 assert.match(await page.innerText('#a-overview'),/\b11\b/);
 await page.locator('#a-evaluate').click(); await page.waitForFunction(() => document.querySelector('#a-status')?.textContent.includes('Evaluation completed'));
 assert.equal(calls.find(c => c.name === 'automation/evaluate').body.query.domain,'example.com');
 const saved = await page.innerText('#a-overview');
 await page.selectOption('#a-c-mode','auto');
 await page.locator('#a-config > .a-actions button').first().click();
 await page.waitForFunction(() => document.querySelector('#a-status').textContent && !document.querySelector('#a-status').textContent.includes('Evaluation completed'));
 assert.equal(await page.innerText('#a-overview'),saved);
 assert.equal(await page.getAttribute('#a-config','data-dirty'),'true');
 await page.locator('[data-lang-toggle]').click();
 assert.equal(await page.inputValue('#a-c-mode'),'auto'); assert.equal(await page.locator('html').getAttribute('dir'),'rtl');
 assert.equal(await page.locator('#a-domain').inputValue(),'example.com');
 await page.goto('http://test/automation#history');
 await page.locator('.a-record').first().waitFor();
 assert.equal(await page.inputValue('#a-kind'),'history');
 assert.equal(await page.locator('.a-record [data-action]').count(),0);
 console.log('automation interaction: filters, detail, approval, rollback, evaluation, Persian RTL passed');
} finally { await browser.close(); }
