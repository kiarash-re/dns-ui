import test from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
const { outputFiles } = await build({ entryPoints: ['src/domain-workspace-data.ts'], bundle: true, write: false, format: 'esm', platform: 'neutral' });
globalThis.localStorage = { getItem() { return null; } };
globalThis.document = { documentElement: { setAttribute() {}, style: { setProperty() {}, removeProperty() {} } } };
globalThis.window = { matchMedia: () => ({ addEventListener() {} }) };
const { averageBytes, loadDomainRows, maySuggestDirect } = await import('data:text/javascript;base64,' + Buffer.from(outputFiles[0].text).toString('base64'));
const item = (extra = {}) => ({ dest: 'CDN.Example.com.', node_id: 1, group_id: 1, group_name: 'one', via_xray: true, down: 10, up: 2, conns: 1, l4_samples: 0, probe_status: 'open', bypassed: false, cdn_suspect: true, ...extra });
function mock(handler) {
  const calls = [];
  globalThis.fetch = async (url, init) => { const u = new URL(url, 'https://example.test/'); calls.push([u, init]); const value = handler(u, calls.length); if (value instanceof Error) throw value; return { ok: true, status: 200, text: async () => JSON.stringify(value) }; };
  return calls;
}
const page = (items, total = items.length, offset = 0) => ({ items, total, offset, limit: 500 });
test('aggregates destinations and preserves unknown direct metrics', async () => {
  const calls = mock(() => page([item(), item({group_id: 2, group_name: 'two', down: 20}), item({node_id: 2, via_xray: false, bypassed: true, down:null, up:null, conns:null})]));
  assert.deepEqual(await loadDomainRows('6h', ' CDN '), { rows: [{host:'cdn.example.com', groups:['one','two'], nodes:[{id:1,down:30,up:4,l4Samples:0,connections:2},{id:2,down:null,up:null,l4Samples:0,connections:null}], down:null,up:null,l4Samples:0,connections:null,status:'open',likelyDownload:true,bypassed:true}], partial:false });
  assert.equal(calls[0][1].method, 'GET'); assert.equal(calls[0][0].searchParams.get('q'), 'CDN');
  assert.equal(Date.parse(calls[0][0].searchParams.get('to')) - Date.parse(calls[0][0].searchParams.get('from')), 6 * 3600000);
});
test('paginates without double counting duplicates', async () => {
  const items = Array.from({length:500}, (_, i) => item({group_id:i + 1}));
  const calls = mock((u, n) => n === 1 ? page(items, 501) : page([items[0]], 501, 500));
  const result = await loadDomainRows('24h', '');
  assert.equal(calls.length, 2); assert.equal(result.partial, true); assert.equal(result.rows[0].down, 5000);
  assert.equal(calls[0][0].searchParams.get('from'), calls[1][0].searchParams.get('from'));
});
test('errors, malformed pages and request bounds are visible', async () => {
  mock(() => new Error('offline')); await assert.rejects(loadDomainRows('24h', ''), /offline/);
  mock(() => ({})); await assert.rejects(loadDomainRows('24h', ''), /Invalid/);
  const items = Array.from({length:500}, (_, i) => item({group_id:i + 1}));
  mock((u, n) => n === 1 ? page(items, 501) : new Error('offline')); assert.equal((await loadDomainRows('24h', '')).partial, true);
  const calls = mock((u, n) => page(items.map(x => ({...x, group_id:x.group_id + (n-1)*500})), 6000, (n-1)*500));
  assert.equal((await loadDomainRows('24h', '')).partial, true); assert.equal(calls.length, 10);
});
test('suggestions require open probe, download evidence, measured traffic and safe host', () => {
  assert.equal(maySuggestDirect('cdn.example.com', 'open', true, 1), true);
  for (const host of ['login.example.com', 'store.example.com', 'api.example.com', 'auth.example.com', '192.168.1.1', '*.example.com', 'localhost', 'https://example.com']) assert.equal(maySuggestDirect(host, 'open', true, 1), false, host);
  for (const status of ['unknown', 'degraded_direct', 'filtered', 'sanctioned', '']) assert.equal(maySuggestDirect('cdn.example.com', status, true, 1), false);
  assert.equal(maySuggestDirect('cdn.example.com', 'open', false, 1), false); assert.equal(maySuggestDirect('cdn.example.com', 'open', true, null), false); assert.equal(maySuggestDirect('cdn.example.com', 'open', true, 0), false);
});

test('measured non-Xray rollups count even when the current rule is bypassed', async () => {
  mock(() => page([item({ via_xray:false, bypassed:true }), item({ node_id:2 })]));
  const { rows } = await loadDomainRows('24h','');
  assert.equal(rows[0].down,20);
  assert.equal(rows[0].connections,2);
});

test('mixed or unknown L4 volume cannot be averaged over closed L7 connections', async () => {
  mock(() => page([item(),item({node_id:2,l4_samples:3})]));
  const {rows:[row]} = await loadDomainRows('24h','');
  assert.equal(averageBytes(row.nodes[0]),12);
  assert.equal(row.l4Samples,3);
  assert.equal(averageBytes(row),null);
  assert.equal(averageBytes({...row,l4Samples:null}),null);
});
