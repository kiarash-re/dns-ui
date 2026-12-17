import test from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
const { outputFiles } = await build({ entryPoints: ['src/workspace-data.ts'], bundle: true, write: false, format: 'esm', platform: 'neutral', external: ['./workspace-search'] });
globalThis.localStorage = { getItem() { return null; } };
globalThis.document = { documentElement: { setAttribute() {}, style: { setProperty() {}, removeProperty() {} } } };
globalThis.window = { matchMedia: () => ({ addEventListener() {} }) };
const { searchWorkspace, loadWorkspaceHealth } = await import('data:text/javascript;base64,' + Buffer.from(outputFiles[0].text).toString('base64'));
function mock(handler) {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push([url, init.method]);
    const result = handler(new URL(url, 'https://example.test/'));
    if (result instanceof Error) throw result;
    return { ok: true, status: 200, text: async () => JSON.stringify(result) };
  };
  return calls;
}
test('short queries avoid requests; reseller search uses only paged scoped clients', async () => {
  const calls = mock(() => ({ items: [{ id: 2, name: 'Alice', ips: ['192.0.2.1'] }], total: 1 }));
  assert.deepEqual(await searchWorkspace(' x ', false), { items: [], partial: false });
  assert.equal(calls.length, 0);
  assert.deepEqual(await searchWorkspace(' 192.0 ', false), { items: [{ kind: 'client', id: 2, label: 'Alice', detail: '192.0.2.1' }], partial: false });
  const url = new URL(calls[0][0], 'https://example.test/');
  assert.equal(url.pathname, '/api/v1/clients');
  assert.equal(url.searchParams.get('q'), '192.0');
  assert.equal(url.searchParams.get('page'), '1');
  assert.equal(url.searchParams.get('limit'), '10');
  assert.equal(calls[0][1], 'GET');
});
test('superadmin gets bounded domains, clients and nodes filtered by name and IP', async () => {
  const calls = mock(url => {
    if (url.pathname.endsWith('/clients')) return { items: Array.from({ length: 15 }, (_, i) => ({ id: i + 1, name: 'test ' + i, ips: null })) };
    if (url.pathname.endsWith('/reports')) return { settings: { services: [{ id: 'media', label_en: 'Stream', label_fa: 'پخش', hostnames: ['cdn.example'] }] } };
    if (url.pathname.endsWith('/domains')) return { rows: [{ dest: 'test.example', node_name: 'node' }] };
    return [{ id: 7, name: 'one', addr: '192.0.2.7' }, { id: 8, name: 'other', addr: '198.51.100.1' }];
  });
  const result = await searchWorkspace('test', true);
  assert.equal(result.items.filter(x => x.kind === 'client').length, 10);
  assert.deepEqual(result.items.at(-1), { kind: 'domain', label: 'test.example', detail: 'node' });
  assert.equal(calls.length, 4);
  const service = await searchWorkspace('پخش', true);
  assert.deepEqual(service.items.find(x => x.kind === 'service'), { kind: 'service', label: 'Stream', detail: 'media' });
  assert.equal(calls.filter(([url]) => url.includes('reports')).length, 1);
  assert.equal((await searchWorkspace('پخش', false)).items.some(x => x.kind === 'service'), false);
  assert.equal(calls.every(([, method]) => method === 'GET'), true);
  const ipResult = await searchWorkspace('192.0', true);
  assert.ok(ipResult.items.some(x => x.kind === 'node' && x.id === 7));
  assert.ok(!ipResult.items.some(x => x.kind === 'node' && x.id === 8));
});
test('partial errors preserve successes and malformed responses are reported', async () => {
  mock(url => url.pathname.endsWith('/clients') ? { items: [{ id: 1, name: 'ok', ips: [] }, null] } : url.pathname.endsWith('/nodes') ? new Error('offline') : null);
  assert.deepEqual(await searchWorkspace('ok', true), { items: [{ kind: 'client', label: 'ok', detail: '', id: 1 }], partial: true });
});
test('health maps observed edge evidence without inventing timings', async () => {
  const calls = mock(() => ({ observed_at: 123, config: { mode: 'observe' }, resolvers: [{ resolver_id: 1, resolver_name: 'dns', reason: 'cooldown', cooldown_until: 456, preferred_edge_id: 2, proposed_edge_id: 3, edges: [
    { edge_id: 2, edge_name: 'edge', samples: 3, p95_ms: 42, jitter_ms: 4, error_percent: 5, state: 'healthy' },
    { edge_id: 3, samples: 0, p95_ms: 0, jitter_ms: 0, error_percent: 0, state: 'unknown' },
    { edge_id: 4, samples: 2, p95_ms: 0, jitter_ms: 0, error_percent: 100 }, null,
  ] }, null] }));
  const result = await loadWorkspaceHealth();
  assert.equal(calls[0][0], 'api/v1/packetway/edge-quality');
  assert.equal(result.observedAt, 123);
  assert.equal(result.mode, 'observe');
  assert.deepEqual(result.paths[0], { resolver: 'dns', edge: 'edge', resolverId: 1, edgeId: 2, reason: 'cooldown', cooldownUntil: 456, p95: 42, jitter: 4, error: 5, samples: 3, state: 'healthy', preferred: true, proposed: false });
  assert.deepEqual(result.paths[1], { resolver: 'dns', edge: '#3', resolverId: 1, edgeId: 3, reason: 'cooldown', cooldownUntil: 456, p95: null, jitter: null, error: null, samples: 0, state: 'unknown', preferred: false, proposed: true });
  assert.equal(result.paths[2].p95, null);
  assert.equal(result.paths[2].error, 100);
});
test('health preserves empty snapshots and defaults unavailable path metadata', async () => {
  mock(() => ({ observed_at: 0, config: { mode: 'off' }, resolvers: [] }));
  assert.deepEqual(await loadWorkspaceHealth(), { observedAt: 0, mode: 'off', paths: [] });
  mock(() => ({ observed_at: 0, resolvers: [{ resolver_name: 'dns', edges: [{ edge_name: 'edge', samples: 1, error_percent: 0, p95_ms: 0, jitter_ms: 0 }] }] }));
  assert.deepEqual(await loadWorkspaceHealth(), { observedAt: 0, mode: '', paths: [{ resolver: 'dns', edge: 'edge', resolverId: 0, edgeId: 0, reason: '', cooldownUntil: 0, p95: 0, jitter: 0, error: 0, samples: 1, state: 'unknown', preferred: false, proposed: false }] });
});
test('health rejects malformed envelopes and propagates network errors', async () => {
  mock(() => null);
  await assert.rejects(loadWorkspaceHealth(), /Invalid edge quality response/);
  mock(() => new Error('offline'));
  await assert.rejects(loadWorkspaceHealth(), /offline/);
});

test('dashboard and search share in-flight service fetch, failures can retry', async () => {
  const bundle = await build({ entryPoints:['src/service-catalog.ts'], bundle:true, write:false, format:'esm', platform:'neutral', external:['./workspace-search'] });
  const { loadCatalog } = await import('data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].text).toString('base64'));
  const calls = mock(() => new Error('offline'));
  const first = loadCatalog();
  assert.equal(first, loadCatalog(true));
  await assert.rejects(first, /offline/);
  assert.equal(calls.length, 1);
  const retry = mock(() => ({
    settings: { services: [{id:'media',label_en:'Stream',label_fa:'پخش',hostnames:['cdn.example.test']}] },
    reports: [{ private:'not a service' }],
    public_status_preview: { services: [{id:'media', state:'degraded'}] },
  }));
  const items = await loadCatalog();
  assert.equal(items[0].observation.state, 'degraded');
  assert.equal(JSON.stringify(items).includes('private'), false);
  assert.equal(await loadCatalog(), items);
  assert.equal(retry.length, 1);
});
