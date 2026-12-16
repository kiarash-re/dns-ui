import test from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';

const { outputFiles } = await build({
  entryPoints: ['src/edge-quality.ts'], bundle: true, write: false, format: 'esm', platform: 'neutral',
});
const load = async lang => {
  globalThis.localStorage = { getItem(key) { return key === 'dns-ui-lang' ? lang : null; } };
  globalThis.document = { documentElement: { setAttribute() {}, style: { setProperty() {}, removeProperty() {} } } };
  globalThis.window = { matchMedia: () => ({ addEventListener() {} }) };
  const mod = await import('data:text/javascript;base64,' + Buffer.from(outputFiles[0].text).toString('base64') + '#' + lang);
  return mod.renderEdgeQuality;
};
const config = { mode: 'observe', p95_ms: 400, jitter_ms: 150, error_percent: 20,
  min_samples: 2, bad_windows: 3, good_windows: 5, cooldown_seconds: 600, failback_seconds: 900 };
const primary = { edge_id: 1, edge_name: 'de-02<script>', state: 'degraded', eligible: true,
  samples: 3, p95_ms: 727, jitter_ms: 632, error_percent: 0, bad_windows: 3, good_windows: 0 };
const resolver = { resolver_name: 'dns-miz-01', preferred_edge_id: 1, proposed_edge_id: 2, reason: 'failover',
  edges: [primary, { ...primary, edge_id: 2, edge_name: 'gcore-tr-01', state: 'healthy', p95_ms: 42, jitter_ms: 1 }] };

test('observe distinguishes the preferred and proposed edge and shows latency, jitter and cooldown', async () => {
  const render = await load('en');
  const html = render({ config, resolvers: [{ ...resolver, cooldown_until: Date.now()/1000 + 300 }] });
  for (const text of ['Observe only', 'Failover proposed', 'de-02&lt;script&gt;', 'gcore-tr-01', '727', '632', 'Degraded', 'Healthy', 'Cooldown ends']) {
    assert.ok(html.includes(text), text);
  }
  assert.doesNotMatch(html, /<script>|undefined|NaN|pw\.link\./);
  assert.match(html, /value="observe" selected/);
  assert.doesNotMatch(html, /value="auto" selected/);
  for (const k of Object.keys(config)) assert.ok(html.includes('name="' + k + '"'));
});
test('off mode hides previous choices and empty samples do not present as healthy', async () => {
  const render = await load('en');
  assert.doesNotMatch(render({config: {...config, mode:'off'}, resolvers:[resolver]}), /de-02/);
  assert.match(render({config, resolvers:null}), /Waiting for fresh/);
  const html = render({config, resolvers:[{...resolver, edges:[{...primary, samples:0, state:'unknown'}]}]});
  assert.match(html, /Unknown/);
  assert.doesNotMatch(html, /727|632|>0%/);
});
test('Persian monitoring exposes the same decision and threshold controls', async () => {
  const html = (await load('fa'))({config, resolvers:[resolver]});
  assert.match(html, /افت کیفیت/);
  assert.match(html, /پیشنهاد تغییر لبه/);
  assert.doesNotMatch(html, /pw\.link\./);
});
test('saved preferences with pending or failed delivery are not presented as switched', async () => {
  const render = await load('en');
  for (const [reason, label] of [['delivery_pending','waiting for resolver acknowledgement'], ['reconcile_failed','Check policy delivery']]) {
    const html = render({config:{...config, mode:'auto'}, resolvers:[{...resolver, reason, proposed_edge_id:0}]});
    assert.ok(html.includes(label));
    assert.doesNotMatch(html, /Switched to standby|Returned to original edge/);
  }
});
