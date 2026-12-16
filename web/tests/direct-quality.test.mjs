import { test } from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';

const bundle = await build({ entryPoints: ['src/direct-quality.ts'], bundle: true, platform: 'node', format: 'esm', write: false });
const { directQualityView } = await import('data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].contents).toString('base64'));

test('slow DIRECT checks hide shortcuts in discovery and diagnostics', () => {
  assert.deepEqual(directQualityView('degraded_direct'), { status: 'degraded_direct', hideDirect: true });
  assert.equal(directQualityView('DEGRADED_DIRECT').hideDirect, true);
});

test('current assessment overrides an older open classification without changing legacy rows', () => {
  assert.deepEqual(directQualityView('open', 'degraded_direct'), { status: 'degraded_direct', hideDirect: true });
  assert.deepEqual(directQualityView('open', 'inconclusive'), { status: 'inconclusive', hideDirect: true });
  assert.deepEqual(directQualityView('open'), { status: 'open', hideDirect: false });
});
