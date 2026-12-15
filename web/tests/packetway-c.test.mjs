import { test } from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';

const bundle = await build({
  entryPoints: ['src/encrypted-dns-status.ts'],
  bundle: true, platform: 'node', format: 'esm', write: false,
});
const { normalizeStatus } = await import('data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].contents).toString('base64'));
const node = { node_id: 1, name: 'local', requested: ['doh 127.0.0.1:443'], bound: ['doh 127.0.0.1:443'], status: 'bound', doh_url: 'https://dns.example/dns-query', dot_hostname: '', error: '' };
test('bound telemetry alone never publishes setup', () => {
  assert.equal(normalizeStatus(node).verified, false);
});
test('only ready with an HTTPS URL and matching bound listener publishes setup', () => {
  assert.equal(normalizeStatus({ ...node, status: 'ready' }).verified, true);
  assert.equal(normalizeStatus({ ...node, status: 'ready', doh_url: 'http://dns.example' }).verified, false);
  assert.equal(normalizeStatus({ ...node, status: 'ready', bound: [] }).verified, false);
  assert.equal(normalizeStatus({ ...node, status: 'ready', error: 'failed' }).verified, false);
});

test('verified DoT-only profiles need no DoH URL', () => {
  const dot = { ...node, requested: ['dot 127.0.0.1:853'], bound: ['dot 127.0.0.1:853'], status: 'ready', doh_url: '', dot_hostname: 'dns.example' };
  assert.equal(normalizeStatus(dot).verified, true);
  assert.equal(normalizeStatus({ ...dot, dot_hostname: '' }).verified, false);
});
