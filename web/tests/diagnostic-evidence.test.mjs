import test from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';

const { outputFiles } = await build({ entryPoints: ['src/diagnostic-evidence.ts'], bundle: true, write: false, format: 'esm', platform: 'neutral' });
const { probeStages } = await import('data:text/javascript;base64,' + Buffer.from(outputFiles[0].text).toString('base64'));
const unknown = { dns: 'unknown', tcp443: 'unknown', tcp80: 'unknown', tls: 'unknown', http: 'unknown' };

test('missing, malformed and early-return zero values do not become failures', () => {
  for (const value of [null, undefined, [], 'bad', {}, { err: 'invalid or non-public domain', tcp_443_ok: false, tcp_80_ok: false, tls_ok: false }]) {
    assert.deepEqual(probeStages(value), unknown);
  }
  assert.deepEqual(probeStages({ dns_err: 'lookup failed', tcp_443_ok: false, tcp_80_ok: false, tls_ok: false }), { ...unknown, dns: 'fail' });
  assert.deepEqual(probeStages({ dns_ips: ['10.10.34.1'], dns_poisoned: true }), { ...unknown, dns: 'fail' });
});

test('TCP-only and deadline gaps retain unknown unmeasured stages', () => {
  assert.deepEqual(probeStages({ dns_ips: ['1.1.1.1'], tcp_443_ok: true, tcp_80_ok: false, tls_ok: false }), { ...unknown, dns: 'pass', tcp443: 'pass' });
  assert.deepEqual(probeStages({ dns_ips: ['1.1.1.1'], tcp_443_ok: false, tcp_80_ok: false, tls_ok: false }), { ...unknown, dns: 'pass' });
});

test('explicit TLS error and HTTP fallback are independent evidence', () => {
  assert.deepEqual(probeStages({ dns_ips: ['1.1.1.1'], tcp_443_ok: true, tcp_80_ok: true, tls_ok: false, tls_err: 'handshake failed', http_status: 403 }), { dns: 'pass', tcp443: 'pass', tcp80: 'pass', tls: 'fail', http: '403' });
  assert.deepEqual(probeStages({ dns_ips: ['1.1.1.1'], tcp_443_ok: true, tls_ok: true, http_status: 200, err: 'body read failed' }), { dns: 'pass', tcp443: 'pass', tcp80: 'unknown', tls: 'pass', http: '200' });
});

test('invalid statuses and unrelated general errors do not establish HTTP failure', () => {
  for (const status of [0, 99, 1000, 200.5, '200', null]) assert.equal(probeStages({ http_status: status, err: 'failed' }).http, 'unknown');
});
