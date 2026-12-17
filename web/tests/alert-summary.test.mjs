import test from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';

const { outputFiles } = await build({ entryPoints: ['src/alert-summary.ts'], bundle: true, write: false, format: 'esm' });
const { alertSummary } = await import('data:text/javascript;base64,' + Buffer.from(outputFiles[0].text).toString('base64'));

test('summarizes enabled channels and deduplicates configured events', () => {
  const result = alertSummary(
    { enabled: true, token: 'secret-token', chat_id: 'secret-chat', notify: { login: true, failed_login: false, node_down: true, cert_expiry: false } },
    [{ enabled: true, url: 'secret-url', events: ['node_down', 'expired'] }, { enabled: true, events: ['expired'] }, { enabled: false, events: ['hidden'] }],
  );
  assert.deepEqual(result, { telegramEnabled: true, telegramEvents: ['login', 'node_down'], enabledHooks: 2, totalHooks: 3, webhookEvents: ['node_down', 'expired'] });
  assert.doesNotMatch(JSON.stringify(result), /secret|hidden/);
});

test('disabled channels contribute no events and empty hook events mean all events', () => {
  assert.deepEqual(alertSummary({ enabled: false, notify: { login: true } }, [{ enabled: true, events: [] }, { enabled: false, events: ['ignored'] }]),
    { telegramEnabled: false, telegramEvents: [], enabledHooks: 1, totalHooks: 2, webhookEvents: ['*'] });
});

test('missing or malformed data does not become an enabled or disabled count', () => {
  assert.deepEqual(alertSummary(null, null), { telegramEnabled: null, telegramEvents: [], enabledHooks: null, totalHooks: null, webhookEvents: [] });
  assert.deepEqual(alertSummary({ enabled: 'true', notify: { login: true } }, [{ enabled: true, events: ['ok'] }, {}, { enabled: true, events: 'invalid' }]),
    { telegramEnabled: null, telegramEvents: [], enabledHooks: null, totalHooks: 3, webhookEvents: ['ok'] });
  assert.deepEqual(alertSummary({ enabled: true, notify: { login: 'true', node_down: true } }, []),
    { telegramEnabled: true, telegramEvents: ['node_down'], enabledHooks: 0, totalHooks: 0, webhookEvents: [] });
});
