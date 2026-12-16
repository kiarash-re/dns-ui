import { test } from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';

const bundle = await build({
  entryPoints: ['src/bypass-guard.ts'],
  bundle: true, platform: 'node', format: 'esm', write: false,
});
const { reviewConfirmed, canOfferDirect } = await import('data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].contents).toString('base64'));

test('global consent and wildcard consent never imply a risk override', () => {
  const scope = { requires_confirm_global: true, requires_confirm_wildcard: true, requires_confirm_bypass_risk: true };
  for (let flags = 0; flags < 8; flags++) {
    assert.equal(reviewConfirmed(scope, !!(flags & 1), !!(flags & 2), !!(flags & 4)), flags === 7);
  }
  assert.equal(reviewConfirmed({requires_confirm_global: true}, true, false, false), true);
  assert.equal(reviewConfirmed({}, false, false, false), true);
});

test('degraded direct paths hide manual shortcuts and suppress candidate actions', () => {
  assert.equal(canOfferDirect('degraded_direct'), false);
  assert.equal(canOfferDirect('DEGRADED_DIRECT'), false);
  assert.equal(canOfferDirect('open'), true);
});
