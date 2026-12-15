import type { EncryptedDnsNode } from './packetway-c';

export function normalizeStatus(node: EncryptedDnsNode): { key: string; cls: string; verified: boolean } {
  const s = (node.status || '').trim().toLowerCase();
  const hasErr = !!(node.error && node.error.trim());
  const bound = Array.isArray(node.bound) ? node.bound.filter(Boolean) : [];
  const requested = Array.isArray(node.requested) ? node.requested.filter(Boolean) : [];
  const hasMismatch = requested.some(r => !bound.includes(r));

  if (hasErr || s === 'error' || s === 'failed' || s === 'conflict' || s === 'unavailable') {
    return { key: 'packetway_c.c2.status_error', cls: 'pill--error', verified: false };
  }
  if (s === 'disabled' || s === 'off' || (requested.length === 0 && bound.length === 0 && s === '')) {
    return { key: 'packetway_c.c2.status_disabled', cls: 'pill--off', verified: false };
  }
  if (s === 'degraded' || s === 'partial' || s === 'pending' || s === 'mismatch' || hasMismatch) {
    return { key: 'packetway_c.c2.status_degraded', cls: 'pill--warn', verified: false };
  }
  if (s === 'ready') {
    let hasVerifiedUrl = false;
    try { hasVerifiedUrl = new URL(node.doh_url).protocol === 'https:'; } catch { /* Invalid endpoints cannot be published. */ }
    const dotOnly = requested.length > 0 && requested.every(item => item.startsWith('dot ')) && !!node.dot_hostname?.trim();
    if (bound.length === requested.length && bound.length > 0 && (hasVerifiedUrl || dotOnly)) return { key: 'packetway_c.c2.status_ready', cls: 'pill--ok', verified: true };
    return { key: 'packetway_c.c2.status_unknown', cls: 'pill--off', verified: false };
  }
  return { key: 'packetway_c.c2.status_unknown', cls: 'pill--off', verified: false };
}
