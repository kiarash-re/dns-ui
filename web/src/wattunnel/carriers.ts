import { esc } from '../common';
import { t } from '../i18n';
import { FORTRESS_LEGS } from './constants';
import type { CarrierStateEntry, LiveStats } from './types';

export type LegMuteState = 'muted' | 'active' | 'unknown';

/**
 * Extracts individual carrier leg IDs for bonded tunnels (carrier contains '+' or equals 'fortress').
 * Returns [] for non-bonded single-carrier tunnels.
 */
export function extractBondedLegs(carrier: string | null | undefined): string[] {
  const expr = (carrier || '').trim().toLowerCase();
  if (!expr) return [];
  if (expr === 'fortress') return [...FORTRESS_LEGS];
  if (!expr.includes('+')) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of expr.split('+')) {
    const leg = raw.trim();
    if (!leg || seen.has(leg)) continue;
    seen.add(leg);
    out.push(leg);
  }
  return out;
}

export function formatPerLegPorts(
  perLegPorts: Record<string, number> | null | undefined,
): Array<{ carrier: string; port: number }> {
  if (!perLegPorts || typeof perLegPorts !== 'object') return [];
  const out: Array<{ carrier: string; port: number }> = [];
  for (const [carrier, port] of Object.entries(perLegPorts)) {
    const key = carrier.trim();
    if (!key) continue;
    if (typeof port === 'number' && Number.isFinite(port) && port > 0) {
      out.push({ carrier: key, port: Math.floor(port) });
    }
  }
  return out;
}

function parseCarrierStateEntry(entry: unknown): LegMuteState | null {
  if (typeof entry === 'string') {
    const v = entry.trim().toLowerCase();
    if (v === 'muted' || v === 'disabled' || v === 'paused') return 'muted';
    if (v === 'active' || v === 'enabled' || v === 'up') return 'active';
    return null;
  }
  if (typeof entry === 'boolean') {
    return entry ? 'active' : 'muted';
  }
  if (entry && typeof entry === 'object') {
    const obj = entry as CarrierStateEntry;
    if (typeof obj.muted === 'boolean') return obj.muted ? 'muted' : 'active';
    if (typeof obj.state === 'string') return parseCarrierStateEntry(obj.state);
    if (typeof obj.active === 'boolean') return obj.active ? 'active' : 'muted';
  }
  return null;
}

export function hasLiveCarrierMuteState(st: LiveStats | null | undefined): boolean {
  if (!st || typeof st !== 'object') return false;
  if (Array.isArray(st.muted_carriers)) return true;
  if (st.carrier_states && typeof st.carrier_states === 'object' && Object.keys(st.carrier_states).length > 0) {
    return true;
  }
  return false;
}

/**
 * Resolves a bonded leg's mute state honestly:
 * - Uses confirmed in-session toggle state or live stats (`carrier_states` / `muted_carriers`) when present.
 * - Returns `'unknown'` when neither source reports the leg's state (never falsely assumes Active).
 */
export function resolveLegMuteState(
  leg: string,
  opts: {
    liveStats?: LiveStats | null;
    legStates?: Map<string, boolean> | Record<string, boolean> | null;
    mutedLegs?: Set<string> | null;
  } = {},
): LegMuteState {
  const norm = (leg || '').trim().toLowerCase();
  if (!norm) return 'unknown';
  const base = norm.split(':')[0];

  // 1. Confirmed in-session toggle state ({ muted: boolean })
  if (opts.legStates instanceof Map) {
    if (opts.legStates.has(norm)) return opts.legStates.get(norm) ? 'muted' : 'active';
    if (opts.legStates.has(leg)) return opts.legStates.get(leg) ? 'muted' : 'active';
  } else if (opts.legStates && typeof opts.legStates === 'object') {
    if (typeof opts.legStates[norm] === 'boolean') return opts.legStates[norm] ? 'muted' : 'active';
    if (typeof opts.legStates[leg] === 'boolean') return opts.legStates[leg] ? 'muted' : 'active';
  }

  // 2. Legacy explicit muted set: only proves muted when present; never implies active when absent
  if (opts.mutedLegs && (opts.mutedLegs.has(norm) || opts.mutedLegs.has(leg))) {
    return 'muted';
  }

  // 3. Live stats carrier_states or muted_carriers
  const st = opts.liveStats;
  if (st && typeof st === 'object') {
    if (st.carrier_states && typeof st.carrier_states === 'object') {
      const lowered = new Map<string, unknown>();
      for (const [k, v] of Object.entries(st.carrier_states)) {
        lowered.set(k.trim().toLowerCase(), v);
      }
      const matched = lowered.has(norm)
        ? parseCarrierStateEntry(lowered.get(norm))
        : (lowered.has(base) ? parseCarrierStateEntry(lowered.get(base)) : null);
      if (matched) return matched;
    }
    if (Array.isArray(st.muted_carriers)) {
      const mutedSet = new Set(
        st.muted_carriers
          .filter((c): c is string => typeof c === 'string')
          .map(c => c.trim().toLowerCase()),
      );
      return (mutedSet.has(norm) || mutedSet.has(base)) ? 'muted' : 'active';
    }
  }

  return 'unknown';
}

export function renderBondedLegsHTML(opts: {
  tunnelId: number;
  carrier: string | null | undefined;
  enabled: boolean;
  perLegPorts?: Record<string, number> | null;
  liveStats?: LiveStats | null;
  legStates?: Map<string, boolean> | Record<string, boolean> | null;
  mutedLegs?: Set<string> | null;
  togglingLegs?: Set<string> | null;
}): string {
  const legs = extractBondedLegs(opts.carrier);
  if (!legs.length) return '';
  const ports = opts.perLegPorts || {};
  const toggling = opts.togglingLegs || new Set<string>();

  const chips = legs.map(leg => {
    const base = leg.split(':')[0];
    const port = ports[leg] || ports[base] || 0;
    const label = port > 0 ? `${leg}:${port}` : leg;
    const state = resolveLegMuteState(leg, {
      liveStats: opts.liveStats,
      legStates: opts.legStates,
      mutedLegs: opts.mutedLegs,
    });
    const isBusy = toggling.has(`${opts.tunnelId}:${leg}`);
    const disabled = !opts.enabled || isBusy;
    const chipCls = state === 'muted' ? ' is-muted' : (state === 'active' ? ' is-active' : ' is-unknown');
    const stateDot = state === 'muted'
      ? 'dot--warn'
      : (state === 'active' ? (opts.enabled ? 'dot--ok' : 'dot--off') : 'dot--off');
    const stateBadge = state === 'muted'
      ? `<span class="wt-leg-state">${esc(t('wt.legs.muted'))}</span>`
      : (state === 'active' ? `<span class="wt-leg-state">${esc(t('wt.legs.active'))}</span>` : '');
    const btnText = state === 'muted'
      ? t('wt.legs.unmute')
      : (state === 'active' ? t('wt.legs.mute') : t('wt.legs.toggle'));
    return `<span class="wt-leg-chip${chipCls}" data-leg-state="${state}">`
      + `<span class="dot ${stateDot}"></span>`
      + `<span class="wt-leg-id" dir="ltr">${esc(label)}</span>`
      + stateBadge
      + `<button type="button" class="wt-leg-btn" data-wt-leg-toggle="${opts.tunnelId}" data-leg-carrier="${esc(leg)}"${disabled ? ' disabled' : ''}>${esc(btnText)}</button>`
      + `</span>`;
  }).join('');

  return `<div class="wt-legs">`
    + `<div class="wt-legs-head"><span>${esc(t('wt.legs.title'))}</span><span class="mono" dir="ltr">${legs.length}</span></div>`
    + `<div class="wt-legs-row">${chips}</div>`
    + `</div>`;
}
