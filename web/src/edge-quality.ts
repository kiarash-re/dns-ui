import { confirmBox, isSuperadmin, esc, fail, toast } from './common';
import { getLang } from './i18n';
import { pwEvidenceAge, pwFormatTime, pwt } from './i18n/packetway';
import { packetwayFetch } from './packetway-api';

const limits = {
  p95_ms: [1, 60000], jitter_ms: [1, 60000], error_percent: [1, 100], min_samples: [2, 3],
  bad_windows: [2, 60], good_windows: [2, 60], cooldown_seconds: [60, 86400], failback_seconds: [60, 86400],
};
type Field = keyof typeof limits;
type Config = Record<Field, number> & { mode: 'off' | 'observe' | 'auto' };
interface Link {
  edge_id: number; edge_name: string; state: 'unknown' | 'watch' | 'healthy' | 'degraded' | 'offline';
  eligible: boolean; samples: number; p95_ms: number; jitter_ms: number; error_percent: number;
  bad_windows: number; good_windows: number;
}
interface Resolver {
  resolver_id?: number; resolver_name: string; preferred_edge_id?: number; original_edge_id?: number;
  proposed_edge_id?: number; reason?: string; cooldown_until?: number; last_switch?: number; edges?: Link[];
}
interface Status { config: Config; revision?: string; observed_at?: number; resolvers?: Resolver[] | null }
export interface EdgeQualityViewOptions {
  selectedResolverKey?: string;
  selectedEdgeId?: number;
  showAllTables?: boolean;
  settingsOpen?: boolean;
  nowMs?: number;
}

const fields = Object.keys(limits) as Field[];
const tr = (en: string, fa: string) => getLang() === 'fa' ? fa : en;
const label = (key: string) => esc(pwt('pw.link.' + key));
const tones: Record<string, string> = { healthy: 'ok', degraded: 'error', offline: 'off', watch: 'warn', unknown: 'off' };
const dotTones: Record<string, string> = { healthy: 'ok', degraded: 'error', offline: 'error', watch: 'warn', unknown: 'off' };
const reasonTones: Record<string, string> = {
  healthy: 'ok', switched: 'ok', returned: 'ok',
  failover: 'warn', failback: 'warn', cooldown: 'warn', recovering: 'warn',
  monitoring: 'warn', delivery_pending: 'warn', conflict: 'warn',
  resolver_offline: 'error', offline: 'error', no_healthy_alternative: 'error', reconcile_failed: 'error',
  no_preference: 'off', insufficient_evidence: 'off',
};

const safeId = (id?: number) => (Number.isFinite(id) && Number(id) > 0 ? Number(id) : 0);
const safeNum = (n?: number) => (Number.isFinite(n) ? Number(n) : 0);
const resolverKey = (r: Resolver, idx: number) => (safeId(r.resolver_id) ? String(r.resolver_id) : 'idx-' + idx);
const resolverTitle = (r: Resolver, idx: number) => r.resolver_name || (safeId(r.resolver_id) ? '#' + r.resolver_id : '#' + (idx + 1));
const isUnconfirmed = (reason?: string) => reason === 'delivery_pending' || reason === 'reconcile_failed';

function reasonLabel(reason?: string): string {
  if (!reason) return esc(pwt('pw.unknown'));
  const text = pwt('pw.link.' + reason);
  return esc(text === 'pw.link.' + reason ? reason : text);
}

function edgeName(edges: Link[], id: number): string {
  if (!id) return '—';
  const match = edges.find(e => safeId(e.edge_id) === id);
  return esc(match?.edge_name || '#' + id);
}

function freshnessBlock(observedAt: number | undefined, mode: Config['mode'], nowMs: number): string {
  const ts = safeNum(observedAt);
  if (ts > 0) {
    const stale = nowMs / 1000 - ts >= 120;
    const tone = stale ? 'warn' : 'ok';
    const badge = stale ? tr('Stale (>2m)', 'قدیمی (بیش از ۲ دقیقه)') : tr('Fresh', 'تازه');
    return `<div class="em-freshness"><span class="pill pill--${tone}">${esc(badge)}</span>
      <small>${esc(tr('Snapshot', 'زمان گزارش'))} · <bdi>${esc(pwFormatTime(ts))}</bdi> · ${esc(pwEvidenceAge(ts, nowMs))}</small></div>`;
  }
  if (mode === 'off') return '';
  return `<div class="em-freshness"><span class="pill pill--off">${esc(tr('Freshness: unknown', 'تازگی: نامشخص'))}</span>
    <small>${esc(tr('No measurement timestamp yet', 'زمان اندازه‌گیری هنوز ثبت نشده است'))}</small></div>`;
}

function actualPathState(r: Resolver): { tone: string; text: string } {
  const pref = safeId(r.preferred_edge_id);
  if (r.reason === 'delivery_pending') return { tone: 'warn', text: tr('Unknown · awaiting resolver ack', 'نامشخص · در انتظار تأیید حل‌کننده') };
  if (r.reason === 'reconcile_failed') return { tone: 'error', text: tr('Unknown · policy delivery failed', 'نامشخص · خطای ارسال سیاست') };
  if (r.reason === 'resolver_offline') return { tone: 'error', text: tr('Unknown · resolver offline', 'نامشخص · حل‌کننده قطع است') };
  if (!pref) return { tone: 'off', text: tr('Unknown · no preferred edge', 'نامشخص · بدون لبهٔ ترجیحی') };
  return { tone: 'off', text: tr('Unknown (not observed)', 'نامشخص (مشاهده نمی‌شود)') };
}

type LinkRole = 'preferred' | 'unconfirmed' | 'proposed' | 'failback' | 'original' | 'candidate';

function linkRole(r: Resolver, edgeId: number): LinkRole {
  const pref = safeId(r.preferred_edge_id);
  const prop = safeId(r.proposed_edge_id);
  const orig = safeId(r.original_edge_id);
  if (edgeId && edgeId === pref) return isUnconfirmed(r.reason) ? 'unconfirmed' : 'preferred';
  if (edgeId && edgeId === prop) return r.reason === 'failback' || (orig > 0 && edgeId === orig) ? 'failback' : 'proposed';
  if (edgeId && orig > 0 && edgeId === orig) return 'original';
  return 'candidate';
}

function roleOrder(role: LinkRole, state: Link['state']): number {
  const base: Record<LinkRole, number> = { preferred: 0, unconfirmed: 0, proposed: 1, failback: 1, original: 2, candidate: 3 };
  const health: Record<string, number> = { healthy: 0, watch: 1, degraded: 2, unknown: 3, offline: 4 };
  return base[role] * 10 + (health[state] ?? 5);
}

function renderInspector(r: Resolver, rTitle: string, config: Config, edge?: Link): string {
  if (!edge) {
    return `<div class="em-inspect" aria-live="polite">${esc(tr(
      'Select an edge node to inspect trigger windows, eligibility, and path role.',
      'برای مشاهدهٔ بازه‌های تشخیص، واجد شرایط بودن و نقش مسیر، یک لبه را انتخاب کنید.',
    ))}</div>`;
  }
  const eId = safeId(edge.edge_id);
  const role = linkRole(r, eId);
  const roleText = role === 'unconfirmed'
    ? tr('Saved preferred edge · delivery unconfirmed (actual path unknown)', 'لبهٔ ترجیحی ذخیره‌شده · تحویل تأییدنشده (مسیر واقعی نامشخص)')
    : role === 'preferred'
      ? tr('Configured preferred edge (actual live traffic path unknown)', 'لبهٔ ترجیحی تنظیم‌شده (مسیر واقعی ترافیک نامشخص)')
      : role === 'failback'
        ? tr('Proposed failback to original edge (not active yet)', 'پیشنهاد بازگشت به لبهٔ اصلی (هنوز فعال نیست)')
        : role === 'proposed'
          ? (config.mode === 'observe'
            ? tr('Proposed failover edge · observe only (no switch applied)', 'لبهٔ پیشنهادی جایگزین · فقط مشاهده (تغییری اعمال نمی‌شود)')
            : tr('Proposed failover edge (not active yet)', 'لبهٔ پیشنهادی جایگزین (هنوز فعال نیست)'))
          : role === 'original'
            ? tr('Original operator preference (failback candidate)', 'اولویت اصلی مدیر (گزینهٔ بازگشت)')
            : tr('Evaluated candidate link (TLS probe)', 'مسیر نامزد ارزیابی‌شده (آزمون TLS)');
  const samples = safeNum(edge.samples);
  const errPct = safeNum(edge.error_percent);
  const hasTiming = samples > 0 && errPct < 100;
  const metrics = samples > 0
    ? `<span class="em-metrics" dir="ltr">p95 ${hasTiming ? Math.round(safeNum(edge.p95_ms)) + ' ms' : '—'} · jitter ${hasTiming ? Math.round(safeNum(edge.jitter_ms)) + ' ms' : '—'} · err ${Math.round(errPct)}% · n=${esc(samples)}</span>`
    : `<span>${esc(tr('No fresh samples', 'بدون نمونهٔ تازه'))}</span>`;
  return `<div class="em-inspect" aria-live="polite">
    <strong><bdi>${esc(rTitle)}</bdi> <span aria-hidden="true">${getLang() === 'fa' ? '←' : '→'}</span> <bdi>${esc(edge.edge_name || '#' + eId)}</bdi></strong>
    <span>${esc(roleText)}</span>
    <span>${label('eligible')}: <strong>${esc(pwt(edge.eligible ? 'pw.yes' : 'pw.no'))}</strong></span>
    <span>${label('bad_windows')}: <bdi dir="ltr">${esc(safeNum(edge.bad_windows))}/${esc(config.bad_windows)}</bdi> · ${label('good_windows')}: <bdi dir="ltr">${esc(safeNum(edge.good_windows))}/${esc(config.good_windows)}</bdi></span>
    ${metrics}
  </div>`;
}

function renderMap(list: Resolver[], activeIdx: number, activeKey: string, config: Config, selectedEdgeId?: number): string {
  const active = list[activeIdx];
  const activeName = resolverTitle(active, activeIdx);
  const edges = active.edges ?? [];
  const prefId = safeId(active.preferred_edge_id);
  const propId = safeId(active.proposed_edge_id);
  const origId = safeId(active.original_edge_id);
  const unconfirmed = isUnconfirmed(active.reason);
  const actual = actualPathState(active);
  const multi = list.length > 1;

  const tabs = list.map((r, idx) => {
    const key = resolverKey(r, idx);
    const selected = idx === activeIdx;
    const rEdges = r.edges ?? [];
    const rPref = safeId(r.preferred_edge_id);
    const rProp = safeId(r.proposed_edge_id);
    const rTone = reasonTones[r.reason || ''] || 'off';
    const meta = [
      `${label('current')}: <bdi>${edgeName(rEdges, rPref)}</bdi>`,
      rProp ? `${label('proposed')}: <bdi>${edgeName(rEdges, rProp)}</bdi>` : '',
    ].filter(Boolean).join(' · ');
    return `<button type="button" role="tab" class="em-tab" id="em-tab-${esc(key)}" data-resolver-key="${esc(key)}"
      aria-selected="${selected ? 'true' : 'false'}" aria-controls="em-panel" tabindex="${selected ? '0' : '-1'}">
      <span class="em-tab-top">
        <span class="em-tab-name"><bdi>${esc(resolverTitle(r, idx))}</bdi></span>
        <span class="pill pill--${rTone}">${reasonLabel(r.reason)}</span>
      </span>
      <span class="em-tab-meta">${meta}</span>
    </button>`;
  }).join('');

  const orderedEdges = edges
    .map((e, idx) => ({ e, idx, id: safeId(e.edge_id) || -(idx + 1), role: linkRole(active, safeId(e.edge_id)) }))
    .sort((a, b) => roleOrder(a.role, a.e.state) - roleOrder(b.role, b.e.state) || a.idx - b.idx);

  const selectedEdge = selectedEdgeId !== undefined
    ? orderedEdges.find(item => item.id === selectedEdgeId)?.e
    : undefined;

  const linksHtml = orderedEdges.length ? orderedEdges.map(({ e, id, role }) => {
    const eId = safeId(e.edge_id);
    const samples = safeNum(e.samples);
    const errPct = safeNum(e.error_percent);
    const hasTiming = samples > 0 && errPct < 100;
    const pressed = selectedEdgeId === id;
    const badges: string[] = [];
    if (eId && eId === prefId) {
      badges.push(unconfirmed
        ? `<span class="em-badge em-badge--warn">${esc(tr('Preferred (unconfirmed)', 'ترجیحی (تأییدنشده)'))}</span>`
        : `<span class="em-badge em-badge--accent">${esc(tr('Preferred', 'ترجیحی'))}</span>`);
    }
    if (eId && eId === propId) {
      badges.push(`<span class="em-badge ${role === 'failback' ? 'em-badge--info' : 'em-badge--warn'}">${esc(tr('Proposed', 'پیشنهادی'))}</span>`);
    }
    if (eId && origId > 0 && eId === origId && origId !== prefId) {
      badges.push(`<span class="em-badge">${esc(tr('Original', 'اصلی'))}</span>`);
    }
    if (!e.eligible) {
      badges.push(`<span class="em-badge em-badge--off">${esc(tr('Not eligible', 'غیرواجد شرایط'))}</span>`);
    }
    const metricText = samples > 0
      ? `<span class="em-metrics" dir="ltr">p95 ${hasTiming ? Math.round(safeNum(e.p95_ms)) + ' ms' : '—'} · jitter ${hasTiming ? Math.round(safeNum(e.jitter_ms)) + ' ms' : '—'} · err ${Math.round(errPct)}% · n=${esc(samples)}</span>`
      : `<span class="em-metrics">${esc(tr('No fresh samples', 'بدون نمونهٔ تازه'))}</span>`;
    return `<div class="em-link-row" data-role="${role}" data-state="${esc(e.state)}">
      <div class="em-wire em-wire--${role}" aria-hidden="true">
        <svg viewBox="0 0 40 20" width="40" height="20" focusable="false">
          <line x1="2" y1="10" x2="33" y2="10" class="em-wire-line"></line>
          <polyline points="28,5 35,10 28,15" class="em-wire-head"></polyline>
        </svg>
      </div>
      <button type="button" class="em-edge" data-edge-id="${esc(id)}" aria-pressed="${pressed ? 'true' : 'false'}">
        <span class="em-edge-top">
          <span class="em-edge-title"><span class="dot dot--${dotTones[e.state] || 'off'}" aria-hidden="true"></span><bdi>${esc(e.edge_name || '#' + eId)}</bdi></span>
          <span class="pill pill--${tones[e.state] || 'off'}">${label(e.state)}</span>
        </span>
        ${badges.length ? `<span class="em-badges">${badges.join('')}</span>` : ''}
        ${metricText}
      </button>
    </div>`;
  }).join('') : `<p class="em-empty">${label('insufficient_evidence')}</p>`;

  const hubTone = reasonTones[active.reason || ''] || 'off';
  return `<section class="em-map" aria-label="${esc(tr('DNS to Edge path map', 'نقشهٔ مسیر DNS به لبه'))}">
    <div class="em-map-head">
      <div>
        <h3>${esc(tr('DNS → Edge path map', 'نقشهٔ مسیر DNS به لبه'))}</h3>
        <p class="em-disclaimer">${esc(tr(
          'Shows configured global L7 preference and TLS probe link health. Actual live traffic path is unknown (per-group overrides, L4, and client routing are not reported here).',
          'اولویت کلی L7 و سلامت مسیرهای آزمون TLS نمایش داده می‌شود. مسیر واقعی ترافیک نامشخص است (استثناهای گروه، L4 و مسیریابی کلاینت در این نما گزارش نمی‌شود).',
        ))}</p>
      </div>
      <div class="em-legend" aria-label="${esc(tr('Path legend', 'راهنمای مسیرها'))}">
        <span class="em-legend-item"><span class="em-swatch em-swatch--preferred" aria-hidden="true"></span>${esc(tr('Preferred (configured)', 'ترجیحی (تنظیم‌شده)'))}</span>
        <span class="em-legend-item"><span class="em-swatch em-swatch--proposed" aria-hidden="true"></span>${esc(tr('Proposed', 'پیشنهادی'))}</span>
        <span class="em-legend-item"><span class="em-swatch em-swatch--original" aria-hidden="true"></span>${esc(tr('Original', 'اصلی'))}</span>
        <span class="em-legend-item"><span class="em-badge em-badge--off">${esc(tr('Actual path: unknown', 'مسیر واقعی: نامشخص'))}</span></span>
      </div>
    </div>
    <div class="em-layout" data-multi="${multi ? 'true' : 'false'}">
      <div class="em-tabs" role="tablist" aria-label="${esc(tr('DNS resolvers', 'حل‌کننده‌های DNS'))}">${tabs}</div>
      <div class="em-panel" id="em-panel" role="tabpanel" aria-labelledby="em-tab-${esc(activeKey)}">
        <div class="em-diagram">
          <div class="em-hub">
            <div class="em-hub-head">
              <span class="tag tag--dns">DNS</span>
              <strong class="em-hub-name"><bdi>${esc(activeName)}</bdi></strong>
            </div>
            <div><span class="pill pill--${hubTone}">${reasonLabel(active.reason)}</span></div>
            <dl class="em-path-facts">
              <div class="em-fact">
                <dt>${label('current')}</dt>
                <dd><bdi>${edgeName(edges, prefId)}</bdi>${unconfirmed ? `<span class="em-badge em-badge--warn">${esc(tr('Unconfirmed', 'تأییدنشده'))}</span>` : ''}</dd>
              </div>
              <div class="em-fact">
                <dt>${esc(tr('Actual live path', 'مسیر واقعی ترافیک'))}</dt>
                <dd><span class="em-badge em-badge--${actual.tone}">${esc(actual.text)}</span></dd>
              </div>
              ${propId ? `<div class="em-fact">
                <dt>${label('proposed')}</dt>
                <dd><bdi>${edgeName(edges, propId)}</bdi>${config.mode === 'observe' ? `<span class="em-badge">${label('observe')}</span>` : ''}</dd>
              </div>` : ''}
              ${origId && origId !== prefId ? `<div class="em-fact">
                <dt>${label('original')}</dt>
                <dd><bdi>${edgeName(edges, origId)}</bdi></dd>
              </div>` : ''}
            </dl>
          </div>
          <div class="em-links" role="group" aria-label="${esc(tr('Evaluated edges', 'لبه‌های ارزیابی‌شده'))}">${linksHtml}</div>
        </div>
        ${renderInspector(active, activeName, config, selectedEdge)}
      </div>
    </div>
  </section>`;
}

function renderResolver(r: Resolver, idx: number, nowSec: number, highlightEdgeId?: number) {
  const edges = r.edges ?? [];
  const prefId = safeId(r.preferred_edge_id);
  const propId = safeId(r.proposed_edge_id);
  const origId = safeId(r.original_edge_id);
  const lastSwitch = safeNum(r.last_switch);
  const cooldownUntil = safeNum(r.cooldown_until);
  const info = (key: string, value: string) => `<div class="pw-kv"><small>${label(key)}</small><b><bdi>${value}</bdi></b></div>`;
  const rows = edges.map((e, eIdx) => {
    const eId = safeId(e.edge_id);
    const rowId = eId || -(eIdx + 1);
    const samples = safeNum(e.samples);
    const errPct = safeNum(e.error_percent);
    const hasTiming = samples > 0 && errPct < 100;
    const activeRow = highlightEdgeId !== undefined && highlightEdgeId === rowId ? ' class="em-row-active"' : '';
    return `<tr${activeRow}><th scope="row"><bdi>${esc(e.edge_name || (eId ? '#' + eId : '—'))}</bdi></th>
      <td><span class="pill pill--${tones[e.state] || 'off'}">${label(e.state)}</span></td>
      <td>${esc(pwt(e.eligible ? 'pw.yes' : 'pw.no'))}</td>
      <td>${esc(samples)}</td>
      <td>${hasTiming ? Math.round(safeNum(e.p95_ms)) : '—'}</td>
      <td>${hasTiming ? Math.round(safeNum(e.jitter_ms)) : '—'}</td>
      <td>${samples ? Math.round(errPct) + '%' : '—'}</td>
      <td>${esc(safeNum(e.bad_windows))}</td><td>${esc(safeNum(e.good_windows))}</td></tr>`;
  }).join('');
  return `<article class="pw-tile">
    <div class="pw-tile-head"><h3 class="pw-tile-title"><bdi>${esc(resolverTitle(r, idx))}</bdi></h3>
      <span>${reasonLabel(r.reason)}</span></div>
    <div class="pw-kv-grid">
      ${info('current', edgeName(edges, prefId))}
      ${info('proposed', edgeName(edges, propId))}
      ${origId ? info('original', edgeName(edges, origId)) : ''}
      ${lastSwitch ? info('last', esc(pwFormatTime(lastSwitch))) : ''}
      ${cooldownUntil > nowSec ? info('until', esc(pwFormatTime(cooldownUntil))) : ''}
    </div>
    ${rows ? `<div class="pw-table-wrap"><table class="pw-table">
      <thead><tr>${['edge','state','eligible','samples','p95_ms','jitter_ms','error_percent','bad_windows','good_windows'].map(k => `<th scope="col">${label(k)}</th>`).join('')}</tr></thead>
      <tbody>${rows}</tbody></table></div>` : label('insufficient_evidence')}
  </article>`;
}

export function renderEdgeQuality({ config, resolvers, observed_at }: Status, opts: EdgeQualityViewOptions = {}) {
  const nowMs = opts.nowMs ?? Date.now();
  const nowSec = nowMs / 1000;
  const list = Array.isArray(resolvers) ? resolvers : [];
  let activeIdx = 0;
  if (opts.selectedResolverKey) {
    const found = list.findIndex((r, idx) => resolverKey(r, idx) === opts.selectedResolverKey);
    if (found >= 0) activeIdx = found;
  }
  const activeKey = list.length ? resolverKey(list[activeIdx], activeIdx) : '';
  const showAll = Boolean(opts.showAllTables);
  const body = config.mode === 'off'
    ? ''
    : list.length
      ? `${renderMap(list, activeIdx, activeKey, config, opts.selectedEdgeId)}
        ${list.length > 1 ? `<div class="em-table-bar">
          <small>${esc(showAll
            ? tr(`Showing detailed tables for all ${list.length} resolvers`, `نمایش جدول جزئیات برای هر ${list.length} حل‌کننده`)
            : tr('Detailed table for selected resolver', 'جدول جزئیات برای حل‌کنندهٔ انتخاب‌شده'))}</small>
          <button type="button" class="btn em-toggle" data-toggle-tables aria-pressed="${showAll ? 'true' : 'false'}">${esc(showAll
            ? tr('Selected resolver only', 'فقط حل‌کنندهٔ انتخاب‌شده')
            : tr(`Show all resolvers (${list.length})`, `نمایش همهٔ حل‌کننده‌ها (${list.length})`))}</button>
        </div>` : ''}
        ${showAll
          ? list.map((r, idx) => renderResolver(r, idx, nowSec, idx === activeIdx ? opts.selectedEdgeId : undefined)).join('')
          : renderResolver(list[activeIdx], activeIdx, nowSec, opts.selectedEdgeId)}`
      : label('insufficient_evidence');

  return `<div class="pw-head"><div><h2>${label('title')} · ${label(config.mode)}</h2>
    <p class="pw-sub">${label('help')}</p>
    ${freshnessBlock(observed_at, config.mode, nowMs)}</div>
    <button type="button" class="btn" data-refresh>${esc(pwt('pw.refresh'))}</button></div>
    <div class="pw-stack">
      <details${opts.settingsOpen ? ' open' : ''}><summary>${label('settings')}</summary>
        <form><p class="pw-sub">${label('limits')}</p>
        <div class="pw-form-grid">
          <label class="pw-field">${label('mode')}<select class="select" name="mode">
            ${['off','observe','auto'].map(m => `<option value="${m}"${m === config.mode ? ' selected' : ''}>${label(m)}</option>`).join('')}
          </select></label>
          ${fields.map(k => `<label class="pw-field">${label(k)}<input class="input" type="number" name="${k}" required min="${limits[k][0]}" max="${limits[k][1]}" value="${esc(config[k])}"></label>`).join('')}
        </div>
        <button class="btn btn--primary" type="submit">${esc(pwt('pw.save'))}</button></form>
      </details>
      ${body}
    </div>`;
}

export function mountEdgeQuality() {
  const root = document.getElementById('edge-quality');
  if (!root || !isSuperadmin()) return;
  root.hidden = false;
  root.className = 'c-card pw-card';
  let status: Status | undefined;
  let pending = false;
  let selectedResolverKey: string | undefined;
  let selectedEdgeId: number | undefined;
  let showAllTables = false;

  let dirty = false;
  root.addEventListener('input', e => { if ((e.target as Element).closest('form')) dirty = true; });
  function render(focusSelector?: string) {
    if (!root || !status) return;
    const form = root.querySelector('form');
    const draft = dirty && form ? new FormData(form) : null;
    const settingsOpen = Boolean(root.querySelector('details[open]'));
    root.innerHTML = renderEdgeQuality(status, { selectedResolverKey, selectedEdgeId, showAllTables, settingsOpen });
    draft?.forEach((value, key) => {
      const field = root.querySelector<HTMLInputElement | HTMLSelectElement>(`[name="${CSS.escape(key)}"]`);
      if (field) field.value = String(value);
    });
    if (focusSelector) root.querySelector<HTMLElement>(focusSelector)?.focus();
  }

  async function load(config?: Config) {
    if (!root || pending) return;
    if (dirty && !config) {
      toast(tr('Save your changes or reload the page to discard them.', 'تغییرات را ذخیره کنید یا برای لغو، صفحه را دوباره بارگیری کنید.'));
      return;
    }
    pending = true;
    root.inert = true;
    try {
      status = await packetwayFetch<Status>(config ? 'PUT' : 'GET', 'edge-quality',
        config ? { revision: status?.revision, config } : undefined);
      if (config) dirty = false;
      const list = Array.isArray(status.resolvers) ? status.resolvers : [];
      if (selectedResolverKey && !list.some((r, i) => resolverKey(r, i) === selectedResolverKey)) {
        selectedResolverKey = undefined;
        selectedEdgeId = undefined;
      }
      render();
      if (config) toast(pwt('pw.saved'));
    } catch (error) {
      if (!status) root.innerHTML = `<button class="btn" data-refresh>${label('title')} · ${esc(pwt('pw.refresh'))}</button>`;
      fail(error);
    } finally {
      root.inert = false;
      pending = false;
    }
  }

  const escSel = (v: string) => (typeof CSS !== 'undefined' && CSS.escape ? CSS.escape(v) : v.replace(/["\\]/g, '\\$&'));

  root.addEventListener('click', e => {
    const target = e.target as Element;
    if (target.closest('[data-refresh]')) {
      void load();
      return;
    }
    const tab = target.closest<HTMLElement>('[data-resolver-key]');
    if (tab && status && !pending) {
      const key = tab.dataset.resolverKey;
      const list = Array.isArray(status.resolvers) ? status.resolvers : [];
      const currentKey = selectedResolverKey ?? (list.length ? resolverKey(list[0], 0) : undefined);
      if (key && (key !== currentKey || selectedEdgeId !== undefined)) {
        selectedResolverKey = key;
        selectedEdgeId = undefined;
        render(`[data-resolver-key="${escSel(key)}"]`);
      }
      return;
    }
    const edgeBtn = target.closest<HTMLElement>('[data-edge-id]');
    if (edgeBtn && status && !pending) {
      const id = Number(edgeBtn.dataset.edgeId);
      if (Number.isFinite(id)) {
        selectedEdgeId = selectedEdgeId === id ? undefined : id;
        render(`[data-edge-id="${escSel(String(id))}"]`);
      }
      return;
    }
    if (target.closest('[data-toggle-tables]') && status && !pending) {
      showAllTables = !showAllTables;
      render('[data-toggle-tables]');
    }
  });

  root.addEventListener('keydown', e => {
    if (!status || pending) return;
    const target = e.target as HTMLElement;
    const tab = target.closest<HTMLElement>('[role="tab"][data-resolver-key]');
    if (tab) {
      const tabs = Array.from(root.querySelectorAll<HTMLElement>('[role="tab"][data-resolver-key]'));
      const cur = tabs.indexOf(tab);
      if (cur < 0 || tabs.length < 2) return;
      const rtl = document.documentElement.dir === 'rtl' || getLang() === 'fa';
      const nextKeys = rtl ? ['ArrowDown', 'ArrowLeft'] : ['ArrowDown', 'ArrowRight'];
      const prevKeys = rtl ? ['ArrowUp', 'ArrowRight'] : ['ArrowUp', 'ArrowLeft'];
      let nextIdx = -1;
      if (nextKeys.includes(e.key)) nextIdx = (cur + 1) % tabs.length;
      else if (prevKeys.includes(e.key)) nextIdx = (cur - 1 + tabs.length) % tabs.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = tabs.length - 1;
      if (nextIdx >= 0) {
        e.preventDefault();
        const key = tabs[nextIdx].dataset.resolverKey;
        if (key) {
          selectedResolverKey = key;
          selectedEdgeId = undefined;
          render(`[data-resolver-key="${escSel(key)}"]`);
        }
      }
      return;
    }
    const edgeBtn = target.closest<HTMLElement>('.em-edge[data-edge-id]');
    if (edgeBtn) {
      const buttons = Array.from(root.querySelectorAll<HTMLElement>('.em-edge[data-edge-id]'));
      const cur = buttons.indexOf(edgeBtn);
      if (e.key === 'Escape' && selectedEdgeId !== undefined) {
        e.preventDefault();
        const id = edgeBtn.dataset.edgeId || '';
        selectedEdgeId = undefined;
        render(`[data-edge-id="${escSel(id)}"]`);
        return;
      }
      let nextIdx = -1;
      if (e.key === 'ArrowDown') nextIdx = (cur + 1) % buttons.length;
      else if (e.key === 'ArrowUp') nextIdx = (cur - 1 + buttons.length) % buttons.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = buttons.length - 1;
      if (nextIdx >= 0 && buttons[nextIdx]) {
        e.preventDefault();
        buttons[nextIdx].focus();
      }
    }
  });

  root.addEventListener('submit', async e => {
    e.preventDefault();
    if (!status || pending) return;
    const data = Object.fromEntries(new FormData(e.target as HTMLFormElement));
    const config = { ...status.config, mode: data.mode as Config['mode'] };
    for (const k of fields) config[k] = Number(data[k]);
    if (config.mode === 'auto' && !await confirmBox(pwt('pw.link.auto'), pwt('pw.link.confirm'), pwt('pw.save'))) return;
    await load(config);
  });
  window.addEventListener('dns-ui:lang', () => {
    if (status && !pending) render();
  });
  window.setInterval(() => {
    if (status && root.querySelector('.em-freshness')) {
      root.querySelector('.em-freshness')!.outerHTML = freshnessBlock(status.observed_at, status.config.mode, Date.now());
    }
    if (status && !dirty && status.config.mode !== 'off' && !document.hidden &&
        root.closest('.pane.on') && !root.querySelector('details[open]') && !root.contains(document.activeElement)) {
      void load();
    }
  }, 60000);
  void load();
}
