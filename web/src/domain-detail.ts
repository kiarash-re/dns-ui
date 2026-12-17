import { checkDirect } from './direct-check';
import { bytes, dateTime, esc, fmt, get, icon, isSuperadmin } from './common';
import { applyI18n, getLang, t } from './i18n';

export interface DomainEvent {
  kind: string; ts: number; client?: string; group_id?: number; node_id?: number; layer?: string;
  qtype?: number; rcode?: number; answer?: string; result?: string; up?: number; down?: number;
  actor?: string; action?: string; operation_id?: string; pattern?: string; status?: string;
}
interface Traffic {
  group_id: number; group_name?: string; node_id: number;
  up?: number | null; down?: number | null; total?: number | null;
  conns?: number | null; l4_samples?: number | null; avg_bytes_per_conn?: number | null;
  via_xray?: boolean; bypassed?: boolean; probe_status?: string;
}
interface Diagnostic {
  category: string; group_id?: number; group_name?: string; node_id?: number; node_name?: string;
  layer?: string; confidence: string; cdn_suspect?: boolean | null; probe_status?: string; note?: string;
  l7_conns?: number | null; l7_failed?: number | null; l7_active_conns?: number | null;
  scope?: { client?: string; group_id?: number; node_id?: number };
  coverage?: { gaps?: string[]; active_l7?: string; log_ingestion?: string; node_telemetry?: string; settled?: boolean };
  recommendation?: { action: string; reason?: string };
}
interface Route { group_id: number; group_name: string; layer: string; rules: string[]; revision?: string }
export interface DomainDetailResult {
  domain: string; checked_at: number; partial: boolean; stale: boolean; warnings: string[];
  limit: number; offset: number; has_more: boolean; events: DomainEvent[] | null; traffic: Traffic[] | null; diagnostics: Diagnostic[] | null; route: Route | null;
}

export function exactDomain(value: string): boolean {
  const raw = value.trim().replace(/\.$/, '');
  if (!raw || /[\s\/:@?#%\\*]/.test(raw)) return false;
  // URL converts internationalized labels to ASCII without issuing a request.
  let d: string;
  try { d = new URL('https://' + raw).hostname; } catch { return false; }
  return d.length <= 253 && d.includes('.') && d.split('.').every(p => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(p)) && !/^\d+(?:\.\d+){3}$/.test(d);
}
export function domainDetailButton(domain: string, group = 0, node = 0): string {
  if (!exactDomain(domain) || !isSuperadmin()) return esc(domain);
  return `<button type="button" class="btn" data-domain-detail="${esc(domain)}" data-detail-group="${group || 0}" data-detail-node="${node || 0}">${esc(domain)}</button>`;
}
export function probeLabel(status?: string): string {
  const key = (status || '').toLowerCase();
  return ['open', 'degraded_direct', 'sanctioned', 'filtered', 'non_http', 'inconclusive'].includes(key) ? t('detail.probe_' + key) : status || '';
}

const tr = (en: string, fa: string) => (getLang() === 'fa' ? fa : en);
const formatTs = (ts: number) => (ts ? dateTime(ts < 1e12 ? ts * 1000 : ts) : '—');
const metricInt = (v: unknown): number | null => (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null);
const metricAvg = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null);
const addMetric = (a: number | null, b: number | null): number | null => (a === null || b === null || !Number.isSafeInteger(a + b) ? null : a + b);
const fmtBytes = (v: number | null): string => (v === null ? '—' : bytes(v));
const fmtCount = (v: number | null): string => (v === null ? '—' : fmt(v));

function readRevision(r: DomainDetailResult): string {
  const rootRev = (r as DomainDetailResult & { revision?: unknown }).revision;
  if (typeof rootRev === 'string' && rootRev.trim()) return rootRev.trim();
  const routeRev = r.route?.revision;
  if (typeof routeRev === 'string' && routeRev.trim()) return routeRev.trim();
  return '';
}

function translateWarning(message: string): string {
  const key = 'detail.warning.' + message;
  const translated = t(key);
  return translated === key ? message : translated;
}

function layerBadge(layer?: string): string {
  const up = (layer || '').trim().toUpperCase();
  if (!up) return '';
  const cls = up === 'L7' ? 'dd-badge--l7' : up === 'L4' ? 'dd-badge--l4' : 'dd-badge--off';
  return `<span class="dd-badge ${cls} dd-mono" dir="ltr">${esc(up)}</span>`;
}

function probeTone(status?: string): string {
  const key = (status || '').toLowerCase();
  if (key === 'open') return 'dd-badge--ok';
  if (key === 'degraded_direct' || key === 'inconclusive' || key === 'non_http') return 'dd-badge--warn';
  if (key === 'sanctioned' || key === 'filtered') return 'dd-badge--error';
  return 'dd-badge--off';
}

function categoryMeta(category: string): { label: string; tone: string } {
  const key = (category || '').toLowerCase();
  const map: Record<string, [string, string, string]> = {
    l7_ok: ['L7 OK', 'L7 سالم', 'dd-badge--ok'],
    l7_active: ['L7 active', 'L7 فعال', 'dd-badge--info'],
    l7_failed: ['L7 failed', 'خطای L7', 'dd-badge--error'],
    l7_no_conn: ['L7 no connection', 'L7 بدون اتصال', 'dd-badge--error'],
    l4: ['L4', 'L4', 'dd-badge--l4'],
    direct: ['DIRECT', 'مستقیم (DIRECT)', 'dd-badge--off'],
    incomplete_data: ['Incomplete data', 'داده ناقص', 'dd-badge--warn'],
    inconclusive: ['Inconclusive', 'نامشخص', 'dd-badge--warn'],
  };
  const found = map[key];
  return found ? { label: tr(found[0], found[1]), tone: found[2] } : { label: category || t('detail.unknown'), tone: 'dd-badge--off' };
}

function confidenceLabel(confidence?: string): string {
  const key = (confidence || '').toLowerCase();
  const map: Record<string, [string, string]> = {
    high: ['High', 'بالا'],
    medium: ['Medium', 'متوسط'],
    low: ['Low', 'پایین'],
  };
  const found = map[key];
  return found ? tr(found[0], found[1]) : (confidence || t('detail.unknown'));
}

function coverageStatusMeta(status?: string): { label: string; tone: string } {
  const key = (status || '').toLowerCase();
  const map: Record<string, [string, string, string]> = {
    complete: ['Complete', 'کامل', 'dd-cov-chip--ok'],
    local: ['Local', 'محلی', 'dd-cov-chip--ok'],
    degraded: ['Degraded', 'افت کیفیت', 'dd-cov-chip--warn'],
    stale: ['Stale', 'قدیمی', 'dd-cov-chip--warn'],
    failed: ['Failed', 'ناموفق', 'dd-cov-chip--error'],
    unavailable: ['Unavailable', 'در دسترس نیست', 'dd-cov-chip--error'],
    skipped: ['Skipped', 'رد شده', 'dd-cov-chip--warn'],
    unknown: ['Unknown', 'نامشخص', 'dd-cov-chip--warn'],
    not_applicable: ['N/A', 'غیرمرتبط', ''],
  };
  const found = map[key];
  return found ? { label: tr(found[0], found[1]), tone: found[2] } : { label: status || t('detail.unknown'), tone: '' };
}

function coverageGapLabel(gap: string): string {
  const map: Record<string, [string, string]> = {
    log_telemetry_unknown: ['Log telemetry unknown', 'وضعیت تله‌متری گزارش‌ها نامشخص است'],
    log_events_dropped: ['Log events dropped', 'برخی رویدادهای گزارش حذف شده‌اند'],
    log_flush_backlog: ['Log flush backlog', 'صف ثبت گزارش‌ها دارای تأخیر است'],
    log_ingestion_degraded: ['Log ingestion degraded', 'دریافت گزارش‌ها دچار اختلال است'],
    unknown_node_id: ['Unknown node ID', 'شناسه نود نامشخص است'],
    active_l7_failed: ['Active L7 query failed', 'استعلام اتصال‌های فعال L7 ناموفق بود'],
    active_l7_unavailable: ['Active L7 unavailable', 'اطلاعات اتصال‌های فعال L7 در دسترس نیست'],
    active_l7_skipped: ['Active L7 skipped', 'بررسی اتصال‌های فعال L7 رد شد'],
    active_l7_missing: ['Active L7 missing', 'اطلاعات اتصال‌های فعال L7 موجود نیست'],
    node_telemetry_unknown: ['Node telemetry unknown', 'تله‌متری نود نامشخص است'],
    node_unknown: ['Unknown node', 'نود ناشناخته است'],
    remote_poll_stale: ['Remote node poll stale', 'نظرسنجی نود راه دور قدیمی است'],
    remote_poll_failed: ['Remote node poll failed', 'نظرسنجی نود راه دور ناموفق بود'],
    remote_poll_unknown: ['Remote node poll unknown', 'وضعیت نظرسنجی نود راه دور نامشخص است'],
    dns_unsettled: ['DNS observation still settling', 'مشاهده DNS هنوز تثبیت نشده است'],
    awaiting_remote_poll: ['Awaiting remote node poll', 'در انتظار نظرسنجی نود راه دور'],
    awaiting_log_commit: ['Awaiting log commit', 'در انتظار ثبت گزارش‌ها'],
    unscoped_conn_ambiguity: ['Unscoped connection ambiguity', 'ابهام در اتصال‌های بدون دامنه گروه'],
    unknown_l7_outcome: ['Unknown L7 outcome', 'نتیجه اتصال L7 نامشخص است'],
  };
  const found = map[gap];
  return found ? tr(found[0], found[1]) : gap;
}

let dialog: HTMLDialogElement | undefined;
let sequence = 0;
let offset = 0;
let latest: DomainDetailResult | undefined;
let opener: HTMLElement | null = null;
let loadState: 'idle' | 'loading' | 'invalid' | 'error' | 'ready' = 'idle';
let lastError = '';
const limit = 25;
const el = <T extends HTMLElement>(id: string) => dialog!.querySelector<T>('#dd-' + id)!;

function syncDir() {
  if (!dialog) return;
  dialog.dir = getLang() === 'fa' ? 'rtl' : 'ltr';
}

function updateTitleHost(domain?: string) {
  if (!dialog) return;
  const trimmed = (domain || '').trim();
  const hostEl = el('title-host');
  hostEl.textContent = trimmed || t('detail.title');
  hostEl.dir = trimmed ? 'ltr' : (getLang() === 'fa' ? 'rtl' : 'ltr');
}

function updateScopeHintHighlight() {
  if (!dialog) return;
  const g = Number(el<HTMLInputElement>('group').value || '0');
  const n = Number(el<HTMLInputElement>('node').value || '0');
  el('scope-hint').classList.toggle('is-scoped', g > 0 || n > 0);
}

function setStateText(tone: '' | 'loading' | 'error' | 'ready', text: string) {
  const s = el('state');
  if (tone) s.dataset.tone = tone;
  else delete s.dataset.tone;
  s.textContent = text;
}

function resetRenderedContent() {
  el('content').innerHTML = '';
  el('page').textContent = '';
  el('head-badges').innerHTML = '';
  el('head-meta').innerHTML = '';
  el<HTMLButtonElement>('prev').disabled = true;
  el<HTMLButtonElement>('next').disabled = true;
}

function makeDialog(): HTMLDialogElement {
  const d = document.createElement('dialog');
  d.className = 'dd-drawer';
  d.setAttribute('aria-labelledby', 'dd-title');
  d.innerHTML = `<div class="dd-shell">
    <header class="dd-header">
      <div class="dd-head-main">
        <div class="dd-kicker">
          <span class="dd-eyebrow" data-i18n="detail.title"></span>
          <span id="dd-head-badges" class="dd-head-badges"></span>
        </div>
        <h2 id="dd-title" class="dd-title"><bdi id="dd-title-host" dir="ltr"></bdi></h2>
        <div id="dd-head-meta" class="dd-head-meta"></div>
      </div>
      <div class="dd-head-actions">
        <button type="button" class="dd-icon-btn dd-refresh-btn" id="dd-refresh" data-i18n-title="detail.refresh" data-i18n-aria="detail.refresh">
          ${icon('i-refresh', 'icon-14')}<span class="dd-refresh-label" data-i18n="detail.refresh"></span>
        </button>
        <button type="button" class="dd-icon-btn" id="dd-close" data-i18n-title="detail.close" data-i18n-aria="detail.close">
          ${icon('i-x', 'icon-16')}
        </button>
      </div>
    </header>
    <form id="dd-form" class="dd-filters">
      <div class="dd-filter-primary">
        <label class="dd-field dd-field--grow" for="dd-domain">
          <span class="dd-field-label" data-i18n="detail.domain"></span>
          <input id="dd-domain" class="input" required dir="ltr" autocomplete="off" spellcheck="false">
        </label>
        <button type="submit" class="btn btn--primary dd-search-btn">${icon('i-search', 'icon-14')}<span data-i18n="detail.search"></span></button>
      </div>
      <div class="dd-filter-scope">
        <label class="dd-field" for="dd-kind">
          <span class="dd-field-label" data-i18n="detail.kind"></span>
          <select id="dd-kind" class="select">
            <option value="" data-i18n="detail.all"></option>
            <option value="dns">DNS</option>
            <option value="connection" data-i18n="detail.connection"></option>
            <option value="probe" data-i18n="detail.probe"></option>
            <option value="decision" data-i18n="detail.decision"></option>
          </select>
        </label>
        <label class="dd-field" for="dd-group">
          <span class="dd-field-label" data-i18n="detail.group"></span>
          <input id="dd-group" class="input" type="number" min="0" inputmode="numeric">
        </label>
        <label class="dd-field" for="dd-node">
          <span class="dd-field-label" data-i18n="detail.node"></span>
          <input id="dd-node" class="input" type="number" min="0" inputmode="numeric">
        </label>
      </div>
      <p id="dd-scope-hint" class="dd-scope-hint" data-i18n="detail.scope_hint"></p>
    </form>
    <div class="dd-body">
      <p id="dd-state" class="dd-state" role="status" aria-live="polite"></p>
      <div id="dd-content" class="dd-content"></div>
    </div>
    <footer class="dd-footer">
      <button type="button" class="btn" id="dd-prev" data-i18n="detail.prev"></button>
      <span id="dd-page" class="dd-page dd-mono" dir="ltr"></span>
      <button type="button" class="btn" id="dd-next" data-i18n="detail.next"></button>
    </footer>
  </div>`;
  document.body.appendChild(d);
  d.querySelector<HTMLFormElement>('#dd-form')!.addEventListener('submit', e => { e.preventDefault(); offset = 0; void load(); });
  for (const id of ['domain', 'kind', 'group', 'node']) {
    d.querySelector('#dd-' + id)!.addEventListener('input', () => {
      sequence++;
      offset = 0;
      latest = undefined;
      loadState = 'idle';
      lastError = '';
      resetRenderedContent();
      setStateText('', '');
      updateTitleHost(el<HTMLInputElement>('domain').value);
      updateScopeHintHighlight();
    });
  }
  d.querySelector('#dd-refresh')!.addEventListener('click', () => void load());
  d.querySelector('#dd-close')!.addEventListener('click', () => d.close());
  d.querySelector('#dd-prev')!.addEventListener('click', () => { offset = Math.max(0, offset - limit); void load(); });
  d.querySelector('#dd-next')!.addEventListener('click', () => { if (latest?.has_more) { offset += limit; void load(); } });
  d.addEventListener('click', e => {
    if (e.target === d) d.close();
    const button = (e.target as Element).closest<HTMLButtonElement>('#dd-retest');
    if (button && latest && exactDomain(latest.domain) && loadState === 'ready') {
      checkDirect(button, el('check-result'), latest.domain, probeLabel);
    }
  });
  d.addEventListener('close', () => {
    sequence++;
    const target = opener;
    opener = null;
    if (target && target.isConnected && !target.closest('[inert],[aria-hidden="true"]')) {
      try { target.focus(); } catch { /* ignore non-focusable opener */ }
    }
  });
  window.addEventListener('dns-ui:lang', () => {
    syncDir();
    applyI18n(d);
    if (latest) {
      render(latest);
    } else {
      updateTitleHost(el<HTMLInputElement>('domain').value);
      if (loadState === 'loading') setStateText('loading', t('detail.loading'));
      else if (loadState === 'invalid') setStateText('error', t('detail.invalid'));
      else if (loadState === 'error') setStateText('error', t('detail.error') + ': ' + lastError);
    }
  });
  dialog = d;
  syncDir();
  applyI18n(d);
  return d;
}

function renderStatusBanners(r: DomainDetailResult): string {
  const warnings = (r.warnings || []).filter(Boolean);
  const staleWarnings = warnings.filter(w => /stale/i.test(w)).map(translateWarning);
  const partialWarnings = warnings.filter(w => !/stale/i.test(w)).map(translateWarning);
  const blocks: string[] = [];

  if (r.stale || staleWarnings.length) {
    blocks.push(`<div class="dd-banner dd-banner--stale" role="note">
      <div class="dd-banner-head">
        <span class="dd-banner-title">${icon('i-clock', 'icon-14')}${esc(t('detail.stale'))}</span>
      </div>
      <p class="dd-banner-desc">${esc(tr('Cached probe or node telemetry may be outdated.', 'بخشی از داده‌های کش‌شده بررسی یا تله‌متری نود ممکن است قدیمی باشد.'))}</p>
      ${staleWarnings.length ? `<ul class="dd-warning-list">${staleWarnings.map(w => `<li class="dd-warning-chip">${esc(w)}</li>`).join('')}</ul>` : ''}
    </div>`);
  }

  if (r.partial || partialWarnings.length) {
    blocks.push(`<div class="dd-banner dd-banner--partial" role="note">
      <div class="dd-banner-head">
        <span class="dd-banner-title">${icon('i-alert', 'icon-14')}${esc(t('detail.partial'))}</span>
      </div>
      <p class="dd-banner-desc">${esc(tr('Some data sources were unavailable or truncated for this view.', 'برخی منابع داده در این نما در دسترس نبودند یا بخشی از نتایج بریده شده است.'))}</p>
      ${partialWarnings.length ? `<ul class="dd-warning-list">${partialWarnings.map(w => `<li class="dd-warning-chip">${esc(w)}</li>`).join('')}</ul>` : ''}
    </div>`);
  }

  return blocks.length ? `<div class="dd-banners">${blocks.join('')}</div>` : '';
}

function renderHero(r: DomainDetailResult, rev: string): string {
  const route = r.route;
  const rules = (route?.rules || []).filter(Boolean);
  const layer = (route?.layer || '').trim().toUpperCase();
  const isBypass = route?.group_name === 'global_bypass';
  const isDirectDefault = !!route && !isBypass && route.group_id === 0 && (layer === 'DIRECT' || !layer);
  const isUnavailable = !route;

  let heroClass = 'dd-hero';
  let headline = '';
  let summary = '';
  let groupText = '—';

  if (isUnavailable) {
    heroClass += ' dd-hero--unavailable';
    headline = tr('Current route unavailable', 'مسیر فعلی در دسترس نیست');
    summary = tr(
      'Effective routing could not be evaluated from the panel right now.',
      'ارزیابی مسیر مؤثر فعلی از پنل در حال حاضر ممکن نشد.'
    );
  } else if (isBypass) {
    heroClass += ' dd-hero--bypass';
    groupText = tr('Global bypass', 'بایپس سراسری');
    headline = `DIRECT · ${groupText}`;
    summary = rules.length
      ? tr(
          `Matched ${rules.length} global bypass rule(s), so this domain resolves directly and skips all DNS groups.`,
          `با ${rules.length} قانون بایپس سراسری مطابقت دارد؛ بنابراین این دامنه به‌صورت مستقیم تفکیک می‌شود و از همه گروه‌های DNS عبور نمی‌کند.`
        )
      : tr(
          'Matched global bypass, so this domain resolves directly and skips all DNS groups.',
          'مشمول بایپس سراسری است؛ بنابراین این دامنه به‌صورت مستقیم تفکیک می‌شود و از همه گروه‌های DNS عبور نمی‌کند.'
        );
  } else if (isDirectDefault) {
    heroClass += ' dd-hero--direct';
    groupText = t('policy.direct');
    headline = 'DIRECT';
    summary = tr(
      'No active DNS routing group matched this domain, so queries resolve directly.',
      'هیچ گروه مسیریابی فعالی با این دامنه مطابقت نداشت؛ بنابراین درخواست‌ها به‌صورت مستقیم تفکیک می‌شوند.'
    );
  } else {
    groupText = route.group_name || (route.group_id ? '#' + route.group_id : '—');
    headline = `${groupText}${layer ? ' · ' + layer : ''}`;
    summary = rules.length
      ? tr(
          `Matched ${rules.length} rule(s) in group "${groupText}"${layer ? ` on layer ${layer}` : ''}.`,
          `با ${rules.length} قانون در گروه «${groupText}»${layer ? ` روی لایه ${layer}` : ''} مطابقت دارد.`
        )
      : tr(
          `Currently routed through group "${groupText}"${layer ? ` on layer ${layer}` : ''}.`,
          `در حال حاضر از طریق گروه «${groupText}»${layer ? ` روی لایه ${layer}` : ''} مسیریابی می‌شود.`
        );
  }

  const ruleBlock = rules.length
    ? `<div class="dd-rule-box">
        <span class="dd-rule-box-label">${esc(t('detail.rules'))}</span>
        <div class="dd-rule-list">${rules.map(rule => `<code class="dd-rule-code">${esc(rule)}</code>`).join('')}</div>
      </div>`
    : (route ? `<p class="dd-hero-note">${esc(t('policy.no_rules'))}</p>` : '');

  const facts: string[] = [];
  if (route) {
    const groupValue = route.group_name && route.group_id > 0
      ? `${esc(route.group_name)} <span class="dd-mono" dir="ltr">#${route.group_id}</span>`
      : esc(groupText);
    facts.push(`<div class="dd-fact"><span class="dd-fact-k">${esc(t('detail.field_group_id'))}</span><span class="dd-fact-v">${groupValue}</span></div>`);
    facts.push(`<div class="dd-fact"><span class="dd-fact-k">${esc(t('detail.layer'))}</span><span class="dd-fact-v dd-mono" dir="ltr">${esc(route.layer || '—')}</span></div>`);
  }
  if (rev) {
    facts.push(`<div class="dd-fact"><span class="dd-fact-k">${esc(tr('Revision', 'نسخه'))}</span><span class="dd-fact-v dd-mono" dir="ltr">${esc(rev)}</span></div>`);
  }

  const encodedHost = encodeURIComponent(r.domain);
  const actionsHtml = isSuperadmin()
    ? `<div class="dd-actions">
        <a class="btn btn--primary dd-action-link" href="dns?q=${encodedHost}">${icon('i-route', 'icon-14')}<span>${esc(tr('Open in Routing', 'مشاهده در مسیریابی'))}</span></a>
        <a class="btn dd-action-link" href="logs#diag">${icon('i-activity', 'icon-14')}<span>${esc(t('detail.diagnostics'))}</span></a>
        <a class="btn dd-action-link" href="automation?domain=${encodedHost}">${icon('i-sliders', 'icon-14')}<span>${esc(t('nav.automation'))}</span></a>
      </div>`
    : '';

  return `<section class="${heroClass}" aria-label="${esc(tr('Why this route', 'چرا این مسیر انتخاب شده است'))}">
    <div class="dd-hero-top">
      <span class="dd-hero-label">${esc(tr('Why this route', 'چرا این مسیر انتخاب شده است'))}</span>
      <span class="dd-hero-meta">
        ${layerBadge(route?.layer)}
        ${rev ? `<span class="dd-rev dd-mono" dir="ltr">rev ${esc(rev)}</span>` : ''}
      </span>
    </div>
    <div class="dd-hero-headline">${esc(headline)}</div>
    <p class="dd-hero-summary">${esc(summary)}</p>
    ${ruleBlock}
    ${facts.length ? `<div class="dd-hero-facts">${facts.join('')}</div>` : ''}
    <p class="dd-hero-note">${esc(t('detail.route'))}</p>
    ${actionsHtml}
    ${isSuperadmin() && exactDomain(r.domain) ? `<button class="btn" type="button" id="dd-retest">${tr('Retest direct path', 'آزمون دوبارهٔ مسیر مستقیم')}</button>
      <div id="dd-check-result" role="status" class="dd-hero-note"></div>` : ''}
  </section>`;
}

function nodeChip(nodeId?: number, nodeName?: string): string {
  const hasId = typeof nodeId === 'number' && nodeId > 0;
  const label = nodeName || (hasId ? '#' + nodeId : t('detail.unknown'));
  if (hasId && isSuperadmin()) {
    return `<a class="dd-inline-link" href="nodes?node=${nodeId}">${esc(label)}</a>`;
  }
  return esc(label);
}

function renderTraffic(rows: Traffic[] | null | undefined, warnings: string[]): string {
  const trafficTruncated = warnings.includes('Traffic truncated');

  if (warnings.includes('Traffic unavailable') || !Array.isArray(rows)) {
    return `<section class="dd-section">
      <div class="dd-section-head">
        <h3 class="dd-section-title">${esc(t('detail.traffic'))}</h3>
        <span class="dd-badge dd-badge--error">${esc(translateWarning('Traffic unavailable'))}</span>
      </div>
      <div class="dd-banner dd-banner--partial" role="note">
        <p class="dd-banner-desc">${esc(tr('Traffic metrics could not be loaded for this domain.', 'بارگذاری آمار ترافیک برای این دامنه ممکن نشد.'))}</p>
      </div>
    </section>`;
  }

  if (!rows.length) {
    return `<section class="dd-section">
      <div class="dd-section-head">
        <h3 class="dd-section-title">${esc(t('detail.traffic'))}</h3>
        ${trafficTruncated ? `<span class="dd-badge dd-badge--warn">${esc(translateWarning('Traffic truncated'))}</span>` : ''}
      </div>
      <p class="dd-empty">${esc(trafficTruncated ? translateWarning('Traffic truncated') : t('detail.empty'))}</p>
    </section>`;
  }

  const parsed = rows.map(x => {
    const up = metricInt(x.up);
    const down = metricInt(x.down);
    const total = x.total === undefined ? addMetric(up, down) : metricInt(x.total);
    const conns = metricInt(x.conns);
    const l4 = metricInt(x.l4_samples);
    const avg = l4 === 0 && conns !== null && conns > 0 ? metricAvg(x.avg_bytes_per_conn) : null;
    return { x, up, down, total, conns, l4, avg };
  });

  let totalUp: number | null = 0;
  let totalDown: number | null = 0;
  let totalBytes: number | null = 0;
  let totalConns: number | null = 0;
  let totalL4: number | null = 0;
  for (const item of parsed) {
    totalUp = addMetric(totalUp, item.up);
    totalDown = addMetric(totalDown, item.down);
    totalBytes = addMetric(totalBytes, item.total);
    totalConns = addMetric(totalConns, item.conns);
    totalL4 = addMetric(totalL4, item.l4);
  }

  let splitBar = '';
  const nonZero = parsed
    .map((item, idx) => ({ x: item.x, idx, total: item.total }))
    .filter((item): item is { x: Traffic; idx: number; total: number } => item.total !== null && item.total > 0);
  if (!trafficTruncated && nonZero.length > 1 && totalBytes !== null && totalBytes > 0) {
    const denom = totalBytes;
    const segs = nonZero.map(({ x, idx, total }) => {
      const pct = Math.max(2, Math.round((total / denom) * 100));
      return `<i class="dd-split-seg dd-split-seg--${idx % 4}" style="width:${pct}%" title="${esc((x.group_name || '#' + x.group_id) + ' · #' + x.node_id + ': ' + bytes(total))}"></i>`;
    }).join('');
    splitBar = `<div class="dd-split-bar" aria-hidden="true">${segs}</div>`;
  }

  const list = parsed.map(({ x, up, down, conns, l4, avg }) => {
    const groupLabel = x.group_name ? `${esc(x.group_name)} <span class="dd-mono" dir="ltr">#${x.group_id}</span>` : `<span class="dd-mono" dir="ltr">#${x.group_id}</span>`;
    const flags: string[] = [];
    if (x.via_xray) flags.push(`<span class="dd-badge dd-badge--accent">${esc(t('analytics.via_xray'))}</span>`);
    if (x.bypassed) flags.push(`<span class="dd-badge dd-badge--ok">${esc(t('analytics.bypassed'))}</span>`);
    if (x.probe_status) flags.push(`<span class="dd-badge ${probeTone(x.probe_status)}">${esc(probeLabel(x.probe_status))}</span>`);
    const avgPart = avg !== null
      ? `<span>${esc(tr('Avg/conn', 'میانگین/اتصال'))}: <bdi class="dd-mono" dir="ltr">${esc(bytes(avg))}</bdi></span>`
      : '';
    return `<li class="dd-traffic-row">
      <div class="dd-traffic-top">
        <div class="dd-traffic-id">
          <span>${esc(t('detail.field_group_id'))}: ${groupLabel}</span>
          <span>·</span>
          <span>${esc(t('detail.field_node_id'))}: ${nodeChip(x.node_id)}</span>
        </div>
        ${flags.length ? `<div class="dd-head-badges">${flags.join('')}</div>` : ''}
      </div>
      <div class="dd-traffic-stats">
        <span class="dd-mono" dir="ltr">↓ ${esc(fmtBytes(down))} · ↑ ${esc(fmtBytes(up))}</span>
        <span>${esc(t('detail.connections'))}: <bdi class="dd-mono" dir="ltr">${esc(fmtCount(conns))}</bdi></span>
        <span>L4: <bdi class="dd-mono" dir="ltr">${esc(fmtCount(l4))}</bdi></span>
        ${avgPart}
      </div>
    </li>`;
  }).join('');

  const partialTag = trafficTruncated
    ? `<span class="dd-scope-hint is-scoped">${esc(tr('Partial (truncated)', 'ناقص (بریده‌شده)'))}</span>`
    : '';
  const metricCard = (label: string, valueHtml: string) =>
    `<div class="dd-metric"${trafficTruncated ? ` title="${esc(translateWarning('Traffic truncated'))}"` : ''}>`
    + `<span class="dd-metric-k">${esc(label)}</span>`
    + `<span class="dd-metric-v dd-mono" dir="ltr">${valueHtml}</span>`
    + partialTag
    + `</div>`;
  const totalDownHtml = totalDown === null ? '—' : `↓ ${esc(bytes(totalDown))}`;
  const totalUpHtml = totalUp === null ? '—' : `↑ ${esc(bytes(totalUp))}`;
  const totalL4Html = totalL4 === null ? ' · L4 —' : totalL4 > 0 ? ' · L4 ' + esc(fmt(totalL4)) : '';
  const totalConnsHtml = `${esc(fmtCount(totalConns))}${totalL4Html}`;

  return `<section class="dd-section">
    <div class="dd-section-head">
      <h3 class="dd-section-title">${esc(t('detail.traffic'))}</h3>
      <span class="dd-head-badges">
        ${trafficTruncated ? `<span class="dd-badge dd-badge--warn">${esc(translateWarning('Traffic truncated'))}</span>` : ''}
        <span class="dd-section-count">${rows.length}${trafficTruncated ? '+' : ''}</span>
      </span>
    </div>
    ${trafficTruncated ? `<p class="dd-scope-hint is-scoped">${esc(tr('Traffic rows were truncated; totals below cover loaded rows only.', 'ردیف‌های ترافیک بریده شده‌اند؛ مجموع‌های زیر فقط شامل ردیف‌های بارگذاری‌شده هستند.'))}</p>` : ''}
    <div class="dd-metrics-grid">
      ${metricCard(t('analytics.total'), esc(fmtBytes(totalBytes)))}
      ${metricCard(t('analytics.down'), totalDownHtml)}
      ${metricCard(t('analytics.up'), totalUpHtml)}
      ${metricCard(t('detail.connections'), totalConnsHtml)}
    </div>
    ${splitBar}
    <ul class="dd-list">${list}</ul>
  </section>`;
}

function renderDiagnostics(items: Diagnostic[]): string {
  if (!items.length) {
    return `<section class="dd-section">
      <div class="dd-section-head"><h3 class="dd-section-title">${esc(t('detail.diagnostics'))}</h3></div>
      <p class="dd-empty">${esc(t('detail.empty'))}</p>
    </section>`;
  }

  const actions = ['none', 'observe', 'inspect_node', 'inspect_logs', 'inspect_l7_failure', 'investigate_protocol', 'review_cdn_bypass'];
  const list = items.map(x => {
    const gid = x.group_id || x.scope?.group_id || 0;
    const nid = x.node_id || x.scope?.node_id || 0;
    const group = x.group_name || (gid ? '#' + gid : t('detail.unknown'));
    const logsComplete = x.coverage?.log_ingestion === 'complete' && ['local', 'complete'].includes(x.coverage?.node_telemetry || '');
    const activeComplete = x.coverage?.active_l7 === 'complete';
    const count = (value: number | null | undefined, complete: boolean) => (complete && value != null && Number.isFinite(value) ? String(value) : t('detail.unknown'));
    const action = x.recommendation?.action;
    const actionLabel = action ? (actions.includes(action) ? t('detail.recommendation_' + action) : action) : t('detail.unknown');
    const cat = categoryMeta(x.category);

    const covChips: string[] = [];
    if (x.coverage?.log_ingestion) {
      const m = coverageStatusMeta(x.coverage.log_ingestion);
      covChips.push(`<span class="dd-cov-chip ${m.tone}">${esc(tr('Logs', 'گزارش‌ها'))}: <strong>${esc(m.label)}</strong></span>`);
    }
    if (x.coverage?.node_telemetry) {
      const m = coverageStatusMeta(x.coverage.node_telemetry);
      covChips.push(`<span class="dd-cov-chip ${m.tone}">${esc(tr('Node telemetry', 'تله‌متری نود'))}: <strong>${esc(m.label)}</strong></span>`);
    }
    if (x.coverage?.active_l7) {
      const m = coverageStatusMeta(x.coverage.active_l7);
      covChips.push(`<span class="dd-cov-chip ${m.tone}">${esc(tr('Active L7', 'L7 فعال'))}: <strong>${esc(m.label)}</strong></span>`);
    }
    const gaps = (x.coverage?.gaps || []).filter(Boolean);
    const coverageHtml = (covChips.length || gaps.length)
      ? `<div class="dd-coverage">
          ${covChips.length ? `<div class="dd-coverage-row">${covChips.join('')}</div>` : ''}
          ${gaps.length ? `<div class="dd-kv-item"><span class="dd-kv-k">${esc(t('detail.gaps'))}</span><ul class="dd-warning-list">${gaps.map(g => `<li class="dd-warning-chip">${esc(coverageGapLabel(g))}</li>`).join('')}</ul></div>` : ''}
        </div>`
      : '';

    let recLink = '';
    if (isSuperadmin()) {
      if (action === 'inspect_node' && nid > 0) {
        recLink = `<a class="dd-inline-link" href="nodes?node=${nid}">${esc(t('nav.nodes'))}</a>`;
      } else if (action === 'inspect_logs' || action === 'inspect_l7_failure') {
        recLink = `<a class="dd-inline-link" href="logs#diag">${esc(t('nav.logs'))}</a>`;
      }
    }

    return `<li class="dd-diag-card">
      <div class="dd-diag-head">
        <span class="dd-badge ${cat.tone}">${esc(cat.label)}</span>
        <span class="dd-badge dd-badge--off">${esc(t('detail.confidence'))}: ${esc(confidenceLabel(x.confidence))}</span>
        ${layerBadge(x.layer)}
        ${x.probe_status ? `<span class="dd-badge ${probeTone(x.probe_status)}">${esc(probeLabel(x.probe_status))}</span>` : ''}
      </div>
      <div class="dd-kv-grid">
        <div class="dd-kv-item"><span class="dd-kv-k">${esc(t('detail.field_client'))}</span><span class="dd-kv-v">${x.scope?.client ? `<bdi class="dd-mono" dir="ltr">${esc(x.scope.client)}</bdi>` : esc(t('detail.unknown'))}</span></div>
        <div class="dd-kv-item"><span class="dd-kv-k">${esc(t('detail.field_group_id'))}</span><span class="dd-kv-v">${esc(group)}</span></div>
        <div class="dd-kv-item"><span class="dd-kv-k">${esc(t('detail.field_node_id'))}</span><span class="dd-kv-v">${nodeChip(nid || undefined, x.node_name)}</span></div>
        <div class="dd-kv-item"><span class="dd-kv-k">${esc(t('detail.cdn'))}</span><span class="dd-kv-v">${esc(t(x.cdn_suspect == null ? 'detail.unknown' : x.cdn_suspect ? 'detail.yes' : 'detail.no'))}</span></div>
        <div class="dd-kv-item"><span class="dd-kv-k">${esc(t('detail.l7_completed'))}</span><span class="dd-kv-v dd-mono" dir="ltr">${esc(count(x.l7_conns, logsComplete))}</span></div>
        <div class="dd-kv-item"><span class="dd-kv-k">${esc(t('detail.l7_failed'))}</span><span class="dd-kv-v dd-mono" dir="ltr">${esc(count(x.l7_failed, logsComplete))}</span></div>
        <div class="dd-kv-item"><span class="dd-kv-k">${esc(t('detail.l7_active'))}</span><span class="dd-kv-v dd-mono" dir="ltr">${esc(count(x.l7_active_conns, activeComplete))}</span></div>
        <div class="dd-kv-item"><span class="dd-kv-k">${esc(t('detail.probe'))}</span><span class="dd-kv-v">${esc(probeLabel(x.probe_status) || t('detail.unknown'))}</span></div>
      </div>
      ${coverageHtml}
      <div class="dd-rec-box">
        <div class="dd-rec-title">
          <span>${esc(t('detail.recommendation'))}: ${esc(actionLabel)}</span>
          ${recLink}
        </div>
        ${x.recommendation?.reason ? `<p class="dd-rec-detail"><strong>${esc(t('detail.reason'))}:</strong> ${esc(x.recommendation.reason)}</p>` : ''}
        ${x.note ? `<p class="dd-rec-detail"><strong>${esc(t('detail.note'))}:</strong> ${esc(x.note)}</p>` : ''}
      </div>
    </li>`;
  }).join('');

  return `<section class="dd-section">
    <div class="dd-section-head">
      <h3 class="dd-section-title">${esc(t('detail.diagnostics'))}</h3>
      <span class="dd-section-count">${items.length}</span>
    </div>
    <ul class="dd-list">${list}</ul>
  </section>`;
}

function renderEvents(events: DomainEvent[]): string {
  const fields: (keyof DomainEvent)[] = ['client', 'group_id', 'node_id', 'layer', 'qtype', 'rcode', 'answer', 'result', 'up', 'down', 'actor', 'action', 'operation_id', 'pattern', 'status'];
  const monoFields = new Set<keyof DomainEvent>(['client', 'group_id', 'node_id', 'layer', 'qtype', 'rcode', 'answer', 'up', 'down', 'operation_id', 'pattern']);

  const list = events.map(x => {
    const kindTone = x.kind === 'dns'
      ? 'dd-badge--accent'
      : x.kind === 'connection'
        ? 'dd-badge--info'
        : x.kind === 'probe'
          ? 'dd-badge--warn'
          : x.kind === 'decision'
            ? 'dd-badge--l4'
            : 'dd-badge--off';
    const cardTone = ['dns', 'connection', 'probe', 'decision'].includes(x.kind) ? ` dd-event-card--${x.kind}` : '';
    const kindLabel = t(x.kind === 'decision' ? 'detail.historical_decision' : 'detail.kind_' + x.kind);

    const chips = fields
      .filter(k => x[k] !== undefined && x[k] !== null && x[k] !== '')
      .map(k => {
        const raw = x[k];
        let valHtml = esc(raw);
        let titleAttr = '';
        if ((k === 'up' || k === 'down') && typeof raw === 'number' && Number.isFinite(raw) && raw >= 0) {
          valHtml = esc(bytes(raw));
          titleAttr = ` title="${esc(raw + ' B')}"`;
        } else if (k === 'status' && x.kind === 'probe' && typeof raw === 'string') {
          valHtml = esc(probeLabel(raw) || raw);
        }
        const valueWrap = monoFields.has(k)
          ? `<bdi class="dd-event-field-v dd-mono" dir="ltr">${valHtml}</bdi>`
          : `<span class="dd-event-field-v">${valHtml}</span>`;
        return `<span class="dd-event-field"${titleAttr}><span class="dd-event-field-k">${esc(t('detail.field_' + k))}:</span> ${valueWrap}</span>`;
      }).join('');

    return `<li class="dd-event-card${cardTone}">
      <div class="dd-event-head">
        <span class="dd-badge ${kindTone}">${esc(kindLabel)}</span>
        <span class="dd-event-ts dd-mono" dir="ltr">${esc(formatTs(x.ts))}</span>
      </div>
      ${chips ? `<div class="dd-event-fields">${chips}</div>` : ''}
    </li>`;
  }).join('');

  return `<section class="dd-section">
    <div class="dd-section-head">
      <h3 class="dd-section-title">${esc(t('detail.history'))}</h3>
      ${events.length ? `<span class="dd-section-count">${events.length}</span>` : ''}
    </div>
    <p class="dd-history-hint">${esc(t('detail.history_hint'))}</p>
    ${list ? `<ul class="dd-list">${list}</ul>` : `<p class="dd-empty">${esc(t('detail.empty'))}</p>`}
  </section>`;
}

function render(r: DomainDetailResult) {
  loadState = 'ready';
  updateTitleHost(r.domain);

  const rev = readRevision(r);
  const headBadges: string[] = [];
  if (r.route?.layer) headBadges.push(layerBadge(r.route.layer));
  if (r.stale) headBadges.push(`<span class="dd-badge dd-badge--warn">${esc(t('detail.stale'))}</span>`);
  if (r.partial) headBadges.push(`<span class="dd-badge dd-badge--error">${esc(t('detail.partial'))}</span>`);
  el('head-badges').innerHTML = headBadges.join('');

  const checkedText = formatTs(r.checked_at);
  const metaParts: string[] = [`<span>${esc(t('detail.checked'))}: <bdi class="dd-mono" dir="ltr">${esc(checkedText)}</bdi></span>`];
  if (rev) metaParts.push(`<span class="dd-mono" dir="ltr">rev ${esc(rev)}</span>`);
  el('head-meta').innerHTML = metaParts.join('<span>·</span>');

  const warnings = (r.warnings || []).filter(Boolean);
  el('content').innerHTML = renderStatusBanners(r)
    + renderHero(r, rev)
    + renderTraffic(r.traffic, warnings)
    + renderDiagnostics(r.diagnostics || [])
    + renderEvents(r.events || []);

  el<HTMLButtonElement>('prev').disabled = offset === 0;
  el<HTMLButtonElement>('next').disabled = !r.has_more;
  el('page').textContent = `${offset + (r.events?.length ? 1 : 0)}–${offset + (r.events?.length || 0)}`;

  const notices = [
    r.stale ? t('detail.stale') : '',
    r.partial ? t('detail.partial') : '',
    ...(r.warnings || []).map(translateWarning),
  ].filter(Boolean);
  setStateText('ready', [t('detail.checked') + ': ' + checkedText, ...notices].join(' · '));
}

async function load() {
  const domain = el<HTMLInputElement>('domain').value.trim();
  updateTitleHost(domain);
  updateScopeHintHighlight();
  if (!exactDomain(domain)) {
    loadState = 'invalid';
    lastError = '';
    setStateText('error', t('detail.invalid'));
    return;
  }
  const seq = ++sequence;
  const params = new URLSearchParams({
    domain,
    kind: el<HTMLSelectElement>('kind').value,
    group_id: el<HTMLInputElement>('group').value || '0',
    node_id: el<HTMLInputElement>('node').value || '0',
    limit: String(limit),
    offset: String(offset),
  });
  loadState = 'loading';
  lastError = '';
  setStateText('loading', t('detail.loading'));
  el<HTMLButtonElement>('prev').disabled = true;
  el<HTMLButtonElement>('next').disabled = true;
  try {
    const result = await get<DomainDetailResult>('domains/detail?' + params);
    if (seq !== sequence || !dialog?.open) return;
    latest = result;
    render(result);
  } catch (error) {
    if (seq !== sequence || !dialog?.open) return;
    latest = undefined;
    loadState = 'error';
    lastError = error instanceof Error ? error.message : String(error);
    resetRenderedContent();
    setStateText('error', t('detail.error') + ': ' + lastError);
  }
}

export function openDomainDetail(domain: string, group = 0, node = 0) {
  if (!isSuperadmin()) return;
  if (!exactDomain(domain)) return;
  if (!dialog) dialog = makeDialog();
  syncDir();
  if (!dialog.open) {
    opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  }
  el<HTMLInputElement>('domain').value = domain;
  el<HTMLSelectElement>('kind').value = '';
  el<HTMLInputElement>('group').value = String(group || 0);
  el<HTMLInputElement>('node').value = String(node || 0);
  offset = 0;
  latest = undefined;
  loadState = 'idle';
  lastError = '';
  updateTitleHost(domain);
  updateScopeHintHighlight();
  resetRenderedContent();
  if (!dialog.open) {
    dialog.showModal();
    el('close').focus({ preventScroll: true });
  }
  void load();
}

document.addEventListener('click', e => {
  const button = (e.target as HTMLElement).closest<HTMLElement>('[data-domain-detail]');
  if (button) {
    e.preventDefault();
    e.stopPropagation();
    openDomainDetail(button.dataset.domainDetail || '', +(button.dataset.detailGroup || 0), +(button.dataset.detailNode || 0));
  }
}, true);
