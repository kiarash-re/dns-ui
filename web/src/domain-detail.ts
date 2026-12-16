import { bytes, currentUser, dateTime, esc, get } from './common';
import { applyI18n, t } from './i18n';

export interface DomainEvent {
  kind: string; ts: number; client?: string; group_id?: number; node_id?: number; layer?: string;
  qtype?: number; rcode?: number; answer?: string; result?: string; up?: number; down?: number;
  actor?: string; action?: string; operation_id?: string; pattern?: string; status?: string;
}
interface Traffic { group_id: number; node_id: number; up: number; down: number; conns: number; l4_samples: number; probe_status?: string }
interface Diagnostic {
  category: string; group_id?: number; group_name?: string; node_id?: number; node_name?: string;
  layer?: string; confidence: string; cdn_suspect?: boolean; probe_status?: string; note?: string;
  l7_conns?: number; l7_failed?: number; l7_active_conns?: number;
  scope?: { client?: string; group_id?: number; node_id?: number };
  coverage?: { gaps?: string[]; active_l7?: string; log_ingestion?: string; node_telemetry?: string };
  recommendation?: { action: string; reason?: string };
}
interface Route { group_id: number; group_name: string; layer: string; rules: string[] }
export interface DomainDetailResult {
  domain: string; checked_at: number; partial: boolean; stale: boolean; warnings: string[];
  limit: number; offset: number; has_more: boolean; events: DomainEvent[]; traffic: Traffic[]; diagnostics: Diagnostic[]; route: Route | null;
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
  if (!exactDomain(domain) || (currentUser()?.role && currentUser()?.role !== 'superadmin')) return esc(domain);
  return `<button type="button" class="btn" data-domain-detail="${esc(domain)}" data-detail-group="${group || 0}" data-detail-node="${node || 0}">${esc(domain)}</button>`;
}
export function probeLabel(status?: string): string {
  const key = (status || '').toLowerCase();
  return ['open', 'degraded_direct', 'sanctioned', 'filtered', 'non_http', 'inconclusive'].includes(key) ? t('detail.probe_' + key) : status || '';
}

let dialog: HTMLDialogElement | undefined;
let sequence = 0;
let offset = 0;
let latest: DomainDetailResult | undefined;
let opener: HTMLElement | null = null;
const limit = 25;
const el = <T extends HTMLElement>(id: string) => dialog!.querySelector<T>('#dd-' + id)!;
function makeDialog(): HTMLDialogElement {
  const d = document.createElement('dialog');
  d.setAttribute('aria-labelledby', 'dd-title');
  d.style.cssText = 'width:min(960px,95vw);max-height:90vh;overflow:auto;background:var(--surface, var(--bg));color:var(--text);border:1px solid var(--border);border-radius:12px;padding:20px';
  d.innerHTML = `<form id="dd-form"><h2 id="dd-title" data-i18n="detail.title"></h2>
    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:end">
      <label><span data-i18n="detail.domain"></span><br><input id="dd-domain" class="input" required dir="ltr"></label>
      <label><span data-i18n="detail.kind"></span><br><select id="dd-kind" class="select"><option value="" data-i18n="detail.all"></option><option value="dns">DNS</option><option value="connection" data-i18n="detail.connection"></option><option value="probe" data-i18n="detail.probe"></option><option value="decision" data-i18n="detail.decision"></option></select></label>
      <label><span data-i18n="detail.group"></span><br><input id="dd-group" class="input" type="number" min="0" style="width:90px"></label>
      <label><span data-i18n="detail.node"></span><br><input id="dd-node" class="input" type="number" min="0" style="width:90px"></label>
      <button class="btn btn--primary" data-i18n="detail.search"></button><button type="button" class="btn" id="dd-refresh" data-i18n="detail.refresh"></button><button type="button" class="btn" id="dd-close" data-i18n="detail.close"></button>
    </div><p data-i18n="detail.scope_hint"></p></form><p id="dd-state" role="status" aria-live="polite"></p><div id="dd-content"></div>
    <div style="display:flex;gap:8px;align-items:center"><button type="button" class="btn" id="dd-prev" data-i18n="detail.prev"></button><span id="dd-page"></span><button type="button" class="btn" id="dd-next" data-i18n="detail.next"></button></div>`;
  document.body.appendChild(d);
  d.querySelector<HTMLFormElement>('#dd-form')!.addEventListener('submit', e => { e.preventDefault(); offset = 0; void load(); });
  for (const id of ['domain', 'kind', 'group', 'node']) d.querySelector('#dd-' + id)!.addEventListener('input', () => { sequence++; offset = 0; latest = undefined; el('content').innerHTML = ''; el('page').textContent = ''; el('state').textContent = ''; el<HTMLButtonElement>('prev').disabled = true; el<HTMLButtonElement>('next').disabled = true; });
  d.querySelector('#dd-refresh')!.addEventListener('click', () => void load());
  d.querySelector('#dd-close')!.addEventListener('click', () => d.close());
  d.querySelector('#dd-prev')!.addEventListener('click', () => { offset = Math.max(0, offset - limit); void load(); });
  d.querySelector('#dd-next')!.addEventListener('click', () => { if (latest?.has_more) { offset += limit; void load(); } });
  d.addEventListener('close', () => { sequence++; opener?.focus(); });
  window.addEventListener('dns-ui:lang', () => { applyI18n(d); if (latest) render(latest); });
  applyI18n(d);
  return d;
}
function render(r: DomainDetailResult) {
  const row = (label: string, value: unknown) => `<div><b>${esc(label)}:</b> ${esc(value ?? '—')}</div>`;
  const section = (key: string, html: string) => `<section><h3>${esc(t('detail.' + key))}</h3>${html || `<p>${esc(t('detail.empty'))}</p>`}</section>`;
  const route = r.route ? row(t('detail.group'), r.route.group_name || (r.route.group_id ? '#' + r.route.group_id : '—')) + row(t('detail.layer'), r.route.layer) + row(t('detail.rules'), (r.route.rules || []).join(', ') || '—') : '';
  const traffic = (r.traffic || []).map(x => `<li>${esc(t('detail.group'))} #${x.group_id} · ${esc(t('detail.node'))} #${x.node_id} · ↑ ${esc(bytes(x.up))} / ↓ ${esc(bytes(x.down))} · ${esc(t('detail.connections'))}: ${x.conns} · L4: ${x.l4_samples} · ${esc(probeLabel(x.probe_status))}</li>`).join('');
  const diagnostics = (r.diagnostics || []).map(x => {
    const group = x.group_name || (x.group_id || x.scope?.group_id ? '#' + (x.group_id || x.scope?.group_id) : t('detail.unknown'));
    const node = x.node_name || (x.node_id || x.scope?.node_id ? '#' + (x.node_id || x.scope?.node_id) : t('detail.unknown'));
    const logsComplete = x.coverage?.log_ingestion === 'complete' && ['local', 'complete'].includes(x.coverage?.node_telemetry || '');
    const activeComplete = x.coverage?.active_l7 === 'complete';
    const count = (value: number | undefined, complete: boolean) => complete && value !== undefined ? String(value) : t('detail.unknown');
    const action = x.recommendation?.action;
    const actions = ['none', 'observe', 'inspect_node', 'inspect_logs', 'inspect_l7_failure', 'investigate_protocol', 'review_cdn_bypass'];
    const actionLabel = action ? (actions.includes(action) ? t('detail.recommendation_' + action) : action) : t('detail.unknown');
    return `<li style="margin-bottom:1em">`
      + row(t('detail.field_client'), x.scope?.client || t('detail.unknown'))
      + row(t('detail.field_group_id'), group) + row(t('detail.field_node_id'), node)
      + row(t('detail.layer'), x.layer || t('detail.unknown')) + row(t('detail.classification'), x.category)
      + row(t('detail.confidence'), x.confidence)
      + row(t('detail.l7_completed'), count(x.l7_conns, logsComplete))
      + row(t('detail.l7_failed'), count(x.l7_failed, logsComplete))
      + row(t('detail.l7_active'), count(x.l7_active_conns, activeComplete))
      + row(t('detail.cdn'), t(x.cdn_suspect === undefined ? 'detail.unknown' : x.cdn_suspect ? 'detail.yes' : 'detail.no'))
      + row(t('detail.probe'), probeLabel(x.probe_status) || t('detail.unknown'))
      + row(t('detail.recommendation'), actionLabel)
      + (x.recommendation?.reason ? row(t('detail.reason'), x.recommendation.reason) : '')
      + (x.note ? row(t('detail.note'), x.note) : '')
      + (x.coverage?.gaps?.length ? row(t('detail.gaps'), x.coverage.gaps.join(', ')) : '') + '</li>';
  }).join('');
  const events = (r.events || []).map(x => {
    const fields: (keyof DomainEvent)[] = ['client', 'group_id', 'node_id', 'layer', 'qtype', 'rcode', 'answer', 'result', 'up', 'down', 'actor', 'action', 'operation_id', 'pattern', 'status'];
    return `<li><b>${esc(dateTime(x.ts))} · ${esc(t(x.kind === 'decision' ? 'detail.historical_decision' : 'detail.kind_' + x.kind))}</b> ${fields.filter(k => x[k] !== undefined && x[k] !== '').map(k => `${esc(t('detail.field_' + k))}: ${esc(x[k])}`).join(' · ')}</li>`;
  }).join('');
  el('content').innerHTML = (currentUser()?.role==='superadmin' ? `<a class="btn" href="automation?domain=${encodeURIComponent(r.domain)}">${esc(t('nav.automation'))}</a>` : '') + section('route', route) + section('traffic', traffic && `<ul>${traffic}</ul>`) + section('diagnostics', diagnostics && `<ul>${diagnostics}</ul>`) + section('history', `<p>${esc(t('detail.history_hint'))}</p>` + (events ? `<ul>${events}</ul>` : `<p>${esc(t('detail.empty'))}</p>`));
  el<HTMLButtonElement>('prev').disabled = offset === 0;
  el<HTMLButtonElement>('next').disabled = !r.has_more;
  el('page').textContent = `${offset + (r.events?.length ? 1 : 0)}–${offset + (r.events?.length || 0)}`;
  const notices = [r.partial ? t('detail.partial') : '', r.stale ? t('detail.stale') : '', ...(r.warnings || []).map(message => {
    const key = "detail.warning." + message;
    const translated = t(key);
    return translated === key ? message : translated;
  })].filter(Boolean);
  el('state').textContent = [t('detail.checked') + ': ' + (r.checked_at ? dateTime(r.checked_at < 1e12 ? r.checked_at * 1000 : r.checked_at) : '—'), ...notices].join(' · ');
}
async function load() {
  const domain = el<HTMLInputElement>('domain').value.trim();
  if (!exactDomain(domain)) { el('state').textContent = t('detail.invalid'); return; }
  const seq = ++sequence;
  const params = new URLSearchParams({ domain, kind: el<HTMLSelectElement>('kind').value, group_id: el<HTMLInputElement>('group').value || '0', node_id: el<HTMLInputElement>('node').value || '0', limit: String(limit), offset: String(offset) });
  el('state').textContent = t('detail.loading');
  el<HTMLButtonElement>('prev').disabled = true; el<HTMLButtonElement>('next').disabled = true;
  try {
    const result = await get<DomainDetailResult>('domains/detail?' + params);
    if (seq !== sequence || !dialog?.open) return;
    latest = result; render(result);
  } catch (error) {
    if (seq !== sequence || !dialog?.open) return;
    latest = undefined; el('content').innerHTML = ''; el('page').textContent = '';
    el('state').textContent = t('detail.error') + ': ' + (error instanceof Error ? error.message : String(error));
  }
}
export function openDomainDetail(domain: string, group = 0, node = 0) {
  if (currentUser()?.role && currentUser()?.role !== 'superadmin') return;
  if (!exactDomain(domain)) return;
  if (!dialog) dialog = makeDialog();
  opener = document.activeElement as HTMLElement;
  el<HTMLInputElement>('domain').value = domain;
  el<HTMLSelectElement>('kind').value = '';
  el<HTMLInputElement>('group').value = String(group || 0); el<HTMLInputElement>('node').value = String(node || 0);
  offset = 0; latest = undefined; el('content').innerHTML = ''; el('page').textContent = '';
  if (!dialog.open) dialog.showModal();
  void load();
}
document.addEventListener('click', e => {
  const button = (e.target as HTMLElement).closest<HTMLElement>('[data-domain-detail]');
  if (button) { e.preventDefault(); e.stopPropagation(); openDomainDetail(button.dataset.domainDetail || '', +(button.dataset.detailGroup || 0), +(button.dataset.detailNode || 0)); }
}, true);
