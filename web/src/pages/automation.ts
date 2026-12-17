import { $, ApiError, dateTime, esc, isSuperadmin, start } from '../common';
import { automation, type AutomationCommand, type AutomationConfig, type AutomationGroup, type AutomationQuery, type AutomationRecord, type AutomationStatus } from '../automation';
import { domainDetailButton } from '../domain-detail';
import { newOperationId, type EffectiveRoute } from '../policy-review';
import { t, getLang } from '../i18n';

type Kind = 'recommendations' | 'active' | 'history';
const L = (k: string) => t('automation.' + k);
const uiText = {
  dirty: ['Unsaved changes', 'تغییرات ذخیره‌نشده'], saved_state: ['Saved', 'ذخیره‌شده'], discard: ['Discard draft', 'لغو پیش‌نویس'],
  previous: ['Previous', 'قبلی'], current: ['New', 'جدید'], overrides: ['Group overrides', 'تنظیمات اختصاصی گروه'], version: ['Version', 'نسخه'],
} as const;
const U = (k: keyof typeof uiText) => uiText[k][getLang() === 'fa' ? 1 : 0];
const input = (id: string) => $<HTMLInputElement>('a-' + id);
const select = (id: string) => $<HTMLSelectElement>('a-' + id);
let savedConfig: AutomationConfig | null = null, draftConfig: AutomationConfig | null = null;
let status: AutomationStatus | null = null, records: AutomationRecord[] = [];
let offset = 0, total = 0, sequence = 0, configGroup = '';
const limit = 25;
const date = (n: number) => n ? dateTime(n) : L('never');
const yes = (b: boolean) => L(b ? 'yes' : 'no');
const boolFields = ['allow_exclude', 'allow_add', 'allow_move', 'notify'] as const;
const numFields = ['min_observations', 'interval_minutes', 'window_minutes', 'valid_minutes', 'cooldown_minutes', 'temporary_minutes', 'hourly_limit', 'active_limit', 'post_check_minutes'] as const;
const modes = ['off', 'observe', 'dry_run', 'manual', 'auto'] as const;
const showError = (err: unknown) => { $('a-status').textContent = err instanceof ApiError && err.status === 409 ? L('conflict') : L('error') + ': ' + (err instanceof Error ? err.message : String(err)); };
const query = (): AutomationQuery => ({ domain: input('domain').value.trim(), state: input('state').value.trim(), group_id: Number(input('group').value) || 0, node_id: Number(input('node').value) || 0, limit, offset });
const kind = () => select('kind').value as Kind;
const hashKind = (): Kind | null => { const h = location.hash.slice(1).toLowerCase(); return h === 'recommendations' || h === 'active' || h === 'history' ? h : null; };
const canRollback = (r: AutomationRecord) => !!(r.owned && !r.rollback_id && ['applied', 'partial'].includes(r.state));
const cloneConfig = (c: AutomationConfig): AutomationConfig => ({ ...c, default: { ...c.default }, groups: Object.fromEntries(Object.entries(c.groups || {}).map(([k, v]) => [k, { ...v }])) });
const configKey = (c: AutomationConfig) => JSON.stringify({ version: c.version, emergency: c.emergency, global_hourly_limit: c.global_hourly_limit, scan_minutes: c.scan_minutes, default: c.default, groups: Object.fromEntries(Object.keys(c.groups || {}).sort().map(k => [k, c.groups[k]])) });
const isDirty = () => !!(savedConfig && draftConfig && configKey(savedConfig) !== configKey(draftConfig));

function drawOverview() {
  if (!status || !savedConfig) return;
  const values: [string, string | number][] = [
    [L('mode'), L(savedConfig.default.mode)], [L('emergency'), yes(savedConfig.emergency)], [L('health'), L(status.healthy ? 'healthy' : 'unhealthy')], [L('last_evaluation'), date(status.last_evaluation)],
    [L('pending'), status.pending], [L('active'), status.active], [L('failures'), status.failed], [L('rollbacks'), status.rollbacks],
    [L('global_hourly_limit'), savedConfig.global_hourly_limit], [L('hourly_limit'), savedConfig.default.hourly_limit], [L('active_limit'), savedConfig.default.active_limit],
    [L('scan_minutes'), `${savedConfig.scan_minutes} ${L('minutes')}`], [U('overrides'), Object.keys(savedConfig.groups).length], [U('version'), `v${savedConfig.version}`],
  ];
  $('a-overview').innerHTML = values.map(([label, v]) => `<div class="a-stat"><b>${esc(label)}</b><div dir="auto">${esc(v)}</div></div>`).join('');
}
function groupFields(g: AutomationGroup) {
  return `<label><span>${esc(L('mode'))}</span><select class="select" id="a-c-mode">${modes.map(m => `<option value="${m}"${g.mode === m ? ' selected' : ''}>${esc(L(m))}</option>`).join('')}</select></label>` + boolFields.map(k => `<label class="a-toggle"><input type="checkbox" id="a-c-${k}" ${g[k] ? 'checked' : ''}><span>${esc(L(k))}</span></label>`).join('') + numFields.map(k => `<label><span>${esc(L(k))}</span><input class="input" type="number" min="0" required id="a-c-${k}" value="${g[k]}"></label>`).join('');
}
function readGroup(): AutomationGroup {
  const g = { mode: select('c-mode').value } as AutomationGroup;
  boolFields.forEach(k => { g[k] = input('c-' + k).checked; });
  numFields.forEach(k => { g[k] = Number(input('c-' + k).value); });
  return g;
}
function captureDraft(forceGroup = false) {
  if (!draftConfig || !input('c-emergency')) return;
  draftConfig.emergency = input('c-emergency').checked;
  draftConfig.global_hourly_limit = Number(input('c-global_hourly_limit').value);
  draftConfig.scan_minutes = Number(input('c-scan_minutes').value);
  if (configGroup) { if (forceGroup || draftConfig.groups[configGroup]) draftConfig.groups[configGroup] = readGroup(); } else draftConfig.default = readGroup();
}
function drawConfigState() {
  if (!savedConfig || !draftConfig) return;
  const dirty = isDirty(), form = $('a-config');
  form.dataset.dirty = String(dirty); form.classList.toggle('is-dirty', dirty);
  let el = document.getElementById('a-config-state');
  if (!el) {
    el = document.createElement('div'); el.id = 'a-config-state'; el.className = 'a-config-state'; el.setAttribute('role', 'status'); el.setAttribute('aria-live', 'polite');
    form.insertBefore(el, $('a-config-fields'));
  }
  const limits = `${savedConfig.global_hourly_limit}/${savedConfig.default.hourly_limit}/${savedConfig.default.active_limit}`;
  const stateKey = `${getLang()}|${dirty}|${savedConfig.version}|${savedConfig.default.mode}|${limits}`;
  if (el.dataset.key !== stateKey) {
    el.dataset.key = stateKey;
    el.innerHTML = `<span class="a-badge ${dirty ? 'a-badge--dirty' : 'a-badge--saved'}">${esc(dirty ? U('dirty') : U('saved_state'))}</span><span class="a-config-summary">${esc(U('saved_state'))} <span dir="ltr">v${savedConfig.version}</span> · ${esc(L(savedConfig.default.mode))} · <span dir="ltr">${esc(limits)}</span></span>${dirty ? `<button type="button" class="btn a-discard" id="a-discard">${esc(U('discard'))}</button>` : ''}`;
  }
  const removeBtn = document.getElementById('a-remove-group') as HTMLButtonElement | null;
  if (removeBtn) removeBtn.hidden = !(configGroup && draftConfig.groups[configGroup]);
}
function drawConfig() {
  if (!draftConfig || !savedConfig) return;
  const g = configGroup ? (draftConfig.groups[configGroup] || draftConfig.default) : draftConfig.default;
  $('a-config-fields').innerHTML = `<label class="a-toggle"><input id="a-c-emergency" type="checkbox" ${draftConfig.emergency ? 'checked' : ''}><span>${esc(L('emergency'))}</span></label><label><span>${esc(L('global_hourly_limit'))}</span><input class="input" id="a-c-global_hourly_limit" type="number" min="0" required value="${draftConfig.global_hourly_limit}"></label><label><span>${esc(L('scan_minutes'))}</span><input class="input" id="a-c-scan_minutes" type="number" min="0" required value="${draftConfig.scan_minutes}"></label><label><span>${esc(L('group_settings'))}</span><input class="input" type="number" min="1" id="a-config-group" value="${esc(configGroup)}" aria-describedby="a-group-hint"></label><p id="a-group-hint" class="a-full">${esc(L('group_hint'))}</p><button type="button" class="btn a-remove-group" id="a-remove-group" ${configGroup && draftConfig.groups[configGroup] ? '' : 'hidden'}>${esc(L('remove_override'))}</button><h3 class="a-full">${esc(L(configGroup ? 'group_settings' : 'global'))}</h3>${groupFields(g)}`;
  drawConfigState();
}
function detailData(label: string, value: unknown) { return value == null ? '' : `<details><summary>${esc(L(label))}</summary><pre dir="auto">${esc(JSON.stringify(value, null, 2))}</pre></details>`; }
const persian: Record<string, string> = {
  pending_approval: 'در انتظار تأیید', insufficient_evidence: 'شواهد ناکافی', recommended: 'پیشنهاد شده', dry_run: 'شبیه‌سازی', applied: 'اعمال شده', applying: 'در حال اعمال', partial: 'اعمال ناقص', failed: 'ناموفق', expired: 'منقضی', rolled_back: 'بازگردانده شد', rollback_pending: 'در انتظار بازگردانی', rejected: 'رد شده', dismissed: 'نادیده گرفته شده', conflict: 'تداخل', configured: 'پیکربندی شد', disabled: 'غیرفعال شد',
  exclude_from_group: 'مستثنا کردن از گروه', add_to_group: 'افزودن به گروه', move_to_l4: 'انتقال به لایهٔ چهار', high: 'زیاد', medium: 'متوسط', low: 'کم', configure: 'تنظیمات', disable: 'توقف اضطراری',
  'repeated independent L7 failures': 'شکست‌های مستقل و تکراری لایهٔ هفت', 'independent complete failure observations required': 'مشاهدات مستقل و کامل از شکست لازم است', 'previous operator decision': 'تصمیم قبلی مدیر', 'ineffective or ambiguous policy preview': 'مسیر پیشنهادی بی‌اثر یا مبهم است', 'policy changed during evaluation': 'سیاست در زمان ارزیابی تغییر کرد', 'group does not allow exclusion': 'گروه اجازهٔ مستثنا کردن نمی‌دهد', 'incomplete telemetry': 'داده‌های پایش ناقص است', 'active or successful L7 connection': 'اتصال فعال یا موفق لایهٔ هفت', 'unattributed evidence': 'شواهد بدون انتساب معتبر', 'challenge, ignored domain, or stale probe': 'چالش، دامنهٔ نادیده گرفته شده یا بررسی قدیمی', 'policy preview unavailable': 'پیش‌نمایش سیاست در دسترس نیست', 'no diagnostic evidence': 'شواهد تشخیصی در دسترس نیست', 'policy operation could not be completed': 'تغییر سیاست تکمیل نشد', 'restoration no longer matches the owned route': 'مسیر بازگردانی با تغییر ثبت‌شده مطابقت ندارد',
  'degraded_direct: Iran latency exceeds the configured limit': 'مسیر مستقیم کند است: تأخیر ایران از حد مجاز بیشتر است', 'interrupted before policy operation was persisted': 'عملیات پیش از ثبت تغییر سیاست متوقف شد',
};
const decision = (v: string) => getLang() === 'fa' ? persian[v] || v : v.replaceAll('_', ' ');
const asObj = (v: unknown): Record<string, unknown> | null => (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : null);
function formatChange(v: unknown): string {
  if (v == null || v === '') return '';
  if (typeof v !== 'object') return String(v);
  const o = asObj(v);
  if (!o) return JSON.stringify(v);
  if ('default' in o && 'global_hourly_limit' in o) {
    const c = o as Partial<AutomationConfig>;
    return [c.default?.mode ? L(c.default.mode) : '', c.emergency ? L('emergency') : '', c.global_hourly_limit != null ? `${L('global_hourly_limit')}: ${c.global_hourly_limit}` : '', c.default?.hourly_limit != null ? `${L('hourly_limit')}: ${c.default.hourly_limit}` : '', c.default?.active_limit != null ? `${L('active_limit')}: ${c.default.active_limit}` : ''].filter(Boolean).join(' · ');
  }
  if ('group_name' in o || 'group_id' in o || 'layer' in o) {
    const er = o as Partial<EffectiveRoute>, grp = er.group_name || (er.group_id ? '#' + er.group_id : 'DIRECT');
    const base = er.layer && er.layer !== grp ? `${grp} · ${er.layer}` : grp;
    return er.rules?.length ? `${base} (${er.rules.join(', ')})` : base;
  }
  return JSON.stringify(v);
}
function recordTransition(r: AutomationRecord) {
  const res = asObj(r.result), prev = asObj(r.preview), raw = asObj(r);
  const pick = (keys: string[]) => { for (const s of [res, prev, raw]) if (s) for (const k of keys) if (s[k] != null && s[k] !== '') return s[k]; return null; };
  const prevRaw = pick(['before', 'previous', 'old']);
  let nextRaw = pick(['after', 'new']);
  if (nextRaw == null && !r.domain && res && 'default' in res && 'global_hourly_limit' in res) nextRaw = res;
  return { previous: formatChange(prevRaw), current: formatChange(nextRaw) };
}
function drawList() {
  const history = kind() === 'history';
  $('a-list').innerHTML = records.length ? records.map(r => {
    const fields: [string, string | number][] = r.domain
      ? [[L('state'), decision(r.state)], [L('action'), decision(r.action)], [L('group'), r.group_id], [L('node'), r.node_id], [L('reason'), decision(r.reason) || '—'], [L('confidence'), decision(r.confidence) || '—'], [L('observations'), r.observations], [L('first_seen'), date(r.first_seen)], [L('last_seen'), date(r.last_seen)], [L('eligibility'), yes(r.auto_eligible)], [L('owned'), yes(r.owned)], [L('actor'), r.actor || '—'], [L('updated_at'), date(r.updated_at)]]
      : [[L('state'), decision(r.state)], [L('action'), decision(r.action)], [L('actor'), r.actor || '—'], [L('reason'), decision(r.reason) || '—'], [U('version'), r.version ? `v${r.version}` : '—'], [L('updated_at'), date(r.updated_at)]];
    const diff = recordTransition(r);
    if (diff.previous) fields.push([U('previous'), diff.previous]);
    if (diff.current) fields.push([U('current'), diff.current]);
    if (r.applied_at) fields.push([L('applied_at'), date(r.applied_at)]);
    if (r.expires_at) { fields.push([L('expires_at'), date(r.expires_at)]); fields.push([L('remaining'), Math.max(0, Math.ceil((r.expires_at - Date.now()) / 60000)) + ' ' + L('minutes')]); }
    const actions: AutomationCommand[] = [];
    if (!history) {
      if (r.state === 'pending_approval') actions.push('preview', 'reject', 'dismiss');
      else if (['recommended', 'dry_run', 'insufficient_evidence'].includes(r.state)) actions.push('dismiss');
      else if (['dismissed', 'rejected'].includes(r.state)) actions.push('restore');
      if (canRollback(r)) actions.push('preview');
      if (['partial', 'applying', 'rollback_pending'].includes(r.state)) actions.push('retry');
    }
    return `<article class="a-record"><h3>${r.domain ? domainDetailButton(r.domain, r.group_id, r.node_id) : esc(L('config'))}</h3><div class="a-grid">${fields.map(([k, v]) => `<div class="a-field"><b>${esc(k)}:</b> <span dir="auto">${esc(v)}</span></div>`).join('')}</div>${detailData('evidence', r.evidence)}${detailData('preview_data', r.preview)}${detailData('result', r.result)}<div class="a-actions">${history ? '' : `<button class="btn" data-detail="${esc(r.id)}">${esc(L('details'))}</button>`}${actions.map(a => `<button class="btn" data-action="${a}" data-id="${esc(r.id)}">${esc(L(a))}</button>`).join('')}</div></article>`;
  }).join('') : `<p>${esc(L('empty'))}</p>`;
  $('a-page').textContent = `${total ? offset + 1 : 0}–${Math.min(offset + records.length, total)} / ${total}`;
  $<HTMLButtonElement>('a-prev').disabled = offset <= 0; $<HTMLButtonElement>('a-next').disabled = offset + records.length >= total || !records.length;
}
async function loadList() {
  records = []; total = 0; $('a-list').replaceChildren(); $('a-page').textContent = '';
  const seq = ++sequence; $('a-status').textContent = L('loading');
  try { const r = await automation.list(kind(), query()); if (seq !== sequence) return; records = r.items || []; total = r.total || 0; drawList(); $('a-status').textContent = ''; } catch (e) { if (seq === sequence) showError(e); }
}
async function refresh(resetDraft = false) {
  const focused = document.activeElement as HTMLElement | null;
  const action = focused?.dataset.action, id = focused?.dataset.id;
  $('a-status').textContent = L('loading');
  try {
    const [c, s] = await Promise.all([automation.config(), automation.status()]);
    if (!c.config || !s.status) throw Error(L('unavailable'));
    const keepDraft = !resetDraft && !!draftConfig && isDirty();
    savedConfig = cloneConfig(c.config);
    if (!keepDraft) draftConfig = cloneConfig(savedConfig);
    status = s.status;
    drawOverview();
    if (keepDraft) drawConfigState(); else drawConfig();
    await loadList();
    if (action && id) document.querySelector<HTMLElement>(`[data-action="${CSS.escape(action)}"][data-id="${CSS.escape(id)}"]`)?.focus();
  } catch (e) { showError(e); }
}
function route(r: EffectiveRoute | undefined) { return r ? `${r.group_name || (r.group_id ? '#' + r.group_id : 'DIRECT')} · ${r.layer || ''}\n${(r.rules || []).join(', ')}` : '—'; }
async function preview(r: AutomationRecord) {
  const response = await automation.action('preview', { id: r.id, version: r.version });
  const p = response.preview, rec = response.record;
  if (!p) throw Error(L('unavailable'));
  if (!rec || rec.version !== r.version || rec.state !== r.state || rec.owned !== r.owned || (rec.rollback_id || '') !== (r.rollback_id || '')) throw new ApiError(409, L('conflict'));
  const rollback = canRollback(r), blocked = !p.ok || !p.revision || !!p.requires_confirm_global || !!p.requires_confirm_wildcard || !!p.requires_confirm_bypass_risk;
  const dialog = document.createElement('dialog'); dialog.className = 'a-dialog'; dialog.setAttribute('aria-labelledby', 'a-preview-title');
  const opener = document.activeElement as HTMLElement | null;
  dialog.innerHTML = `<h2 id="a-preview-title">${esc(L('preview_title'))} · ${esc(L(rollback ? 'rollback' : 'approve'))}</h2><p dir="ltr">${esc(r.domain)}</p><div class="a-grid"><div class="a-route"><b>${esc(L('before'))}</b><pre dir="ltr">${esc(route(p.before))}</pre></div><div class="a-route"><b>${esc(L('after'))}</b><pre dir="ltr">${esc(route(p.after))}</pre></div></div>${p.warnings?.length ? `<h3>${esc(L('warnings'))}</h3><ul>${p.warnings.map(w => `<li>${esc(w)}</li>`).join('')}</ul>` : ''}${p.rollback_hint ? `<p>${esc(p.rollback_hint)}</p>` : ''}<p role="alert" id="a-preview-error"></p><div class="a-actions"><button class="btn" data-close>${esc(L('cancel'))}</button><button class="btn btn--primary" data-confirm ${blocked ? 'disabled' : ''}>${esc(L(rollback ? 'rollback' : 'approve'))}</button></div>`;
  document.body.appendChild(dialog); const confirm = dialog.querySelector<HTMLButtonElement>('[data-confirm]')!;
  // M7 requests do not carry broad-scope confirmations.
  if (blocked) dialog.querySelector('#a-preview-error')!.textContent = L('unavailable');
  dialog.querySelector('[data-close]')!.addEventListener('click', () => dialog.close());
  const operation = newOperationId();
  confirm.addEventListener('click', async () => {
    if (blocked) return;
    confirm.disabled = true;
    try { await automation.action(rollback ? 'rollback' : 'approve', { id: r.id, version: r.version, operation_id: operation, expected_revision: p.revision }); dialog.close(); await refresh(false); $('a-status').textContent = L('action_done'); }
    catch (e) { dialog.querySelector('#a-preview-error')!.textContent = e instanceof ApiError && e.status === 409 ? L('conflict') : L('error') + ': ' + (e instanceof Error ? e.message : String(e)); if (!(e instanceof ApiError && e.status === 409)) confirm.disabled = false; }
  });
  dialog.addEventListener('close', () => { dialog.remove(); if (opener?.isConnected) opener.focus(); }); dialog.showModal(); dialog.querySelector<HTMLElement>('[data-close]')!.focus();
}
start(async () => {
  if (!isSuperadmin()) { $('a-status').textContent = L('denied'); window.addEventListener('dns-ui:lang', () => { $('a-status').textContent = L('denied'); }); return; }
  $('a-app').hidden = false; input('domain').value = new URLSearchParams(location.search).get("domain") || '';
  const initialKind = hashKind(); if (initialKind) select('kind').value = initialKind;
  $('a-refresh').addEventListener('click', () => void refresh(true));
  $('a-evaluate').addEventListener('click', async () => { try { await automation.evaluate(query()); await refresh(false); $('a-status').textContent = L('evaluated'); } catch (e) { showError(e); } });
  $('a-disable').addEventListener('click', async () => { if (!window.confirm(L('disable_confirm'))) return; try { await automation.disable(); await refresh(true); $('a-status').textContent = L('disabled'); } catch (e) { showError(e); } });
  $('a-config').addEventListener('input', e => { if ((e.target as HTMLElement).id === 'a-config-group') return; captureDraft(true); drawConfigState(); });
  $('a-config').addEventListener('change', e => {
    if ((e.target as HTMLElement).id === 'a-config-group') { const next = input('config-group').value.trim(); captureDraft(false); configGroup = next; drawConfig(); input('config-group').focus(); return; }
    captureDraft(true); drawConfigState();
  });
  $('a-config').addEventListener('click', e => {
    const tEl = e.target as HTMLElement;
    if (tEl.closest('#a-remove-group')) { if (!draftConfig || !configGroup) return; delete draftConfig.groups[configGroup]; configGroup = ''; drawConfig(); input('config-group').focus(); return; }
    if (tEl.closest('#a-discard')) { if (!savedConfig) return; draftConfig = cloneConfig(savedConfig); if (configGroup && !draftConfig.groups[configGroup]) configGroup = ''; drawConfig(); input('c-emergency')?.focus(); }
  });
  $('a-config').addEventListener('submit', async e => {
    e.preventDefault(); if (!draftConfig) return; captureDraft(true);
    const submitBtn = $('a-config').querySelector<HTMLButtonElement>(':scope > .a-actions button');
    if (submitBtn) submitBtn.disabled = true;
    const submitted = cloneConfig(draftConfig), submittedKey = configKey(submitted);
    try {
      const result = await automation.configure(submitted);
      if (!result.config) throw Error(L('unavailable'));
      savedConfig = cloneConfig(result.config);
      if (draftConfig && configKey(draftConfig) === submittedKey) {
        draftConfig = cloneConfig(savedConfig);
        drawOverview();
        drawConfig();
      } else {
        if (draftConfig) draftConfig.version = savedConfig.version;
        drawOverview();
        drawConfigState();
      }
      $('a-status').textContent = L('saved');
    }
    catch (err) { drawOverview(); drawConfigState(); showError(err); }
    finally { if (submitBtn) submitBtn.disabled = false; }
  });
  $('a-filters').addEventListener('submit', e => { e.preventDefault(); offset = 0; void loadList(); });
  select('kind').addEventListener('change', () => {
    offset = 0; const k = kind(), nextHash = k === 'recommendations' && !location.hash ? '' : '#' + k;
    if (location.hash !== nextHash) history.replaceState(null, '', nextHash || location.pathname + location.search);
    void loadList();
  });
  window.addEventListener('hashchange', () => { const next = hashKind(); if (!next || select('kind').value === next) return; select('kind').value = next; offset = 0; void loadList(); });
  $('a-prev').addEventListener('click', () => { offset = Math.max(0, offset - limit); void loadList(); });
  $('a-next').addEventListener('click', () => { if (offset + records.length < total) { offset += limit; void loadList(); } });
  $('a-list').addEventListener('click', async e => {
    const el = (e.target as HTMLElement).closest<HTMLButtonElement>('button[data-id],button[data-detail]'); if (!el) return;
    const id = el.dataset.id || el.dataset.detail || '', record = records.find(r => r.id === id); if (!record) return;
    el.disabled = true;
    try {
      if (el.dataset.detail) { const result = await automation.detail(id); if (!result.record) throw Error(L('unavailable')); records[records.findIndex(r => r.id === id)] = result.record; drawList(); }
      else if (el.dataset.action === 'preview') await preview(record);
      else { const command = el.dataset.action as AutomationCommand; if (!window.confirm(L('confirm_action') + ' ' + L(command))) return; await automation.action(command, { id, version: record.version, operation_id: newOperationId() }); await refresh(false); $('a-status').textContent = L('action_done'); }
    } catch (err) { showError(err); } finally { if (el.isConnected) el.disabled = false; }
  });
  window.addEventListener('dns-ui:lang', () => {
    if (!savedConfig || !draftConfig) return;
    const active = document.activeElement as HTMLElement | null, activeId = active && $('a-config').contains(active) ? active.id : '';
    captureDraft(false); drawOverview(); drawConfig(); drawList();
    if (activeId) document.getElementById(activeId)?.focus({ preventScroll: true });
  });
  await refresh(true);
});
