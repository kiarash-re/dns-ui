import { $, ApiError, currentUser, dateTime, esc, start } from '../common';
import { automation, type AutomationCommand, type AutomationConfig, type AutomationGroup, type AutomationQuery, type AutomationRecord, type AutomationStatus } from '../automation';
import { domainDetailButton } from '../domain-detail';
import { newOperationId, type EffectiveRoute } from '../policy-review';
import { t, getLang } from '../i18n';

const L = (k: string) => t('automation.' + k);
const input = (id: string) => $<HTMLInputElement>('a-' + id);
const select = (id: string) => $<HTMLSelectElement>('a-' + id);
let config: AutomationConfig | null = null, status: AutomationStatus | null = null, records: AutomationRecord[] = [];
let offset = 0, total = 0, sequence = 0, configGroup = '';
const limit = 25;
const date = (n: number) => n ? dateTime(n) : L('never');
const yes = (b: boolean) => L(b ? 'yes' : 'no');
const boolFields = ['allow_exclude', 'allow_add', 'allow_move', 'notify'] as const;
const numFields = ['min_observations', 'interval_minutes', 'window_minutes', 'valid_minutes', 'cooldown_minutes', 'temporary_minutes', 'hourly_limit', 'active_limit', 'post_check_minutes'] as const;
const modes = ['off', 'observe', 'dry_run', 'manual', 'auto'] as const;
const showError = (err: unknown) => { $('a-status').textContent = err instanceof ApiError && err.status === 409 ? L('conflict') : L('error') + ': ' + (err instanceof Error ? err.message : String(err)); };
const query = (): AutomationQuery => ({ domain: input('domain').value.trim(), state: input('state').value.trim(), group_id: Number(input('group').value) || 0, node_id: Number(input('node').value) || 0, limit, offset });
const kind = () => select('kind').value as 'recommendations' | 'active' | 'history';
function drawOverview() {
 if (!status || !config) return;
 const values: [string, string | number][] = [['mode', L(config.default.mode)], ['emergency', yes(config.emergency)], ['health', L(status.healthy ? 'healthy' : 'unhealthy')], ['last_evaluation', date(status.last_evaluation)], ['pending', status.pending], ['active', status.active], ['failures', status.failed], ['rollbacks', status.rollbacks]];
 $('a-overview').innerHTML = values.map(([k,v]) => `<div><b>${esc(L(k))}</b><div>${esc(v)}</div></div>`).join('');
}
function groupFields(g: AutomationGroup) {
 return `<label><span>${esc(L('mode'))}</span><select class="select" id="a-c-mode">${modes.map(m => `<option value="${m}"${g.mode === m ? ' selected' : ''}>${esc(L(m))}</option>`).join('')}</select></label>` + boolFields.map(k => `<label><span><input type="checkbox" id="a-c-${k}" ${g[k] ? 'checked' : ''}> ${esc(L(k))}</span></label>`).join('') + numFields.map(k => `<label><span>${esc(L(k))}</span><input class="input" type="number" min="0" required id="a-c-${k}" value="${g[k]}"></label>`).join('');
}
function readGroup(): AutomationGroup {
 const g = { mode: select('c-mode').value } as AutomationGroup;
 boolFields.forEach(k => { g[k] = input('c-' + k).checked; });
 numFields.forEach(k => { g[k] = Number(input('c-' + k).value); });
 return g;
}
function captureConfig() {
 if (!config) return;
 config.emergency = input('c-emergency').checked;
 config.global_hourly_limit = Number(input('c-global_hourly_limit').value);
 config.scan_minutes = Number(input('c-scan_minutes').value);
 if (configGroup) config.groups[configGroup] = readGroup(); else config.default = readGroup();
}
function drawConfig() {
 if (!config) return;
 const g = configGroup ? (config.groups[configGroup] || config.default) : config.default;
 $('a-config-fields').innerHTML = `<label><span>${esc(L('emergency'))}</span><input id="a-c-emergency" type="checkbox" ${config.emergency ? 'checked' : ''}></label><label><span>${esc(L('global_hourly_limit'))}</span><input class="input" id="a-c-global_hourly_limit" type="number" min="0" required value="${config.global_hourly_limit}"></label><label><span>${esc(L('scan_minutes'))}</span><input class="input" id="a-c-scan_minutes" type="number" min="0" required value="${config.scan_minutes}"></label><label><span>${esc(L('group_settings'))}</span><input class="input" type="number" min="1" id="a-config-group" value="${esc(configGroup)}" aria-describedby="a-group-hint"></label><p id="a-group-hint">${esc(L('group_hint'))}</p>${configGroup && config.groups[configGroup] ? `<button type="button" class="btn" id="a-remove-group">${esc(L('remove_override'))}</button>` : ''}<h3>${esc(L(configGroup ? 'group_settings' : 'global'))}</h3>${groupFields(g)}`;
 input('config-group').addEventListener('change', () => { const next = input('config-group').value; captureConfig(); configGroup = next; drawConfig(); input('config-group').focus(); });
 $('a-remove-group')?.addEventListener('click', () => { if (!config) return; delete config.groups[configGroup]; configGroup = ''; drawConfig(); });
}
function detailData(label: string, value: unknown) { return value == null ? '' : `<details><summary>${esc(L(label))}</summary><pre dir="auto">${esc(JSON.stringify(value, null, 2))}</pre></details>`; }
const persian: Record<string,string> = {
 pending_approval:'در انتظار تأیید', insufficient_evidence:'شواهد ناکافی', recommended:'پیشنهاد شده', dry_run:'شبیه‌سازی', applied:'اعمال شده', applying:'در حال اعمال', partial:'اعمال ناقص', failed:'ناموفق', expired:'منقضی', rolled_back:'بازگردانده شد', rollback_pending:'در انتظار بازگردانی', rejected:'رد شده', dismissed:'نادیده گرفته شده', conflict:'تداخل', configured:'پیکربندی شد', disabled:'غیرفعال شد',
 exclude_from_group:'مستثنا کردن از گروه',add_to_group:'افزودن به گروه',move_to_l4:'انتقال به لایهٔ چهار', high:'زیاد',medium:'متوسط',low:'کم',configure:'تنظیمات',disable:'توقف اضطراری',
 'repeated independent L7 failures':'شکست‌های مستقل و تکراری لایهٔ هفت','independent complete failure observations required':'مشاهدات مستقل و کامل از شکست لازم است','previous operator decision':'تصمیم قبلی مدیر','ineffective or ambiguous policy preview':'مسیر پیشنهادی بی‌اثر یا مبهم است','policy changed during evaluation':'سیاست در زمان ارزیابی تغییر کرد','group does not allow exclusion':'گروه اجازهٔ مستثنا کردن نمی‌دهد','incomplete telemetry':'داده‌های پایش ناقص است','active or successful L7 connection':'اتصال فعال یا موفق لایهٔ هفت','unattributed evidence':'شواهد بدون انتساب معتبر','challenge, ignored domain, or stale probe':'چالش، دامنهٔ نادیده گرفته شده یا بررسی قدیمی','policy preview unavailable':'پیش‌نمایش سیاست در دسترس نیست','no diagnostic evidence':'شواهد تشخیصی در دسترس نیست','policy operation could not be completed':'تغییر سیاست تکمیل نشد','restoration no longer matches the owned route':'مسیر بازگردانی با تغییر ثبت‌شده مطابقت ندارد'
};
const decision = (v:string) => getLang()==='fa' ? persian[v] || v : v.replaceAll('_',' ');
function drawList() {
 $('a-list').innerHTML = records.length ? records.map(r => {
  const fields: [string, string | number][] = [['state', decision(r.state)], ['action', decision(r.action)], ['group', r.group_id], ['node', r.node_id], ['reason', decision(r.reason) || '—'], ['confidence', decision(r.confidence) || '—'], ['observations', r.observations], ['first_seen', date(r.first_seen)], ['last_seen', date(r.last_seen)], ['eligibility', yes(r.auto_eligible)], ['owned', yes(r.owned)], ['actor', r.actor || '—'], ['updated_at', date(r.updated_at)]];
  if (r.applied_at) fields.push(['applied_at', date(r.applied_at)]);
  if (r.expires_at) { fields.push(['expires_at', date(r.expires_at)]); fields.push(['remaining', Math.max(0, Math.ceil((r.expires_at - Date.now()) / 60000)) + ' ' + L('minutes')]); }
  const actions: AutomationCommand[] = [];
  if (r.state === 'pending_approval') actions.push('preview', 'reject', 'dismiss');
  else if (['recommended', 'dry_run', 'insufficient_evidence'].includes(r.state)) actions.push('dismiss');
  else if (['dismissed', 'rejected'].includes(r.state)) actions.push('restore');
  if (r.owned && ['applied', 'partial'].includes(r.state)) actions.push('preview');
  if (['partial', 'applying', 'rollback_pending'].includes(r.state)) actions.push('retry');
  if (kind()==='history') actions.length=0;
  return `<article class="a-record"><h3>${r.domain ? domainDetailButton(r.domain, r.group_id, r.node_id) : esc(L('config'))}</h3><div class="a-grid">${fields.map(([k,v]) => `<div><b>${esc(L(k))}:</b> ${esc(v)}</div>`).join('')}</div>${detailData('evidence', r.evidence)}${detailData('preview_data', r.preview)}${detailData('result', r.result)}<div class="a-actions">${kind()==='history' ? '' : `<button class="btn" data-detail="${esc(r.id)}">${esc(L('details'))}</button>`}${actions.map(a => `<button class="btn" data-action="${a}" data-id="${esc(r.id)}">${esc(L(a))}</button>`).join('')}</div></article>`;
 }).join('') : `<p>${esc(L('empty'))}</p>`;
 $('a-page').textContent = `${total ? offset + 1 : 0}–${Math.min(offset + records.length, total)} / ${total}`;
 $<HTMLButtonElement>('a-prev').disabled = offset <= 0; $<HTMLButtonElement>('a-next').disabled = offset + records.length >= total || !records.length;
}
async function loadList() {
 records=[]; total=0; $('a-list').replaceChildren(); $('a-page').textContent='';
 const seq = ++sequence; $('a-status').textContent = L('loading');
 try { const r = await automation.list(kind(), query()); if (seq !== sequence) return; records = r.items || []; total = r.total || 0; drawList(); $('a-status').textContent = ''; } catch (e) { if (seq === sequence) showError(e); }
}
async function refresh() {
 const focused = document.activeElement as HTMLElement | null;
 const action = focused?.dataset.action, id = focused?.dataset.id;
 $('a-status').textContent = L('loading');
 try { const [c,s] = await Promise.all([automation.config(), automation.status()]); if (!c.config || !s.status) throw Error(L('unavailable')); config = c.config; config.groups ||= {}; status = s.status; drawOverview(); drawConfig(); await loadList(); if (action && id) document.querySelector<HTMLElement>(`[data-action="${CSS.escape(action)}"][data-id="${CSS.escape(id)}"]`)?.focus(); } catch(e) { showError(e); }
}
function route(r: EffectiveRoute | undefined) { return r ? `${r.group_name || (r.group_id ? '#' + r.group_id : 'DIRECT')} · ${r.layer || ''}\n${(r.rules || []).join(', ')}` : '—'; }
async function preview(r: AutomationRecord) {
 const response = await automation.action('preview', { id: r.id, version: r.version });
 const p = response.preview; if (!p) throw Error(L('unavailable'));
 if (!response.record || response.record.version !== r.version) throw new ApiError(409, L('conflict'));
 const rollback = r.owned && ['applied', 'partial'].includes(r.state);
 const dialog = document.createElement('dialog'); dialog.className = 'a-dialog'; dialog.setAttribute('aria-labelledby', 'a-preview-title');
 const opener = document.activeElement as HTMLElement | null;
 dialog.innerHTML = `<h2 id="a-preview-title">${esc(L('preview_title'))} · ${esc(L(rollback ? 'rollback' : 'approve'))}</h2><p dir="ltr">${esc(r.domain)}</p><div class="a-grid"><div class="a-route"><b>${esc(L('before'))}</b><pre>${esc(route(p.before))}</pre></div><div class="a-route"><b>${esc(L('after'))}</b><pre>${esc(route(p.after))}</pre></div></div>${p.warnings?.length ? `<h3>${esc(L('warnings'))}</h3><ul>${p.warnings.map(w => `<li>${esc(w)}</li>`).join('')}</ul>` : ''}${p.rollback_hint ? `<p>${esc(p.rollback_hint)}</p>` : ''}<p role="alert" id="a-preview-error"></p><div class="a-actions"><button class="btn" data-close>${esc(L('cancel'))}</button><button class="btn btn--primary" data-confirm ${!p.ok || !p.revision || p.requires_confirm_global || p.requires_confirm_wildcard ? 'disabled' : ''}>${esc(L(rollback ? 'rollback' : 'approve'))}</button></div>`;
 document.body.appendChild(dialog); const confirm = dialog.querySelector<HTMLButtonElement>('[data-confirm]')!;
 // M7 requests do not carry broad-scope confirmations.
 if (p.requires_confirm_global || p.requires_confirm_wildcard) dialog.querySelector('#a-preview-error')!.textContent = L('unavailable');
 dialog.querySelector('[data-close]')!.addEventListener('click', () => dialog.close());
 const operation = newOperationId();
 confirm.addEventListener('click', async () => { confirm.disabled = true; try { await automation.action(rollback ? 'rollback' : 'approve', { id: r.id, version: r.version, operation_id: operation, expected_revision: p.revision }); dialog.close(); await refresh(); $('a-status').textContent = L('action_done'); } catch(e) { dialog.querySelector('#a-preview-error')!.textContent = e instanceof ApiError && e.status === 409 ? L('conflict') : L('error') + ': ' + (e instanceof Error ? e.message : String(e)); if (!(e instanceof ApiError && e.status === 409)) confirm.disabled = false; } });
 dialog.addEventListener('close', () => { dialog.remove(); if (opener?.isConnected) opener.focus(); }); dialog.showModal(); dialog.querySelector<HTMLElement>('[data-close]')!.focus();
}
start(async () => {
 if (currentUser()?.role !== 'superadmin') { $('a-status').textContent = L('denied'); return; }
 $('a-app').hidden = false; input('domain').value = new URLSearchParams(location.search).get("domain") || '';
 $('a-refresh').addEventListener('click', () => void refresh());
 $('a-evaluate').addEventListener('click', async () => { try { await automation.evaluate(query()); await refresh(); $('a-status').textContent = L('evaluated'); } catch(e) { showError(e); } });
 $('a-disable').addEventListener('click', async () => { if (!window.confirm(L('disable_confirm'))) return; try { await automation.disable(); await refresh(); $('a-status').textContent = L('disabled'); } catch(e) { showError(e); } });
 $('a-config').addEventListener('submit', async e => { e.preventDefault(); if (!config) return; captureConfig(); try { const result = await automation.configure(config); if (!result.config) throw Error(L('unavailable')); config = result.config; drawConfig(); drawOverview(); $('a-status').textContent = L('saved'); } catch(err) { showError(err); } });
 $('a-filters').addEventListener('submit', e => { e.preventDefault(); offset = 0; void loadList(); });
 select('kind').addEventListener('change', () => { offset = 0; void loadList(); });
 $('a-prev').addEventListener('click', () => { offset = Math.max(0, offset - limit); void loadList(); });
 $('a-next').addEventListener('click', () => { if (offset + records.length < total) { offset += limit; void loadList(); } });
 $('a-list').addEventListener('click', async e => { const el = (e.target as HTMLElement).closest<HTMLButtonElement>('button[data-id],button[data-detail]'); if (!el) return; const id = el.dataset.id || el.dataset.detail || ''; const record = records.find(r => r.id === id); if (!record) return; el.disabled = true; try { if (el.dataset.detail) { const result = await automation.detail(id); if (!result.record) throw Error(L('unavailable')); records[records.findIndex(r => r.id === id)] = result.record; drawList(); } else if (el.dataset.action === 'preview') { await preview(record); } else { const command = el.dataset.action as AutomationCommand; if (!window.confirm(L('confirm_action') + ' ' + L(command))) return; await automation.action(command, { id, version: record.version, operation_id: newOperationId() }); await refresh(); $('a-status').textContent = L('action_done'); } } catch(err) { showError(err); } finally { if (el.isConnected) el.disabled = false; } });
 window.addEventListener('dns-ui:lang', () => { if (config) { captureConfig(); drawConfig(); drawOverview(); drawList(); } });
 await refresh();
});
