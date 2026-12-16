// Shared M5 Policy Review preview / confirm / apply / retry / rollback workflow.
import { $, ApiError, busy, esc, fail, icon, post, toast } from './common';
import { t } from './i18n';
import { reviewConfirmed } from './bypass-guard';

export type PolicyReviewAction =
  | 'add_to_group'
  | 'exclude_from_group'
  | 'move_to_l4'
  | 'global_bypass'
  | 'ignore'
  | 'restore';

export type PolicyReviewMode = 'preview' | 'validate' | 'apply' | 'retry' | 'rollback';

export interface PolicyReviewRequest {
  domain: string;
  action: PolicyReviewAction;
  group_id?: number;
  target_group_id?: number;
  pattern?: string;
  mode?: PolicyReviewMode;
  operation_id?: string;
  expected_revision?: string;
  rollback_of?: string;
  confirm_global?: boolean;
  confirm_bypass_risk?: boolean;
  confirm_wildcard?: boolean;
}

export interface EffectiveRoute {
  group_id: number;
  group_name: string;
  layer: string;
  rules: string[];
}

export interface PolicyNodeStatus {
  node_id: number;
  name: string;
  status: string; // 'applied' | 'queued' | 'failed' | 'offline' | 'skipped'
  requested_version?: string;
  applied_version?: string;
  error?: string;
}

export interface PolicyReviewResponse {
  ok: boolean;
  domain: string;
  action: string;
  pattern?: string;
  group_id?: number;
  group_name?: string;
  target_group_id?: number;
  target_group_name?: string;
  mode: string;
  revision: string;
  operation_id?: string;
  scope: string;
  before: EffectiveRoute;
  after: EffectiveRoute;
  rollback_hint?: string;
  warnings?: string[];
  requires_confirm_global?: boolean;
  requires_confirm_bypass_risk?: boolean;
  requires_confirm_wildcard?: boolean;
  persisted: boolean;
  applied: boolean;
  partial: boolean;
  reconcile_error?: string;
  nodes?: PolicyNodeStatus[];
}

export function newOperationId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    const buf = new Uint8Array(16);
    crypto.getRandomValues(buf);
    buf[6] = (buf[6] & 0x0f) | 0x40;
    buf[8] = (buf[8] & 0x3f) | 0x80;
    const hex = Array.from(buf, b => b.toString(16).padStart(2, '0')).join('');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }
  return 'op-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 12);
}

const MODAL_ID = 'm-policy-review';
const STYLE_ID = 'pr-styles';

function ensureStyles(): void {
  if (document.getElementById(STYLE_ID)) return;
  const st = document.createElement('style');
  st.id = STYLE_ID;
  st.textContent = `
.pr-dialog{max-width:620px;}
.pr-meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px 14px;padding:10px 12px;border-radius:10px;background:var(--surface-2);border:1px solid var(--border);margin-bottom:14px;}
.pr-kv{min-width:0;}
.pr-kv .k{display:block;font-size:calc(10.5px*var(--fs));font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--text-3);margin-bottom:3px;}
.pr-kv .v{font-size:calc(12.5px*var(--fs));color:var(--text);word-break:break-word;}
.pr-diff{display:grid;grid-template-columns:minmax(0,1fr) auto minmax(0,1fr);gap:10px;align-items:stretch;margin-bottom:14px;}
@media (max-width:560px){.pr-diff{grid-template-columns:1fr;}.pr-arrow{transform:rotate(90deg);justify-self:center;}}
.pr-route{background:var(--surface-2);border:1px solid var(--border);border-radius:10px;padding:10px 12px;display:flex;flex-direction:column;gap:6px;min-width:0;}
.pr-route--after{border-color:var(--accent);}
.pr-route-h{display:flex;align-items:center;justify-content:space-between;gap:6px;font-size:calc(11px*var(--fs));font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--text-3);}
.pr-route-g{font-size:calc(13px*var(--fs));font-weight:600;color:var(--text);word-break:break-word;}
.pr-rules{display:flex;flex-wrap:wrap;gap:4px;margin-top:2px;}
.pr-arrow{display:flex;align-items:center;justify-content:center;color:var(--text-3);font-weight:700;font-size:calc(15px*var(--fs));user-select:none;}
.pr-box{border-radius:10px;padding:10px 12px;margin-bottom:12px;font-size:calc(12.5px*var(--fs));line-height:1.5;border:1px solid var(--border);}
.pr-box--warn{background:var(--warn-weak);border-color:color-mix(in srgb,var(--warn) 35%,transparent);color:var(--text);}
.pr-box--err{background:var(--error-weak);border-color:color-mix(in srgb,var(--error) 35%,transparent);color:var(--error);}
.pr-box--info{background:var(--surface-2);color:var(--text-2);}
.pr-box-h{display:flex;align-items:center;gap:6px;font-weight:600;margin-bottom:4px;}
.pr-box--warn .pr-box-h{color:var(--warn);}
.pr-box ul{margin:4px 0 0 18px;list-style:disc;}
.pr-box li{margin-top:2px;}
.pr-checks{display:flex;flex-direction:column;gap:8px;margin-bottom:12px;padding:10px 12px;border-radius:10px;border:1px solid color-mix(in srgb,var(--warn) 40%,transparent);background:var(--warn-weak);}
.pr-check{display:flex;align-items:flex-start;gap:8px;cursor:pointer;font-size:calc(12.5px*var(--fs));color:var(--text);line-height:1.4;}
.pr-check input{margin-top:3px;flex-shrink:0;}
.pr-nodes{border:1px solid var(--border);border-radius:10px;overflow:hidden;margin-bottom:12px;}
.pr-node{display:flex;align-items:flex-start;justify-content:space-between;gap:10px;padding:8px 12px;border-top:1px solid var(--border);font-size:calc(12.5px*var(--fs));}
.pr-node:first-child{border-top:0;}
.pr-node-main{min-width:0;flex:1;}
.pr-node-name{font-weight:600;color:var(--text);word-break:break-word;}
.pr-node-ver{font-size:calc(11px*var(--fs));color:var(--text-3);margin-top:2px;}
.pr-node-err{font-size:calc(11.5px*var(--fs));color:var(--error);margin-top:3px;word-break:break-word;}
`;
  document.head.appendChild(st);
}

function actionLabel(action: string): string {
  const key = 'policy.action_' + action;
  const val = t(key);
  return val !== key ? val : action;
}

function scopeBadge(scope: string): string {
  const s = (scope || '').toLowerCase();
  const key = 'policy.scope_' + s;
  const lbl = t(key);
  const label = lbl !== key ? lbl : (scope || '—');
  const cls = s === 'global' || s === 'wildcard'
    ? 'pill--warn'
    : s === 'state_only'
      ? 'pill--off'
      : 'pill--info';
  return `<span class="pill ${cls}">${esc(label)}</span>`;
}

function layerTag(layer?: string): string {
  const up = (layer || 'DIRECT').toUpperCase();
  const cls = up === 'L7' ? 'tag--l7' : up === 'L4' ? 'tag--l4' : '';
  return `<span class="tag ${cls}">${esc(up)}</span>`;
}

function renderRouteCard(title: string, route: EffectiveRoute | undefined, isAfter: boolean): string {
  const layer = route?.layer || 'DIRECT';
  const groupName = route?.group_name || (route?.group_id ? '#' + route.group_id : t('policy.direct'));
  const rules = Array.isArray(route?.rules) ? route.rules : [];
  const rulesHtml = rules.length
    ? `<div class="pr-rules">${rules.map(r => `<span class="dtag sm" dir="ltr">${esc(r)}</span>`).join('')}</div>`
    : `<div class="help">${esc(t('policy.no_rules'))}</div>`;
  return `<div class="pr-route${isAfter ? ' pr-route--after' : ''}">`
    + `<div class="pr-route-h"><span>${esc(title)}</span>${layerTag(layer)}</div>`
    + `<div class="pr-route-g">${esc(groupName)}</div>`
    + rulesHtml
    + `</div>`;
}

function nodeStatusPill(status: string): string {
  const s = (status || '').toLowerCase();
  const key = 'policy.node_' + s;
  const lbl = t(key);
  const label = lbl !== key ? lbl : (status || 'unknown');
  const cls = s === 'applied'
    ? 'pill--ok'
    : s === 'queued'
      ? 'pill--info'
      : s === 'failed'
        ? 'pill--error'
        : s === 'offline'
          ? 'pill--warn'
          : 'pill--off';
  return `<span class="pill ${cls}">${esc(label)}</span>`;
}

function renderNodesList(nodes: PolicyNodeStatus[]): string {
  if (!nodes.length) return '';
  const rows = nodes.map(n => {
    const reqVer = n.requested_version != null && n.requested_version !== '' ? String(n.requested_version) : '';
    const appVer = n.applied_version != null && n.applied_version !== '' ? String(n.applied_version) : '';
    const verLine = (reqVer || appVer)
      ? `<div class="pr-node-ver mono" dir="ltr">${esc(t('policy.version'))}: ${esc(appVer || '—')} / ${esc(reqVer || '—')}</div>`
      : '';
    const errLine = n.error ? `<div class="pr-node-err">${esc(n.error)}</div>` : '';
    return `<div class="pr-node">`
      + `<div class="pr-node-main"><div class="pr-node-name">${esc(n.name || '#' + n.node_id)}</div>${verLine}${errLine}</div>`
      + `<div>${nodeStatusPill(n.status)}</div>`
      + `</div>`;
  }).join('');
  return `<div style="margin-bottom:6px;font-size:calc(12px*var(--fs));font-weight:600;color:var(--text-2)">${esc(t('policy.nodes'))}</div>`
    + `<div class="pr-nodes">${rows}</div>`;
}

function isFullSuccess(res: PolicyReviewResponse): boolean {
  return !!res.ok && !!res.applied && !res.partial;
}

function isPartialFailure(res: PolicyReviewResponse): boolean {
  return !!res.persisted && (!res.applied || !!res.partial);
}

/**
 * Runs the M5 policy review workflow:
 * 1. Requests a preview (`mode: 'preview'`) from `POST /api/v1/discovery/review`.
 * 2. Displays an accessible modal with before/after effective route, warnings, rollback hint,
 *    and required confirmation checkboxes for global/wildcard scope.
 * 3. On Apply, sends `mode: 'apply'` with an idempotent `operation_id` and `expected_revision`.
 * 4. Handles full success, 409 revision conflicts (Reload Preview), and partial sync failures
 *    (per-node status list + Retry Sync / Rollback).
 *
 * Returns the final `PolicyReviewResponse` if a change was applied/persisted/rolled back,
 * or `null` if cancelled or preview failed.
 */
let reviewing = false;

export async function runPolicyReviewFlow(
  req: Omit<PolicyReviewRequest, 'mode' | 'operation_id' | 'expected_revision'>,
): Promise<PolicyReviewResponse | null> {
  if (reviewing) return null;
  reviewing = true;
  try {
    return await showPolicyReview(req);
  } finally {
    reviewing = false;
  }
}

async function showPolicyReview(
  req: Omit<PolicyReviewRequest, 'mode' | 'operation_id' | 'expected_revision'>,
): Promise<PolicyReviewResponse | null> {
  ensureStyles();

  let preview: PolicyReviewResponse;
  try {
    preview = await post<PolicyReviewResponse>('discovery/review', { ...req, mode: 'preview' });
  } catch (err) {
    fail(err);
    return null;
  }

  return new Promise<PolicyReviewResponse | null>(resolve => {
    let modal = $(MODAL_ID);
    if (!modal) {
      modal = document.createElement('div');
      modal.className = 'modal';
      modal.id = MODAL_ID;
      modal.hidden = true;
      document.body.appendChild(modal);
    }

    let current: PolicyReviewResponse = preview;
    let phase: 'preview' | 'conflict' | 'partial' = 'preview';
    let errorMsg = '';
    let inFlight = false;
    let done = false;
    let applyOpId: string | null = null;
    let rollbackOf = req.rollback_of;
    let persistedResult: PolicyReviewResponse | null = null;
    const returnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;

    const finish = (result: PolicyReviewResponse | null) => {
      if (done) return;
      done = true;
      document.removeEventListener('keydown', onKeyDown, true);
      modal!.removeEventListener('click', onModalClick);
      modal!.removeEventListener('change', onModalChange);
      modal!.hidden = true;
      modal!.classList.remove('closing');
      if (!document.querySelector('.modal:not([hidden])')) {
        document.body.style.overflow = '';
      }
      if (returnFocus && returnFocus.isConnected) {
        returnFocus.focus();
      }
      resolve(result);
    };

    const confirmed = () => reviewConfirmed(current,
      !!modal!.querySelector<HTMLInputElement>('#pr-confirm-global')?.checked,
      !!modal!.querySelector<HTMLInputElement>('#pr-confirm-wildcard')?.checked,
      !!modal!.querySelector<HTMLInputElement>('#pr-confirm-risk')?.checked,
    );

    const syncApplyDisabled = () => {
      const applyBtn = modal!.querySelector<HTMLButtonElement>('[data-pr-apply]');
      if (applyBtn) applyBtn.disabled = !current.ok || inFlight || !confirmed();
    };

    const render = () => {
      const domain = current.domain || req.domain;
      const action = current.action || req.action;
      const pattern = current.pattern || req.pattern || '';
      const warnings = Array.isArray(current.warnings) ? current.warnings.filter(Boolean) : [];
      const nodes = Array.isArray(current.nodes) ? current.nodes : [];

      const metaItems: string[] = [
        `<div class="pr-kv"><span class="k">${esc(t('policy.domain'))}</span><div class="v mono" dir="ltr">${esc(domain)}</div></div>`,
        `<div class="pr-kv"><span class="k">${esc(t('policy.action'))}</span><div class="v">${esc(actionLabel(action))}</div></div>`,
        `<div class="pr-kv"><span class="k">${esc(t('policy.scope'))}</span><div class="v">${scopeBadge(current.scope)}</div></div>`,
      ];
      if (pattern) {
        metaItems.push(`<div class="pr-kv"><span class="k">${esc(t('policy.pattern'))}</span><div class="v mono" dir="ltr">${esc(pattern)}</div></div>`);
      }
      if (current.group_name) {
        metaItems.push(`<div class="pr-kv"><span class="k">${esc(t('policy.group'))}</span><div class="v">${esc(current.group_name)}</div></div>`);
      }
      if (current.target_group_name) {
        metaItems.push(`<div class="pr-kv"><span class="k">${esc(t('policy.target_group'))}</span><div class="v">${esc(current.target_group_name)}</div></div>`);
      }

      const diffHtml = `<div class="pr-diff">`
        + renderRouteCard(t('policy.before'), current.before, false)
        + `<div class="pr-arrow" aria-hidden="true">→</div>`
        + renderRouteCard(t('policy.after'), current.after, true)
        + `</div>`;

      const warningsHtml = warnings.length
        ? `<div class="pr-box pr-box--warn" role="status"><div class="pr-box-h">${icon('i-alert', 'icon-16')}<span>${esc(t('policy.warnings'))}</span></div><ul>${warnings.map(w => `<li>${esc(w)}</li>`).join('')}</ul></div>`
        : '';

      const rollbackHintHtml = current.rollback_hint
        ? `<div class="pr-box pr-box--info"><b>${esc(t('policy.rollback_hint'))}:</b> ${esc(current.rollback_hint)}</div>`
        : '';

      const errBannerHtml = errorMsg
        ? `<div class="pr-box pr-box--err" role="alert"><div class="pr-box-h">${icon('i-alert', 'icon-16')}<span>${esc(errorMsg)}</span></div></div>`
        : '';

      let checksHtml = '';
      if (phase === 'preview' && (current.requires_confirm_global || current.requires_confirm_wildcard || current.requires_confirm_bypass_risk)) {
        const items: string[] = [];
        if (current.requires_confirm_global) {
          items.push(`<label class="pr-check"><input type="checkbox" id="pr-confirm-global"><span>${esc(t('policy.confirm_global'))}</span></label>`);
        }
        if (current.requires_confirm_wildcard) {
          items.push(`<label class="pr-check"><input type="checkbox" id="pr-confirm-wildcard"><span>${esc(t('policy.confirm_wildcard'))}</span></label>`);
        }
        if (current.requires_confirm_bypass_risk) {
          items.push(`<label class="pr-check"><input type="checkbox" id="pr-confirm-risk"><span>${esc(t('policy.confirm_bypass_risk'))}</span></label>`);
        }
        checksHtml = `<div class="pr-checks">${items.join('')}</div>`;
      }

      let partialHtml = '';
      if (phase === 'partial') {
        const recErr = current.reconcile_error ? `<div style="margin-top:6px" class="mono">${esc(current.reconcile_error)}</div>` : '';
        partialHtml = `<div class="pr-box pr-box--warn" role="alert"><div class="pr-box-h">${icon('i-alert', 'icon-16')}<span>${esc(t('policy.partial_title'))}</span></div><div>${esc(t('policy.partial_desc'))}</div>${recErr}</div>`
          + renderNodesList(nodes);
      }

      let footHtml = '';
      if (phase === 'preview') {
        footHtml = `<button type="button" class="btn" data-pr-close>${esc(t('common.cancel'))}</button>`
          + `<button type="button" class="btn btn--primary" data-pr-apply>${esc(t('policy.apply'))}</button>`;
      } else if (phase === 'conflict') {
        footHtml = `<button type="button" class="btn" data-pr-close>${esc(t('common.cancel'))}</button>`
          + `<button type="button" class="btn btn--primary" data-pr-reload>${esc(t('policy.reload_preview'))}</button>`;
      } else {
        const canRollback = current.action !== 'rollback' && current.mode !== 'rollback' && !!(current.operation_id || applyOpId);
        footHtml = `<button type="button" class="btn" data-pr-close>${esc(t('common.close'))}</button>`
          + (canRollback ? `<button type="button" class="btn btn--danger-solid" data-pr-rollback>${esc(t('policy.rollback'))}</button>` : '')
          + `<button type="button" class="btn btn--primary" data-pr-retry>${esc(t('policy.retry_sync'))}</button>`;
      }

      modal!.innerHTML = `<div class="dialog pr-dialog" role="dialog" aria-modal="true" aria-labelledby="pr-title">`
        + `<div class="dialog-head"><h2 id="pr-title">${esc(t('policy.title'))}</h2><button type="button" class="icon-btn" data-pr-close aria-label="${esc(t('common.close'))}">${icon('i-x', 'icon-16')}</button></div>`
        + `<div class="dialog-body">`
        + `<div class="pr-meta">${metaItems.join('')}</div>`
        + diffHtml
        + warningsHtml
        + rollbackHintHtml
        + partialHtml
        + errBannerHtml
        + checksHtml
        + `</div>`
        + `<div class="dialog-foot">${footHtml}</div>`
        + `</div>`;

      syncApplyDisabled();
    };

    const handleApply = async (btn: HTMLButtonElement) => {
      if (!current.ok || inFlight) return;
      if (!confirmed()) return;

      if (!applyOpId) applyOpId = newOperationId();
      const payload = {
        ...(rollbackOf ? { mode: 'rollback', rollback_of: rollbackOf } : { ...req, mode: 'apply' }),
        operation_id: applyOpId,
        expected_revision: current.revision,
        confirm_bypass_risk: current.requires_confirm_bypass_risk ? true : undefined,
        confirm_global: current.requires_confirm_global ? true : undefined,
        confirm_wildcard: current.requires_confirm_wildcard ? true : undefined,
      };

      inFlight = true;
      errorMsg = '';
      syncApplyDisabled();
      try {
        const res = await busy(btn, () => post<PolicyReviewResponse>('discovery/review', payload));
        if (isFullSuccess(res)) {
          toast(t(rollbackOf ? 'policy.rollback_done' : 'policy.applied_done', { domain: res.domain || req.domain }));
          finish(res);
          return;
        }
        if (isPartialFailure(res)) {
          current = res;
          persistedResult = res;
          phase = 'partial';
          inFlight = false;
          render();
          return;
        }
        // Fallback: unexpected non-ok response without HTTP error
        errorMsg = res.reconcile_error || 'Policy change did not complete';
        inFlight = false;
        render();
      } catch (err) {
        inFlight = false;
        if (err instanceof ApiError && err.status === 409) {
          phase = 'conflict';
          errorMsg = t('policy.conflict');
        } else {
          errorMsg = err instanceof Error ? err.message : String(err);
        }
        render();
      }
    };

    const handleReload = async (btn: HTMLButtonElement, inverse = rollbackOf) => {
      if (inFlight) return;
      inFlight = true;
      errorMsg = '';
      try {
        const fresh = await busy(btn, () => post<PolicyReviewResponse>('discovery/review',
          inverse ? { mode: 'preview', rollback_of: inverse } : { ...req, mode: 'preview' }));
        current = fresh;
        applyOpId = null;
        rollbackOf = inverse;
        phase = 'preview';
        inFlight = false;
        render();
      } catch (err) {
        inFlight = false;
        errorMsg = err instanceof Error ? err.message : String(err);
        render();
      }
    };

    const handleRetry = async (btn: HTMLButtonElement) => {
      if (inFlight) return;
      const opId = current.operation_id || applyOpId || newOperationId();
      inFlight = true;
      errorMsg = '';
      try {
        const res = await busy(btn, () => post<PolicyReviewResponse>('discovery/review', {
          mode: 'retry',
          operation_id: opId,
        }));
        if (isFullSuccess(res)) {
          const isRollback = res.action === 'rollback' || current.action === 'rollback' || current.mode === 'rollback';
          toast(t(isRollback ? 'policy.rollback_done' : 'policy.applied_done', { domain: res.domain || req.domain }));
          finish(res);
          return;
        }
        current = res;
        if (res.persisted) persistedResult = res;
        phase = 'partial';
        inFlight = false;
        render();
      } catch (err) {
        inFlight = false;
        errorMsg = err instanceof Error ? err.message : String(err);
        render();
      }
    };

    const onModalClick = (e: MouseEvent) => {
      const target = e.target as HTMLElement;
      if (target === modal || target.closest('[data-pr-close]')) {
        e.stopPropagation();
        if (!inFlight) finish(persistedResult);
        return;
      }
      const applyBtn = target.closest<HTMLButtonElement>('[data-pr-apply]');
      if (applyBtn) { void handleApply(applyBtn); return; }
      const reloadBtn = target.closest<HTMLButtonElement>('[data-pr-reload]');
      if (reloadBtn) { void handleReload(reloadBtn); return; }
      const retryBtn = target.closest<HTMLButtonElement>('[data-pr-retry]');
      if (retryBtn) { void handleRetry(retryBtn); return; }
      const rollbackBtn = target.closest<HTMLButtonElement>('[data-pr-rollback]');
      if (rollbackBtn) { void handleReload(rollbackBtn, current.operation_id || applyOpId || undefined); }
    };

    const onModalChange = (e: Event) => {
      const target = e.target as HTMLElement;
      if (target.id === 'pr-confirm-risk' || target.id === 'pr-confirm-global' || target.id === 'pr-confirm-wildcard') {
        syncApplyDisabled();
      }
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        e.preventDefault();
        if (!inFlight) finish(persistedResult);
      }
    };

    modal.addEventListener('click', onModalClick);
    modal.addEventListener('change', onModalChange);
    document.addEventListener('keydown', onKeyDown, true);

    render();
    modal.classList.remove('closing');
    modal.hidden = false;
    document.body.style.overflow = 'hidden';
    const focusEl = modal.querySelector<HTMLElement>('#pr-confirm-global, #pr-confirm-wildcard, [data-pr-apply]:not([disabled]), [data-pr-close]');
    if (focusEl) focusEl.focus();
  });
}
