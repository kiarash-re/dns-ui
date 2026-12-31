import { $, busy, bytes, confirmBox, copyText, dateTime, esc, fail, get, icon, post, put, toast } from '../common';
import { t } from '../i18n';
import { renderOverview } from './cards';
import { WG_PREFLIGHT_FIX_CMD } from './constants';
import { needsPreflightFix } from './format';
import type { TunnelState } from './state';
import type { CoreSettings, CoreStatus, CoreStatusResponse, ReleaseItem, WGPreflightResult } from './types';

function selectedCoreTarget(state: TunnelState): { target: 'panel' | 'node'; node_id: number; label: string; core?: CoreStatus } {
  const val = $<HTMLSelectElement>('c-target').value || 'panel';
  if (val === 'panel') {
    return { target: 'panel', node_id: 0, label: t('wt.panel_host'), core: state.coreStatus?.panel };
  }
  const id = Number(val);
  const row = state.coreStatus?.nodes?.find(n => n.node_id === id);
  return { target: 'node', node_id: id, label: row ? row.name : `Node #${id}`, core: row?.core };
}

// ---------- Core Management Renderers ----------

export function renderCoreTargets(state: TunnelState) {
  if (!state.coreStatus) return;
  const sel = $<HTMLSelectElement>('c-target');
  const prev = sel.value || 'panel';
  const opts = [`<option value="panel">${esc(t('wt.panel_host'))}</option>`];
  for (const n of state.coreStatus.nodes || []) {
    opts.push(`<option value="${n.node_id}">${esc(n.name)}${n.error ? ' (' + esc(t('wt.status.offline')) + ')' : ''}</option>`);
  }
  sel.innerHTML = opts.join('');
  if (Array.from(sel.options).some(o => o.value === prev)) sel.value = prev;
  else sel.value = 'panel';

  const cur = selectedCoreTarget(state);
  const rbBtn = $<HTMLButtonElement>('c-rollback');
  rbBtn.disabled = !cur.core?.has_rollback;

  const allRows: { name: string; isPanel: boolean; core?: CoreStatus; preflight?: WGPreflightResult; err?: string }[] = [
    { name: t('wt.panel_host'), isPanel: true, core: state.coreStatus.panel },
    ...(state.coreStatus.nodes || []).map(n => ({ name: n.name, isPanel: false, core: n.core, preflight: n.wg_preflight, err: n.error })),
  ];

  $('c-targets-rows').innerHTML = allRows.map(r => {
    const c = r.core;
    let stHtml: string;
    if (r.err) {
      stHtml = `<span class="pill pill--error" title="${esc(r.err)}"><span class="dot dot--error"></span>${esc(t('wt.status.offline'))}</span>`;
    } else if (c?.installed) {
      stHtml = `<span class="pill pill--ok"><span class="dot dot--ok"></span>${esc(t('wt.overview.installed'))}</span>`;
    } else {
      stHtml = `<span class="pill pill--warn"><span class="dot dot--warn"></span>${esc(t('wt.overview.not_installed'))}</span>`;
    }
    const ver = c?.installed ? (c.version || t('wt.overview.installed')) : '—';
    const arch = c?.arch || '—';
    const procs = c ? `${c.running_tunnels} / ${c.total_tunnels}` : '—';
    const rb = c?.has_rollback
      ? `<span class="pill pill--info">${esc(t('wt.core.rollback_ready', { version: c.rollback_version || '?' }))}</span>`
      : `<span class="wt-unavail">${esc(t('wt.core.rollback_none'))}</span>`;

    let pfHtml = `<span class="wt-unavail">—</span>`;
    if (r.preflight) {
      const pf = r.preflight;
      const missing: string[] = [];
      if (pf.has_wg === false) missing.push('wg');
      if (pf.has_ip === false) missing.push('ip');
      if (pf.has_nft === false) missing.push('nft');
      const detailTitle = (pf.errors && pf.errors.length ? pf.errors : missing).join(', ');
      const badge = pf.ok
        ? `<span class="pill pill--ok">${esc(t('wt.diag.pass'))}</span>`
        : `<span class="pill pill--error" title="${esc(detailTitle)}">${esc(t('wt.diag.fail'))}${missing.length ? ` (${esc(missing.join(', '))})` : ''}</span>`;
      const fixBtn = needsPreflightFix(pf)
        ? `<button type="button" class="btn wt-btn-xs" data-copy-fix title="${esc(WG_PREFLIGHT_FIX_CMD)}">${icon('i-copy', 'icon-14')}<span>${esc(t('wt.core.copy_fix_btn'))}</span></button>`
        : '';
      pfHtml = `<div class="wt-pf-cell">${badge}${fixBtn}</div>`;
    }

    return `<tr>`
      + `<td data-label="${esc(t('wt.core.col_target'))}"><b>${esc(r.name)}</b>${r.err ? `<div class="wt-err-line" dir="ltr" title="${esc(r.err)}">${esc(r.err)}</div>` : ''}</td>`
      + `<td data-label="${esc(t('wt.core.col_installed'))}">${stHtml}</td>`
      + `<td class="mono" dir="ltr" data-label="${esc(t('wt.core.col_version'))}">${esc(ver)}</td>`
      + `<td class="mono" dir="ltr" data-label="${esc(t('wt.core.col_arch'))}">${esc(arch)}</td>`
      + `<td class="mono" dir="ltr" data-label="${esc(t('wt.core.col_service'))}">${esc(procs)}</td>`
      + `<td data-label="${esc(t('wt.core.col_rollback'))}">${rb}</td>`
      + `<td data-label="${esc(t('wt.core.col_preflight'))}">${pfHtml}</td>`
      + `</tr>`;
  }).join('');
}

export function renderReleases(state: TunnelState) {
  const tbody = $('c-releases-rows');
  if (state.releases === null) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty">${esc(t('wt.core.releases_empty'))}</td></tr>`;
    return;
  }
  if (!state.releases.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty">${esc(t('wt.core.releases_none'))}</td></tr>`;
    return;
  }
  const curVer = selectedCoreTarget(state).core?.version || '';
  tbody.innerHTML = state.releases.map(rel => {
    const isCur = curVer && (rel.tag === curVer || ('v' + curVer) === rel.tag);
    const dt = rel.published_at ? dateTime(Date.parse(rel.published_at)) : '—';
    return `<tr>`
      + `<td data-label="${esc(t('wt.core.col_release_tag'))}"><b class="mono" dir="ltr">${esc(rel.tag)}</b>`
      + (isCur ? ` <span class="badge ok">${esc(t('wt.core.installed_badge'))}</span>` : '')
      + (rel.prerelease ? ` <span class="badge warn">${esc(t('wt.core.prerelease_badge'))}</span>` : '')
      + `</td>`
      + `<td class="mono" dir="ltr" data-label="${esc(t('wt.core.col_release_asset'))}">${esc(rel.asset_name || '—')}</td>`
      + `<td class="mono" dir="ltr" data-label="${esc(t('wt.core.col_release_size'))}">${rel.size > 0 ? esc(bytes(rel.size)) : '—'}</td>`
      + `<td class="mono muted" dir="ltr" data-label="${esc(t('wt.core.col_release_date'))}">${esc(dt)}</td>`
      + `<td class="r"><button type="button" class="btn btn--primary" data-core-install="${esc(rel.tag)}">${icon('i-download', 'icon-14')}<span>${esc(t('wt.core.install_btn'))}</span></button></td>`
      + `</tr>`;
  }).join('');
}

export function renderSettings(state: TunnelState) {
  if (!state.settings || state.settingsDirty) return;
  $<HTMLInputElement>('cs-repo').value = state.settings.repo || '';
  $<HTMLInputElement>('cs-pinned').value = state.settings.pinned_version || '';
  $<HTMLInputElement>('cs-mirror').value = state.settings.mirror || '';
  $<HTMLInputElement>('cs-mtu').value = String(state.settings.default_mtu || 1360);
  $<HTMLSelectElement>('cs-log').value = state.settings.log_level || 'info';
  $<HTMLInputElement>('cs-autoheal').checked = !!state.settings.auto_heal;
}

export async function loadCoreTab(state: TunnelState) {
  const [cs, st] = await Promise.all([
    get<CoreStatusResponse>('wattunnel/core/status'),
    get<CoreSettings>('wattunnel/settings'),
  ]);
  state.coreStatus = cs;
  state.settings = st;
  renderOverview(state);
  renderCoreTargets(state);
  renderReleases(state);
  renderSettings(state);
}

export function bindCore(state: TunnelState) {
  // Core Management controls
  $<HTMLSelectElement>('c-target').addEventListener('change', () => {
    const cur = selectedCoreTarget(state);
    $<HTMLButtonElement>('c-rollback').disabled = !cur.core?.has_rollback;
    renderReleases(state);
  });

  $('c-targets-rows').addEventListener('click', async e => {
    const fixBtn = (e.target as HTMLElement).closest<HTMLElement>('[data-copy-fix]');
    if (!fixBtn) return;
    await copyText(WG_PREFLIGHT_FIX_CMD);
    toast(t('wt.core.copy_fix_toast'));
  });

  $('c-install-all').addEventListener('click', async e => {
    const version = ($<HTMLInputElement>('cs-pinned').value || state.settings?.pinned_version || state.capabilities?.version || 'v5.0.2').trim();
    const targets: { target: 'panel' | 'node'; node_id: number; label: string }[] = [
      { target: 'panel', node_id: 0, label: t('wt.panel_host') },
    ];
    for (const row of state.coreStatus?.nodes || []) {
      if (!row.error) {
        targets.push({ target: 'node', node_id: row.node_id, label: row.name });
      }
    }
    const ok = await confirmBox(
      t('wt.core.install_all_confirm_title', { version }),
      esc(t('wt.core.install_all_confirm_body', { version, count: targets.length })),
      t('wt.core.install_btn'),
      false,
    );
    if (!ok) return;

    const btn = e.currentTarget as HTMLElement;
    const bar = $('c-bulk-progress');
    const lbl = $('c-bulk-label');
    const pct = $('c-bulk-pct');
    const fill = $('c-bulk-fill');
    await busy(btn, async () => {
      bar.hidden = false;
      let okCount = 0;
      let failCount = 0;
      for (let i = 0; i < targets.length; i++) {
        const cur = targets[i];
        const msg = t('wt.core.install_all_progress', { version, target: cur.label, current: i + 1, total: targets.length });
        lbl.textContent = msg;
        const p = Math.round((i / targets.length) * 100);
        pct.textContent = `${p}%`;
        fill.style.width = `${p}%`;
        toast(msg);
        try {
          await post('wattunnel/core/install', { target: cur.target, node_id: cur.node_id, version });
          okCount++;
        } catch (err) {
          failCount++;
          toast(`${cur.label}: ${err instanceof Error ? err.message : String(err)}`, 'err');
        }
      }
      pct.textContent = '100%';
      fill.style.width = '100%';
      if (failCount === 0) {
        toast(t('wt.core.install_all_done', { version, ok: okCount, total: targets.length }));
      } else {
        toast(t('wt.core.install_all_partial', { version, ok: okCount, total: targets.length, failed: failCount }), 'err');
      }
      await loadCoreTab(state).catch(() => {});
      window.setTimeout(() => { bar.hidden = true; }, 1800);
    });
  });

  $('c-fetch-releases').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    state.releases = (await get<ReleaseItem[]>('wattunnel/core/releases')) || [];
    renderReleases(state);
  }).catch(fail));

  $('c-releases-rows').addEventListener('click', e => {
    const btn = (e.target as HTMLElement).closest<HTMLElement>('[data-core-install]');
    if (!btn) return;
    const version = btn.getAttribute('data-core-install')!;
    const cur = selectedCoreTarget(state);
    busy(btn, async () => {
      await post('wattunnel/core/install', { target: cur.target, node_id: cur.node_id, version });
      toast(t('wt.core.toast_installed', { version, target: cur.label }));
      await loadCoreTab(state);
    }).catch(fail);
  });

  $('c-rollback').addEventListener('click', async e => {
    const cur = selectedCoreTarget(state);
    const rbVer = cur.core?.rollback_version || '?';
    const ok = await confirmBox(
      t('wt.core.rollback_confirm_title', { target: cur.label }),
      esc(t('wt.core.rollback_confirm_body', { version: rbVer })),
      t('wt.core.rollback_btn'),
      true,
    );
    if (!ok) return;
    busy(e.currentTarget as HTMLElement, async () => {
      const st = await post<CoreStatus>('wattunnel/core/rollback', { target: cur.target, node_id: cur.node_id });
      toast(t('wt.core.toast_rolled_back', { target: cur.label, version: st.version || rbVer }));
      await loadCoreTab(state);
    }).catch(fail);
  });

  $('c-upload-btn').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const inp = $<HTMLInputElement>('c-upload-file');
    const file = inp.files && inp.files[0];
    if (!file) throw new Error(t('wt.core.upload_err_file'));
    const cur = selectedCoreTarget(state);
    const fd = new FormData();
    fd.append('file', file);
    fd.append('target', cur.target);
    fd.append('node_id', String(cur.node_id));
    const sha = $<HTMLInputElement>('c-upload-sha').value.trim();
    if (sha) fd.append('sha256', sha);
    const st = await post<CoreStatus>('wattunnel/core/upload', fd);
    toast(t('wt.core.toast_uploaded', { version: st.version || 'OK', target: cur.label }));
    inp.value = '';
    $<HTMLInputElement>('c-upload-sha').value = '';
    await loadCoreTab(state);
  }).catch(fail));

  for (const id of ['cs-repo', 'cs-pinned', 'cs-mirror', 'cs-mtu', 'cs-log', 'cs-autoheal']) {
    const el = $(id);
    if (el) {
      el.addEventListener('input', () => { state.settingsDirty = true; });
      el.addEventListener('change', () => { state.settingsDirty = true; });
    }
  }

  $('c-settings-save').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const body: CoreSettings = {
      enabled: state.settings ? state.settings.enabled : true,
      repo: $<HTMLInputElement>('cs-repo').value.trim(),
      pinned_version: $<HTMLInputElement>('cs-pinned').value.trim(),
      mirror: $<HTMLInputElement>('cs-mirror').value.trim(),
      default_mtu: Number($<HTMLInputElement>('cs-mtu').value) || 1360,
      log_level: $<HTMLSelectElement>('cs-log').value || 'info',
      auto_heal: $<HTMLInputElement>('cs-autoheal').checked,
    };
    state.settings = await put<CoreSettings>('wattunnel/settings', body);
    state.settingsDirty = false;
    toast(t('wt.core.toast_settings_saved'));
    renderSettings(state);
  }).catch(fail));
}
