import { $, ApiError, busy, confirmBox, copyText, del, esc, fail, openModal, post, toast } from '../common';
import { t } from '../i18n';
import { loadAll, loadOverviewAndTunnels } from './api';
import { renderTunnelCards } from './cards';
import { executeFullCheck, renderFullCheckResult } from './diagnostics';
import { closeQuickSwitch, openQuickSwitch, openTunnelModal } from './editor';
import { handleCarrierToggle, openInspectModal } from './inspect';
import { fetchTunnelLogs, renderLogsViewer } from './logs';
import type { TunnelState } from './state';

// ---------- Shared Tunnel Action Handler (Cards + Table) ----------

export async function handleTunnelToggle(state: TunnelState, inp: HTMLInputElement) {
  const id = Number(inp.getAttribute('data-wt-toggle'));
  const tun = state.tunnels.find(x => x.id === id);
  const enabled = inp.checked;
  inp.disabled = true;
  try {
    await post(`wattunnel/tunnels/${id}/toggle`, { enabled });
    if (!enabled) {
      state.sparklines.clear(id);
      state.legMuteStates.delete(id);
    }
    toast(t(enabled ? 'wt.tunnels.toast_enabled' : 'wt.tunnels.toast_disabled', { name: tun?.name || `#${id}` }));
    await loadAll(state);
  } catch (err) {
    inp.checked = !enabled;
    fail(err);
  } finally {
    inp.disabled = false;
  }
}

export async function handleTunnelActionClick(state: TunnelState, el: HTMLElement) {
  const legBtn = el.closest<HTMLElement>('[data-wt-leg-toggle]');
  if (legBtn) {
    const id = Number(legBtn.getAttribute('data-wt-leg-toggle'));
    const carrier = legBtn.getAttribute('data-leg-carrier') || '';
    if (id && carrier) void handleCarrierToggle(state, id, carrier);
    return;
  }

  const copyIpBtn = el.closest<HTMLElement>('[data-copy-ip]');
  if (copyIpBtn) {
    await copyText(copyIpBtn.getAttribute('data-copy-ip') || '');
    toast(t('wt.card.copied_ip'));
    return;
  }

  const dismissChk = el.closest<HTMLElement>('[data-dismiss-check]');
  if (dismissChk) {
    state.cardFullChecks.delete(Number(dismissChk.getAttribute('data-dismiss-check')));
    renderTunnelCards(state);
    return;
  }

  const qsBtn = el.closest<HTMLElement>('[data-wt-qswitch]');
  if (qsBtn) {
    openQuickSwitch(state, Number(qsBtn.getAttribute('data-wt-qswitch')), qsBtn);
    return;
  }

  const inspectBtn = el.closest<HTMLElement>('[data-wt-inspect]');
  if (inspectBtn) {
    openInspectModal(state, Number(inspectBtn.getAttribute('data-wt-inspect')), 'summary');
    return;
  }

  const fullCheckBtn = el.closest<HTMLElement>('[data-wt-fullcheck]');
  if (fullCheckBtn) {
    const id = Number(fullCheckBtn.getAttribute('data-wt-fullcheck'));
    const tun = state.tunnels.find(x => x.id === id);
    busy(fullCheckBtn, async () => {
      try {
        const res = await executeFullCheck(id);
        state.cardFullChecks.set(id, res);
        state.lastFullCheck = { tunnelId: id, result: res };
        renderTunnelCards(state);
        renderFullCheckResult(state);
        const passed = res.checks.filter(c => c.ok).length;
        toast(
          t(res.ok ? 'wt.card.check_passed' : 'wt.card.check_failed', {
            passed,
            total: res.checks.length,
            ms: Math.round(res.total_ms || 0),
          }),
          res.ok ? 'ok' : 'err',
        );
      } catch (err) {
        toast(t('wt.tunnels.toast_test_fail', { name: tun?.name || `#${id}`, error: err instanceof Error ? err.message : String(err) }), 'err');
      }
      await loadOverviewAndTunnels(state).catch(() => {});
    });
    return;
  }

  const restartBtn = el.closest<HTMLElement>('[data-wt-restart]');
  if (restartBtn) {
    const id = Number(restartBtn.getAttribute('data-wt-restart'));
    const tun = state.tunnels.find(x => x.id === id);
    busy(restartBtn, async () => {
      await post(`wattunnel/tunnels/${id}/restart`);
      state.sparklines.clear(id);
      state.legMuteStates.delete(id);
      toast(t('wt.tunnels.toast_restarted', { name: tun?.name || `#${id}` }));
      await loadAll(state, true);
    }).catch(fail);
    return;
  }

  const editBtn = el.closest<HTMLElement>('[data-wt-edit]');
  if (editBtn) {
    const id = Number(editBtn.getAttribute('data-wt-edit'));
    const tun = state.tunnels.find(x => x.id === id);
    if (tun) openTunnelModal(state, tun);
    return;
  }

  const logsBtn = el.closest<HTMLElement>('[data-wt-logs]');
  if (logsBtn) {
    closeQuickSwitch(state);
    const id = Number(logsBtn.getAttribute('data-wt-logs'));
    const tun = state.tunnels.find(x => x.id === id);
    state.logsTunnelId = id;
    state.logsTunnelName = tun?.name || `#${id}`;
    state.logsData = null;
    state.activeLogsTab = 'entry';
    $('l-modal-title').textContent = t('wt.logs.title', { name: state.logsTunnelName });
    $('l-tabs').querySelectorAll('button').forEach(b => b.classList.toggle('on', b.getAttribute('data-ltab') === 'entry'));
    renderLogsViewer(state);
    openModal('m-logs');
    fetchTunnelLogs(state).catch(fail);
    return;
  }

  const delBtn = el.closest<HTMLElement>('[data-wt-del]');
  if (delBtn) {
    closeQuickSwitch(state);
    const id = Number(delBtn.getAttribute('data-wt-del'));
    const tun = state.tunnels.find(x => x.id === id);
    const name = tun?.name || `#${id}`;
    const ok = await confirmBox(t('wt.tunnels.delete_title', { name }), esc(t('wt.tunnels.delete_body')), t('common.delete'), true);
    if (!ok) return;
    try {
      await del(`wattunnel/tunnels/${id}`);
      state.cardFullChecks.delete(id);
      state.sparklines.clear(id);
      state.legMuteStates.delete(id);
      toast(t('wt.tunnels.toast_deleted', { name }));
      await loadAll(state);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const forceOk = await confirmBox(
          t('wt.tunnels.delete_force_title', { name }),
          esc(t('wt.tunnels.delete_force_body')),
          t('wt.tunnels.delete_force_btn'),
          true,
        );
        if (!forceOk) return;
        try {
          await del(`wattunnel/tunnels/${id}?force=1`);
          state.cardFullChecks.delete(id);
          state.sparklines.clear(id);
          state.legMuteStates.delete(id);
          toast(t('wt.tunnels.toast_deleted', { name }));
          await loadAll(state);
        } catch (err2) { fail(err2); }
      } else {
        fail(err);
      }
    }
  }
}
