import { $, busy, fail } from '../common';
import { handleTunnelActionClick, handleTunnelToggle } from './actions';
import { loadAll, loadExits, smartTick, startRefreshLoop, updateRefreshIndicator } from './api';
import { renderExits, renderOverview, renderTunnelCards, renderTunnels } from './cards';
import { bindCore, loadCoreTab, renderCoreTargets, renderReleases } from './core';
import {
  bindDiagnostics, renderBenchmarkResult, renderDiagnosticResult, renderFullCheckResult,
  renderSpeedtestResult,
} from './diagnostics';
import { bindEditor, bindQuickSwitch, closeQuickSwitch, openTunnelModal } from './editor';
import { bindInspect, renderInspectBody } from './inspect';
import { bindLogs } from './logs';
import { TunnelState, type TabKey, type TunnelRoutes } from './state';

function setTab(state: TunnelState, tab: TabKey) {
  closeQuickSwitch(state);
  state.activeTab = tab;
  $('wt-tabs').querySelectorAll<HTMLButtonElement>('[data-tab]').forEach(btn => {
    const on = btn.getAttribute('data-tab') === tab;
    btn.classList.toggle('on', on);
    btn.setAttribute('aria-selected', on ? 'true' : 'false');
  });
  document.querySelectorAll<HTMLElement>('.pane[data-pane]').forEach(p => {
    p.classList.toggle('on', p.getAttribute('data-pane') === tab);
  });
  if (tab === 'exits') void loadExits(state);
  if (tab === 'core') void loadCoreTab(state);
}

export function runPage(routes: TunnelRoutes) {
  const state = new TunnelState(routes);

  $('wt-tabs').addEventListener('click', e => {
    const btn = (e.target as HTMLElement).closest<HTMLElement>('[data-tab]');
    if (!btn) return;
    setTab(state, btn.getAttribute('data-tab') as TabKey);
  });

  $('ov-fleet-btn').addEventListener('click', () => setTab(state, 'core'));

  $('wt-refresh').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    await loadAll(state, true);
  }).catch(fail));

  $('wt-create-top').addEventListener('click', () => openTunnelModal(state, null));
  $('ov-create-btn').addEventListener('click', () => openTunnelModal(state, null));
  $('wt-create-btn').addEventListener('click', () => openTunnelModal(state, null));

  document.querySelectorAll<HTMLElement>('[data-ovfilter]').forEach(btn => {
    btn.addEventListener('click', () => {
      state.overviewFilter = btn.getAttribute('data-ovfilter') as 'all' | 'edge_traffic' | 'mgmt';
      document.querySelectorAll('[data-ovfilter]').forEach(b => b.classList.toggle('on', b === btn));
      renderTunnelCards(state);
    });
  });

  document.querySelectorAll<HTMLElement>('[data-tfilter]').forEach(btn => {
    btn.addEventListener('click', () => {
      state.tunnelFilter = btn.getAttribute('data-tfilter') as 'all' | 'edge_traffic' | 'mgmt';
      document.querySelectorAll('[data-tfilter]').forEach(b => b.classList.toggle('on', b === btn));
      renderTunnels(state);
    });
  });

  // Overview Cards & Tunnels Table actions
  for (const containerId of ['ov-tunnels-grid', 'wt-tunnels-rows']) {
    $(containerId).addEventListener('change', e => {
      const inp = (e.target as HTMLElement).closest<HTMLInputElement>('[data-wt-toggle]');
      if (inp) void handleTunnelToggle(state, inp);
    });
    $(containerId).addEventListener('click', e => {
      void handleTunnelActionClick(state, e.target as HTMLElement);
    });
  }

  bindQuickSwitch(state);
  bindInspect(state);
  bindEditor(state);
  bindLogs(state);
  bindDiagnostics(state);
  bindCore(state);

  // Visibility-aware smart refresh
  document.addEventListener('visibilitychange', () => {
    updateRefreshIndicator();
    if (!document.hidden) void smartTick(state);
  });

  // Re-render dynamic views cleanly on EN <-> FA language switch
  window.addEventListener('dns-ui:lang', () => {
    updateRefreshIndicator();
    renderOverview(state);
    renderTunnels(state);
    renderExits(state);
    renderFullCheckResult(state);
    renderSpeedtestResult(state);
    renderBenchmarkResult(state);
    renderDiagnosticResult(state);
    renderCoreTargets(state);
    renderReleases(state);
    if (state.inspectTunnelId && !$('m-inspect').hidden) {
      $('ins-body').innerHTML = '';
      renderInspectBody(state);
    }
  });

  // Support hash deep-linking (#tunnels, #exits, #diagnostics, #core)
  const hashTab = location.hash.slice(1) as TabKey;
  if (['overview', 'tunnels', 'exits', 'diagnostics', 'core'].includes(hashTab)) {
    setTab(state, hashTab);
  }

  void loadAll(state).then(() => {
    startRefreshLoop(state);
  });
}
