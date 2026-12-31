import { $, get, post } from '../common';
import { t } from '../i18n';
import { renderExits, renderOverview, renderTunnelCards, renderTunnels } from './cards';
import { hasLiveCarrierMuteState } from './carriers';
import { renderCoreTargets, renderReleases, renderSettings } from './core';
import type { TunnelState } from './state';
import type {
  CapabilitiesResponse, CoreSettings, CoreStatusResponse, ExitServer, NodeSummary, OverviewResponse,
  TunnelHistoryResponse, WatTunnel,
} from './types';

function recordLiveSamples(state: TunnelState, list: WatTunnel[]) {
  for (const tun of list) {
    state.sparklines.recordSnapshot(tun);
  }
}

async function seedTunnelHistories(state: TunnelState, list: WatTunnel[], force = false) {
  const targets = list.filter(
    tun => tun.enabled && !state.historyInFlight.has(tun.id) && state.sparklines.needsHistorySeed(tun.id, force),
  );
  if (!targets.length) return;
  let changed = false;
  await Promise.allSettled(
    targets.map(async tun => {
      state.historyInFlight.add(tun.id);
      try {
        const res = await get<TunnelHistoryResponse>(state.routes.history(tun.id));
        if (state.sparklines.applyHistorySuccess(tun.id, res, { force })) {
          changed = true;
        }
      } catch {
        state.sparklines.applyHistoryFailure(tun.id);
        changed = true;
      } finally {
        state.historyInFlight.delete(tun.id);
      }
    }),
  );
  if (changed) renderTunnelCards(state);
}

export function updateRefreshIndicator() {
  const paused = document.hidden;
  const dot = $('wt-refresh-dot');
  const lbl = $('wt-refresh-label');
  dot.className = paused ? 'dot dot--off' : 'dot dot--ok';
  lbl.textContent = t(paused ? 'wt.auto_refresh_paused' : 'wt.auto_refresh_on');
}

// ---------- Data Loaders ----------

export async function loadOverviewAndTunnels(state: TunnelState) {
  const [ov, tuns] = await Promise.all([
    get<OverviewResponse>('wattunnel/overview'),
    get<WatTunnel[]>('wattunnel/tunnels'),
  ]);
  state.overview = ov;
  state.tunnels = tuns || [];
  recordLiveSamples(state, state.tunnels);
  renderOverview(state);
  renderTunnels(state);
  void seedTunnelHistories(state, state.tunnels, false);
}

export async function loadExits(state: TunnelState) {
  state.exits = (await get<ExitServer[]>('wattunnel/exits')) || [];
  renderExits(state);
}

export async function loadAll(state: TunnelState, forceHistory = false) {
  if (state.refreshing) return;
  state.refreshing = true;
  try {
    const [ov, tuns, ns, caps, ex, cs, st] = await Promise.all([
      get<OverviewResponse>('wattunnel/overview'),
      get<WatTunnel[]>('wattunnel/tunnels'),
      get<NodeSummary[]>('nodes'),
      state.capabilities ? Promise.resolve(state.capabilities) : get<CapabilitiesResponse>('wattunnel/capabilities'),
      get<ExitServer[]>('wattunnel/exits'),
      get<CoreStatusResponse>('wattunnel/core/status'),
      get<CoreSettings>('wattunnel/settings'),
    ]);
    state.overview = ov;
    state.tunnels = tuns || [];
    state.nodes = ns || [];
    state.capabilities = caps;
    state.exits = ex || [];
    state.coreStatus = cs;
    state.settings = st;
    if (forceHistory) {
      for (const tun of state.tunnels) {
        if (hasLiveCarrierMuteState(tun.stats ?? tun.stats_snapshot)) {
          state.legMuteStates.delete(tun.id);
        }
      }
    }
    recordLiveSamples(state, state.tunnels);
    renderOverview(state);
    renderTunnels(state);
    renderExits(state);
    renderCoreTargets(state);
    renderReleases(state);
    renderSettings(state);
    void seedTunnelHistories(state, state.tunnels, forceHistory);
  } finally {
    state.refreshing = false;
  }
}

export async function smartTick(state: TunnelState) {
  if (document.hidden || state.refreshing) return;
  try {
    if (state.activeTab === 'overview' || state.activeTab === 'tunnels') {
      await loadOverviewAndTunnels(state);
    } else if (state.activeTab === 'exits') {
      await loadExits(state);
    }
  } catch { /* keep last known state on transient poll failure */ }
}

export function startRefreshLoop(state: TunnelState) {
  if (state.refreshTimer) window.clearInterval(state.refreshTimer);
  state.refreshTimer = window.setInterval(() => { void smartTick(state); }, 10000);
  updateRefreshIndicator();
}

export function parseWatURI(uri: string) {
  return post<{
    external_endpoint?: string; endpoint?: string; carrier?: string; reverse_mode?: boolean;
    transport_port?: number; external_wg_pub?: string; wg_pub?: string; reverse?: boolean;
    sni?: string; host?: string; path?: string; fingerprint?: string; fake_sni?: string;
  }>('wattunnel/parse-uri', { uri });
}

export function externalSnippet(id: number) {
  return get<{ wattunnel_command: string; wireguard_config: string }>(`wattunnel/tunnels/${id}/external-snippet`);
}
