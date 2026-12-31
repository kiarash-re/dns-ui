import { $, ApiError, busy, bytes, copyText, duration, esc, fail, get, icon, openModal, post, toast } from '../common';
import { t } from '../i18n';
import { externalSnippet } from './api';
import { renderNetworkDetails, renderTunnelCards, tunnelStatusPill } from './cards';
import { formatPerLegPorts, hasLiveCarrierMuteState, renderBondedLegsHTML } from './carriers';
import { closeQuickSwitch } from './editor';
import { filterLogLines, formatHandshakeAge, formatLogLines } from './format';
import type { InspectTab, TunnelState } from './state';
import type {
  CarrierToggleResponse, LogLine, TunnelInspectResponse, TunnelLogsResponse, TunnelRuntimeStatus,
  WGStatus,
} from './types';

// ---------- Linux Admin Inspect Drawer / Modal ----------

function renderRuntimePanel(title: string, rt: TunnelRuntimeStatus | null | undefined, nodeErr?: string): string {
  if (!rt) {
    return `<div class="wt-ins-panel"><div class="wt-ins-panel-h"><span>${esc(title)}</span><span class="wt-unavail">${esc(t('wt.unavailable'))}</span></div>`
      + (nodeErr ? `<div class="wt-err-line" dir="ltr" title="${esc(nodeErr)}">${esc(nodeErr)}</div>` : '')
      + `</div>`;
  }
  const st = rt.stats || {};
  const pill = rt.running
    ? `<span class="pill pill--ok"><span class="dot dot--ok"></span>${esc(rt.state || t('wt.status.active'))}</span>`
    : `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(rt.state || t('wt.status.disconnected'))}</span>`;
  const cpuRam = (typeof rt.cpu_percent === 'number' || typeof rt.rss_bytes === 'number')
    ? `${typeof rt.cpu_percent === 'number' ? rt.cpu_percent.toFixed(1) + '%' : '—'} / ${typeof rt.rss_bytes === 'number' && rt.rss_bytes > 0 ? bytes(rt.rss_bytes) : '—'}`
    : '—';
  const sess = typeof st.sessions === 'number' ? `${st.sessions_up ?? 0} / ${st.sessions}` : '—';
  const retrans = (typeof st.retrans === 'number' || typeof st.send_errors === 'number')
    ? `${st.retrans ?? 0} / ${st.send_errors ?? 0}`
    : '—';
  return `<div class="wt-ins-panel">`
    + `<div class="wt-ins-panel-h"><span>${esc(title)}</span>${pill}</div>`
    + `<dl class="wt-ins-dl">`
    + `<dt>${esc(t('wt.inspect.pid'))}</dt><dd dir="ltr">${rt.pid ? esc(rt.pid) : '—'}</dd>`
    + `<dt>${esc(t('wt.inspect.uptime'))}</dt><dd dir="ltr">${rt.uptime_sec ? esc(duration(rt.uptime_sec)) : '—'}</dd>`
    + `<dt>${esc(t('wt.inspect.cpu_ram'))}</dt><dd dir="ltr">${esc(cpuRam)}</dd>`
    + `<dt>${esc(t('wt.inspect.sessions'))}</dt><dd dir="ltr">${esc(sess)}</dd>`
    + `<dt>${esc(t('wt.inspect.retrans'))}</dt><dd dir="ltr">${esc(retrans)}</dd>`
    + `<dt>${esc(t('wt.inspect.restarts'))}</dt><dd dir="ltr">${esc(rt.restarts ?? 0)}</dd>`
    + `</dl>`
    + (rt.last_error ? `<div class="wt-err-line" dir="ltr" title="${esc(rt.last_error)}">${esc(rt.last_error)}</div>` : '')
    + `</div>`;
}

function renderWGPanel(title: string, wg: WGStatus | null | undefined, fallbackPub: string, fallbackIface: string, fallbackMtu: number): string {
  const pub = wg?.public_key || fallbackPub || '';
  const iface = wg?.interface || fallbackIface || '—';
  const mtu = wg?.mtu || fallbackMtu || 0;
  const upPill = wg
    ? (wg.up
      ? `<span class="pill pill--ok"><span class="dot dot--ok"></span>UP</span>`
      : `<span class="pill pill--error"><span class="dot dot--error"></span>DOWN</span>`)
    : `<span class="wt-unavail">${esc(t('wt.unavailable'))}</span>`;
  const keyRow = pub
    ? `<div class="wt-key-row"><code dir="ltr" title="${esc(pub)}">${esc(pub)}</code><button type="button" class="icon-btn" data-copy-val="${esc(pub)}" style="width:24px;height:24px" aria-label="${esc(t('common.copy'))}">${icon('i-copy', 'icon-14')}</button></div>`
    : `<span class="wt-unavail">—</span>`;
  const peers = wg?.peers || [];
  const peersHtml = peers.length ? peers.map(p =>
    `<div style="border-top:1px solid var(--border);padding-top:8px;margin-top:4px;display:flex;flex-direction:column;gap:5px">`
    + `<div class="wt-key-row"><code dir="ltr" title="${esc(p.public_key)}">${esc(p.public_key)}</code><button type="button" class="icon-btn" data-copy-val="${esc(p.public_key)}" style="width:24px;height:24px" aria-label="${esc(t('common.copy'))}">${icon('i-copy', 'icon-14')}</button></div>`
    + `<dl class="wt-ins-dl">`
    + `<dt>${esc(t('wt.inspect.wg_peer_endpoint'))}</dt><dd dir="ltr">${esc(p.endpoint || '—')}</dd>`
    + `<dt>${esc(t('wt.inspect.wg_allowed_ips'))}</dt><dd dir="ltr">${esc((p.allowed_ips || []).join(', ') || '—')}</dd>`
    + `<dt>${esc(t('wt.inspect.wg_handshake'))}</dt><dd dir="ltr">${esc(formatHandshakeAge(p.handshake_age_sec, p.latest_handshake_unix))}</dd>`
    + `<dt>${esc(t('wt.inspect.wg_rx_tx'))}</dt><dd dir="ltr">${esc(`${bytes(p.rx_bytes || 0)} / ${bytes(p.tx_bytes || 0)}`)}</dd>`
    + `</dl></div>`,
  ).join('') : `<div class="help" style="margin-top:4px">${esc(t('wt.inspect.wg_no_peers'))}</div>`;

  return `<div class="wt-ins-panel">`
    + `<div class="wt-ins-panel-h"><span>${esc(title)}</span>${upPill}</div>`
    + `<dl class="wt-ins-dl">`
    + `<dt>${esc(t('wt.inspect.wg_iface'))}</dt><dd dir="ltr">${esc(iface)}</dd>`
    + `<dt>${esc(t('wt.inspect.wg_mtu'))}</dt><dd dir="ltr">${mtu ? esc(mtu) : '—'}</dd>`
    + `<dt>${esc(t('wt.inspect.wg_listen_port'))}</dt><dd dir="ltr">${wg?.listen_port ? esc(wg.listen_port) : '—'}</dd>`
    + `</dl>`
    + `<div><div style="font-size:calc(11px*var(--fs));color:var(--text-3);margin-bottom:3px">${esc(t('wt.inspect.wg_pubkey'))}</div>${keyRow}</div>`
    + peersHtml
    + `</div>`;
}

export function renderExternalSnippet(snippet: Awaited<ReturnType<typeof externalSnippet>>): string {
  const block = (label: string, value: string, id: string) => value
    ? `<div class="wt-ins-panel"><div class="wt-ins-panel-h"><span>${esc(label)}</span>`
      + `<button type="button" class="btn wt-btn-xs" data-copy-cfg="${id}">${icon('i-copy', 'icon-14')}${esc(t('common.copy'))}</button></div>`
      + `<pre class="wt-code-box" dir="ltr" id="${id}">${esc(value)}</pre></div>` : '';
  const content = block(t('wt.command'), snippet.wattunnel_command, 'ins-command')
    + block(t('wt.wg_config'), snippet.wireguard_config, 'ins-wg-config');
  return content || `<div class="help">${esc(t('wt.unavailable'))}</div>`;
}

export function renderInspectBody(state: TunnelState) {
  const body = $('ins-body');
  const fb = $('ins-fallback');
  if (state.inspectFallback) {
    fb.innerHTML = icon('i-alert', 'icon-16') + `<div>${esc(t('wt.inspect.fallback_notice'))}</div>`;
    fb.hidden = false;
  } else {
    fb.hidden = true;
  }

  const tun = state.inspectData?.tunnel || state.tunnels.find(x => x.id === state.inspectTunnelId);
  if (!tun) {
    body.innerHTML = `<div class="empty">${esc(t('common.loading'))}</div>`;
    return;
  }
  $('ins-title').textContent = t('wt.inspect.title', { name: tun.name });
  $('ins-status-pill').innerHTML = tunnelStatusPill(tun);

  if (state.inspectTab === 'summary') {
    const entryNode = state.inspectData?.entry_node || state.nodeMap().get(tun.entry_node_id);
    const exitNode = state.inspectData?.exit_node || state.nodeMap().get(tun.exit_node_id);
    const groups = state.inspectData?.groups || state.linkedGroupsFor(tun.id);
    const kv = (lbl: string, val: string) =>
      `<div class="wt-ins-kv"><small>${esc(lbl)}</small><b dir="ltr">${esc(val)}</b></div>`;

    const allocGrid = `<div class="wt-ins-grid">`
      + kv(t('wt.inspect.entry_node'), entryNode ? `${entryNode.name} (${entryNode.addr || 'local'})` : state.nodeName(tun.entry_node_id))
      + (tun.exit_mode === 'external'
        ? kv(t('wt.modal.peer_key'), tun.external_wg_pub || '—')
        : kv(t('wt.inspect.exit_node'), exitNode ? `${exitNode.name} (${exitNode.addr || 'local'})` : state.nodeName(tun.exit_node_id)))
      + kv(t('wt.inspect.transport_port'), tun.transport_port ? String(tun.transport_port) : 'auto')
      + kv(t('wt.inspect.local_bind_port'), tun.local_bind_port ? String(tun.local_bind_port) : '—')
      + kv(t('wt.inspect.wg_listen_port'), tun.wg_listen_port ? String(tun.wg_listen_port) : '—')
      + kv(t('wt.inspect.metrics_port'), tun.metrics_port ? String(tun.metrics_port) : '—')
      + kv(t('wt.inspect.wg_subnet'), tun.wg_subnet || '—')
      + kv(t('wt.inspect.route_table'), tun.route_table ? String(tun.route_table) : '—')
      + kv(t('wt.inspect.fwmark'), tun.fwmark ? `0x${tun.fwmark.toString(16)} (${tun.fwmark})` : '—')
      + kv(t('wt.inspect.route_slot'), tun.route_slot ? String(tun.route_slot) : '—')
      + (() => {
        const legPorts = formatPerLegPorts(tun.per_leg_ports);
        return legPorts.length
          ? kv(t('wt.legs.ports_label'), legPorts.map(p => `${p.carrier}:${p.port}`).join(', '))
          : '';
      })()
      + `</div>`;

    const insBondedLegs = renderBondedLegsHTML({
      tunnelId: tun.id,
      carrier: tun.carrier,
      enabled: tun.enabled,
      perLegPorts: tun.per_leg_ports,
      liveStats: state.inspectData?.entry_runtime?.stats ?? tun.stats ?? tun.stats_snapshot,
      legStates: state.legMuteStates.get(tun.id),
      togglingLegs: state.togglingLegs,
    });
    const bondedBlock = insBondedLegs
      ? `<div class="wt-ins-panel" style="margin-bottom:12px">${insBondedLegs}</div>`
      : '';

    const runtimeSplit = `<div class="wt-ins-split" style="margin-bottom:12px">`
      + renderRuntimePanel(t('wt.inspect.runtime_entry'), state.inspectData?.entry_runtime, state.inspectData?.entry_error)
      + (tun.exit_mode === 'external' ? '' : renderRuntimePanel(t('wt.inspect.runtime_exit'), state.inspectData?.exit_runtime, state.inspectData?.exit_error))
      + `</div>`;

    const groupsBlock = `<div class="wt-ins-panel">`
      + `<div class="wt-ins-panel-h"><span>${esc(t('wt.inspect.linked_groups'))}</span><span class="mono muted">${groups.length}</span></div>`
      + (groups.length
        ? `<div class="wt-groups-row">${groups.map(g => `<span class="wt-gchip${g.enabled ? '' : ' off'}">${esc(g.name)}<small>${esc(g.layer)}</small></span>`).join('')}</div>`
        : `<div class="help">${esc(t('wt.card.groups_none'))}</div>`)
      + `</div>`;

    const setup = tun.exit_mode === 'external'
      ? `<button type="button" class="btn" data-external-snippet="${esc(tun.id)}">${esc(t('wt.snippet'))}</button>`
        + '<div id="ins-snippet" class="wt-ins-split" aria-live="polite" style="width:100%"></div>' : '';
    const details = renderNetworkDetails(tun);
    body.innerHTML = (details ? `<div class="wt-ops-bar">${details}${setup}</div>` : '')
      + allocGrid + bondedBlock + runtimeSplit + groupsBlock;
    return;
  }

  if (state.inspectTab === 'wireguard') {
    if (tun.purpose === 'mgmt') {
      body.innerHTML = `<div class="callout">${icon('i-shield', 'icon-16')}<div>${esc(t('wt.inspect.wg_not_used'))}</div></div>`;
      return;
    }
    body.innerHTML = `<div class="wt-ins-split">`
      + renderWGPanel(t('wt.inspect.wg_entry'), state.inspectData?.entry_wg, tun.wg_entry_pub, tun.wg_iface, tun.wg_mtu)
      + renderWGPanel(t('wt.inspect.wg_exit'), state.inspectData?.exit_wg, tun.external_wg_pub || tun.wg_exit_pub, tun.wg_iface, tun.wg_mtu)
      + `</div>`;
    return;
  }

  if (state.inspectTab === 'configs') {
    const entryCfg = (state.inspectData?.entry_config_redacted || '').trim();
    const exitCfg = (state.inspectData?.exit_config_redacted || '').trim();
    const cfgCard = (title: string, content: string, id: string, errMsg?: string) =>
      `<div class="wt-ins-panel">`
      + `<div class="wt-ins-panel-h"><span>${esc(title)}</span>`
      + (content ? `<button type="button" class="btn wt-btn-xs" data-copy-cfg="${id}">${icon('i-copy', 'icon-14')}<span>${esc(t('common.copy'))}</span></button>` : '')
      + `</div>`
      + (errMsg ? `<div class="wt-err-line" dir="ltr" title="${esc(errMsg)}">${esc(errMsg)}</div>` : '')
      + `<pre class="wt-code-box" dir="ltr" id="${id}">${esc(content || t('wt.inspect.cfg_empty'))}</pre>`
      + `</div>`;
    body.innerHTML = `<div class="wt-ins-split">`
      + cfgCard(t('wt.inspect.cfg_entry'), entryCfg, 'ins-cfg-entry', state.inspectData?.entry_config_error)
      + cfgCard(t('wt.inspect.cfg_exit'), exitCfg, 'ins-cfg-exit', state.inspectData?.exit_config_error)
      + `</div>`;
    return;
  }

  // Split Logs tab
  const renderSplitLogText = (lines: LogLine[] | null | undefined, err?: string) => {
    if (err) return `${t('wt.logs.error_prefix')}${err}`;
    if (!state.inspectLogs) return t('common.loading');
    const filtered = filterLogLines(lines, state.inspectLogFilter);
    if (!filtered.length) return state.inspectLogFilter.trim() ? t('wt.inspect.logs_no_match') : t('wt.logs.empty');
    return formatLogLines(filtered);
  };

  const existingFilter = document.getElementById('ins-log-filter') as HTMLInputElement | null;
  if (!existingFilter) {
    body.innerHTML = `<div class="toolbar" style="margin-bottom:10px">`
      + `<label class="search" style="flex:1;min-width:200px">${icon('i-search', 'icon-16')}<input id="ins-log-filter" value="${esc(state.inspectLogFilter)}" placeholder="${esc(t('wt.inspect.logs_filter_ph'))}"></label>`
      + `<button type="button" class="btn wt-btn-xs" id="ins-logs-refresh">${icon('i-refresh', 'icon-14')}<span>${esc(t('common.refresh'))}</span></button>`
      + `</div>`
      + `<div class="wt-ins-split">`
      + `<div class="wt-ins-panel"><div class="wt-ins-panel-h"><span>${esc(t('wt.inspect.logs_entry'))}</span><button type="button" class="icon-btn" data-copy-cfg="ins-log-entry" style="width:26px;height:26px">${icon('i-copy', 'icon-14')}</button></div><pre class="wt-log" id="ins-log-entry" dir="ltr"></pre></div>`
      + `<div class="wt-ins-panel"><div class="wt-ins-panel-h"><span>${esc(t('wt.inspect.logs_exit'))}</span><button type="button" class="icon-btn" data-copy-cfg="ins-log-exit" style="width:26px;height:26px">${icon('i-copy', 'icon-14')}</button></div><pre class="wt-log" id="ins-log-exit" dir="ltr"></pre></div>`
      + `</div>`;
    $('ins-log-filter').addEventListener('input', e => {
      state.inspectLogFilter = (e.currentTarget as HTMLInputElement).value;
      updateInspectLogPanes();
    });
    $('ins-logs-refresh').addEventListener('click', e => busy(e.currentTarget as HTMLElement, () => fetchInspectLogs(state)).catch(fail));
  }
  const updateInspectLogPanes = () => {
    const ePre = document.getElementById('ins-log-entry');
    const xPre = document.getElementById('ins-log-exit');
    if (ePre) {
      ePre.textContent = renderSplitLogText(state.inspectLogs?.entry, state.inspectLogs?.entry_error);
      ePre.scrollTop = ePre.scrollHeight;
    }
    if (xPre) {
      xPre.textContent = renderSplitLogText(state.inspectLogs?.exit, state.inspectLogs?.exit_error);
      xPre.scrollTop = xPre.scrollHeight;
    }
  };
  updateInspectLogPanes();
}

async function fetchInspectLogs(state: TunnelState) {
  if (!state.inspectTunnelId) return;
  state.inspectLogs = await get<TunnelLogsResponse>(`wattunnel/tunnels/${state.inspectTunnelId}/logs?limit=200`);
  if (state.inspectTab === 'logs') renderInspectBody(state);
}

async function fetchInspectData(state: TunnelState) {
  if (!state.inspectTunnelId) return;
  state.inspectFallback = false;
  const id = state.inspectTunnelId;
  try {
    const data = await get<TunnelInspectResponse>(`wattunnel/tunnels/${id}/inspect`);
    if (state.inspectTunnelId !== id) return;
    state.inspectData = data;
  } catch (err) {
    if (state.inspectTunnelId !== id) return;
    if (err instanceof ApiError && (err.status === 404 || err.status === 405 || err.status === 501)) {
      const localTun = state.tunnels.find(x => x.id === state.inspectTunnelId);
      state.inspectFallback = true;
      state.inspectData = localTun ? {
        tunnel: localTun,
        entry_node: state.nodeMap().get(localTun.entry_node_id) || null,
        exit_node: state.nodeMap().get(localTun.exit_node_id) || null,
        groups: state.linkedGroupsFor(localTun.id),
      } : null;
    } else {
      throw err;
    }
  }
  if (state.inspectData && hasLiveCarrierMuteState(state.inspectData.entry_runtime?.stats)) {
    state.legMuteStates.delete(state.inspectTunnelId);
  }
  renderInspectBody(state);
}

export function openInspectModal(state: TunnelState, tunnelId: number, initialTab: InspectTab = 'summary') {
  closeQuickSwitch(state);
  state.inspectTunnelId = tunnelId;
  state.inspectTab = initialTab;
  state.inspectData = null;
  state.inspectLogs = null;
  state.inspectFallback = false;
  state.inspectLogFilter = '';
  $('ins-tabs').querySelectorAll('button').forEach(b => b.classList.toggle('on', b.getAttribute('data-itab') === initialTab));
  $('ins-body').innerHTML = `<div class="empty">${esc(t('common.loading'))}</div>`;
  const tun = state.tunnels.find(x => x.id === tunnelId);
  if (tun) {
    $('ins-title').textContent = t('wt.inspect.title', { name: tun.name });
    $('ins-status-pill').innerHTML = tunnelStatusPill(tun);
  }
  openModal('m-inspect');
  void fetchInspectData(state).catch(fail);
  if (initialTab === 'logs') void fetchInspectLogs(state).catch(fail);
}

export async function handleCarrierToggle(state: TunnelState, tunnelId: number, carrier: string) {
  const key = `${tunnelId}:${carrier}`;
  if (state.togglingLegs.has(key)) return;
  const tun = state.tunnels.find(x => x.id === tunnelId);
  state.togglingLegs.add(key);
  renderTunnelCards(state);
  if (state.inspectTunnelId === tunnelId && !$('m-inspect').hidden) renderInspectBody(state);
  try {
    const res = await post<CarrierToggleResponse>(state.routes.carrierToggle(tunnelId), {
      carrier,
      side: 'entry',
    });
    const stateMap = state.legMuteStates.get(tunnelId) || new Map<string, boolean>();
    stateMap.set(carrier.trim().toLowerCase(), !!res.muted);
    state.legMuteStates.set(tunnelId, stateMap);
    toast(t(res.muted ? 'wt.legs.toast_muted' : 'wt.legs.toast_unmuted', {
      carrier: res.carrier || carrier,
      name: tun?.name || `#${tunnelId}`,
    }));
  } catch (err) {
    fail(err);
  } finally {
    state.togglingLegs.delete(key);
    renderTunnelCards(state);
    if (state.inspectTunnelId === tunnelId && !$('m-inspect').hidden) renderInspectBody(state);
  }
}

export function bindInspect(state: TunnelState) {
  // Don't retain a sensitive setup command after the drawer closes.
  const drawer = $('m-inspect');
  new MutationObserver(() => {
    if (drawer.hidden) $('ins-snippet')?.replaceChildren();
  }).observe(drawer, { attributes: true, attributeFilter: ['hidden'] });
  $('ins-tabs').addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest<HTMLElement>('[data-itab]');
    if (!b) return;
    state.inspectTab = b.getAttribute('data-itab') as InspectTab;
    $('ins-tabs').querySelectorAll('button').forEach(x => x.classList.toggle('on', x === b));
    $('ins-body').innerHTML = '';
    renderInspectBody(state);
    if (state.inspectTab === 'logs' && !state.inspectLogs) {
      void fetchInspectLogs(state).catch(fail);
    }
  });
  $('ins-refresh').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    await fetchInspectData(state);
    if (state.inspectTab === 'logs' || state.inspectLogs) await fetchInspectLogs(state);
  }).catch(fail));
  $('ins-body').addEventListener('click', async e => {
    const el = e.target as HTMLElement;
    const setup = el.closest<HTMLButtonElement>('[data-external-snippet]');
    if (setup) {
      const target = $('ins-snippet');
      if (target.childElementCount) {
        target.replaceChildren();
        setup.textContent = t('wt.snippet');
        return;
      }
      await busy(setup, async () => {
        const snippet = await externalSnippet(Number(setup.dataset.externalSnippet));
        if (!target.isConnected || $('m-inspect').hidden) return;
        target.innerHTML = renderExternalSnippet(snippet);
        setup.textContent = t('wt.hide_snippet');
      }).catch(fail);
      return;
    }
    const legBtn = el.closest<HTMLElement>('[data-wt-leg-toggle]');
    if (legBtn) {
      const id = Number(legBtn.getAttribute('data-wt-leg-toggle'));
      const carrier = legBtn.getAttribute('data-leg-carrier') || '';
      if (id && carrier) void handleCarrierToggle(state, id, carrier);
      return;
    }
    const valBtn = el.closest<HTMLElement>('[data-copy-val]');
    if (valBtn) {
      await copyText(valBtn.getAttribute('data-copy-val') || '');
      toast(t('wt.inspect.copied'));
      return;
    }
    const cfgBtn = el.closest<HTMLElement>('[data-copy-cfg]');
    if (cfgBtn) {
      const targetEl = document.getElementById(cfgBtn.getAttribute('data-copy-cfg') || '');
      if (targetEl) {
        await copyText(targetEl.textContent || '');
        toast(t('wt.inspect.copied'));
      }
    }
  });
}
