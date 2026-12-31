import { $, dateTime, esc, flag, icon } from '../common';
import { t } from '../i18n';
import { renderBondedLegsHTML } from './carriers';
import {
  formatCheckDetail, formatCpuRam, formatExitIP, formatLatencyMs, formatPacketLoss,
  formatThroughputBps, formatTrafficPair, stageLabel,
} from './format';
import { populateBenchmarkSelectors, populateDiagnosticTunnels } from './selectors';
import { renderSparklineSVG } from './sparklines';
import type { TunnelState } from './state';
import type { WatTunnel } from './types';

// ---------- Renderers ----------

export function tunnelStatusPill(tun: WatTunnel): string {
  const h = tun.health_state || {};
  if (!tun.enabled || tun.deploy_status === 'disabled') {
    return `<span class="pill pill--off"><span class="dot dot--off"></span>${esc(t('wt.status.disabled'))}</span>`;
  }
  if (tun.deploy_status === 'failed') {
    return `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(t('wt.status.failed'))}</span>`;
  }
  if (tun.deploy_status === 'provisioning') {
    return `<span class="pill pill--warn"><span class="dot dot--warn"></span>${esc(t('wt.status.provisioning'))}</span>`;
  }
  if (h.connected) {
    return `<span class="pill pill--ok"><span class="dot dot--ok dot--live"></span>${esc(t('wt.status.connected'))}</span>`;
  }
  return `<span class="pill pill--warn"><span class="dot dot--warn"></span>${esc(t('wt.status.disconnected'))}</span>`;
}

export function renderNetworkDetails(tun: WatTunnel): string {
  const endpoint = tun.exit_mode === 'external'
    ? `<span class="pill pill--accent">${esc(t('wt.external'))}</span><bdi dir="ltr">${esc(tun.external_endpoint || '—')}</bdi>` : '';
  const subnet = tun.ipv6_enabled
    ? `<span class="pill pill--off" dir="ltr">IPv6</span><bdi dir="ltr">${esc(tun.ipv6_subnet || '—')}</bdi>`
      + `<bdi dir="ltr">${esc(tun.wg_entry_ip6 || '—')} → ${esc(tun.wg_exit_ip6 || '—')}</bdi>` : '';
  return endpoint || subnet ? `<div class="wt-addresses">${endpoint}${subnet}</div>` : '';
}

export function renderTunnelCards(state: TunnelState) {
  const edgeCount = state.tunnels.filter(x => x.purpose === 'edge_traffic').length;
  const mgmtCount = state.tunnels.filter(x => x.purpose === 'mgmt').length;
  $('ovf-all').textContent = String(state.tunnels.length);
  $('ovf-edge').textContent = String(edgeCount);
  $('ovf-mgmt').textContent = String(mgmtCount);

  const list = state.overviewFilter === 'all' ? state.tunnels : state.tunnels.filter(x => x.purpose === state.overviewFilter);
  const grid = $('ov-tunnels-grid');
  if (!list.length) {
    const msg = state.tunnels.length ? t('wt.tunnels.empty_filtered') : t('wt.tunnels.empty');
    grid.innerHTML = `<div class="c-card" style="grid-column:1/-1;padding:24px;text-align:center"><div class="empty">${esc(msg)}</div></div>`;
    return;
  }

  const nm = state.nodeMap();
  grid.innerHTML = list.map(tun => {
    const h = tun.health_state || {};
    const st = tun.stats_snapshot || {};
    const connected = tun.enabled && !!h.connected;
    const isMgmt = tun.purpose === 'mgmt';
    const cardCls = !tun.enabled
      ? 'is-off'
      : tun.deploy_status === 'failed'
        ? 'is-err'
        : !connected
          ? 'is-warn'
          : '';

    const purposeTag = isMgmt
      ? `<span class="tag tag--dns">${esc(t('wt.purpose.mgmt'))}</span>`
      : `<span class="tag tag--l7">${esc(t('wt.purpose.edge_traffic'))}</span>`;

    const entryNode = nm.get(tun.entry_node_id);
    const exitNode = nm.get(tun.exit_node_id);
    const entryFlag = entryNode && !entryNode.local && entryNode.cc ? flag(entryNode.cc) : '';
    const exitFlag = exitNode && !exitNode.local && exitNode.cc ? flag(exitNode.cc) : '';

    const rawRtt = (st.srtt_ms && st.srtt_ms > 0) ? st.srtt_ms : h.latency_ms;
    const rttStr = connected ? formatLatencyMs(rawRtt, true) : '—';
    const lossMeasured = connected && typeof st.srtt_ms === 'number' && st.srtt_ms > 0;
    const lossStr = formatPacketLoss(st.loss_pct, lossMeasured);

    const carrierLabel = (tun.carrier || 'auto').toUpperCase();
    const presetVal = tun.advanced?.preset ? String(tun.advanced.preset) : '';
    const midParts = [
      `<span class="wt-path-carrier">${esc(carrierLabel)}</span>`,
      presetVal ? `<span class="muted">${esc(presetVal)}</span>` : '',
      tun.reverse_mode ? `<span class="muted">rev</span>` : '',
      rttStr !== '—' ? `<span>${esc(rttStr)}</span>` : '',
      lossStr !== '—' ? `<span>${esc(lossStr)}</span>` : '',
    ].filter(Boolean).join('<span class="muted">·</span>');

    const exitIP = formatExitIP(h.exit_ip);
    const exitIPHtml = !isMgmt
      ? (exitIP.available
        ? `<button type="button" class="wt-path-ip ok" data-copy-ip="${esc(exitIP.value)}" title="${esc(t('wt.card.exit_ip'))}">${esc(exitIP.value)}</button>`
        : `<span class="wt-path-ip" title="${esc(t('wt.card.exit_ip'))}"><span class="wt-unavail">${esc(exitIP.value)}</span></span>`)
      : '';

    const pathStateCls = !tun.enabled ? '' : connected ? 'is-up' : tun.deploy_status === 'failed' ? 'is-err' : '';

    // Layer Health Strip
    let layerStripHtml = '';
    if (isMgmt) {
      const localBind = tun.local_bind_port > 0
        ? t('wt.card.mgmt_local', { port: tun.local_bind_port })
        : '127.0.0.1:—';
      layerStripHtml = `<span class="wt-lchip info">${esc(t('wt.card.mgmt_mtls'))}</span>`
        + `<span class="wt-lchip" dir="ltr">${esc(localBind)}</span>`
        + `<span class="wt-lchip">${esc(t('wt.card.mgmt_no_wg'))}</span>`;
    } else {
      const hsOk = connected && !!h.wg_handshake;
      const routeOk = connected && h.routing_ok !== false;
      const fwOk = connected && h.firewall_ok !== false;
      layerStripHtml = `<span class="wt-lchip ${tun.enabled ? (hsOk ? 'ok' : 'warn') : ''}" dir="ltr">`
        + `${esc(t('wt.card.wg_iface'))}: ${esc(tun.wg_iface || '—')} · ${esc(t(hsOk ? 'wt.card.handshake_ok' : 'wt.card.handshake_wait'))}`
        + `</span>`
        + (tun.route_table ? `<span class="wt-lchip ${tun.enabled ? (routeOk ? 'ok' : 'warn') : ''}">${esc(t('wt.card.kill_switch', { table: tun.route_table }))}</span>` : '')
        + `<span class="wt-lchip ${tun.enabled ? (fwOk ? 'ok' : 'warn') : ''}">${esc(t(fwOk ? 'wt.card.firewall_isolated' : 'wt.card.firewall_warn'))}</span>`
        + `<span class="wt-lchip" dir="ltr">${esc(t('wt.card.mtu', { mtu: tun.wg_mtu || 1360 }))}</span>`;
    }

    // Sparkline & Telemetry Strip
    const samples = state.sparklines.getRttValues(tun.id);
    const sparkEmptyLbl = state.sparklines.hasHistoryFailed(tun.id)
      ? t('wt.card.spark_unavailable')
      : (connected ? t('wt.card.spark_collecting') : t('wt.card.spark_inactive'));
    const sparkSvg = renderSparklineSVG(samples, {
      color: connected ? 'var(--ok)' : 'var(--accent)',
      emptyLabel: sparkEmptyLbl,
    });
    const sparkMeta = samples.length >= 2
      ? `${formatLatencyMs(Math.min(...samples), true)}–${formatLatencyMs(Math.max(...samples), true)}`
      : sparkEmptyLbl;

    // Bonded legs + per_leg_ports mute/unmute controls
    const bondedLegsHtml = renderBondedLegsHTML({
      tunnelId: tun.id,
      carrier: tun.carrier,
      enabled: tun.enabled,
      perLegPorts: tun.per_leg_ports,
      liveStats: tun.stats ?? tun.stats_snapshot,
      legStates: state.legMuteStates.get(tun.id),
      togglingLegs: state.togglingLegs,
    });

    const tpStr = connected && st.alive ? formatThroughputBps(st.rate_bps, true) : '—';
    const hasTraffic = ((st.bytes_in_total || st.bytes_in || 0) > 0 || (st.bytes_out_total || st.bytes_out || 0) > 0);
    const trafficStr = hasTraffic
      ? formatTrafficPair(st.bytes_out_total ?? st.bytes_out, st.bytes_in_total ?? st.bytes_in, true)
      : '—';

    // Connected DNS Groups
    const linked = state.linkedGroupsFor(tun.id);
    let groupsHtml = '';
    if (!isMgmt) {
      if (linked.length) {
        groupsHtml = `<div class="wt-groups-row">`
          + `<span class="wt-groups-lbl">${esc(t('wt.card.groups_label'))}:</span>`
          + linked.map(g => `<span class="wt-gchip${g.enabled ? '' : ' off'}">${esc(g.name)}<small>${esc(g.layer)}</small></span>`).join('')
          + `</div>`;
      } else {
        groupsHtml = `<div class="wt-groups-row"><span class="wt-groups-lbl">${esc(t('wt.card.groups_none'))}</span></div>`;
      }
    }

    // Inline Full Check or Quick Switch stage banner
    const busyMsg = state.cardBusyStage.get(tun.id);
    const busyHtml = busyMsg
      ? `<div class="callout" style="padding:7px 9px;font-size:calc(12px*var(--fs))">${icon('i-refresh', 'icon-14')}<div>${esc(busyMsg)}</div></div>`
      : '';

    const chk = state.cardFullChecks.get(tun.id);
    let checkHtml = '';
    if (chk) {
      const passed = chk.checks.filter(c => c.ok).length;
      const total = chk.checks.length;
      const headText = t(chk.ok ? 'wt.card.check_passed' : 'wt.card.check_failed', {
        passed,
        total,
        ms: Math.round(chk.total_ms || 0),
      });
      const dots = chk.checks.map(c => {
        const det = formatCheckDetail(c.detail);
        return `<span class="wt-chk-dot ${c.ok ? 'ok' : 'err'}" title="${esc(det || c.summary || '')}">`
          + `${c.ok ? '✓' : '✕'} ${esc(stageLabel(c.name))}`
          + `</span>`;
      }).join('');
      checkHtml = `<div class="wt-card-check ${chk.ok ? 'ok' : 'err'}">`
        + `<div class="wt-card-check-head"><span>${esc(headText)}</span>`
        + `<button type="button" class="icon-btn" data-dismiss-check="${tun.id}" style="width:22px;height:22px" aria-label="Dismiss">${icon('i-x', 'icon-14')}</button></div>`
        + `<div class="wt-card-check-pills">${dots}</div>`
        + `</div>`;
    }

    const errLine = tun.last_error || h.error;
    const errHtml = errLine
      ? `<div class="wt-err-line" dir="ltr" title="${esc(errLine)}">${esc(errLine)}</div>`
      : '';
    const toggleTitle = tun.enabled ? t('wt.tunnels.act_disable') : t('wt.tunnels.act_enable');

    return `<article class="wt-card ${cardCls}" data-tunnel-card="${tun.id}">`
      + `<div class="wt-c-head">`
      + `<span class="wt-c-name" title="${esc(tun.name)}">${esc(tun.name)}</span>`
      + purposeTag
      + `<div class="wt-c-head-right">`
      + tunnelStatusPill(tun)
      + `<label class="switch" title="${esc(toggleTitle)}"><input type="checkbox" data-wt-toggle="${tun.id}" ${tun.enabled ? 'checked' : ''} aria-label="${esc(toggleTitle)}"><i></i></label>`
      + `</div>`
      + `</div>`
      + errHtml
      + `<div class="wt-path ${pathStateCls}">`
      + `<span class="wt-path-node" title="${esc(state.nodeName(tun.entry_node_id))}">${entryFlag}<span>${esc(state.nodeShortName(tun.entry_node_id))}</span></span>`
      + `<span class="wt-path-track"><span class="wt-path-line"></span><span class="wt-path-mid">${midParts}</span><span class="wt-path-line"></span><span class="wt-path-arrow">▶</span></span>`
      + (tun.exit_mode === 'external'
        ? `<span class="wt-path-node"><span>${esc(t('wt.external'))}</span></span>`
        : `<span class="wt-path-node" title="${esc(state.nodeName(tun.exit_node_id))}">${exitFlag}<span>${esc(state.nodeShortName(tun.exit_node_id))}</span></span>`)
      + exitIPHtml
      + `</div>`
      + renderNetworkDetails(tun)
      + `<div class="wt-layers">${layerStripHtml}</div>`
      + bondedLegsHtml
      + `<div class="wt-telemetry">`
      + `<div class="wt-spark-wrap">`
      + `<div class="wt-spark-head"><span>${esc(t('wt.card.spark_rtt'))}</span><span class="mono" dir="ltr">${esc(sparkMeta)}</span></div>`
      + sparkSvg
      + `</div>`
      + `<div class="wt-tel-nums" dir="ltr">`
      + `<b>${esc(tpStr)}</b>`
      + `<span>${esc(trafficStr)}</span>`
      + `</div>`
      + `</div>`
      + groupsHtml
      + busyHtml
      + checkHtml
      + `<div class="wt-card-acts">`
      + `<button type="button" class="btn wt-btn-xs" data-wt-qswitch="${tun.id}">${icon('i-zap', 'icon-14')}<span>${esc(t('wt.card.quick_switch'))}</span></button>`
      + `<button type="button" class="btn wt-btn-xs" data-wt-fullcheck="${tun.id}"${tun.enabled ? '' : ' disabled'}>${icon('i-shield', 'icon-14')}<span>${esc(t('wt.card.full_check'))}</span></button>`
      + `<button type="button" class="btn wt-btn-xs" data-wt-inspect="${tun.id}">${icon('i-eye', 'icon-14')}<span>${esc(t('wt.card.inspect'))}</span></button>`
      + `<span class="act-sp"></span>`
      + `<button type="button" class="icon-btn" data-wt-logs="${tun.id}" title="${esc(t('wt.tunnels.act_logs'))}">${icon('i-terminal', 'icon-14')}</button>`
      + `<button type="button" class="icon-btn" data-wt-restart="${tun.id}" title="${esc(t('wt.tunnels.act_restart'))}"${tun.enabled ? '' : ' disabled'}>${icon('i-refresh', 'icon-14')}</button>`
      + `<button type="button" class="icon-btn" data-wt-edit="${tun.id}" title="${esc(t('wt.tunnels.act_edit'))}">${icon('i-edit', 'icon-14')}</button>`
      + `<button type="button" class="icon-btn danger" data-wt-del="${tun.id}" title="${esc(t('wt.tunnels.act_delete'))}">${icon('i-trash', 'icon-14')}</button>`
      + `</div>`
      + `</article>`;
  }).join('');
}

export function renderOverview(state: TunnelState) {
  if (!state.overview) return;
  const c = state.overview.core;
  const corePill = $('ov-core-pill');
  if (c.installed) {
    corePill.innerHTML = `<span class="pill pill--ok"><span class="dot dot--ok"></span>${esc(t('wt.overview.installed'))}</span>`;
  } else {
    corePill.innerHTML = `<span class="pill pill--warn"><span class="dot dot--warn"></span>${esc(t('wt.overview.not_installed'))}</span>`;
  }
  $('ov-core-ver').textContent = c.installed ? (c.version || t('wt.overview.installed')) : t('wt.overview.not_installed');
  $('ov-core-meta').textContent = `${c.arch || '—'} · ${c.running_tunnels}/${c.total_tunnels} proc`;

  $('ov-active').textContent = `${state.overview.active} / ${state.overview.total}`;
  $('ov-active-sub').textContent = t('wt.overview.disconnected_sub', {
    disconnected: state.overview.disconnected,
    disabled: state.overview.disabled,
  });

  const s = state.overview.stats || {};
  const hasActive = state.overview.active > 0 && !!s.alive;
  const hasTraffic = state.overview.total > 0 && ((s.bytes_in_total || 0) > 0 || (s.bytes_out_total || 0) > 0);
  const measuredRtt = hasActive && typeof s.srtt_ms === 'number' && s.srtt_ms > 0;

  $('ov-throughput').innerHTML = hasActive
    ? esc(formatThroughputBps(s.rate_bps, true))
    : `<span class="wt-unavail">—</span>`;
  $('ov-traffic').textContent = hasTraffic
    ? formatTrafficPair(s.bytes_out_total, s.bytes_in_total, true)
    : t('wt.unavailable');
  $('ov-latency').innerHTML = measuredRtt
    ? esc(formatLatencyMs(s.srtt_ms, true))
    : `<span class="wt-unavail">—</span>`;
  $('ov-procs-sub').textContent = hasActive && typeof s.sessions_up === 'number'
    ? `${s.sessions_up}/${s.sessions || s.sessions_up} sess`
    : t('wt.overview.total_sub', { count: state.overview.total });
  $('ov-loss').innerHTML = measuredRtt
    ? esc(formatPacketLoss(s.loss_pct, true))
    : `<span class="wt-unavail">—</span>`;
  $('ov-loss-sub').textContent = hasActive && typeof s.retrans === 'number'
    ? `${s.retrans} retrans`
    : '—';

  if (state.coreStatus) {
    const fleetNodes = state.coreStatus.nodes || [];
    if (fleetNodes.length === 0) {
      $('ov-fleet-ready').textContent = t('wt.overview.fleet_panel_only');
      $('ov-fleet-pill').innerHTML = c.installed
        ? `<span class="dot dot--ok"></span>`
        : `<span class="dot dot--warn"></span>`;
    } else {
      const ready = fleetNodes.filter(n => n.core?.installed && !n.error).length;
      $('ov-fleet-ready').textContent = t('wt.overview.fleet_ready_val', { ready, total: fleetNodes.length });
      const allOk = ready === fleetNodes.length && c.installed;
      $('ov-fleet-pill').innerHTML = `<span class="dot ${allOk ? 'dot--ok' : 'dot--warn'}"></span>`;
    }
  } else {
    $('ov-fleet-ready').textContent = '—';
    $('ov-fleet-pill').innerHTML = '';
  }

  const coreErr = $('ov-core-err');
  if (c.last_error) {
    coreErr.innerHTML = icon('i-alert', 'icon-16') + `<div class="mono" dir="ltr">${esc(c.last_error)}</div>`;
    coreErr.hidden = false;
  } else {
    coreErr.hidden = true;
  }

  renderTunnelCards(state);

  const events = state.overview.events || [];
  $('ov-events').innerHTML = events.length ? events.map(ev => {
    const lvl = (ev.level || 'info').toLowerCase();
    const pillCls = lvl === 'error' ? 'pill--error' : lvl === 'warn' ? 'pill--warn' : 'pill--info';
    const lvlText = t('wt.level.' + (lvl === 'error' || lvl === 'warn' ? lvl : 'info'));
    const ts = ev.ts ? dateTime(Date.parse(ev.ts)) : '—';
    return `<tr>`
      + `<td class="mono muted" dir="ltr" data-label="${esc(t('wt.overview.col_time'))}">${esc(ts)}</td>`
      + `<td data-label="${esc(t('wt.overview.col_level'))}"><span class="pill ${pillCls}">${esc(lvlText)}</span></td>`
      + `<td data-label="${esc(t('wt.overview.col_tunnel'))}"><b>${esc(state.tunnelNameById(ev.tunnel_id))}</b></td>`
      + `<td class="mono" dir="ltr" data-label="${esc(t('wt.overview.col_action'))}">${esc(ev.action || '—')}</td>`
      + `<td data-label="${esc(t('wt.overview.col_message'))}"><span class="mono" dir="ltr" style="font-size:calc(12px*var(--fs))">${esc(ev.message || '—')}</span></td>`
      + `</tr>`;
  }).join('') : `<tr><td colspan="5" class="empty">${esc(t('wt.overview.events_empty'))}</td></tr>`;
}

export function renderTunnels(state: TunnelState) {
  $('wt-tab-tunnels-count').textContent = String(state.tunnels.length);
  const edgeCount = state.tunnels.filter(x => x.purpose === 'edge_traffic').length;
  const mgmtCount = state.tunnels.filter(x => x.purpose === 'mgmt').length;
  $('tf-all').textContent = String(state.tunnels.length);
  $('tf-edge').textContent = String(edgeCount);
  $('tf-mgmt').textContent = String(mgmtCount);

  const list = state.tunnelFilter === 'all' ? state.tunnels : state.tunnels.filter(x => x.purpose === state.tunnelFilter);
  const emptyMsg = state.tunnels.length ? t('wt.tunnels.empty_filtered') : t('wt.tunnels.empty');

  $('wt-tunnels-rows').innerHTML = list.length ? list.map(tun => {
    const h = tun.health_state || {};
    const st = tun.stats_snapshot || {};
    const connected = tun.enabled && !!h.connected;
    const purposeTag = tun.purpose === 'mgmt'
      ? `<span class="tag tag--dns">${esc(t('wt.purpose.mgmt'))}</span>`
      : `<span class="tag tag--l7">${esc(t('wt.purpose.edge_traffic'))}</span>`;
    const routeHtml = `<span dir="ltr" style="display:inline-flex;align-items:center;gap:5px;flex-wrap:wrap">`
      + `<span>${esc(state.nodeName(tun.entry_node_id))}</span>`
      + `<span class="muted">→</span>`
      + `<span>${esc(tun.exit_mode === 'external' ? t('wt.external') : state.nodeName(tun.exit_node_id))}</span>`
      + `</span>`;
    const carrierExtra = [
      tun.reverse_mode ? 'rev' : '',
      tun.bond_mode ? tun.bond_mode : '',
      tun.advanced && tun.advanced.preset ? String(tun.advanced.preset) : '',
    ].filter(Boolean).join(' · ');
    const wgCell = tun.purpose === 'edge_traffic' && tun.wg_iface
      ? `<div class="mono" dir="ltr"><b>${esc(tun.wg_iface)}</b></div><div class="mono muted" dir="ltr" style="font-size:calc(11px*var(--fs))">${esc(tun.wg_subnet || '—')} · MTU ${tun.wg_mtu || 1360}</div>`
      : `<span class="muted">—</span>`;
    const lat = connected ? formatLatencyMs((st.srtt_ms && st.srtt_ms > 0) ? st.srtt_ms : h.latency_ms, true) : '—';
    const tp = connected && st.alive ? formatThroughputBps(st.rate_bps, true) : '—';
    const liveCell = (lat === '—' && tp === '—')
      ? `<span class="wt-unavail">—</span>`
      : `<div class="mono" dir="ltr">${esc(lat)}</div><div class="mono muted" dir="ltr" style="font-size:calc(11px*var(--fs))">${esc(tp)}</div>`;
    const synced = tun.applied_entry_rev === tun.desired_rev && tun.applied_exit_rev === tun.desired_rev && tun.desired_rev > 0;
    const revText = synced
      ? t('wt.tunnels.rev_synced', { desired: tun.desired_rev })
      : t('wt.tunnels.rev_pending', { desired: tun.desired_rev, entry: tun.applied_entry_rev, exit: tun.applied_exit_rev });
    const errLine = tun.last_error || h.error;
    const toggleTitle = tun.enabled ? t('wt.tunnels.act_disable') : t('wt.tunnels.act_enable');

    return `<tr class="${tun.enabled ? '' : 'off'}">`
      + `<td data-label="${esc(t('wt.tunnels.col_name'))}"><b>${esc(tun.name)}</b>${errLine ? `<div class="wt-err-line" dir="ltr" title="${esc(errLine)}">${esc(errLine)}</div>` : ''}</td>`
      + `<td data-label="${esc(t('wt.tunnels.col_purpose'))}">${purposeTag}</td>`
      + `<td data-label="${esc(t('wt.tunnels.col_route'))}">${routeHtml}${renderNetworkDetails(tun)}</td>`
      + `<td data-label="${esc(t('wt.tunnels.col_carrier'))}"><div class="mono" dir="ltr">${esc(tun.carrier || 'auto')}</div>${carrierExtra ? `<div class="muted" style="font-size:calc(11px*var(--fs))">${esc(carrierExtra)}</div>` : ''}</td>`
      + `<td data-label="${esc(t('wt.tunnels.col_wg'))}">${wgCell}</td>`
      + `<td data-label="${esc(t('wt.tunnels.col_status'))}">${tunnelStatusPill(tun)}</td>`
      + `<td data-label="${esc(t('wt.tunnels.col_live'))}">${liveCell}</td>`
      + `<td class="mono muted" dir="ltr" data-label="${esc(t('wt.tunnels.col_rev'))}">${esc(revText)}</td>`
      + `<td class="r" data-label="${esc(t('wt.tunnels.col_actions'))}"><div class="wt-actions">`
      + `<label class="switch" title="${esc(toggleTitle)}" style="margin-inline-end:4px"><input type="checkbox" data-wt-toggle="${tun.id}" ${tun.enabled ? 'checked' : ''} aria-label="${esc(toggleTitle)}"><i></i></label>`
      + `<button type="button" class="icon-btn" data-wt-inspect="${tun.id}" title="${esc(t('wt.tunnels.act_inspect'))}">${icon('i-eye', 'icon-15')}</button>`
      + `<button type="button" class="icon-btn" data-wt-restart="${tun.id}" title="${esc(t('wt.tunnels.act_restart'))}"${tun.enabled ? '' : ' disabled'}>${icon('i-refresh', 'icon-15')}</button>`
      + `<button type="button" class="icon-btn" data-wt-fullcheck="${tun.id}" title="${esc(t('wt.card.full_check'))}"${tun.enabled ? '' : ' disabled'}>${icon('i-shield', 'icon-15')}</button>`
      + `<button type="button" class="icon-btn" data-wt-edit="${tun.id}" title="${esc(t('wt.tunnels.act_edit'))}">${icon('i-edit', 'icon-15')}</button>`
      + `<button type="button" class="icon-btn" data-wt-logs="${tun.id}" title="${esc(t('wt.tunnels.act_logs'))}">${icon('i-terminal', 'icon-15')}</button>`
      + `<button type="button" class="icon-btn danger" data-wt-del="${tun.id}" title="${esc(t('wt.tunnels.act_delete'))}">${icon('i-trash', 'icon-15')}</button>`
      + `</div></td>`
      + `</tr>`;
  }).join('') : `<tr><td colspan="9" class="empty">${esc(emptyMsg)}</td></tr>`;

  populateDiagnosticTunnels(state);
  populateBenchmarkSelectors(state);
}

export function renderExits(state: TunnelState) {
  $('wt-tab-exits-count').textContent = String(state.exits.length);
  const nm = state.nodeMap();
  $('wt-exits-rows').innerHTML = state.exits.length ? state.exits.map(ex => {
    const n = nm.get(ex.node_id);
    const totalEntries = (ex.entries || []).length;
    let healthPill: string;
    if (!ex.enabled) {
      healthPill = `<span class="pill pill--off"><span class="dot dot--off"></span>${esc(t('wt.status.disabled'))}</span>`;
    } else if (totalEntries === 0) {
      healthPill = `<span class="pill pill--info"><span class="dot dot--info"></span>${esc(t('wt.status.idle'))}</span>`;
    } else if (ex.connected === totalEntries) {
      healthPill = `<span class="pill pill--ok"><span class="dot dot--ok dot--live"></span>${esc(t('wt.status.healthy'))}</span>`;
    } else if (ex.connected > 0) {
      healthPill = `<span class="pill pill--warn"><span class="dot dot--warn"></span>${esc(t('wt.status.degraded'))}</span>`;
    } else {
      healthPill = `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(t('wt.status.disconnected'))}</span>`;
    }

    const exitIP = formatExitIP(ex.exit_ip);
    const exitIPHtml = exitIP.available
      ? `<bdi class="mono" dir="ltr">${esc(exitIP.value)}</bdi>`
      : `<span class="wt-unavail">${esc(exitIP.value)}</span>`;

    const entryChips = (ex.entries || []).map(e => {
      const ok = e.enabled && e.health?.connected;
      return `<span class="badge ${ok ? 'ok' : ''}">${esc(e.name || ('#' + e.node_id))}</span>`;
    }).join('');
    const entriesCell = `<div>${esc(t('wt.exits.entries_count', { connected: ex.connected, total: totalEntries }))}</div>`
      + (entryChips ? `<div class="wt-entries">${entryChips}</div>` : '');

    const hasTraffic = (ex.bytes_in || 0) > 0 || (ex.bytes_out || 0) > 0;
    const trafficCell = hasTraffic
      ? `<bdi class="mono" dir="ltr">${esc(formatTrafficPair(ex.bytes_out, ex.bytes_in, true))}</bdi>`
      : `<span class="wt-unavail">—</span>`;
    const coreVer = ex.core_version
      ? `<bdi class="mono" dir="ltr">${esc(ex.core_version)}</bdi>`
      : `<span class="wt-unavail">${esc(t('wt.unavailable'))}</span>`;
    const cpuRam = formatCpuRam(ex.sys);
    const resCell = cpuRam === '—'
      ? `<span class="wt-unavail">—</span>`
      : `<bdi class="mono" dir="ltr">${esc(cpuRam)}</bdi>`;

    return `<tr>`
      + `<td data-label="${esc(t('wt.exits.col_node'))}"><div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">${n && !n.local && n.cc ? flag(n.cc) : ''}<b>${esc(ex.name)}</b><span class="mono muted" dir="ltr" style="font-size:calc(11.5px*var(--fs))">${esc(ex.addr || '')}</span></div></td>`
      + `<td data-label="${esc(t('wt.exits.col_health'))}">${healthPill}</td>`
      + `<td data-label="${esc(t('wt.exits.col_exit_ip'))}">${exitIPHtml}</td>`
      + `<td data-label="${esc(t('wt.exits.col_entries'))}">${entriesCell}</td>`
      + `<td data-label="${esc(t('wt.exits.col_traffic'))}">${trafficCell}</td>`
      + `<td data-label="${esc(t('wt.exits.col_core'))}">${coreVer}</td>`
      + `<td data-label="${esc(t('wt.exits.col_resources'))}">${resCell}</td>`
      + `</tr>`;
  }).join('') : `<tr><td colspan="7" class="empty">${esc(t('wt.exits.empty'))}</td></tr>`;
}
