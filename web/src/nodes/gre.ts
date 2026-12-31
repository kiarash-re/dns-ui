import { $, busy, bytes, confirmBox, dateTime, del, esc, fail, fmt, get, icon, openModal, post, toast } from '../common';
import { tunnelRequest } from './api';
import type { NodeCards } from './cards';
import {
  greStatusLabel, greStatusTone, inp, isGREConfigured, isGREMode, managementModeLabel, sel, tr,
  tunnelStageRows,
} from './format';
import type { GREApplyResponse, GREGetResponse, GREInterfaceStatus, GREStageResult, Node, NodeGREConfig } from './types';

export function mountGRE(cards: NodeCards) {
  const { load, nodeById } = cards;

  // ---- GRE Management Tunnel Modal (#m-node-gre) ----
  let greNodeId = 0;
  let greData: GREGetResponse | null = null;
  let greReqSeq = 0;
  let greBusy = false;

  const GRE_PIPELINE_STAGES: { stage: string; fallback: string }[] = [
    { stage: 'validate', fallback: 'Validate configuration & preflight' },
    { stage: 'panel_setup', fallback: 'Configure panel GRE interface' },
    { stage: 'node_setup', fallback: 'Stage GRE interface on remote node' },
    { stage: 'verify', fallback: 'Verify mTLS & 4 KB MTU over GRE' },
    { stage: 'commit', fallback: 'Commit GRE configuration on node' },
    { stage: 'cutover', fallback: 'Switch panel management traffic to GRE' },
  ];

  function looksLikeIPv6(s: string): boolean { return s.includes(':'); }
  function looksLikeIPv4(s: string): boolean { return /^\d{1,3}(\.\d{1,3}){3}$/.test(s.trim()); }

  function renderGREModeInfo(mode: 'gre4' | 'gre6') {
    const modeText = mode === 'gre6'
      ? tr('nodes.gre_info_gre6', 'GRE6 requires IPv6 outer IPs (IPv6 Next Header 47 + ip6_gre). Supports inner IPv4 (MTU 576–1448, default 1380) or inner IPv6 (MTU 1280–1448).')
      : tr('nodes.gre_info_gre4', 'GRE4 requires IPv4 outer IPs (IP protocol 47). Supports inner IPv4 (MTU 576–1476, default 1400) or inner IPv6 (MTU 1280–1476).');
    const secText = tr('nodes.gre_info_security', 'End-to-end TLS 1.3 mTLS remains active inside GRE. Permit IP protocol 47 between both outer IPs in host and datacenter firewalls.');
    $('ng-mode-info').innerHTML = icon('i-shield', 'icon-16')
      + '<div><div>' + esc(modeText) + '</div><div style="margin-top:4px;color:var(--text-2)">' + esc(secText) + '</div></div>';
    inp('ng-mtu').max = mode === 'gre6' ? '1448' : '1476';
    inp('ng-panel-outer').placeholder = mode === 'gre6' ? '2001:db8::10' : '203.0.113.10';
    inp('ng-node-outer').placeholder = mode === 'gre6' ? '2001:db8::20' : '198.51.100.50';
    inp('ng-panel-inner').placeholder = mode === 'gre6' ? 'fd00:250:2::1' : '10.250.2.1';
    inp('ng-node-inner').placeholder = mode === 'gre6' ? 'fd00:250:2::2' : '10.250.2.2';
  }

  function renderGREDetectedHints(data: GREGetResponse, mode: 'gre4' | 'gre6') {
    const n = nodeById(data.node_id);
    const panelIP = mode === 'gre6' ? (data.detected_panel_v6 || '') : (data.detected_panel_v4 || '');
    const nodeIP = mode === 'gre6' ? (n?.addr6 || '') : (n?.addr || '');
    $('ng-panel-outer-hint').innerHTML = panelIP
      ? tr('nodes.gre_detected', 'Detected: {ip}', { ip: '<button type="button" class="ng-hint-btn mono" data-fill-target="ng-panel-outer" data-fill-val="' + esc(panelIP) + '" dir="ltr">' + esc(panelIP) + '</button>' })
      : esc(tr('nodes.gre_detected_none', 'Not detected automatically'));
    $('ng-node-outer-hint').innerHTML = nodeIP
      ? tr('nodes.gre_detected', 'Detected: {ip}', { ip: '<button type="button" class="ng-hint-btn mono" data-fill-target="ng-node-outer" data-fill-val="' + esc(nodeIP) + '" dir="ltr">' + esc(nodeIP) + '</button>' })
      : esc(tr('nodes.gre_detected_none', 'Not detected automatically'));
  }

  function renderGREOverview(data: GREGetResponse) {
    const st = data.state || {};
    const statusKey = st.status || (isGREConfigured(data.config) ? 'disconnected' : 'unconfigured');
    const tone = greStatusTone(statusKey);
    const parts: string[] = [
      '<span class="ng-kv">' + esc(tr('nodes.gre_active_mode', 'Active management')) + ': <b>' + esc(managementModeLabel(data.mgmt_mode)) + '</b></span>',
      '<span class="ng-kv">' + esc(tr('nodes.gre_tunnel_status', 'Tunnel status')) + ': <span class="badge' + (tone ? ' ' + tone : '') + '">' + esc(greStatusLabel(statusKey)) + '</span></span>',
    ];
    if (st.last_attempt_at) {
      parts.push('<span class="ng-kv">' + esc(tr('nodes.gre_last_attempt', 'Last attempt')) + ': <b dir="ltr">' + esc(dateTime(st.last_attempt_at * 1000)) + '</b></span>');
    }
    if (st.latency_ms && st.latency_ms > 0) {
      parts.push('<span class="ng-kv">' + esc(tr('nodes.gre_verified_latency', 'Verified latency')) + ': <b dir="ltr">' + st.latency_ms.toFixed(1) + ' ms</b></span>');
    }
    if (st.mtu_verified) {
      parts.push('<span class="badge ok">' + esc(tr('nodes.gre_mtu_ok', '4 KB MTU OK')) + '</span>');
    }
    $('ng-overview').innerHTML = '<div class="ng-summary">' + parts.join('') + '</div>';
  }

  function renderGREBanners(data: GREGetResponse, mode: 'gre4' | 'gre6') {
    const n = nodeById(data.node_id);
    const banners: string[] = [];
    if (n && !n.joined) {
      banners.push('<div class="callout warn">' + icon('i-alert', 'icon-16') + '<div>' + esc(tr('nodes.gre_warn_not_joined', 'This node has not joined the panel yet. Join the node first before configuring a GRE tunnel.')) + '</div></div>');
    } else if (data.node_unsupported) {
      banners.push('<div class="callout err">' + icon('i-alert', 'icon-16') + '<div>' + esc(tr('nodes.gre_warn_unsupported', 'This remote node is running an older version without GRE management support. Update the node first and retry.')) + '</div></div>');
    } else if (!data.node_reachable) {
      const errDetail = data.node_error ? '<div class="ns-err" dir="ltr" style="margin-top:4px">' + esc(data.node_error) + '</div>' : '';
      banners.push('<div class="callout warn">' + icon('i-alert', 'icon-16') + '<div><div>' + esc(tr('nodes.gre_warn_unreachable', 'Node is currently unreachable over its active management path. An active Direct or Xray path is required to remotely configure the node.')) + '</div>' + errDetail + '</div></div>');
    }

    const panelPF = data.panel_preflight?.[mode];
    if (panelPF?.errors?.length) {
      banners.push('<div class="callout err">' + icon('i-alert', 'icon-16') + '<div><b>' + esc(tr('nodes.gre_preflight_panel_err', 'Panel preflight check failed')) + ' (' + esc(mode.toUpperCase()) + ')</b><ul>'
        + panelPF.errors.map(e => '<li>' + esc(e) + '</li>').join('') + '</ul></div></div>');
    }
    if (panelPF?.warnings?.length) {
      banners.push('<div class="callout warn">' + icon('i-alert', 'icon-16') + '<div><b>' + esc(tr('nodes.gre_preflight_panel_warn', 'Panel preflight warning')) + ' (' + esc(mode.toUpperCase()) + ')</b><ul>'
        + panelPF.warnings.map(w => '<li>' + esc(w) + '</li>').join('') + '</ul></div></div>');
    }

    const nodePF = data.node_status?.preflight;
    if (nodePF?.errors?.length) {
      banners.push('<div class="callout err">' + icon('i-alert', 'icon-16') + '<div><b>' + esc(tr('nodes.gre_preflight_node_err', 'Node preflight check failed')) + '</b><ul>'
        + nodePF.errors.map(e => '<li>' + esc(e) + '</li>').join('') + '</ul></div></div>');
    }
    if (nodePF?.warnings?.length) {
      banners.push('<div class="callout warn">' + icon('i-alert', 'icon-16') + '<div><b>' + esc(tr('nodes.gre_preflight_node_warn', 'Node preflight warning')) + '</b><ul>'
        + nodePF.warnings.map(w => '<li>' + esc(w) + '</li>').join('') + '</ul></div></div>');
    }
    $('ng-banners').innerHTML = banners.join('');
  }

  function renderGREIfaceCard(title: string, iface?: GREInterfaceStatus | null, unavailableNote?: string): string {
    if (unavailableNote) {
      return '<div class="ng-iface"><div class="ng-iface-head"><span>' + esc(title) + '</span><span class="badge warn">' + esc(tr('nodes.gre_iface_unavailable', 'Unavailable')) + '</span></div>'
        + '<div class="help">' + esc(unavailableNote) + '</div></div>';
    }
    const exists = !!(iface && iface.exists);
    const up = !!(iface && iface.up);
    const badge = exists
      ? (up ? '<span class="badge ok">' + esc(tr('nodes.gre_iface_up', 'UP')) + '</span>' : '<span class="badge warn">' + esc(tr('nodes.gre_iface_down', 'DOWN')) + '</span>')
      : '<span class="badge">' + esc(tr('nodes.gre_iface_missing', 'Not created')) + '</span>';
    const name = iface?.interface || '—';
    const addrs = iface?.addrs?.length ? iface.addrs.join(', ') : '—';
    const mtu = iface?.mtu ? String(iface.mtu) : '—';
    const pkts = tr('nodes.gre_iface_pkts', 'pkts');
    const rx = exists ? bytes(iface?.rx_bytes || 0) + ' (' + fmt(iface?.rx_packets || 0) + ' ' + pkts + ')' : '—';
    const tx = exists ? bytes(iface?.tx_bytes || 0) + ' (' + fmt(iface?.tx_packets || 0) + ' ' + pkts + ')' : '—';
    return '<div class="ng-iface">'
      + '<div class="ng-iface-head"><span>' + esc(title) + ' <b class="mono" dir="ltr">' + esc(name) + '</b></span>' + badge + '</div>'
      + '<dl class="ng-iface-meta">'
      + '<dt>' + esc(tr('nodes.gre_iface_addrs', 'Addresses')) + '</dt><dd dir="ltr" title="' + esc(addrs) + '">' + esc(addrs) + '</dd>'
      + '<dt>' + esc(tr('nodes.gre_iface_mtu', 'MTU')) + '</dt><dd dir="ltr">' + esc(mtu) + '</dd>'
      + '<dt>' + esc(tr('nodes.gre_iface_rx', 'RX')) + '</dt><dd dir="ltr">' + esc(rx) + '</dd>'
      + '<dt>' + esc(tr('nodes.gre_iface_tx', 'TX')) + '</dt><dd dir="ltr">' + esc(tx) + '</dd>'
      + '</dl>'
      + (iface?.error ? '<div class="ns-err" dir="ltr">' + esc(iface.error) + '</div>' : '')
      + '</div>';
  }

  function renderGREInterfaces(data: GREGetResponse) {
    const panelCard = renderGREIfaceCard(tr('nodes.gre_panel_iface', 'Panel interface'), data.panel_status);
    let nodeUnavail = '';
    if (data.node_unsupported) nodeUnavail = tr('nodes.gre_warn_unsupported', 'Node version does not support GRE management.');
    else if (!data.node_reachable) nodeUnavail = data.node_error || tr('nodes.gre_warn_unreachable', 'Node unreachable');
    const nodeCard = renderGREIfaceCard(tr('nodes.gre_node_iface', 'Node interface'), data.node_status?.interface, nodeUnavail);
    $('ng-ifaces').innerHTML = panelCard + nodeCard;
  }

  function renderGREErrorBox(errStr?: string, hint?: string, rolledBack?: boolean) {
    const box = $('ng-error-box');
    if (!errStr && !hint && !rolledBack) {
      box.hidden = true;
      box.innerHTML = '';
      return;
    }
    const cls = rolledBack ? 'callout warn' : 'callout err';
    let inner = '<div><b>' + esc(tr('nodes.gre_error_title', 'Troubleshooting & Error Details')) + '</b>';
    if (rolledBack) {
      inner += '<div style="margin-top:4px;font-weight:600">' + esc(tr('nodes.gre_rollback_preserved', 'Automatic rollback preserved your previous management path.')) + '</div>';
    }
    if (errStr) {
      inner += '<div class="ns-err" dir="ltr" style="margin-top:4px">' + esc(errStr) + '</div>';
    }
    if (hint) {
      inner += '<div style="margin-top:6px"><b>' + esc(tr('nodes.gre_hint_label', 'Suggested fix')) + ':</b> ' + esc(hint) + '</div>';
    }
    inner += '</div>';
    box.hidden = false;
    box.innerHTML = '<div class="' + cls + '">' + icon('i-alert', 'icon-16') + inner + '</div>';
  }

  function renderGREStages(stages?: GREStageResult[]) {
    const el = $('ng-stages');
    if (!stages || !stages.length) {
      el.hidden = true;
      el.innerHTML = '';
      return;
    }
    const rows = tunnelStageRows(stages.map(s => ({ ...s, label: tr('nodes.gre_stage_' + s.stage, s.label || s.stage) })));
    el.hidden = false;
    el.innerHTML = '<div class="ng-stages"><div class="ng-stages-h">' + icon('i-route', 'icon-14') + '<span>' + esc(tr('nodes.gre_stages_title', 'Cutover pipeline (6 stages)')) + '</span></div>'
      + '<div class="ng-stage-list">' + rows + '</div></div>';
  }

  function updateGREActionButtons(data: GREGetResponse | null) {
    const configured = !!(data && isGREConfigured(data.config));
    const activeOrDegraded = !!(data && (isGREMode(data.mgmt_mode) || data.state?.status === 'active' || data.state?.status === 'degraded'));
    $('ng-reconnect').hidden = !configured;
    $('ng-disconnect').hidden = !activeOrDegraded;
    $('ng-delete').hidden = !configured;
    const applyBtn = $<HTMLButtonElement>('ng-apply');
    const n = data ? nodeById(data.node_id) : null;
    const canApply = !greBusy && !!data && (!n || n.joined) && !data.node_unsupported;
    applyBtn.disabled = !canApply;
    $<HTMLButtonElement>('ng-reconnect').disabled = greBusy;
    $<HTMLButtonElement>('ng-disconnect').disabled = greBusy;
    $<HTMLButtonElement>('ng-delete').disabled = greBusy;
    $<HTMLButtonElement>('ng-refresh').disabled = greBusy;
  }

  function populateGREForm(data: GREGetResponse, preferredMode?: 'gre4' | 'gre6' | null) {
    const cfg = data.config || {};
    const cfgMode = isGREMode(cfg.mode) ? cfg.mode : null;
    const activeMode = isGREMode(data.mgmt_mode) ? data.mgmt_mode : null;
    const mode: 'gre4' | 'gre6' = preferredMode || activeMode || cfgMode || 'gre4';
    const def = data.defaults?.[mode] || {};
    const useCfg = isGREConfigured(cfg) && (!cfgMode || cfgMode === mode);

    sel('ng-mode').value = mode;
    inp('ng-panel-outer').value = (useCfg && cfg.panel_outer_ip) || def.panel_outer_ip || '';
    inp('ng-node-outer').value = (useCfg && cfg.node_outer_ip) || def.node_outer_ip || '';
    inp('ng-panel-inner').value = (useCfg && cfg.panel_inner_ip) || def.panel_inner_ip || '';
    inp('ng-node-inner').value = (useCfg && cfg.node_inner_ip) || def.node_inner_ip || '';
    inp('ng-prefix-len').value = String((useCfg && cfg.prefix_len) || def.prefix_len || (mode === 'gre6' ? 126 : 30));
    inp('ng-iface').value = (useCfg && cfg.interface) || def.interface || ('dnsgre' + data.node_id);
    inp('ng-mtu').value = String((useCfg && cfg.mtu) || def.mtu || (mode === 'gre6' ? 1380 : 1400));
    inp('ng-ttl').value = String((useCfg && cfg.ttl) || def.ttl || 64);
    inp('ng-key').value = String((useCfg && cfg.key) || 0);
    inp('ng-mss').value = String((useCfg && cfg.mss) || 0);
    const fb = (useCfg && cfg.fallback_mode) || def.fallback_mode || 'direct';
    sel('ng-fallback').value = fb === 'xray' ? 'xray' : 'direct';
    $<HTMLDetailsElement>('ng-adv').open = (useCfg && ((cfg.key || 0) > 0 || (cfg.mss || 0) > 0));

    renderGREModeInfo(mode);
    renderGREDetectedHints(data, mode);
  }

  function applyGREModeSwitch(newMode: 'gre4' | 'gre6') {
    renderGREModeInfo(newMode);
    if (!greData) return;
    const def = greData.defaults?.[newMode] || {};
    const wantV6 = newMode === 'gre6';
    const familyMismatch = (v: string) => {
      const s = v.trim();
      if (!s) return true;
      return wantV6 ? looksLikeIPv4(s) : looksLikeIPv6(s);
    };
    if (familyMismatch(inp('ng-panel-outer').value)) inp('ng-panel-outer').value = def.panel_outer_ip || '';
    if (familyMismatch(inp('ng-node-outer').value)) inp('ng-node-outer').value = def.node_outer_ip || '';
    if (familyMismatch(inp('ng-panel-inner').value)) inp('ng-panel-inner').value = def.panel_inner_ip || '';
    if (familyMismatch(inp('ng-node-inner').value)) inp('ng-node-inner').value = def.node_inner_ip || '';
    const pfx = parseInt(inp('ng-prefix-len').value, 10) || 0;
    if (!pfx || (wantV6 && pfx <= 32) || (!wantV6 && pfx > 32)) {
      inp('ng-prefix-len').value = String(def.prefix_len || (wantV6 ? 126 : 30));
    }
    const curMTU = parseInt(inp('ng-mtu').value, 10) || 0;
    if (!curMTU || (wantV6 && curMTU === 1400) || (!wantV6 && curMTU === 1380) || (wantV6 && curMTU > 1448)) {
      inp('ng-mtu').value = String(def.mtu || (wantV6 ? 1380 : 1400));
    }
    if (!inp('ng-iface').value.trim()) inp('ng-iface').value = def.interface || ('dnsgre' + greData.node_id);
    if (!inp('ng-ttl').value.trim()) inp('ng-ttl').value = String(def.ttl || 64);

    renderGREDetectedHints(greData, newMode);
    renderGREBanners(greData, newMode);
  }

  function readGREFormConfig(): NodeGREConfig {
    const mode = sel('ng-mode').value === 'gre6' ? 'gre6' : 'gre4';
    return {
      mode,
      interface: inp('ng-iface').value.trim(),
      panel_outer_ip: inp('ng-panel-outer').value.trim(),
      node_outer_ip: inp('ng-node-outer').value.trim(),
      panel_inner_ip: inp('ng-panel-inner').value.trim(),
      node_inner_ip: inp('ng-node-inner').value.trim(),
      prefix_len: parseInt(inp('ng-prefix-len').value, 10) || 0,
      mtu: parseInt(inp('ng-mtu').value, 10) || 0,
      ttl: parseInt(inp('ng-ttl').value, 10) || 64,
      key: Math.max(0, parseInt(inp('ng-key').value, 10) || 0),
      mss: Math.max(0, parseInt(inp('ng-mss').value, 10) || 0),
      fallback_mode: sel('ng-fallback').value === 'xray' ? 'xray' : 'direct',
    };
  }

  async function loadGREData(id: number, populateForm: boolean, preferredMode?: 'gre4' | 'gre6' | null, preserveReport = false) {
    const seq = ++greReqSeq;
    try {
      const data = await get<GREGetResponse>('nodes/' + id + '/gre');
      if (seq !== greReqSeq || greNodeId !== id) return;
      greData = data;
      $('ng-loading').hidden = true;
      $('ng-content').hidden = false;
      if (populateForm) {
        populateGREForm(data, preferredMode);
      }
      const curMode: 'gre4' | 'gre6' = sel('ng-mode').value === 'gre6' ? 'gre6' : 'gre4';
      renderGREOverview(data);
      renderGREBanners(data, curMode);
      renderGREInterfaces(data);
      renderGREDetectedHints(data, curMode);
      if (!preserveReport) {
        const st = data.state || {};
        const rolledBack = st.status === 'rolled_back' || !!(st.stages && st.stages.some(s => s.status === 'rolled_back'));
        renderGREErrorBox(st.last_error, st.hint, rolledBack);
        renderGREStages(st.stages);
      }
      updateGREActionButtons(data);
    } catch (er) {
      if (seq !== greReqSeq || greNodeId !== id) return;
      $('ng-loading').hidden = true;
      $('ng-content').hidden = false;
      renderGREErrorBox(er instanceof Error ? er.message : String(er));
      updateGREActionButtons(greData);
    }
  }

  function openGREModal(n: Node, preferredMode?: 'gre4' | 'gre6') {
    greNodeId = n.id;
    greData = null;
    greBusy = false;
    $('ng-title').textContent = n.name + ' · ' + tr('nodes.gre_title', 'GRE Management Tunnel');
    $('ng-loading').hidden = false;
    $('ng-content').hidden = true;
    $('ng-error-box').hidden = true;
    $('ng-stages').hidden = true;
    updateGREActionButtons(null);
    openModal('m-node-gre');
    void loadGREData(n.id, true, preferredMode || null);
  }

  sel('ng-mode').addEventListener('change', () => {
    const next: 'gre4' | 'gre6' = sel('ng-mode').value === 'gre6' ? 'gre6' : 'gre4';
    applyGREModeSwitch(next);
  });

  $('m-node-gre').addEventListener('click', e => {
    const fillBtn = (e.target as HTMLElement).closest<HTMLElement>('[data-fill-target]');
    if (!fillBtn) return;
    const targetId = fillBtn.getAttribute('data-fill-target');
    const val = fillBtn.getAttribute('data-fill-val') || '';
    if (targetId && val) inp(targetId).value = val;
  });

  $('ng-refresh').addEventListener('click', e => {
    if (!greNodeId) return;
    const id = greNodeId;
    busy(e.currentTarget as HTMLElement, () => loadGREData(id, false)).catch(fail);
  });

  $('ng-apply').addEventListener('click', async e => {
    if (!greNodeId || greBusy) return;
    const id = greNodeId;
    const n = nodeById(id);
    const cfg = readGREFormConfig();
    greBusy = true;
    updateGREActionButtons(greData);
    renderGREErrorBox();
    renderGREStages(GRE_PIPELINE_STAGES.map(s => ({ stage: s.stage, label: s.fallback, status: 'running' })));
    try {
      await busy(e.currentTarget as HTMLElement, async () => {
        const res = await tunnelRequest<GREApplyResponse>('POST', 'nodes/' + id + '/gre/apply', cfg);
        const d = res.data;
        const stages = d?.stages || d?.state?.stages;
        const rolledBack = d?.state?.status === 'rolled_back' || !!(stages && stages.some(s => s.status === 'rolled_back'));
        if (stages && stages.length) renderGREStages(stages);
        else $('ng-stages').hidden = true;

        if (res.ok && d?.ok) {
          renderGREErrorBox();
          toast(tr('nodes.gre_toast_applied', '{name}: GRE tunnel active ({mode})', { name: n ? n.name : '#' + id, mode: (d.mgmt_mode || cfg.mode || 'gre').toUpperCase() }));
          await load();
          await loadGREData(id, false, null, true);
        } else {
          const errMsg = d?.error || d?.state?.last_error || res.errorText || 'GRE apply failed';
          const hint = d?.hint || d?.state?.hint || '';
          renderGREErrorBox(errMsg, hint, rolledBack);
          toast(errMsg, 'err');
          await load().catch(() => { /* ignore */ });
          await loadGREData(id, false, null, true);
        }
      });
    } catch (er) {
      $('ng-stages').hidden = true;
      renderGREErrorBox(er instanceof Error ? er.message : String(er));
      fail(er);
    } finally {
      greBusy = false;
      updateGREActionButtons(greData);
    }
  });

  $('ng-reconnect').addEventListener('click', async e => {
    if (!greNodeId || greBusy) return;
    const id = greNodeId;
    const n = nodeById(id);
    greBusy = true;
    updateGREActionButtons(greData);
    try {
      await busy(e.currentTarget as HTMLElement, async () => {
        const res = await tunnelRequest<GREApplyResponse>('POST', 'nodes/' + id + '/gre/reconnect', {});
        const d = res.data;
        const stages = d?.stages || d?.state?.stages;
        const rolledBack = d?.state?.status === 'rolled_back' || !!(stages && stages.some(s => s.status === 'rolled_back'));
        if (stages && stages.length) renderGREStages(stages);
        if (res.ok && d?.ok) {
          renderGREErrorBox();
          toast(tr('nodes.gre_toast_reconnected', '{name}: GRE tunnel reconnected', { name: n ? n.name : '#' + id }));
        } else {
          const errMsg = d?.error || d?.state?.last_error || res.errorText || 'GRE reconnect failed';
          const hint = d?.hint || d?.state?.hint || '';
          renderGREErrorBox(errMsg, hint, rolledBack);
          toast(errMsg, 'err');
        }
        await load().catch(() => { /* ignore */ });
        await loadGREData(id, false, null, true);
      });
    } catch (er) {
      fail(er);
    } finally {
      greBusy = false;
      updateGREActionButtons(greData);
    }
  });

  $('ng-disconnect').addEventListener('click', async e => {
    if (!greNodeId || greBusy) return;
    const id = greNodeId;
    const n = nodeById(id);
    const fb = sel('ng-fallback').value === 'xray' ? 'xray' : 'direct';
    greBusy = true;
    updateGREActionButtons(greData);
    try {
      await busy(e.currentTarget as HTMLElement, async () => {
        await post('nodes/' + id + '/gre/disconnect', { fallback_mode: fb });
        toast(tr('nodes.gre_toast_disconnected', '{name}: GRE disconnected, switched to {mode}', { name: n ? n.name : '#' + id, mode: managementModeLabel(fb) }));
        await load();
        await loadGREData(id, false);
      });
    } catch (er) {
      fail(er);
    } finally {
      greBusy = false;
      updateGREActionButtons(greData);
    }
  });

  $('ng-delete').addEventListener('click', async e => {
    if (!greNodeId || greBusy) return;
    const id = greNodeId;
    const n = nodeById(id);
    const fb = sel('ng-fallback').value === 'xray' ? 'xray' : 'direct';
    const name = n ? n.name : '#' + id;
    const ok = await confirmBox(
      tr('nodes.gre_delete_title', 'Delete GRE tunnel for {name}?', { name }),
      tr('nodes.gre_delete_body', 'Removes the GRE interface on both panel and node, clears the saved GRE configuration, and switches management to <b>{fallback}</b>.', { fallback: esc(managementModeLabel(fb)) }),
      tr('nodes.gre_delete', 'Delete Tunnel'),
      true,
    );
    if (!ok) return;
    greBusy = true;
    try {
      await busy(e.currentTarget as HTMLElement, async () => {
        await del('nodes/' + id + '/gre?fallback_mode=' + encodeURIComponent(fb));
        toast(tr('nodes.gre_toast_deleted', '{name}: GRE tunnel deleted', { name }));
        await load();
      });
    } catch (er) {
      fail(er);
    } finally {
      greBusy = false;
      updateGREActionButtons(greData);
    }
  });

  return { openGREModal };
}
