import {
  $, busy, bytes, confirmBox, duration, esc, fail, flag, get, icon, isSuperadmin, post, renderRail,
  spark, status, toast,
} from '../common';
import { t } from '../i18n';
import { renderNodeDNSCard } from '../node-dns-upstreams';
import { greStatusLabel, greStatusTone, inp, isGREMode, managementError, mg, sysHtml, tr, wtText } from './format';
import { mountRollingUpdate } from './rolling_update';
import { availabilityWindows, type Node, type WTState } from './types';

export async function mountNodeCards() {
  let nodes: Node[] = [];
  const role = new URLSearchParams(location.search).get("role");
  let roleFilter: 'all' | 'dns' | 'edge' = role === 'dns' || role === 'edge' ? role : 'all';
  let statusFilter: '' | 'online' | 'down' | 'drain' | 'outdated' = '';
  let drawnOnce = false;
  const restartingIds = new Set<number>();

  const nodeById = (id: number) => nodes.find(n => n.id === id);

  function isOutdated(n: Node): boolean {
    const panelVer = status ? status.version : '';
    return !n.local && !!n.live.version && !!panelVer && n.live.version !== panelVer;
  }

  function isUpdatable(n: Node): boolean {
    return isOutdated(n) && n.enabled && n.joined && n.live.status === 'ok' && !n.live.docker && !n.live.updating;
  }

  function isOnline(n: Node): boolean {
    return n.enabled && (n.local || n.joined) && n.live.status === 'ok';
  }

  function isDown(n: Node): boolean {
    return n.enabled && (n.live.status === 'down' || n.live.status === 'warn' || (!n.local && !n.joined));
  }

  function isControlPlane(n: Node): boolean {
    if (n.wt_entry || n.wt_exit) return false;
    if (n.local) return !n.dns && !n.l7 && !n.l4;
    return !n.dns && !n.l7 && !n.l4 && !n.xray;
  }

  function isEdgeOnly(n: Node): boolean {
    if (n.wt_entry || n.wt_exit) return !n.dns;
    if (n.local) return !n.dns && (n.l7 || n.l4);
    return !n.dns && (n.l7 || n.l4 || n.xray);
  }

  function wtPill(state?: WTState, unreachable = false): string {
    const status = unreachable ? 'degraded' : state?.status || (state?.active ? 'active' : 'unconfigured');
    const label = status === 'cleanup_failed' ? wtText('Cleanup failed', 'پاک‌سازی ناموفق') : greStatusLabel(status);
    const latency = state?.latency_ms != null ? ' · <bdi>' + state.latency_ms.toFixed(1) + ' ms</bdi>' : '';
    return '<span class="badge ' + (status === 'cleanup_failed' ? 'err' : greStatusTone(status)) + '">'
      + wtText('Mgmt', 'مدیریت') + ' · WatTunnel · ' + esc(label) + latency + '</span>';
  }

  function stateHtml(n: Node): string {
    const l = n.live;
    if (!n.enabled) return '<span class="st" style="color:var(--text-3)"><span class="dot"></span>' + esc(tr('common.disabled', 'Off')) + '</span>';
    if (!n.local && !n.joined) return '<span class="st" style="color:var(--warn)"><span class="dot dot--warn dot--live"></span>' + esc(tr('nodes.waiting_join', 'Waiting to join')) + '</span>';
    const tone = l.status === 'ok' ? 'ok' : l.status === 'warn' ? 'warn' : 'error';
    return '<span class="st" style="color:var(--' + tone + ')"><span class="dot dot--' + tone + ' dot--live"></span>'
      + esc(mg(l.health_state)) + '</span>';
  }

  function roleBadges(n: Node): string {
    const parts: string[] = [];
    if (isControlPlane(n)) {
      parts.push('<span class="badge role-cp">' + esc(tr('nodes.control_plane', 'Control Plane')) + '</span>');
    } else {
      if (n.dns) parts.push('<span class="badge role-dns">DNS</span>');
      if (n.xray) parts.push('<span class="badge role-ir">' + esc(tr('nodes.iran_tunnel', 'Iran Tunnel')) + '</span>');
      else if ((n.l7 || n.l4) && n.cc !== 'IR') parts.push('<span class="badge role-fd">' + esc(tr('nodes.foreign_direct', 'Foreign Direct')) + '</span>');
    }
    return parts.join('');
  }

  function edgeStatusLabel(st?: string): string {
    if (!st || st === 'none') return '';
    return tr('nodes.edge_status_' + st, st);
  }

  function edgeAffinityHtml(n: Node): string {
    if (!n.dns) return '';
    const aff = n.edge_affinity;
    if (!aff) return '';
    const hasPref = !!aff.preferred_edge_id;
    const ovCount = aff.override_count || 0;
    if (!hasPref && !ovCount) return '';

    const parts: string[] = [];
    if (hasPref) {
      const name = aff.preferred_edge_name || ('#' + aff.preferred_edge_id);
      const label = tr('nodes.edge_affinity_label', 'Edge');
      const stText = edgeStatusLabel(aff.preferred_edge_status);
      if (aff.active) {
        const tip = aff.preferred_edge_addr
          ? ' title="' + esc(tr('nodes.edge_affinity_active_tip', 'Preferred Edge affinity active ({addr})', { addr: aff.preferred_edge_addr })) + '"'
          : '';
        parts.push('<span class="aff-badge ok"' + tip + '>' + esc(label) + ': <bdi class="aff-name">' + esc(name) + '</bdi></span>');
      } else if (aff.failover_active) {
        const fbName = aff.fallback_edge_name || stText || tr('nodes.edge_affinity_default_fallback', 'default routing');
        const tipFallback = aff.fallback_edge_name || tr('nodes.edge_affinity_default_fallback', 'default routing');
        const tip = tr('nodes.edge_affinity_failover_tip', 'Preferred Edge {name} is {status}; failing over to {fallback}', {
          name,
          status: stText || 'unavailable',
          fallback: tipFallback,
        });
        parts.push(
          '<span class="aff-badge warn" title="' + esc(tip) + '">'
          + esc(label) + ': <bdi class="aff-name">' + esc(name) + '</bdi> ' + (document.documentElement.dir === 'rtl' ? '←' : '→') + ' '
          + esc(tr('nodes.edge_affinity_failover', 'Failover'))
          + ' (<bdi class="aff-name">' + esc(fbName) + '</bdi>)</span>',
        );
      } else {
        const tip = tr('nodes.edge_affinity_unavailable_tip', 'Preferred Edge {name} is {status}', {
          name,
          status: stText || 'unavailable',
        });
        parts.push(
          '<span class="aff-badge warn" title="' + esc(tip) + '">'
          + esc(label) + ': <bdi class="aff-name">' + esc(name) + '</bdi>'
          + (stText ? ' (' + esc(stText) + ')' : '')
          + '</span>',
        );
      }
    }
    if (ovCount > 0) {
      parts.push('<span class="aff-ov">' + esc(tr('nodes.edge_overrides_count', '+{count} group overrides', { count: ovCount })) + '</span>');
    }
    return '<div class="n-affinity">' + parts.join('') + '</div>';
  }

  function poolHtml(n: Node): string {
    const l = n.live;
    const ps = n.pool_summary;
    const maxShow = 4;
    let ipsHtml: string;
    if (!n.pool.length) {
      ipsHtml = ps?.primary_included
        ? '<span class="n-pool-meta">' + esc(tr('nodes.pool_primary_only', 'Primary IP only')) + '</span>'
        : esc(tr('common.none', 'none'));
    } else if (n.pool.length <= maxShow) {
      ipsHtml = '<span dir="ltr">' + n.pool.map(esc).join(', ') + '</span>';
    } else {
      const more = n.pool.length - maxShow;
      ipsHtml = '<span dir="ltr">' + n.pool.slice(0, maxShow).map(esc).join(', ') + '</span>'
        + '<span class="n-pool-more" title="' + esc(n.pool.join(', ')) + '">'
        + esc(tr('nodes.pool_more', '+{count} more', { count: more })) + '</span>';
    }
    const mapsHtml = l.l4_maps
      ? ' · ' + esc(tr('nodes.pool_l4_maps', '{count} client mappings', { count: l.l4_maps }))
      : '';

    let head = '';
    if ((n.l4 || ps) && ps) {
      let hintBadge = '';
      if (ps.sizing_hint === 'direct_only') {
        hintBadge = '<span class="badge" title="' + esc(tr('nodes.pool_hint_direct_tip', 'All current L4 groups use unique ports on the primary Edge IP; no extra pool IPs needed.')) + '">' + esc(tr('nodes.pool_hint_direct', 'Direct')) + '</span>';
      } else if (ps.sizing_hint === 'compact_28') {
        hintBadge = '<span class="badge ok" title="' + esc(tr('nodes.pool_hint_compact_28_tip', 'Compact /28 pool sizing ({rec}) for shared-port multi-destination services.', { rec: ps.recommended_pool_size || '/28' })) + '">' + esc(tr('nodes.pool_hint_compact_28', '/28 compact')) + '</span>';
      } else if (ps.sizing_hint === 'oversized') {
        hintBadge = '<span class="badge warn" title="' + esc(tr('nodes.pool_hint_oversized_tip', 'Pool has many unused IPs. Recommended compact size: {rec}.', { rec: ps.recommended_pool_size || '/28' })) + '">' + esc(tr('nodes.pool_hint_oversized', 'Oversized')) + '</span>';
      } else if (ps.sizing_hint) {
        hintBadge = '<span class="badge">' + esc(ps.sizing_hint) + '</span>';
      }
      const metaParts = [esc(tr('nodes.pool_used', '{used} / {total} IPs used', { used: ps.used_ips, total: ps.total_ips }))];
      if (ps.primary_groups > 0) {
        metaParts.push(esc(tr('nodes.pool_primary_groups', '{count} primary direct', { count: ps.primary_groups })));
      }
      head = '<div class="n-pool-head"><strong>' + esc(tr('nodes.pool_l4_label', 'L4 Pool')) + '</strong><span class="n-pool-meta">' + metaParts.join(' · ') + '</span>' + hintBadge + '</div>';
    }
    return '<div class="n-pool">' + head + '<div class="n-pool-ips">' + esc(tr('nodes.pool_ips', 'Pool IPs')) + ': ' + ipsHtml + mapsHtml + '</div></div>';
  }

  function availabilityHtml(n: Node): string {
    if (!n.enabled || (!n.local && !n.joined)) return '';
    const cells = availabilityWindows.map(window => {
      const row = n.availability?.[window];
      const value = row?.samples ? row.percent.toFixed(row.percent < 100 && row.percent > 99.99 ? 3 : 2) + '%' : '—';
      const coverage = row?.samples ? '<bdi dir="ltr">' + row.samples + '/' + row.expected + '</bdi>' : '—';
      return { label: esc(t('nodes.window.' + window)), value, coverage };
    });
    return '<table class="n-availability" title="' + esc(t('nodes.availability_tip')) + '">'
      + '<thead><tr><th scope="col">' + esc(t('nodes.availability')) + '</th>'
      + cells.map(c => '<th scope="col">' + c.label + '</th>').join('') + '</tr></thead>'
      + '<tbody><tr><th scope="row">' + esc(t('nodes.reachable')) + '</th>'
      + cells.map(c => '<td dir="ltr">' + c.value + '</td>').join('') + '</tr>'
      + '<tr><th scope="row">' + esc(t('nodes.samples')) + '</th>'
      + cells.map(c => '<td>' + c.coverage + '</td>').join('') + '</tr></tbody></table>';
  }

  function card(n: Node): string {
    const l = n.live;
    const ok = isOnline(n);
    const ver = l.version || '-';
    const outdated = isOutdated(n);
    const up = l.started ? duration(Date.now() / 1000 - l.started) : '-';
    const cls = !n.enabled ? ' off' : ((!n.local && !n.joined) || l.status === 'warn' || l.status === 'down') ? ' warn' : '';
    const certDays = n.cert_expires ? Math.floor((n.cert_expires - Date.now() / 1000) / 86400) : 0;
    let foot = n.local
      ? tr('nodes.runs_local', 'Runs on the panel server')
      : !n.joined
        ? tr('nodes.run_install', 'Run the install command on the server')
        : 'mTLS · cert valid ' + certDays + ' d' + (l.error ? ' · ' + esc(managementError(l.error)) : '');
    if (l.updating) foot = '<span style="color:var(--info)">Updating to ' + esc(status ? status.version : '') + '…</span>';
    else if (l.update_error) foot += ' · <span style="color:var(--warn)" title="' + esc(l.update_error) + '">update failed</span>';
    else if (outdated && l.docker && !n.local) foot += ' · <span style="color:var(--warn)" title="docker compose pull &amp;&amp; docker compose up -d">pull the new image</span>';

    const canUpdate = isUpdatable(n);
    const canOperate = n.local || n.joined;
    const isSpinning = restartingIds.has(n.id);
    const tunnelLabel = n.mgmt_mode === 'wattunnel' ? wtText('Manage WatTunnel', 'مدیریت تونل WatTunnel') : tr('nodes.gre_btn', 'GRE Tunnel');

    return '<div class="node' + cls + '" data-node-card="' + n.id + '">'
      + '<div class="n-head">'
      + flag(n.cc)
      + '<b>' + esc(n.name) + '</b>'
      + (n.local ? '<span class="badge">panel</span>' : '')
      + roleBadges(n)
      + (n.drain ? '<span class="badge warn" title="Drain mode: no new DNS answers">' + esc(tr('nodes.drain', 'Drain')) + '</span>' : '')
      + stateHtml(n)
      + '</div>'
      + '<div class="n-addr">'
      + '<span class="mono" dir="ltr">' + esc(n.addr) + '</span>'
      + (n.l7 ? '<span class="tag tag--l7">L7</span>' : '')
      + (n.l4 ? '<span class="tag tag--l4">L4</span>' : '')
      + (n.dns ? '<span class="tag tag--dns">DNS</span>' : '')
      + (n.xray ? '<span class="tag tag--xray">Xray</span>' : '')
      + (n.wt_entry ? '<span class="tag tag--gre">' + wtText('WatTunnel Entry', 'ورودی WatTunnel') + '</span>' : '')
      + (n.wt_exit ? '<span class="tag tag--gre">' + wtText('WatTunnel Exit', 'خروجی WatTunnel') + '</span>' : '')
      + (!n.local && n.mgmt_mode === 'wattunnel' ? wtPill(n.mgmt_wt_state, l.status === 'down' || l.status === 'warn') : '')
      + (!n.local && n.mgmt_mode === 'xray' ? '<span class="tag tag--xray" title="' + esc(tr('nodes.mgmt_via_xray_tip', 'Managed via panel Xray')) + '">' + esc(tr('nodes.mgmt_xray_badge', 'Mgmt: Xray')) + (n.mgmt_xray_tag ? ' (' + esc(n.mgmt_xray_tag) + ')' : '') + '</span>' : '')
      + (!n.local && isGREMode(n.mgmt_mode) ? (() => {
        const modeUp = n.mgmt_mode!.toUpperCase();
        const iface = n.mgmt_gre?.interface || '';
        const peer = n.mgmt_gre?.node_inner_ip || '';
        const arrow = document.documentElement.dir === 'rtl' ? '←' : '→';
        const suffix = iface && peer ? ' (' + iface + ' ' + arrow + ' ' + peer + ')' : iface ? ' (' + iface + ')' : '';
        const tip = tr('nodes.mgmt_gre_tip', 'Managed via {mode} tunnel ({iface} → {ip})', { mode: modeUp, iface: iface || '-', ip: peer || '-' });
        return '<span class="tag tag--gre" title="' + esc(tip) + '"><bdi>' + esc(tr('nodes.mgmt_gre_badge', 'Mgmt: {mode}', { mode: modeUp })) + esc(suffix) + '</bdi></span>';
      })() : '')
      + (!n.local && (n.mgmt_gre_state?.status === 'degraded' || n.mgmt_gre_state?.status === 'rolled_back' || n.mgmt_gre_state?.status === 'failed') ? (() => {
        const st = n.mgmt_gre_state!.status!;
        const tone = st === 'failed' ? 'err' : 'warn';
        const tip = n.mgmt_gre_state?.last_error ? ' title="' + esc(n.mgmt_gre_state.last_error) + '"' : '';
        return '<span class="badge ' + tone + '"' + tip + '>GRE: ' + esc(greStatusLabel(st)) + '</span>';
      })() : '')
      + (!n.local && n.mgmt_addr ? '<span class="tag" title="' + esc(tr('nodes.mgmt_custom_addr_tip', 'Custom management endpoint')) + '">Mgmt: ' + esc(n.mgmt_addr) + (n.mgmt_port ? ':' + n.mgmt_port : '') + '</span>' : '')
      + (l.reachable && !l.traffic_eligible && !n.local ? '<span class="badge warn">' + esc(mg('excluded')) + '</span>' : '')
      + (l.docker ? '<span class="tag">Docker</span>' : '')
      + '</div>'
      + edgeAffinityHtml(n)
      + '<div class="n-stats">'
      + '<div><small>' + esc(tr('nodes.latency', 'Latency')) + '</small><span>' + (n.local ? '0 ms' : ok ? l.latency_ms.toFixed(l.latency_ms < 10 ? 1 : 0) + ' ms' : 'n/a') + '</span></div>'
      + '<div><small>' + esc(tr('nodes.traffic_24h', 'Traffic 24h')) + '</small><span>' + bytes(n.traffic_24h) + '</span></div>'
      + '<div><small>' + esc(tr('nodes.uptime', 'Uptime')) + '</small><span>' + (ok ? up : 'n/a') + '</span></div>'
      + '<div><small>' + esc(tr('nodes.version', 'Version')) + '</small><span class="n-ver"' + (outdated ? ' style="color:var(--warn)" title="The panel runs ' + esc(status!.version) + '"' : '') + '>' + esc(ver) + (outdated ? ' <span class="badge warn">' + esc(tr('nodes.outdated', 'Outdated')) + '</span>' : '') + '</span></div>'
      + '</div>'
      + availabilityHtml(n)
      + sysHtml(l.sys)
      + '<svg data-sp="' + n.id + '"></svg>'
      + poolHtml(n)
      + renderNodeDNSCard(n)
      + '<div class="n-actions">'
      + '<button type="button" class="icon-btn" data-stats="' + n.id + '" data-id="' + n.id + '" aria-label="Stats" title="' + esc(tr('nodes.stats', 'Stats')) + '">' + icon('i-gauge', 'icon-16') + '</button>'
      + (!n.local && n.joined ? '<button type="button" class="icon-btn" data-diag="' + n.id + '" aria-label="' + esc(t('nodes.diag')) + '" title="' + esc(t('nodes.diag')) + '">' + icon('i-activity', 'icon-16') + '</button>' : '')
      + (!n.local ? '<button type="button" class="icon-btn' + (isGREMode(n.mgmt_mode) || n.mgmt_mode === 'wattunnel' ? ' is-on' : '') + '" '
        + (n.mgmt_mode === 'wattunnel' ? 'data-wt' : 'data-gre') + '="' + n.id + '" data-id="' + n.id + '" aria-label="' + esc(tunnelLabel) + '" title="' + esc(tunnelLabel) + '">' + icon('i-link', 'icon-16') + '</button>' : '')
      + (canOperate ? '<button type="button" class="icon-btn" data-logs="' + n.id + '" data-id="' + n.id + '" aria-label="Logs" title="' + esc(tr('nodes.live_logs', 'Live logs')) + '">' + icon('i-terminal', 'icon-16') + '</button>' : '')
      + (canOperate ? '<button type="button" class="icon-btn" data-sync="' + n.id + '" data-id="' + n.id + '" aria-label="Force sync" title="' + esc(tr('nodes.sync', 'Force sync')) + '">' + icon('i-route', 'icon-16') + '</button>' : '')
      + (canOperate ? '<button type="button" class="icon-btn" data-geo="' + n.id + '" data-id="' + n.id + '" aria-label="Update geofiles" title="' + esc(tr('nodes.geo_update', 'Update geofiles')) + '">' + icon('i-map', 'icon-16') + '</button>' : '')
      + (n.xray && canOperate ? '<button type="button" class="icon-btn" data-xray="' + n.id + '" data-id="' + n.id + '" aria-label="Xray core" title="' + esc(tr('nodes.xray_update_title', 'Update Xray-core')) + '">' + icon('i-zap', 'icon-16') + '</button>' : '')
      + '<button type="button" class="icon-btn' + (n.drain ? ' is-on' : '') + '" data-drain="' + n.id + '" data-id="' + n.id + '" aria-label="Toggle drain" title="' + esc(tr('nodes.drain', 'Drain')) + '">' + icon('i-shield', 'icon-16') + '</button>'
      + (n.local ? '' : '<button type="button" class="icon-btn' + (n.enabled ? '' : ' is-off') + '" data-enable="' + n.id + '" data-id="' + n.id + '" aria-label="' + (n.enabled ? 'Disable' : 'Enable') + '" title="' + esc(n.enabled ? tr('common.disabled', 'Disable') : tr('common.enabled', 'Enable')) + '">' + icon(n.enabled ? 'i-check' : 'i-stop', 'icon-16') + '</button>')
      + (canUpdate ? '<button type="button" class="icon-btn" data-update="' + n.id + '" data-id="' + n.id + '" aria-label="Update" title="' + esc(tr('nodes.update', 'Update')) + ' (' + esc(status!.version) + ')">' + icon('i-download', 'icon-16') + '</button>' : '')
      + (canOperate ? '<button type="button" class="icon-btn' + (isSpinning ? ' spin' : '') + '" data-restart="' + n.id + '" data-id="' + n.id + '" aria-label="Restart" title="' + esc(tr('nodes.restart', 'Restart')) + '">' + icon('i-refresh', 'icon-16') + '</button>' : '')
      + '<span class="act-sp"></span>'
      + '<button type="button" class="icon-btn" data-edit="' + n.id + '" data-id="' + n.id + '" aria-label="Edit" title="' + esc(tr('common.edit', 'Edit')) + '">' + icon('i-edit', 'icon-16') + '</button>'
      + (n.local ? '' : '<button type="button" class="icon-btn danger" data-del="' + n.id + '" data-id="' + n.id + '" aria-label="Delete" title="' + esc(tr('common.delete', 'Delete')) + '">' + icon('i-trash', 'icon-16') + '</button>')
      + '</div>'
      + '<div class="n-foot"><span class="grow">' + foot + '</span></div>'
      + '</div>';
  }

  function updateToolbarAndHeader() {
    const updatable = nodes.filter(isUpdatable);
    const btn = $('btn-update-all');
    btn.hidden = updatable.length === 0;
    if (updatable.length > 0) {
      $('btn-update-all-t').textContent = tr('nodes.update_all', 'Update all outdated') + ' (' + updatable.length + ')';
    }
    const counts = {
      all: nodes.length,
      dns: nodes.filter(n => n.dns).length,
      edge: nodes.filter(isEdgeOnly).length,
      online: nodes.filter(isOnline).length,
      down: nodes.filter(isDown).length,
      drain: nodes.filter(n => !!n.drain).length,
      outdated: nodes.filter(isOutdated).length,
    };
    $('n-role-chips').querySelectorAll<HTMLButtonElement>('[data-role]').forEach(b => {
      const r = b.getAttribute('data-role') as keyof typeof counts;
      b.classList.toggle('on', roleFilter === r);
      const label = r === 'all' ? tr('nodes.filter_all', 'All') : r === 'dns' ? tr('nodes.filter_dns', 'DNS') : tr('nodes.filter_edge', 'Edge');
      b.innerHTML = esc(label) + ' <b>' + counts[r] + '</b>';
    });
    $('n-status-chips').querySelectorAll<HTMLButtonElement>('[data-status]').forEach(b => {
      const s = b.getAttribute('data-status') as keyof typeof counts;
      b.classList.toggle('on', statusFilter === s);
      const label = s === 'online' ? tr('nodes.filter_online', 'Online') : s === 'down' ? tr('nodes.filter_down', 'Down') : s === 'drain' ? tr('nodes.filter_drain', 'Drain') : tr('nodes.filter_outdated', 'Outdated');
      b.innerHTML = esc(label) + ' <b>' + counts[s] + '</b>';
    });
  }

  function filteredNodes(): Node[] {
    const q = inp('n-q').value.trim().toLowerCase();
    return nodes.filter(n => {
      if (q && !n.name.toLowerCase().includes(q) && !n.addr.toLowerCase().includes(q) && !(n.mgmt_addr || '').toLowerCase().includes(q) && !(n.mgmt_gre?.interface || '').toLowerCase().includes(q) && !(n.mgmt_gre?.node_inner_ip || '').toLowerCase().includes(q)) return false;
      if (roleFilter === 'dns' && !n.dns) return false;
      if (roleFilter === 'edge' && !isEdgeOnly(n)) return false;
      if (statusFilter === 'online' && !isOnline(n)) return false;
      if (statusFilter === 'down' && !isDown(n)) return false;
      if (statusFilter === 'drain' && !n.drain) return false;
      if (statusFilter === 'outdated' && !isOutdated(n)) return false;
      return true;
    });
  }

  function sectionHtml(title: string, ic: string, list: Node[], includeAddCard = false): string {
    if (!list.length && !includeAddCard) return '';
    const onCount = list.filter(isOnline).length;
    const meta = list.length ? onCount + ' / ' + list.length + ' ' + tr('common.online', 'online').toLowerCase() : '';
    return '<section class="section">'
      + '<div class="section-head"><h2 class="section-title">' + icon(ic, 'icon-16') + esc(title) + '</h2><span class="section-meta">' + esc(meta) + '</span></div>'
      + '<div class="cards' + (drawnOnce ? ' drawn' : '') + '">'
      + list.map(card).join('')
      + (includeAddCard ? '<button type="button" class="add-card" data-new>' + icon('i-plus', 'icon-20') + esc(tr('nodes.add_node', 'Add node')) + '</button>' : '')
      + '</div></section>';
  }

  function draw() {
    updateToolbarAndHeader();
    const wrap = $('nodes-wrap');
    const list = filteredNodes();
    const hasFilters = !!inp('n-q').value.trim() || roleFilter !== 'all' || statusFilter !== '';
    if (!list.length) {
      wrap.innerHTML = hasFilters
        ? '<div class="empty">' + esc(tr('nodes.no_match', 'No nodes match the current filters.')) + '</div>'
        : '<div class="cards' + (drawnOnce ? ' drawn' : '') + '"><button type="button" class="add-card" data-new>' + icon('i-plus', 'icon-20') + esc(tr('nodes.add_node', 'Add node')) + '</button></div>';
      drawnOnce = true;
      return;
    }
    const dnsList = list.filter(n => n.dns);
    const edgeList = list.filter(isEdgeOnly);
    const cpList = list.filter(isControlPlane);

    const addInEdge = !hasFilters && edgeList.length > 0;
    const addInDns = !hasFilters && !addInEdge && dnsList.length > 0;
    const addInCp = !hasFilters && !addInEdge && !addInDns && cpList.length > 0;

    const focusedDNS = wrap.querySelector<HTMLElement>('[data-ndns]:focus')?.dataset;
    wrap.innerHTML = sectionHtml(tr('nodes.dns_nodes', 'DNS Nodes'), 'i-globe', dnsList, addInDns)
      + sectionHtml(tr('nodes.edge_nodes', 'Edge Nodes'), 'i-server', edgeList, addInEdge)
      + sectionHtml(tr('nodes.control_plane', 'Control Plane'), 'i-cpu', cpList, addInCp);
    drawnOnce = true;
    if (focusedDNS) {
      wrap.querySelector<HTMLElement>(`[data-ndns="${focusedDNS.ndns}"][data-action="${focusedDNS.action}"]`)?.focus({ preventScroll: true });
    }

    wrap.querySelectorAll<SVGElement>('[data-sp]').forEach(el => {
      const n = nodeById(+el.getAttribute('data-sp')!);
      if (!n) return;
      spark(el, n.live.spark.length ? n.live.spark : [0, 0], n.enabled && n.live.status === 'ok' ? 's1' : 'warn');
    });
  }

  async function load() {
    nodes = await get<Node[]>('nodes');
    for (const id of Array.from(restartingIds)) {
      const n = nodeById(id);
      if (!n || isOnline(n)) restartingIds.delete(id);
    }
    draw();
  }
  const refreshRolling = isSuperadmin() ? mountRollingUpdate() : undefined;
  void refreshRolling?.();
  await load();
  const requested = new URLSearchParams(location.search).get("node");
  if (requested && /^\d+$/.test(requested)) {
    const card = document.querySelector<HTMLElement>(`[data-node-card="${requested}"]`);
    card?.scrollIntoView({ block: 'center' });
    card?.querySelector<HTMLElement>('[data-stats]')?.focus({ preventScroll: true });
  }
  setInterval(() => {
    void refreshRolling?.();
    if (document.querySelector('.modal:not([hidden])')) return;
    load().catch(() => { /* retry next time */ });
  }, 5000);

  window.addEventListener('dns-ui:lang', () => draw());

  inp('n-q').addEventListener('input', draw);
  $('n-role-chips').addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-role]');
    if (!b) return;
    roleFilter = b.getAttribute('data-role') as 'all' | 'dns' | 'edge';
    const url = new URL(location.href);
    if (roleFilter === 'all') url.searchParams.delete('role');
    else url.searchParams.set('role', roleFilter);
    history.replaceState(null, '', url);
    renderRail();
    draw();
  });
  $('n-status-chips').addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-status]');
    if (!b) return;
    const next = b.getAttribute('data-status') as 'online' | 'down' | 'drain' | 'outdated';
    statusFilter = statusFilter === next ? '' : next;
    draw();
  });

  $('btn-update-all').addEventListener('click', async e => {
    const updatable = nodes.filter(isUpdatable);
    if (!updatable.length) return;
    const names = updatable.map(n => n.name).join(', ');
    const ok = await confirmBox(
      tr('nodes.update_all_title', 'Update all outdated nodes?'),
      t('nodes.update_all_body', { version: esc(status?.version || '—'), count: updatable.length, names: esc(names) }),
      tr('nodes.update_all_btn', 'Update all'),
    );
    if (!ok) return;
    busy(e.currentTarget as HTMLElement, async () => {
      const r = await post<{ ok: boolean; queued?: string[] }>('nodes/updateall');
      const count = r && r.queued ? r.queued.length : updatable.length;
      toast('Rolling update started for ' + count + ' node(s)');
      await load();
    }).catch(fail);
  });

  return { get nodes() { return nodes; }, nodeById, load, draw, restartingIds, isOnline, wtPill };
}

export type NodeCards = Awaited<ReturnType<typeof mountNodeCards>>;
