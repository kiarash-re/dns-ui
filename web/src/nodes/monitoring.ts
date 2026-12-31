import { $, busy, bytes, closeModals, dateOnly, dateTime, esc, fail, fmt, get, icon, openModal, post, toast } from '../common';
import type { NodeCards } from './cards';
import { fmtMem, inp, meterClass, sel, tr } from './format';
import type { Node, NodeLogLine, Release } from './types';

export function mountMonitoring(cards: NodeCards) {
  const { load, nodeById, isOnline } = cards;

  // ---- Node Stats Modal (#m-node-stats) ----
  let statsNodeId = 0;

  function renderStats(n: Node) {
    $('ns-title').textContent = n.name + ' · ' + tr('nodes.stats', 'Stats');
    const l = n.live;
    const s = l.sys;
    let metersHtml = '';
    if (s) {
      const cpu = Math.max(0, Math.min(100, Math.round(s.cpu_pct)));
      const ram = s.mem_total > 0 ? Math.max(0, Math.min(100, Math.round((s.mem_used / s.mem_total) * 100))) : 0;
      const disk = s.disk_total > 0 ? Math.max(0, Math.min(100, Math.round((s.disk_used / s.disk_total) * 100))) : 0;
      metersHtml = '<div class="ns-meters">'
        + '<div class="m-row"><b>CPU</b><div class="meter"><i class="' + meterClass(cpu) + '" style="width:' + cpu + '%"></i></div><span>' + cpu + '%</span></div>'
        + '<div class="m-row"><b>RAM</b><div class="meter"><i class="' + meterClass(ram) + '" style="width:' + ram + '%"></i></div><span>' + (s.mem_total > 0 ? esc(fmtMem(s.mem_used, s.mem_total)) : '-') + '</span></div>'
        + '<div class="m-row"><b>Disk</b><div class="meter"><i class="' + meterClass(disk) + '" style="width:' + disk + '%"></i></div><span>' + (s.disk_total > 0 ? disk + '% · ' + esc(fmtMem(s.disk_used, s.disk_total)) : '-') + '</span></div>'
        + '</div>';
    }
    const certDays = n.cert_expires ? Math.floor((n.cert_expires - Date.now() / 1000) / 86400) : 0;
    const certVal = n.local ? 'Local' : n.cert_expires ? dateOnly(n.cert_expires) + ' (' + certDays + ' d)' : '-';
    const latVal = n.local ? '0 ms' : isOnline(n) ? l.latency_ms.toFixed(l.latency_ms < 10 ? 1 : 0) + ' ms' : 'n/a';
    const kvHtml = '<div class="kvg three">'
      + '<div><small>Load (1m)</small><b>' + (s ? s.load1.toFixed(2) : '-') + '</b></div>'
      + '<div><small>Traffic 24h</small><b>' + esc(bytes(n.traffic_24h)) + '</b></div>'
      + '<div><small>Open Conns</small><b>' + fmt(l.open || 0) + '</b></div>'
      + '<div><small>L4 Maps</small><b>' + fmt(l.l4_maps || 0) + '</b></div>'
      + '<div><small>mTLS Latency</small><b>' + esc(latVal) + '</b></div>'
      + '<div><small>Cert Expiry</small><b>' + esc(certVal) + '</b></div>'
      + '<div><small>Geo Version</small><b>' + esc(l.geo_version || '-') + '</b></div>'
      + '<div><small>DNS Queries</small><b>' + fmt(l.dns_total || 0) + '</b></div>'
      + '<div><small>Version</small><b>' + esc(l.version || '-') + '</b></div>'
      + '</div>';
    let xrayHtml = '';
    if (n.xray || l.xray) {
      const xr = l.xray;
      const stBadge = xr && xr.running
        ? '<span class="badge ok">Running</span>'
        : xr && xr.installed
          ? '<span class="badge warn">Stopped</span>'
          : '<span class="badge">Not installed</span>';
      xrayHtml = '<div class="ns-xray">'
        + '<div class="ns-xray-head">' + icon('i-zap', 'icon-15') + '<span>Xray-core</span>' + stBadge + (xr && xr.tun_up ? '<span class="badge ok">TUN</span>' : '') + '</div>'
        + '<div class="mono" style="font-size:12px;color:var(--text-2)">Version: <b>' + esc(xr && xr.version ? xr.version : '-') + '</b> · Active outbound: <b>' + esc(xr && xr.active_tag ? xr.active_tag : '-') + '</b></div>'
        + (xr && xr.error ? '<div class="ns-err">' + esc(xr.error) + '</div>' : '')
        + '</div>';
    }
    $('ns-body').innerHTML = metersHtml + kvHtml + xrayHtml;
  }

  async function openStatsModal(n: Node) {
    statsNodeId = n.id;
    renderStats(n);
    openModal('m-node-stats');
    try {
      const fresh = await get<Node>('nodes/' + n.id);
      if (statsNodeId === n.id && !$('m-node-stats').hidden) renderStats(fresh);
    } catch { /* keep cached view */ }
  }

  $('ns-refresh').addEventListener('click', e => {
    if (!statsNodeId) return;
    const id = statsNodeId;
    busy(e.currentTarget as HTMLElement, async () => {
      const fresh = await get<Node>('nodes/' + id);
      renderStats(fresh);
    }).catch(fail);
  });

  // ---- Live Node & Xray Logs Modal (#m-node-logs) ----
  let logsNodeId = 0;
  let logType: 'node' | 'xray' = 'node';
  let logsTimer: number | null = null;
  let logsRev = 0;

  function stopLogsAuto() {
    if (logsTimer !== null) {
      clearInterval(logsTimer);
      logsTimer = null;
    }
    inp('nl-auto').checked = false;
  }

  function closeLogsState() {
    logsRev++;
    logsNodeId = 0;
    stopLogsAuto();
  }

  function syncLogTabs() {
    const n = nodeById(logsNodeId);
    const xrayTab = $<HTMLButtonElement>('nl-tab-xray');
    xrayTab.disabled = !(n && n.xray);
    $('nl-tabs').querySelectorAll<HTMLButtonElement>('[data-logtype]').forEach(b => {
      b.classList.toggle('on', b.getAttribute('data-logtype') === logType);
    });
    const isNode = logType === 'node';
    sel('nl-level').hidden = !isNode;
    sel('nl-since').hidden = !isNode;
  }

  function formatLogLine(entry: NodeLogLine | string): string {
    if (typeof entry === 'string') return entry;
    const ts = entry.ts ? dateTime(entry.ts) : '';
    const lvl = (entry.level || 'INFO').toUpperCase().padEnd(5, ' ');
    const comp = entry.comp ? '[' + entry.comp + '] ' : '';
    return (ts ? ts + ' ' : '') + lvl + ' ' + comp + (entry.msg || '');
  }

  async function fetchNodeLogs() {
    if (!logsNodeId || $('m-node-logs').hidden) {
      closeLogsState();
      return;
    }
    const rev = ++logsRev;
    const id = logsNodeId;
    const lines = sel('nl-lines').value || '200';
    const qs = new URLSearchParams();
    qs.set('type', logType);
    qs.set('lines', lines);
    if (logType === 'node') {
      const level = sel('nl-level').value;
      if (level && level !== 'all') qs.set('level', level);
      const sinceSec = +sel('nl-since').value || 0;
      if (sinceSec > 0) qs.set('since', String(Date.now() - sinceSec * 1000));
    }
    const isCurrent = () => rev === logsRev && logsNodeId === id && !$('m-node-logs').hidden;
    try {
      const r = await get<{ lines?: (NodeLogLine | string)[] }>('nodes/' + id + '/logs' + '?' + qs.toString());
      if (!isCurrent()) return;
      const out = $('nl-out');
      const arr = (r && r.lines) || [];
      out.textContent = arr.length ? arr.map(formatLogLine).join('\n') : '(no log entries)';
      out.scrollTop = out.scrollHeight;
    } catch (er) {
      if (!isCurrent()) return;
      $('nl-out').textContent = 'Error: ' + (er instanceof Error ? er.message : String(er));
    }
  }

  function openLogsModal(n: Node) {
    logsRev++;
    stopLogsAuto();
    logsNodeId = n.id;
    logType = 'node';
    $('nl-title').textContent = n.name + ' · ' + tr('nodes.live_logs', 'Live Logs');
    $('nl-out').textContent = 'Loading…';
    syncLogTabs();
    openModal('m-node-logs');
    fetchNodeLogs();
  }

  $('nl-tabs').addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-logtype]');
    if (!b || b.disabled) return;
    logType = b.getAttribute('data-logtype') as 'node' | 'xray';
    syncLogTabs();
    $('nl-out').textContent = 'Loading…';
    fetchNodeLogs();
  });
  for (const id of ['nl-level', 'nl-since', 'nl-lines']) {
    $(id).addEventListener('change', () => { fetchNodeLogs(); });
  }
  $('nl-refresh').addEventListener('click', e => {
    busy(e.currentTarget as HTMLElement, fetchNodeLogs).catch(fail);
  });
  inp('nl-auto').addEventListener('change', () => {
    if (inp('nl-auto').checked) {
      if (logsTimer !== null) clearInterval(logsTimer);
      logsTimer = window.setInterval(() => {
        if ($('m-node-logs').hidden) { closeLogsState(); return; }
        fetchNodeLogs();
      }, 3000);
    } else {
      stopLogsAuto();
    }
  });
  // Stop polling and invalidate in-flight requests whenever the logs modal closes
  $('m-node-logs').addEventListener('click', e => {
    if (e.target === $('m-node-logs') || (e.target as HTMLElement).closest('[data-close]')) closeLogsState();
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && !$('m-node-logs').hidden) closeLogsState();
  });

  // ---- Xray Core Update & Restart Modal (#m-node-xray) ----
  let xrayNodeId = 0;
  let xrayReleasesLoaded = false;

  async function loadXrayVersions() {
    const select = sel('nx-ver');
    if (xrayReleasesLoaded && select.options.length > 1) return;
    try {
      const r = await get<{ installed: boolean; current: string; releases: Release[] }>('xray/versions');
      const rels = (r && r.releases) || [];
      select.innerHTML = '<option value="latest">latest</option>'
        + rels.map(rel => '<option value="' + esc(rel.tag) + '">' + esc(rel.tag) + (rel.prerelease ? ' (pre)' : '') + '</option>').join('');
      xrayReleasesLoaded = true;
    } catch {
      select.innerHTML = '<option value="latest">latest</option>';
    }
  }

  function openXrayModal(n: Node) {
    xrayNodeId = n.id;
    $('nx-title').textContent = n.name + ' · Xray-core';
    const xr = n.live.xray;
    const st = xr && xr.running
      ? '<span class="badge ok">Running</span>'
      : xr && xr.installed
        ? '<span class="badge warn">Stopped</span>'
        : '<span class="badge">Not installed</span>';
    $('nx-cur').innerHTML = st
      + '<span>Installed: <b class="mono">' + esc(xr && xr.version ? xr.version : 'none') + '</b></span>'
      + (xr && xr.active_tag ? '<span>Active: <b class="mono">' + esc(xr.active_tag) + '</b></span>' : '');
    openModal('m-node-xray');
    loadXrayVersions();
  }

  $('nx-update').addEventListener('click', e => {
    if (!xrayNodeId) return;
    const id = xrayNodeId;
    const n = nodeById(id);
    const version = sel('nx-ver').value || 'latest';
    const mirror = inp('nx-mirror').value.trim();
    busy(e.currentTarget as HTMLElement, async () => {
      await post('xray/nodes/' + id + '/update', { version, mirror });
      toast((n ? n.name : 'Node') + ': Xray-core updated to ' + version);
      closeModals();
      await load();
    }).catch(fail);
  });

  $('nx-restart').addEventListener('click', e => {
    if (!xrayNodeId) return;
    const id = xrayNodeId;
    const n = nodeById(id);
    busy(e.currentTarget as HTMLElement, async () => {
      await post('xray/nodes/' + id + '/restart');
      toast((n ? n.name : 'Node') + ': Xray-core restarted');
      await load();
    }).catch(fail);
  });

  return { openStatsModal, openLogsModal, openXrayModal };
}
