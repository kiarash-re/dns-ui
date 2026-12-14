import { $, busy, bytes, dateOnly, esc, fail, fmt, get, icon, openModal } from './common';
import { t } from './i18n';

interface SysStats {
  cpu_pct: number;
  mem_used: number;
  mem_total: number;
  disk_used: number;
  disk_total: number;
  load1: number;
}

interface XrayLive {
  installed: boolean;
  version: string;
  running: boolean;
  active_tag: string;
  error?: string;
  tun_up?: boolean;
}

interface NodeLive {
  status: string;
  latency_ms: number;
  version?: string;
  open: number;
  l4_maps: number;
  sys?: SysStats;
  xray?: XrayLive;
  geo_version?: string;
  dns_total?: number;
}

interface NodeDetail {
  id: number;
  name: string;
  local: boolean;
  enabled: boolean;
  joined: boolean;
  xray: boolean;
  cert_expires: number;
  traffic_24h: number;
  live: NodeLive;
}

const MODAL_ID = 'm-analytics-node-stats';
const STYLE_ID = 'ans-modal-style';

let activeNodeId = 0;
let requestSeq = 0;

function tr(key: string, fallback: string): string {
  const v = t(key);
  return v && v !== key ? v : fallback;
}

function fmtMem(used: number, total: number): string {
  if (total >= 1073741824) return (used / 1073741824).toFixed(1) + '/' + (total / 1073741824).toFixed(1) + ' GB';
  return bytes(used) + '/' + bytes(total);
}

function meterClass(pct: number): string {
  if (pct >= 90) return 'err';
  if (pct >= 75) return 'warn';
  return '';
}

function isOnline(n: NodeDetail): boolean {
  return n.enabled && (n.local || n.joined) && n.live?.status === 'ok';
}

function ensureStyle() {
  if (document.getElementById(STYLE_ID)) return;
  const st = document.createElement('style');
  st.id = STYLE_ID;
  st.textContent = [
    '.ans-meters{background:var(--surface-2);border-radius:10px;padding:10px 14px;margin-bottom:12px}',
    '.ans-meters .m-row{display:grid;grid-template-columns:56px 1fr 120px;align-items:center;gap:10px;padding:4px 0;font-size:calc(12.5px*var(--fs))}',
    '.ans-meters .m-row span{text-align:end;font-family:var(--font-mono);font-size:calc(11.5px*var(--fs));color:var(--text-2)}',
    '.ans-meters .meter{height:7px;border-radius:99px;background:var(--border);overflow:hidden}',
    '.ans-meters .meter>i{display:block;height:100%;background:var(--accent);transition:width .25s ease}',
    '.ans-meters .meter>i.warn{background:var(--warn)}',
    '.ans-meters .meter>i.err{background:var(--error)}',
    '.ans-xray{margin-top:12px;padding:10px 12px;border-radius:10px;background:var(--surface-2);border:1px solid var(--border);font-size:calc(12.5px*var(--fs));display:flex;flex-direction:column;gap:6px}',
    '.ans-xray-head{display:flex;align-items:center;gap:8px;font-weight:600}',
    '.ans-err{font-family:var(--font-mono);font-size:calc(11.5px*var(--fs));color:var(--error);word-break:break-word}',
  ].join('');
  document.head.appendChild(st);
}

function ensureModal(): HTMLElement {
  ensureStyle();
  let m = $(MODAL_ID);
  if (m) return m;
  m = document.createElement('div');
  m.className = 'modal';
  m.id = MODAL_ID;
  m.hidden = true;
  m.innerHTML = `<div class="dialog" role="dialog" aria-modal="true" aria-labelledby="ans-title" style="max-width:560px">
    <div class="dialog-head">
      <h2 id="ans-title">${esc(tr('analytics.node_stats', 'Node stats'))}</h2>
      <button type="button" class="icon-btn" data-close data-i18n-aria="analytics.close" aria-label="${esc(tr('analytics.close', 'Close'))}">${icon('i-x', 'icon-16')}</button>
    </div>
    <div class="dialog-body" id="ans-body"></div>
    <div class="dialog-foot">
      <button type="button" class="btn" id="ans-refresh">${icon('i-refresh', 'icon-14')}<span data-i18n="analytics.refresh">${esc(tr('analytics.refresh', 'Refresh'))}</span></button>
      <button type="button" class="btn btn--primary" data-close data-i18n="analytics.close">${esc(tr('analytics.close', 'Close'))}</button>
    </div>
  </div>`;
  document.body.appendChild(m);
  $('ans-refresh').addEventListener('click', e => {
    if (!activeNodeId) return;
    const id = activeNodeId;
    busy(e.currentTarget as HTMLElement, async () => {
      const fresh = await get<NodeDetail>('nodes/' + id);
      if (activeNodeId === id) renderNodeStats(fresh);
    }).catch(fail);
  });
  return m;
}

function renderNodeStats(n: NodeDetail) {
  const titleEl = $('ans-title');
  const bodyEl = $('ans-body');
  if (!titleEl || !bodyEl) return;
  titleEl.textContent = (n.name || '#' + n.id) + ' · ' + tr('analytics.node_stats', 'Stats');

  const l = n.live || ({} as NodeLive);
  const s = l.sys;
  let metersHtml = '';
  if (s) {
    const cpu = Math.max(0, Math.min(100, Math.round(s.cpu_pct || 0)));
    const ram = s.mem_total > 0 ? Math.max(0, Math.min(100, Math.round((s.mem_used / s.mem_total) * 100))) : 0;
    const disk = s.disk_total > 0 ? Math.max(0, Math.min(100, Math.round((s.disk_used / s.disk_total) * 100))) : 0;
    metersHtml = '<div class="ans-meters">'
      + `<div class="m-row"><b>${esc(tr('analytics.cpu', 'CPU'))}</b><div class="meter"><i class="${meterClass(cpu)}" style="width:${cpu}%"></i></div><span><bdi>${cpu}%</bdi></span></div>`
      + `<div class="m-row"><b>${esc(tr('analytics.ram', 'RAM'))}</b><div class="meter"><i class="${meterClass(ram)}" style="width:${ram}%"></i></div><span><bdi>${s.mem_total > 0 ? esc(fmtMem(s.mem_used, s.mem_total)) : '—'}</bdi></span></div>`
      + `<div class="m-row"><b>${esc(tr('analytics.disk', 'Disk'))}</b><div class="meter"><i class="${meterClass(disk)}" style="width:${disk}%"></i></div><span><bdi>${s.disk_total > 0 ? disk + '% · ' + esc(fmtMem(s.disk_used, s.disk_total)) : '—'}</bdi></span></div>`
      + '</div>';
  }

  const certDays = n.cert_expires ? Math.floor((n.cert_expires - Date.now() / 1000) / 86400) : 0;
  const certVal = n.local ? tr('analytics.panel', 'Local') : n.cert_expires ? dateOnly(n.cert_expires) + ' (' + certDays + ' d)' : '—';
  const latVal = n.local ? '0 ms' : isOnline(n) ? (l.latency_ms || 0).toFixed((l.latency_ms || 0) < 10 ? 1 : 0) + ' ms' : 'n/a';

  const kvHtml = '<div class="kvg three">'
    + `<div><small>${esc(tr('analytics.load_1m', 'Load (1m)'))}</small><b><bdi>${s ? s.load1.toFixed(2) : '—'}</bdi></b></div>`
    + `<div><small>${esc(tr('analytics.traffic_24h', 'Traffic 24h'))}</small><b><bdi>${esc(bytes(n.traffic_24h || 0))}</bdi></b></div>`
    + `<div><small>${esc(tr('analytics.open_conns', 'Open Conns'))}</small><b><bdi>${fmt(l.open || 0)}</bdi></b></div>`
    + `<div><small>${esc(tr('analytics.l4_maps', 'L4 Maps'))}</small><b><bdi>${fmt(l.l4_maps || 0)}</bdi></b></div>`
    + `<div><small>${esc(tr('analytics.mtls_latency', 'mTLS Latency'))}</small><b><bdi>${esc(latVal)}</bdi></b></div>`
    + `<div><small>${esc(tr('analytics.cert_expiry', 'Cert Expiry'))}</small><b><bdi>${esc(certVal)}</bdi></b></div>`
    + `<div><small>${esc(tr('analytics.geo_version', 'Geo Version'))}</small><b><bdi>${esc(l.geo_version || '—')}</bdi></b></div>`
    + `<div><small>${esc(tr('analytics.dns_queries', 'DNS Queries'))}</small><b><bdi>${fmt(l.dns_total || 0)}</bdi></b></div>`
    + `<div><small>${esc(tr('analytics.version', 'Version'))}</small><b><bdi>${esc(l.version || '—')}</bdi></b></div>`
    + '</div>';

  let xrayHtml = '';
  if (n.xray || l.xray) {
    const xr = l.xray;
    const stBadge = xr && xr.running
      ? '<span class="badge ok">' + esc(t('analytics.running')) + '</span>'
      : xr && xr.installed
        ? '<span class="badge warn">' + esc(t('analytics.stopped')) + '</span>'
        : '<span class="badge">' + esc(t('analytics.not_installed')) + '</span>';
    xrayHtml = '<div class="ans-xray">'
      + `<div class="ans-xray-head">${icon('i-zap', 'icon-15')}<span>Xray-core</span>${stBadge}${xr && xr.tun_up ? '<span class="badge ok">TUN</span>' : ''}</div>`
      + `<div class="mono" style="font-size:12px;color:var(--text-2)">${esc(tr('analytics.version', 'Version'))}: <b><bdi>${esc(xr && xr.version ? xr.version : '—')}</bdi></b> · ${esc(t('analytics.active_outbound'))}: <b><bdi>${esc(xr && xr.active_tag ? xr.active_tag : '—')}</bdi></b></div>`
      + (xr && xr.error ? `<div class="ans-err">${esc(xr.error)}</div>` : '')
      + '</div>';
  }

  bodyEl.innerHTML = metersHtml + kvHtml + xrayHtml;
}

export async function openNodeStatsModal(nodeId: number): Promise<void> {
  if (!nodeId || nodeId <= 0) return;
  ensureModal();
  activeNodeId = nodeId;
  const seq = ++requestSeq;
  $('ans-title').textContent = '#' + nodeId + ' · ' + tr('analytics.node_stats', 'Node stats');
  $('ans-body').innerHTML = `<p class="analytics-empty">${esc(tr('analytics.loading_node', 'Loading node stats…'))}</p>`;
  openModal(MODAL_ID);
  try {
    const node = await get<NodeDetail>('nodes/' + nodeId);
    if (seq !== requestSeq || activeNodeId !== nodeId) return;
    renderNodeStats(node);
  } catch (err) {
    if (seq !== requestSeq || activeNodeId !== nodeId) return;
    $('ans-body').innerHTML = `<p class="ans-err">${esc(err instanceof Error ? err.message : String(err))}</p>`;
  }
}
