import { directQualityView } from '../direct-quality';
import { domainDetailButton, probeLabel } from '../domain-detail';
import { renderRail, $, busy, bytes, closeModals, confirmBox, del, esc, fail, flag, fmt, get, icon, openModal, patch, post, put, short, start, toast } from '../common';
import { t } from '../i18n';
import { ensurePacketWayCStyles, L4StandbyFields, pwT } from '../packetway-c';
import { PolicyReviewResponse, runPolicyReviewFlow } from '../policy-review';
import { renderPresetGroups, togglePresetDomains } from '../presets';
import { mountProbes } from '../probes';
import { mountPacketWayDNS } from '../packetway-dns';
import { applyPacketWayI18n } from '../i18n/packetway';
import { mountEdgeQuality } from '../edge-quality';
import { mountPacketWayMonitoring } from '../packetway-monitoring';

interface Port { proto: string; from: number | ''; to?: number | '' }
interface TrafficTunnel { id: number; name: string; purpose: string; entry_node_id: number; enabled: boolean }
const outboundText = (en: string, fa: string) => document.documentElement.lang === 'fa' ? fa : en;

interface Group extends L4StandbyFields {
  id: number; name: string; enabled: boolean; position: number; domains: string[]; geosite: string[]; exclude_domains?: string[]; layer: string;
  node_id: number; node_ids?: number[]; all_nodes?: boolean;
  pool_ip: string; pool_auto: boolean; ports: Port[]; xray_outbound?: string; wt_tunnel_id?: number; wt_fail_open?: boolean; queries_24h: number;
}
interface Node { id: number; name: string; local: boolean; enabled: boolean; l7: boolean; l4: boolean; dns?: boolean; xray?: boolean; pool: string[]; cc: string; joined: boolean }
interface Clash { row: number; mine: Port; theirs: Port; group: string; pool: string }
interface Check { ok: boolean; error?: string; pool?: string; pools: { ip: string; groups: number; clashes: Clash[] | null }[]; alt: Record<string, string>; invalid?: number[] }
interface LookupResult {
  name: string; type: string; rcode: string; answers: string[];
  group?: string; group_id?: number; node_id?: number; layer?: string; ms: number; error?: string;
}

interface DomainProbeResult {
  domain?: string;
  dns_ips?: string[];
  dns_poisoned?: boolean;
  dns_err?: string;
  tcp_443_ok?: boolean;
  tcp_80_ok?: boolean;
  tls_ok?: boolean;
  tls_err?: string;
  http_status?: number;
  geo_blocked?: boolean;
  geo_hint?: string;
  challenge?: boolean;
  latency_ms?: number;
  err?: string;
}
interface DiscoveryItem {
  domain: string;
  root_domain?: string;
  status: string;
  quality_status?: string;
  ir_result?: DomainProbeResult | string | null;
  foreign_result?: DomainProbeResult | string | null;
  hits_24h?: number;
  bytes_24h?: number;
  source?: string;
  checked_at?: number;
  state?: string;
}
interface DiscoverySettings {
  direct_quality_enabled: boolean;
  direct_max_latency_ms: number;
  direct_max_ratio: number;
  enabled: boolean;
  interval_hours: number;
  min_hits: number;
  max_per_hour: number;
  concurrency: number;
  ir_node_id: number;
  foreign_node_id: number;
  notify_telegram: boolean;
  last_run?: number;
}
interface DiscoveryListRes {
  items: DiscoveryItem[];
  total: number;
  limit: number;
  offset: number;
  settings?: DiscoverySettings;
}

const PNAME: Record<string, string> = { tcp: 'TCP', udp: 'UDP', both: 'TCP+UDP' };
function tr(key: string, fallback: string, vars?: Record<string, string | number>): string {
  const v = t(key, vars);
  return v && v !== key ? v : fallback;
}
const portText = (r: Port) => PNAME[r.proto] + ' ' + r.from + (r.to && r.to !== r.from ? '-' + r.to : '');
const isPortBlank = (r: Port) => (r.from === '' || r.from == null) && (r.to === '' || r.to == null);
const portOk = (r: Port) => {
  if (r.from === '' || r.from == null) return false;
  const a = Number(r.from);
  const hasTo = r.to !== '' && r.to != null;
  const b = hasTo ? Number(r.to) : a;
  return Number.isInteger(a) && Number.isInteger(b) && a >= 1 && a <= 65535 && b >= a && b <= 65535;
};
const invalidPortRows = (list: Port[]): number[] => {
  const bad: number[] = [];
  list.forEach((r, i) => { if (!isPortBlank(r) && !portOk(r)) bad.push(i); });
  return bad;
};
const kind = (d: string) => d.indexOf('regexp:') === 0 ? 're' : d.indexOf('*') > -1 ? 'wild' : 'exact';

start(async () => {
  ensurePacketWayCStyles();
  let groups: Group[] = [], nodes: Node[] = [], sites: { name: string; rules: number }[] = [];
  let tunnels: TrafficTunnel[] | null = null;
  let xrayEnabled = false;
  let xrayOutbounds: { tag: string; name: string; enabled: boolean }[] = [];
  const nodeOf = (id: number) => nodes.find(n => n.id === id);
  const nodeName = (n: Node) => n.local ? 'This server' : n.name;

  function fwdHtml(g: Group): string {
    const label = g.wt_tunnel_id ? 'WatTunnel: ' + (tunnels?.find(t => t.id === g.wt_tunnel_id)?.name || '#' + g.wt_tunnel_id)
      : g.xray_outbound ? 'Xray: ' + g.xray_outbound : outboundText('Direct', 'مستقیم');
    const outboundBadge = ' <span class="dtag sm"' + (g.wt_tunnel_id || g.xray_outbound ? ' style="background:var(--accent-weak);color:var(--accent)"' : '') + '><bdi>' + esc(label) + '</bdi></span>';
    if (g.layer === 'L7' && g.all_nodes) {
      return '<span class="fwd">' + icon('i-server', 'icon-14" style="color:var(--s2)') + 'All L7 nodes' + outboundBadge + '</span>';
    }
    if (g.layer === 'L7' && g.node_ids && g.node_ids.length > 1) {
      const list = g.node_ids.map(nodeOf).filter((x): x is Node => !!x);
      const first = list[0];
      const names = list.map(nodeName);
      const label = names.length <= 2 ? names.join(', ') : names[0] + ' +' + (names.length - 1);
      return '<span class="fwd" title="' + esc(names.join(', ')) + '">' + (first && !first.local && first.cc ? flag(first.cc) : icon('i-server', 'icon-14" style="color:var(--text-3)')) + esc(label) + outboundBadge + '</span>';
    }
    const targetId = (g.layer === 'L7' && g.node_ids && g.node_ids.length === 1) ? g.node_ids[0] : g.node_id;
    const n = nodeOf(targetId);
    let h = '<span class="fwd">' + (n && !n.local && n.cc ? flag(n.cc) : icon('i-server', 'icon-14" style="color:var(--text-3)')) + esc(n ? nodeName(n) : '?') + outboundBadge + '</span>';
    if (g.layer === 'L4') {
      h += '<div class="fwd-sub" title="' + esc(g.ports.map(portText).join(', ')) + '"><b>' + esc(g.pool_ip) + '</b> · ' + g.ports.slice(0, 2).map(portText).join(', ') + (g.ports.length > 2 ? ' +' + (g.ports.length - 2) : '') + '</div>';
      if (g.standby_node_id && g.standby_node_id > 0) {
        const sn = nodeOf(g.standby_node_id);
        const status = ['primary', 'standby'].includes(g.standby_status || '') ? g.standby_status : 'unavailable';
        const stPorts = Array.isArray(g.standby_ports) ? g.standby_ports : [];
        const stTitle = stPorts.map(portText).join(', ');
        h += '<div class="pw-c3-sub" title="' + esc(stTitle) + '"><span class="dtag sm">' + esc(pwT('packetway_c.c3.tag_standby')) + '</span><span>' + esc(sn ? nodeName(sn) : '#' + g.standby_node_id) + '</span>'
          + ' · <span class="dtag sm">' + esc(pwT('packetway_c.c3.status_' + status)) + '</span>'
          + (g.standby_pool_ip ? ' · <b dir="ltr">' + esc(g.standby_pool_ip) + '</b>' : '')
          + (stPorts.length ? ' · <span dir="ltr">' + esc(stPorts.slice(0, 2).map(portText).join(', ') + (stPorts.length > 2 ? ' +' + (stPorts.length - 2) : '')) + '</span>' : '')
          + '</div>';
      }
    }
    return h;
  }
  function chipsHtml(g: Group): string {
    const all = g.geosite.map(x => '<span class="dtag sm geo">geosite:' + esc(x) + '</span>').concat(g.domains.map(d => '<span class="dtag sm ' + kind(d) + '">' + domainDetailButton(d, g.id) + '</span>'));
    const ex = g.exclude_domains || [];
    const excludeBadge = ex.length > 0
      ? '<span class="dtag sm bypass" title="' + esc(t('dns.exclude_hint')) + ' ' + esc(ex.join(', ')) + '">' + ex.length + ' ' + esc(tr('dns.exclude_tag', 'excluded')) + '</span>'
      : '';
    return '<div class="chips">' + all.slice(0, 4).join('') + (all.length > 4 ? '<span class="more">+' + (all.length - 4) + '</span>' : '') + excludeBadge + '</div>';
  }
  function draw() {
    const q = $<HTMLInputElement>('q').value.trim().toLowerCase();
    const list = groups.map((g, i) => [g, i] as [Group, number]).filter(([g]) => !q || g.name.toLowerCase().includes(q) || g.domains.some(d => d.includes(q)) || g.geosite.some(d => d.includes(q)) || (g.exclude_domains || []).some(d => d.toLowerCase().includes(q)));
    $('rows').innerHTML = list.length ? list.map(([g, i]) => '<tr class="' + (g.enabled ? '' : 'off') + '"><td><label class="switch"><input type="checkbox" data-toggle="' + g.id + '" ' + (g.enabled ? 'checked' : '') + ' aria-label="Enable ' + esc(g.name) + '"><i></i></label></td>'
      + '<td style="white-space:nowrap"><b style="font-weight:600">' + esc(g.name) + '</b></td>'
      + '<td>' + chipsHtml(g) + '</td>'
      + '<td><span class="tag ' + (g.layer === 'L7' ? 'tag--l7' : 'tag--l4') + '">' + g.layer + '</span></td>'
      + '<td>' + fwdHtml(g) + '</td>'
      + '<td class="r mono">' + short(g.queries_24h) + '</td>'
      + '<td class="r" style="white-space:nowrap">'
      + '<button class="icon-btn" data-up="' + g.id + '"' + (i === 0 || q ? ' disabled' : '') + ' title="' + (q ? 'Clear search to reorder' : 'Move up') + '" aria-label="Move up">' + icon('i-up', 'icon-15') + '</button>'
      + '<button class="icon-btn" data-down="' + g.id + '"' + (i === groups.length - 1 || q ? ' disabled' : '') + ' title="' + (q ? 'Clear search to reorder' : 'Move down') + '" aria-label="Move down">' + icon('i-down', 'icon-15') + '</button>'
      + '<button class="icon-btn" data-edit="' + g.id + '" aria-label="Edit">' + icon('i-edit', 'icon-16') + '</button>'
      + '<button class="icon-btn danger" data-del="' + g.id + '" aria-label="Delete">' + icon('i-trash', 'icon-16') + '</button></td></tr>').join('')
      : '<tr><td colspan="7" class="empty">' + (groups.length ? 'No group matches' : 'No DNS groups yet. Add one with the domains that need a foreign address.') + '</td></tr>';
  }
  async function load() {
    [groups, nodes, tunnels] = await Promise.all([
      get<Group[]>('groups'), get<Node[]>('nodes'),
      get<TrafficTunnel[]>('wattunnel/tunnels').then(list => (list || []).filter(t => t.purpose === 'edge_traffic')).catch(() => null),
    ]);
    $('n-groups').textContent = groups.length ? short(groups.length) : '';
    draw();
    populateDiscNodeSelects();
  }
  const requestedHost = new URLSearchParams(location.search).get("q");
  if (requestedHost) {
    $<HTMLInputElement>('q').value = requestedHost;
    $<HTMLInputElement>('lk-name').value = requestedHost;
  }
  await load();
  mountProbes(load);
  if (location.hash === '#probe-settings') {
    const probes = $<HTMLDetailsElement>('probe-settings');
    probes.open = true;
    probes.scrollIntoView({ block: 'start' });
  }
  mountPacketWayDNS();
  applyPacketWayI18n();
  window.addEventListener('dns-ui:lang', () => applyPacketWayI18n());
  const pwMon = mountPacketWayMonitoring();

  // ---- tabs (DNS Groups / Discovery / PacketWay Monitoring) ----
  const dnsTabs = $('dns-tabs');
  let discLoaded = false;
  let monLoaded = false;
  function showDnsTab(tab: string) {
    if (tab === 'packetway-monitoring') tab = 'monitoring';
    dnsTabs.querySelectorAll('.tab').forEach(b => {
      const on = b.getAttribute('data-t') === tab;
      b.classList.toggle('on', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    document.querySelectorAll('.content > .pane').forEach(p => p.classList.toggle('on', p.getAttribute('data-p') === tab));
    if (tab === 'discovery' && !discLoaded) { discLoaded = true; void loadDiscovery(true); }
    if (tab === 'monitoring' && !monLoaded) { monLoaded = true; void pwMon.reload(); mountEdgeQuality(); }
    history.replaceState(null, '', tab === 'groups' ? location.pathname + location.search : '#' + tab);
    renderRail();
  }
  dnsTabs.addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest('.tab');
    if (b) showDnsTab(b.getAttribute('data-t')!);
  });
  window.addEventListener('hashchange', () => {
    const hash = location.hash.slice(1);
    if (['', 'monitoring', 'packetway-monitoring', 'discovery'].includes(hash)) showDnsTab(hash || 'groups');
  });
  const initHash = location.hash.slice(1);
  if (initHash === 'monitoring' || initHash === 'packetway-monitoring') {
    showDnsTab(initHash);
  }

  // ---- Discovery / Suggested Domains ----
  let discItems: DiscoveryItem[] = [];
  let discTotal = 0;
  let discPage = 1;
  const discLimit = 50;
  let discSeq = 0;
  let discSettingsFilled = false;

  function parseProbe(raw: DomainProbeResult | string | null | undefined): DomainProbeResult | null {
    if (!raw) return null;
    if (typeof raw === 'string') {
      try { return JSON.parse(raw) as DomainProbeResult; } catch { return null; }
    }
    return raw;
  }
  function renderVantage(title: string, raw: DomainProbeResult | string | null | undefined): string {
    const p = parseProbe(raw);
    if (!p) return '<div class="disc-vantage"><b>' + esc(title) + '</b><span class="dim">—</span></div>';
    const ipLine = p.dns_poisoned
      ? '<span class="disc-poison">DNS POISONED' + (p.dns_ips && p.dns_ips.length ? ' (' + esc(p.dns_ips[0]) + ')' : '') + '</span>'
      : p.dns_err
        ? '<span class="disc-err">DNS: ' + esc(p.dns_err) + '</span>'
        : 'DNS: ' + esc(p.dns_ips && p.dns_ips.length ? p.dns_ips[0] : '—');
    const tlsLine = p.tls_ok
      ? '<span class="disc-ok">TLS: OK</span>'
      : p.tls_err
        ? '<span class="disc-err">TLS: ' + esc(p.tls_err.slice(0, 48)) + '</span>'
        : (p.tcp_443_ok ? 'TCP 443: OK' : '<span class="disc-err">TCP 443: fail</span>');
    const httpParts: string[] = [];
    if (p.http_status) httpParts.push('HTTP ' + p.http_status);
    if (p.geo_blocked) httpParts.push('Geo-blocked');
    if (p.challenge) httpParts.push('Challenge');
    if (p.latency_ms) httpParts.push(Math.round(p.latency_ms) + 'ms');
    const thirdLine = httpParts.length ? esc(httpParts.join(' · ')) : (p.err ? '<span class="disc-err">' + esc(p.err.slice(0, 48)) + '</span>' : '');
    return '<div class="disc-vantage"><b>' + esc(title) + '</b><div>' + ipLine + '</div><div>' + tlsLine + '</div>' + (thirdLine ? '<div>' + thirdLine + '</div>' : '') + '</div>';
  }
  const discStatusLabel = (status?: string) => probeLabel(status) || probeLabel('inconclusive');
  function discStatusBadge(status: string): string {
    const k = (status || '').toLowerCase();
    const title = k === 'non_http'
      ? ' title="Historical non-HTTP probe result — failed 80/443 probes are uncertain and do not identify protocol"'
      : '';
    return '<span class="pill pill--' + (['filtered', 'sanctioned', 'degraded_direct', 'non_http', 'open'].includes(k) ? k : 'inconclusive') + '"' + title + '>' + esc(discStatusLabel(status)) + '</span>';
  }
  function discSourceBadge(source?: string): string {
    const k = (source || '').toLowerCase();
    const labels: Record<string, string> = {
      direct_dns: 'DIRECT DNS',
      l7_no_conn: 'L7 No-Conn',
      analytics: 'Analytics',
      conn: 'Analytics',
      manual: 'Manual',
    };
    return '<span class="dtag sm">' + esc(labels[k] || source || 'Manual') + '</span>';
  }
  function populateDiscNodeSelects() {
    const irSel = $<HTMLSelectElement>('ds-ir-node');
    const frSel = $<HTMLSelectElement>('ds-foreign-node');
    if (!irSel || !frSel) return;
    const prevIr = irSel.value, prevFr = frSel.value;
    const opts = '<option value="0">Auto</option>' + nodes.map(n => {
      const lbl = (n.local ? 'This server (panel)' : n.name) + (n.cc ? ' [' + n.cc + ']' : '');
      return '<option value="' + n.id + '">' + esc(lbl) + '</option>';
    }).join('');
    irSel.innerHTML = opts;
    frSel.innerHTML = opts;
    if (prevIr) irSel.value = prevIr;
    if (prevFr) frSel.value = prevFr;
  }
  function fillDiscSettings(s?: DiscoverySettings) {
    if (!s) return;
    populateDiscNodeSelects();
    $<HTMLInputElement>('ds-quality').checked = !!s.direct_quality_enabled;
    $<HTMLInputElement>('ds-latency').value = String(s.direct_max_latency_ms ?? 400);
    $<HTMLInputElement>('ds-ratio').value = String(s.direct_max_ratio ?? 2);
    $<HTMLInputElement>('ds-enabled').checked = !!s.enabled;
    $<HTMLInputElement>('ds-tg').checked = !!s.notify_telegram;
    $<HTMLInputElement>('ds-interval').value = String(s.interval_hours ?? 6);
    $<HTMLInputElement>('ds-min-hits').value = String(s.min_hits ?? 5);
    $<HTMLInputElement>('ds-max-hour').value = String(s.max_per_hour ?? 100);
    $<HTMLInputElement>('ds-concurrency').value = String(s.concurrency ?? 4);
    $<HTMLSelectElement>('ds-ir-node').value = String(s.ir_node_id || 0);
    $<HTMLSelectElement>('ds-foreign-node').value = String(s.foreign_node_id || 0);
    discSettingsFilled = true;
  }
  function drawDiscovery() {
    const tbody = $('disc-rows');
    const hasL4 = groups.some(g => g.layer === 'L4');
    if (!discItems.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty">No discovered domains match these filters. Click <b>Run Discovery Now</b> or enter a domain to probe.</td></tr>';
    } else {
      tbody.innerHTML = discItems.map(item => {
        const quality = directQualityView(item.status, item.quality_status);
        const hitsText = fmt(item.hits_24h || 0) + ' hits' + (item.bytes_24h && item.bytes_24h > 0 ? '<div class="disc-sub">' + bytes(item.bytes_24h) + '</div>' : '');
        const stateTag = item.state && item.state !== 'pending' ? ' <span class="dtag sm">' + esc(item.state) + '</span>' : '';
        const isIgnored = (item.state || '').toLowerCase() === 'ignored';
        const showMoveL4 = hasL4 && (item.source || '').toLowerCase() === 'l7_no_conn';
        return '<tr>'
          + '<td class="mono wrap"><b>' + domainDetailButton(item.domain) + '</b>' + stateTag
          + (item.root_domain && item.root_domain !== item.domain ? '<div class="disc-sub">root: ' + esc(item.root_domain) + '</div>' : '')
          + '</td>'
          + '<td>' + discStatusBadge(quality.status) + '</td>'
          + '<td>' + discSourceBadge(item.source) + '</td>'
          + '<td class="mono r">' + hitsText + '</td>'
          + '<td><div class="disc-cmp">' + renderVantage('Iran', item.ir_result) + renderVantage('Foreign', item.foreign_result) + '</div></td>'
          + '<td><div class="disc-acts">'
          + '<button type="button" class="btn btn--primary" data-disc-add="' + esc(item.domain) + '" data-disc-root="' + esc(item.root_domain || item.domain) + '">Add to Group</button>'
          + (showMoveL4 ? '<button type="button" class="btn" data-disc-l4="' + esc(item.domain) + '">' + esc(t('policy.btn_move_l4')) + '</button>' : '')
          + (quality.hideDirect ? '' : '<button type="button" class="btn" data-disc-bypass="' + esc(item.domain) + '">Bypass</button>')
          + (isIgnored
            ? '<button type="button" class="btn" data-disc-restore="' + esc(item.domain) + '">' + esc(t('policy.btn_restore')) + '</button>'
            : '<button type="button" class="btn" data-disc-ignore="' + esc(item.domain) + '">' + esc(t('policy.btn_ignore')) + '</button>')
          + '<button type="button" class="btn" data-disc-recheck="' + esc(item.domain) + '">Re-check</button>'
          + '</div></td>'
          + '</tr>';
      }).join('');
    }
    const pages = Math.max(1, Math.ceil(discTotal / discLimit));
    const from = discTotal ? (discPage - 1) * discLimit + 1 : 0;
    const to = Math.min(discTotal, discPage * discLimit);
    $('disc-info').textContent = discTotal ? fmt(from) + '–' + fmt(to) + ' of ' + fmt(discTotal) + ' domains' : '0 domains';
    $('disc-page').textContent = discPage + ' / ' + pages;
    $<HTMLButtonElement>('disc-prev').disabled = discPage <= 1;
    $<HTMLButtonElement>('disc-next').disabled = discPage >= pages;
  }
  async function loadDiscovery(resetPage = false) {
    if (resetPage) discPage = 1;
    const qs = new URLSearchParams();
    const st = $<HTMLSelectElement>('disc-status').value;
    const state = $<HTMLSelectElement>('disc-state').value;
    const q = $<HTMLInputElement>('disc-q').value.trim();
    if (st) qs.set('status', st);
    if (state) qs.set('state', state);
    if (q) qs.set('q', q);
    qs.set('limit', String(discLimit));
    qs.set('offset', String((discPage - 1) * discLimit));
    const my = ++discSeq;
    try {
      const res = await get<DiscoveryListRes>('discovery/domains?' + qs.toString());
      if (my !== discSeq) return;
      discItems = res.items || [];
      discTotal = res.total ?? discItems.length;
      if (state === 'pending' && !st && !q) {
        $('n-disc').textContent = discTotal ? short(discTotal) : '';
      }
      if (!discSettingsFilled && res.settings) fillDiscSettings(res.settings);
      drawDiscovery();
    } catch (e) {
      if (my === discSeq) fail(e);
    }
  }
  // Fetch pending count badge in background on initial load
  get<DiscoveryListRes>('discovery/domains?state=pending&limit=1').then(r => {
    if (r && r.total > 0) $('n-disc').textContent = short(r.total);
    if (r && r.settings && !discSettingsFilled) fillDiscSettings(r.settings);
  }).catch(() => { /* optional */ });

  $<HTMLSelectElement>('disc-status').addEventListener('change', () => { void loadDiscovery(true); });
  $<HTMLSelectElement>('disc-state').addEventListener('change', () => { void loadDiscovery(true); });
  let discSearchTimer = 0;
  $<HTMLInputElement>('disc-q').addEventListener('input', () => {
    clearTimeout(discSearchTimer);
    discSearchTimer = window.setTimeout(() => { void loadDiscovery(true); }, 250);
  });
  $('disc-prev').addEventListener('click', () => { if (discPage > 1) { discPage -= 1; void loadDiscovery(false); } });
  $('disc-next').addEventListener('click', () => {
    const pages = Math.max(1, Math.ceil(discTotal / discLimit));
    if (discPage < pages) { discPage += 1; void loadDiscovery(false); }
  });
  $('disc-run').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const r = await post<{ ok: boolean; probed: number; flagged: number }>('discovery/run');
    toast('Discovery sweep done: ' + fmt(r.probed) + ' probed, ' + fmt(r.flagged) + ' flagged');
    await loadDiscovery(true);
  }).catch(fail));
  async function runManualProbe(btn: HTMLElement) {
    const domain = $<HTMLInputElement>('disc-probe-domain').value.trim();
    if (!domain) { fail('Enter a domain to probe'); return; }
    await busy(btn, async () => {
      const r = await post<{ domain: string; status: string; reason?: string }>('discovery/probe', { domain, save: true });
      toast(r.domain + ': ' + discStatusLabel(r.status) + (r.reason ? ' — ' + r.reason : ''));
      $<HTMLInputElement>('disc-probe-domain').value = '';
      await loadDiscovery(true);
    }).catch(fail);
  }
  $('disc-probe-btn').addEventListener('click', e => { void runManualProbe(e.currentTarget as HTMLElement); });
  $('disc-probe-domain').addEventListener('keydown', e => {
    if (e.key === 'Enter') { e.preventDefault(); void runManualProbe($('disc-probe-btn')); }
  });
  $('ds-save').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const body = {
      direct_quality_enabled: $<HTMLInputElement>('ds-quality').checked,
      direct_max_latency_ms: +$<HTMLInputElement>('ds-latency').value || 400,
      direct_max_ratio: +$<HTMLInputElement>('ds-ratio').value || 2,
      enabled: $<HTMLInputElement>('ds-enabled').checked,
      interval_hours: +$<HTMLInputElement>('ds-interval').value || 6,
      min_hits: +$<HTMLInputElement>('ds-min-hits').value || 5,
      max_per_hour: +$<HTMLInputElement>('ds-max-hour').value || 100,
      concurrency: +$<HTMLInputElement>('ds-concurrency').value || 4,
      ir_node_id: +$<HTMLSelectElement>('ds-ir-node').value || 0,
      foreign_node_id: +$<HTMLSelectElement>('ds-foreign-node').value || 0,
      notify_telegram: $<HTMLInputElement>('ds-tg').checked,
    };
    const saved = await put<DiscoverySettings>('discovery/settings', body);
    fillDiscSettings(saved);
    toast('Discovery settings saved');
    await loadDiscovery(false);
  }).catch(fail));

  let discModalAction: 'add_to_group' | 'move_to_l4' = 'add_to_group';

  async function runMoveToL4(domain: string, target_group_id: number, pattern: string): Promise<PolicyReviewResponse | null> {
    const probePreview = await post<PolicyReviewResponse>('discovery/review', {
      domain,
      action: 'add_to_group',
      group_id: target_group_id,
      pattern,
      mode: 'preview',
    });
    const srcGroupId = probePreview.before?.group_id || 0;
    if (srcGroupId > 0 && srcGroupId !== target_group_id) {
      return runPolicyReviewFlow({ domain, action: 'move_to_l4', group_id: srcGroupId, target_group_id, pattern });
    }
    fail(t('policy.no_move_source'));
    return null;
  }

  $('disc-rows').addEventListener('click', async e => {
    const el = e.target as HTMLElement;
    const addBtn = el.closest<HTMLElement>('[data-disc-add]');
    if (addBtn) {
      const domain = addBtn.getAttribute('data-disc-add')!;
      discModalAction = 'add_to_group';
      $('da-title').textContent = 'Add Domain to Group';
      $('da-confirm').textContent = 'Add to Group';
      $<HTMLInputElement>('da-domain').value = domain;
      $<HTMLInputElement>('da-pattern').value = domain;
      const gsel = $<HTMLSelectElement>('da-group');
      gsel.innerHTML = groups.length
        ? groups.map(g => '<option value="' + g.id + '">' + esc(g.name) + ' (' + esc(g.layer) + ')</option>').join('')
        : '<option value="">No DNS groups available</option>';
      openModal('m-disc-add');
      return;
    }
    const l4Btn = el.closest<HTMLElement>('[data-disc-l4]');
    if (l4Btn) {
      const domain = l4Btn.getAttribute('data-disc-l4')!;
      const l4Groups = groups.filter(g => g.layer === 'L4');
      if (!l4Groups.length) return;
      if (l4Groups.length === 1) {
        await busy(l4Btn, async () => {
          const res = await runMoveToL4(domain, l4Groups[0].id, domain);
          if (res) await Promise.all([load(), loadDiscovery(false)]);
        }).catch(fail);
        return;
      }
      discModalAction = 'move_to_l4';
      $('da-title').textContent = t('policy.action_move_to_l4');
      $('da-confirm').textContent = t('policy.btn_move_l4');
      $<HTMLInputElement>('da-domain').value = domain;
      $<HTMLInputElement>('da-pattern').value = domain;
      const gsel = $<HTMLSelectElement>('da-group');
      gsel.innerHTML = l4Groups.map(g => '<option value="' + g.id + '">' + esc(g.name) + ' (' + esc(g.layer) + ')</option>').join('');
      openModal('m-disc-add');
      return;
    }
    const bypBtn = el.closest<HTMLElement>('[data-disc-bypass]');
    if (bypBtn) {
      const domain = bypBtn.getAttribute('data-disc-bypass')!;
      await busy(bypBtn, async () => {
        const res = await runPolicyReviewFlow({ domain, pattern: domain, action: 'global_bypass' });
        if (res) await loadDiscovery(false);
      }).catch(fail);
      return;
    }
    const ignBtn = el.closest<HTMLElement>('[data-disc-ignore]');
    if (ignBtn) {
      const domain = ignBtn.getAttribute('data-disc-ignore')!;
      await busy(ignBtn, async () => {
        const res = await runPolicyReviewFlow({ domain, action: 'ignore' });
        if (res) await loadDiscovery(false);
      }).catch(fail);
      return;
    }
    const rstBtn = el.closest<HTMLElement>('[data-disc-restore]');
    if (rstBtn) {
      const domain = rstBtn.getAttribute('data-disc-restore')!;
      await busy(rstBtn, async () => {
        const res = await runPolicyReviewFlow({ domain, action: 'restore' });
        if (res) await loadDiscovery(false);
      }).catch(fail);
      return;
    }
    const recBtn = el.closest<HTMLElement>('[data-disc-recheck]');
    if (recBtn) {
      const domain = recBtn.getAttribute('data-disc-recheck')!;
      await busy(recBtn, async () => {
        const r = await post<{ domain: string; status: string; reason?: string }>('discovery/probe', { domain, save: true });
        toast(r.domain + ': ' + discStatusLabel(r.status) + (r.reason ? ' — ' + r.reason : ''));
        await loadDiscovery(false);
      }).catch(fail);
    }
  });
  $('da-confirm').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const domain = $<HTMLInputElement>('da-domain').value.trim();
    const pattern = $<HTMLInputElement>('da-pattern').value.trim() || domain;
    const group_id = +$<HTMLSelectElement>('da-group').value;
    if (!group_id) { fail('Select a DNS group first'); return; }
    const addModal = $('m-disc-add');
    addModal.hidden = true;
    addModal.classList.remove('closing');
    document.body.style.overflow = '';
    const res = discModalAction === 'move_to_l4'
      ? await runMoveToL4(domain, group_id, pattern)
      : await runPolicyReviewFlow({ domain, action: 'add_to_group', group_id, pattern });
    if (res) await Promise.all([load(), loadDiscovery(false)]);
  }).catch(fail));

  if (location.hash === '#discovery') showDnsTab('discovery');
  get<{ sites: { name: string; rules: number }[] }>('geo/sites').then(r => { sites = r.sites; }).catch(fail);
  get<{ settings: { enabled?: boolean; outbounds: { tag: string; name: string; enabled: boolean }[] } }>('xray').then(r => {
    xrayEnabled = !!(r.settings && r.settings.enabled);
    xrayOutbounds = (r.settings && r.settings.outbounds) || [];
    if (!$('m-group').hidden) drawOutbound();
  }).catch(() => { /* optional */ });
  $('q').addEventListener('input', draw);
  window.addEventListener('dns-ui:lang', () => draw());

  // ---- editor ----
  let self: Group | null = null, geo: string[] = [], doms: string[] = [], excl: string[] = [], ports: Port[] = [], layer = 'L7', poolPick = 'auto';
  let allNodes = false, selectedNodes: number[] = [];
  const sel = (id: string) => $<HTMLSelectElement>(id);

  function tagInput(input: HTMLInputElement, redraw: () => void) {
    function commit(t: string) {
      t.split(/[\s,]+/).map(s => s.trim()).filter(Boolean).forEach(v => {
        if (/^geosite:/i.test(v)) { const c = v.slice(8).toLowerCase(); if (c && geo.indexOf(c) < 0) geo.push(c); drawGeo(); return; }
        if (!/^regexp:/.test(v)) v = v.toLowerCase();
        if (doms.indexOf(v) < 0) doms.push(v);
      });
      redraw();
    }
    input.addEventListener('keydown', e => {
      if (e.key === ' ' || e.key === 'Enter' || e.key === ',') { e.preventDefault(); commit(input.value); input.value = ''; }
      else if (e.key === 'Backspace' && !input.value && doms.length) { doms.pop(); redraw(); }
    });
    input.addEventListener('paste', e => { e.preventDefault(); commit((e.clipboardData || (window as any).clipboardData).getData('text')); });
    input.addEventListener('blur', () => { if (input.value.trim()) { commit(input.value); input.value = ''; } });
  }
  function drawDoms() { $('f-doms').innerHTML = doms.map((d, i) => '<span class="dtag ' + kind(d) + '">' + esc(d) + '<button type="button" data-rmd="' + i + '" aria-label="Remove">' + icon('i-x', 'icon-14') + '</button></span>').join(''); }
  tagInput($<HTMLInputElement>('f-dom-q'), drawDoms);
  $('dombox').addEventListener('click', e => { if (!(e.target as HTMLElement).closest('button')) $('f-dom-q').focus(); });

  function syncExclPresets() {
    $('f-excl-presets').innerHTML = renderPresetGroups('cdn', excl);
  }
  function drawExcl() {
    $('f-excl').innerHTML = excl.map((d, i) => '<span class="dtag ' + kind(d) + '">' + esc(d) + '<button type="button" data-rme="' + i + '" aria-label="Remove">' + icon('i-x', 'icon-14') + '</button></span>').join('');
    syncExclPresets();
  }
  (function initExclInput() {
    const input = $<HTMLInputElement>('f-excl-q');
    function commit(txt: string) {
      txt.split(/[\s,]+/).map(s => s.trim()).filter(Boolean).forEach(v => {
        if (!/^regexp:/.test(v)) v = v.toLowerCase();
        if (excl.indexOf(v) < 0) excl.push(v);
      });
      drawExcl();
    }
    input.addEventListener('keydown', e => {
      if (e.key === ' ' || e.key === 'Enter' || e.key === ',') { e.preventDefault(); commit(input.value); input.value = ''; }
      else if (e.key === 'Backspace' && !input.value && excl.length) { excl.pop(); drawExcl(); }
    });
    input.addEventListener('paste', e => { e.preventDefault(); commit((e.clipboardData || (window as any).clipboardData).getData('text')); });
    input.addEventListener('blur', () => { if (input.value.trim()) { commit(input.value); input.value = ''; } });
  })();
  $('exclbox').addEventListener('click', e => { if (!(e.target as HTMLElement).closest('button')) $('f-excl-q').focus(); });
  $('f-excl-presets').addEventListener('click', e => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-cdn]');
    if (!btn) return;
    excl = togglePresetDomains(excl, btn.getAttribute('data-cdn')!);
    drawExcl();
  });

  function drawGeo() { $('f-geo').innerHTML = geo.map(g => '<span class="dtag geo">geosite:' + esc(g) + '<button type="button" data-rm="' + esc(g) + '" aria-label="Remove">' + icon('i-x', 'icon-14') + '</button></span>').join(''); }
  function drawList() {
    const q = $<HTMLInputElement>('f-geo-q').value.trim().toLowerCase().replace(/^geosite:/, '');
    const hits = sites.filter(c => geo.indexOf(c.name) < 0 && (!q || c.name.indexOf(q) > -1));
    if (q) hits.sort((a, b) => (+(b.name.indexOf(q) === 0) - +(a.name.indexOf(q) === 0)) || a.name.localeCompare(b.name));
    const shown = hits.slice(0, 80);
    $('f-geo-list').innerHTML = '<div class="ph">geosite.dat · ' + (q ? hits.length.toLocaleString('en-US') + ' of ' : '') + sites.length.toLocaleString('en-US') + ' categories</div>'
      + (shown.length ? shown.map(c => { const n = q ? esc(c.name).replace(esc(q), '<mark>' + esc(q) + '</mark>') : esc(c.name); return '<div data-add="' + esc(c.name) + '"><span>' + n + '</span><small>' + c.rules.toLocaleString('en-US') + (c.rules === 1 ? ' rule' : ' rules') + '</small></div>'; }).join('') : '<div class="ph" style="text-transform:none;letter-spacing:0">' + (sites.length ? 'No category matches' : 'Loading…') + '</div>');
  }

  function drawL7Nodes() {
    $<HTMLInputElement>('f-all-nodes').checked = allNodes;
    $('f-node-list').hidden = allNodes;
    const usable = (n: Node) => n.enabled && n.l7;
    $('f-node-list').innerHTML = nodes.map(n => {
      const ok = usable(n);
      const on = selectedNodes.indexOf(n.id) > -1;
      const why = !n.enabled ? 'off' : !n.l7 ? 'no L7' : '';
      const ico = !n.local && n.cc ? flag(n.cc) : icon('i-server', 'icon-14" style="color:var(--text-3)');
      return '<label class="l7-node' + (ok ? '' : ' dis') + '">'
        + '<input type="checkbox" data-nid="' + n.id + '"' + (on ? ' checked' : '') + (ok ? '' : ' disabled') + '>'
        + ico + '<span class="nm">' + esc(n.local ? 'Direct (this server)' : n.name) + '</span>'
        + '<span class="meta">' + (n.xray ? '<span class="dtag sm" style="background:var(--accent-weak);color:var(--accent)">Xray</span>' : '') + (why ? '<span>' + esc(why) + '</span>' : '') + '</span>'
        + '</label>';
    }).join('');
  }
  $<HTMLInputElement>('f-all-nodes').addEventListener('change', () => {
    allNodes = $<HTMLInputElement>('f-all-nodes').checked;
    if (!allNodes && selectedNodes.length === 0) {
      const first = nodes.find(n => n.enabled && n.l7);
      if (first) selectedNodes = [first.id];
    }
    drawL7Nodes();
    drawOutbound();
  });
  $('f-node-list').addEventListener('change', e => {
    const t = e.target as HTMLInputElement, raw = t.getAttribute('data-nid');
    if (!raw) return;
    const id = +raw;
    const idx = selectedNodes.indexOf(id);
    if (t.checked && idx < 0) selectedNodes.push(id);
    if (!t.checked && idx > -1) selectedNodes.splice(idx, 1);
    drawOutbound();
  });

  function hasXrayTarget(): boolean {
    if (layer === 'L4') {
      const n = nodeOf(+sel('f-fwd').value);
      return !!(n && n.xray);
    }
    if (allNodes) return nodes.some(n => n.enabled && n.l7 && n.xray);
    return selectedNodes.some(id => {
      const n = nodeOf(id);
      return !!(n && n.xray);
    });
  }

  // ---- C3 Standby L4 modal section (injected after #r-pool without touching dns.html) ----
  let standbyNodeId = 0;
  let standbyPoolPick = 'auto';
  let standbyResolvedPool = '';
  let standbyPorts: Port[] = [];
  let primaryL4Ok = true;
  let standbyL4Ok = true;
  let standbyCheckSeq = 0;
  let standbyCheckPending = false;

  const standbySection = document.createElement('div');
  standbySection.id = 'r-standby';
  standbySection.className = 'pw-c3-sep reveal';
  standbySection.hidden = true;
  standbySection.innerHTML = '<div class="frow"><label for="f-standby-fwd" id="l-standby-fwd"></label><div>'
    + '<select class="select" id="f-standby-fwd"></select>'
    + '<div class="hint" id="h-standby-fwd"></div>'
    + '</div></div>'
    + '<div id="r-standby-detail" hidden>'
    + '<div class="frow"><label id="l-standby-ports"></label><div>'
    + '<div id="f-standby-ports" class="prows"></div>'
    + '<div class="pw-c3-port-acts">'
    + '<button type="button" class="btn btn--ghost" id="f-standby-port-add" style="padding-inline-start:2px">' + icon('i-plus', 'icon-14') + '<span id="t-standby-add-port"></span></button>'
    + '<button type="button" class="btn btn--ghost" id="f-standby-copy-ports"><span id="t-standby-copy-ports"></span></button>'
    + '</div>'
    + '</div></div>'
    + '<div class="frow"><label for="f-standby-pool" id="l-standby-pool"></label><div>'
    + '<select class="select mono" id="f-standby-pool"></select>'
    + '<div id="f-standby-check"></div>'
    + '</div></div>'
    + '</div>';
  $('r-pool').insertAdjacentElement('afterend', standbySection);

  function applyStandbyLabels() {
    $('l-standby-fwd').textContent = pwT('packetway_c.c3.standby_label');
    $('h-standby-fwd').textContent = pwT('packetway_c.c3.standby_hint');
    $('l-standby-ports').textContent = pwT('packetway_c.c3.standby_ports');
    $('l-standby-pool').textContent = pwT('packetway_c.c3.standby_pool');
    $('t-standby-add-port').textContent = pwT('packetway_c.c3.add_port');
    $('t-standby-copy-ports').textContent = pwT('packetway_c.c3.copy_primary');
  }
  applyStandbyLabels();

  function syncSaveDisabled() {
    const save = $<HTMLButtonElement>('f-save');
    save.disabled = !outboundValid || (layer === 'L4' && (checkPending || standbyCheckPending || !primaryL4Ok || !standbyL4Ok));
  }

  function drawStandbySelect() {
    const primaryId = +sel('f-fwd').value || 0;
    if (standbyNodeId > 0 && standbyNodeId === primaryId) {
      standbyNodeId = 0;
      standbyPoolPick = 'auto';
      standbyResolvedPool = '';
    }
    const usable = (n: Node) => n.enabled && n.l4 && n.pool.length > 0 && n.id !== primaryId;
    const opts = ['<option value="0">' + esc(pwT('packetway_c.c3.standby_none')) + '</option>'];
    for (const n of nodes) {
      const why = n.id === primaryId
        ? ' ' + pwT('packetway_c.c3.same_as_primary')
        : !n.enabled
          ? ' ' + pwT('packetway_c.c3.off')
          : !n.l4
            ? ' ' + pwT('packetway_c.c3.no_l4')
            : n.pool.length
              ? ' · ' + n.pool.length + ' pool IP' + (n.pool.length > 1 ? 's' : '')
              : ' ' + pwT('packetway_c.c3.no_pool');
      const allow = usable(n) || n.id === standbyNodeId;
      opts.push('<option value="' + n.id + '"' + (allow ? '' : ' disabled') + '>' + esc(n.local ? 'Direct (this server)' : n.name) + esc(why) + '</option>');
    }
    sel('f-standby-fwd').innerHTML = opts.join('');
    sel('f-standby-fwd').value = String(standbyNodeId);
    $('r-standby-detail').hidden = standbyNodeId <= 0;
  }

  function drawStandbyPorts(bad: Record<number, string> = {}) {
    $('f-standby-ports').innerHTML = standbyPorts.map((r, i) => {
      const ok = portOk(r);
      const fromSet = r.from !== '' && r.from != null;
      const fromVal = Number(r.from);
      const fromBad = fromSet && !(Number.isInteger(fromVal) && fromVal >= 1 && fromVal <= 65535);
      const toBad = r.to !== '' && r.to != null && !ok && !fromBad;
      return '<div class="prow' + (bad[i] ? ' clash' : '') + '" data-si="' + i + '">'
        + '<div class="radios">' + ['tcp', 'udp', 'both'].map(p => '<button type="button" data-sproto="' + p + '"' + (r.proto === p ? ' class="on"' : '') + '>' + (p === 'both' ? 'Both' : p.toUpperCase()) + '</button>').join('') + '</div>'
        + '<input class="input mono' + (fromBad ? ' bad' : '') + '" type="number" min="1" max="65535" placeholder="Port" value="' + (r.from ?? '') + '" data-sf="from" aria-label="Standby port">'
        + '<span class="dash">to</span>'
        + '<input class="input mono' + (toBad ? ' bad' : '') + '" type="number" min="1" max="65535" placeholder="optional" value="' + (r.to ?? '') + '" data-sf="to" aria-label="Standby up to port">'
        + '<button type="button" class="icon-btn danger" data-srmp="' + i + '" aria-label="Remove standby port">' + icon('i-x', 'icon-14') + '</button>'
        + (bad[i] ? '<div class="note">' + esc(bad[i]) + '</div>' : '')
        + '</div>';
    }).join('');
  }

  $('f-standby-ports').addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest('[data-sproto]'); if (!b) return;
    standbyPorts[+b.closest('.prow')!.getAttribute('data-si')!].proto = b.getAttribute('data-sproto')!;
    void checkStandbyL4();
  });
  $('f-standby-ports').addEventListener('change', e => {
    const t = e.target as HTMLInputElement, f = t.getAttribute('data-sf'); if (!f) return;
    (standbyPorts[+t.closest('.prow')!.getAttribute('data-si')!] as any)[f] = t.value === '' ? '' : +t.value;
    void checkStandbyL4();
  });
  $('f-standby-port-add').addEventListener('click', () => {
    standbyPorts.push({ proto: 'udp', from: '', to: '' });
    void checkStandbyL4();
    const ins = $('f-standby-ports').querySelectorAll<HTMLInputElement>('[data-sf="from"]');
    if (ins.length) ins[ins.length - 1].focus();
  });
  $('f-standby-copy-ports').addEventListener('click', () => {
    standbyPorts = ports.length
      ? ports.map(r => ({ proto: r.proto, from: r.from, to: r.to ?? '' }))
      : [{ proto: 'udp', from: '', to: '' }];
    void checkStandbyL4();
  });

  function drawLayer() {
    $('f-layer').querySelectorAll('button').forEach(b => b.classList.toggle('on', b.getAttribute('data-v') === layer));
    $('i-l7').hidden = layer !== 'L7'; $('i-l4').hidden = layer !== 'L4';
    $('r-ports').hidden = layer !== 'L4'; $('r-pool').hidden = layer !== 'L4';
    $('r-standby').hidden = layer !== 'L4';
    sel('f-fwd').hidden = layer !== 'L4';
    $('f-l7-nodes').hidden = layer !== 'L7';
    if (layer === 'L7') {
      if (!allNodes && selectedNodes.length === 0) {
        const curNode = nodeOf(+sel('f-fwd').value);
        const pick = (curNode && curNode.enabled && curNode.l7) ? curNode : nodes.find(n => n.enabled && n.l7);
        if (pick) selectedNodes = [pick.id];
      }
      drawL7Nodes();
    } else {
      const cur = +sel('f-fwd').value || (selectedNodes[0] || 0);
      const usable = (n: Node) => n.enabled && n.l4 && n.pool.length > 0;
      sel('f-fwd').innerHTML = nodes.map(n => {
        const why = !n.enabled ? ' (off)' : !n.l4 ? ' (no L4)' : n.pool.length ? ' · ' + n.pool.length + ' pool IP' + (n.pool.length > 1 ? 's' : '') : ' (no pool IPs)';
        return '<option value="' + n.id + '"' + (usable(n) ? '' : ' disabled') + '>' + esc(n.local ? 'Direct (this server)' : n.name) + why + '</option>';
      }).join('');
      const c = nodeOf(cur);
      if (c && usable(c)) sel('f-fwd').value = String(cur);
      else { const f = nodes.find(usable); if (f) sel('f-fwd').value = String(f.id); }
      drawStandbySelect();
    }
    drawOutbound();
    checkL4();
  }
  // Keep the user's choice independent of option lists rebuilt after target or catalog changes.
  let xrayTag = 'auto', tunnelId = 0, outboundValid = true;
  const outbound = sel('f-outbound'), xray = sel('f-xray'), tunnel = sel('f-wt-tunnel');
  const failOpen = $<HTMLInputElement>('f-wt-fail-open');

  function labelOutbounds() {
    document.querySelectorAll<HTMLElement>('[data-out-fa]').forEach(el => {
      el.dataset.outEn ??= el.textContent || '';
      el.textContent = outboundText(el.dataset.outEn, el.dataset.outFa!);
    });
  }
  labelOutbounds();

  function drawOutbound() {
    const mode = outbound.value;
    $('r-xray').hidden = mode !== 'xray';
    $('r-wt').hidden = mode !== 'wattunnel';
    let warning = '';
    outboundValid = true;
    if (mode === 'xray') {
      const enabled = xrayOutbounds.filter(o => o.enabled);
      xray.replaceChildren(new Option(outboundText('Auto (active / failover)', 'خودکار (فعال / جایگزین)'), 'auto'));
      for (const o of enabled) xray.add(new Option(o.name + ' (' + o.tag + ')', o.tag));
      const saved = xrayTag === self?.xray_outbound;
      const missing = xrayTag !== 'auto' && !enabled.some(o => o.tag === xrayTag);
      if (missing) xray.add(new Option(xrayTag + outboundText(' (saved)', ' (ذخیره‌شده)'), xrayTag));
      xray.value = xrayTag;
      if (!hasXrayTarget()) {
        warning = outboundText('Choose an Xray-enabled target.', 'نود مقصدی با Xray فعال انتخاب کنید.');
        outboundValid = false;
      } else if (missing || (!xrayEnabled && !enabled.length)) {
        warning = saved ? outboundText('Xray outbound unavailable. The saved tag will be kept.', 'خروجی Xray در دسترس نیست. برچسب ذخیره‌شده حفظ می‌شود.')
          : outboundText('Enable an Xray outbound first.', 'ابتدا یک خروجی Xray فعال کنید.');
        outboundValid = saved;
      }
    } else if (mode === 'wattunnel') {
      const targets = layer === 'L4'
        ? [+sel('f-fwd').value, ...(standbyNodeId ? [standbyNodeId] : [])].filter(id => id > 0)
        : allNodes ? nodes.filter(n => n.enabled && n.l7).map(n => n.id) : selectedNodes.slice();
      const entry = targets[0];
      const isL4 = layer === 'L4';
      const singleEntry = !!entry && targets.every(id => id === entry);
      const targetSet = new Set(targets);
      // L4 stays strict (primary + standby must match the tunnel's Entry node).
      // L7 allows mixed targets whenever at least one selected target matches t.entry_node_id.
      const eligibleTarget = isL4 ? singleEntry : targets.length > 0;
      const compatible = eligibleTarget
        ? (tunnels?.filter(t => (isL4 ? t.entry_node_id === entry : targetSet.has(t.entry_node_id)) && (t.enabled || t.id === self?.wt_tunnel_id)) || [])
        : [];
      tunnel.replaceChildren(new Option(outboundText('Choose a tunnel', 'انتخاب تونل'), ''));
      for (const t of compatible) {
        const entryNode = !isL4 && targets.length > 1 ? nodeOf(t.entry_node_id) : undefined;
        const entrySuffix = entryNode ? ' · ' + nodeName(entryNode) : '';
        tunnel.add(new Option(t.name + entrySuffix + (t.enabled ? '' : outboundText(' (disabled)', ' (غیرفعال)')), String(t.id)));
      }
      const selected = compatible.find(t => t.id === tunnelId);
      tunnel.value = selected ? String(selected.id) : '';
      tunnel.disabled = !compatible.length;
      outboundValid = !!selected;
      if (isL4 && !singleEntry) {
        warning = outboundText('WatTunnel needs one Entry node for all targets, including standby.', 'همه مقصدها از جمله نود آماده‌به‌کار باید روی یک ورودی WatTunnel باشند.');
      } else if (!isL4 && targets.length === 0) {
        warning = outboundText('Select at least one Layer 7 node.', 'حداقل یک نود لایه ۷ انتخاب کنید.');
      } else if (!tunnels) {
        // The API validates the saved ID again. Never infer Direct from a failed catalog request.
        outboundValid = !!tunnelId && tunnelId === self?.wt_tunnel_id && (isL4 ? entry === self.node_id : targets.length > 0);
        warning = outboundValid ? outboundText('Could not load tunnels. Keeping saved tunnel #', 'بارگیری تونل‌ها ناموفق بود. تونل ذخیره‌شده حفظ می‌شود #') + tunnelId
          : outboundText('Could not load tunnels. Reload and try again.', 'بارگیری تونل‌ها ناموفق بود. صفحه را دوباره بارگیری کنید.');
      } else if (!compatible.length) {
        warning = isL4
          ? outboundText('No enabled traffic tunnel starts on this Edge. Configure an Entry here first.', 'تونل ترافیک فعالی روی این نود وجود ندارد. ابتدا ورودی را روی همین نود تنظیم کنید.')
          : outboundText('No enabled traffic tunnel starts on any selected L7 Edge. Configure an Entry on one of them first.', 'تونل ترافیک فعالی روی هیچ‌یک از نودهای لبه انتخاب‌شده وجود ندارد. ابتدا روی یکی از آن‌ها ورودی تنظیم کنید.');
      } else if (!selected && tunnelId) {
        warning = outboundText('The previous tunnel is unavailable on the selected Edge target(s). Choose a compatible tunnel.', 'تونل قبلی روی نودهای هدف انتخاب‌شده موجود نیست. یک تونل سازگار انتخاب کنید.');
      } else if (selected && !selected.enabled) {
        warning = outboundText('The saved tunnel is disabled. Its failure policy applies.', 'تونل ذخیره‌شده غیرفعال است. سیاست خرابی آن اعمال می‌شود.');
      }
    }
    $('f-outbound-warning').textContent = warning;
    $('f-outbound-warning').hidden = !warning;
    syncSaveDisabled();
  }
  outbound.addEventListener('change', drawOutbound);
  xray.addEventListener('change', () => { xrayTag = xray.value; drawOutbound(); });
  tunnel.addEventListener('change', () => {
    if (+tunnel.value !== tunnelId) failOpen.checked = false;
    tunnelId = +tunnel.value;
    drawOutbound();
  });

  function drawPorts(bad: Record<number, string> = {}) {
    $('f-ports').innerHTML = ports.map((r, i) => {
      const ok = portOk(r);
      const fromSet = r.from !== '' && r.from != null;
      const fromVal = Number(r.from);
      const fromBad = fromSet && !(Number.isInteger(fromVal) && fromVal >= 1 && fromVal <= 65535);
      const toBad = r.to !== '' && r.to != null && !ok && !fromBad;
      return '<div class="prow' + (bad[i] ? ' clash' : '') + '" data-i="' + i + '">'
        + '<div class="radios">' + ['tcp', 'udp', 'both'].map(p => '<button type="button" data-proto="' + p + '"' + (r.proto === p ? ' class="on"' : '') + '>' + (p === 'both' ? 'Both' : p.toUpperCase()) + '</button>').join('') + '</div>'
        + '<input class="input mono' + (fromBad ? ' bad' : '') + '" type="number" min="1" max="65535" placeholder="Port" value="' + (r.from ?? '') + '" data-f="from" aria-label="Port">'
        + '<span class="dash">to</span>'
        + '<input class="input mono' + (toBad ? ' bad' : '') + '" type="number" min="1" max="65535" placeholder="optional" value="' + (r.to ?? '') + '" data-f="to" aria-label="Up to port">'
        + '<button type="button" class="icon-btn danger" data-rmp="' + i + '" aria-label="Remove port">' + icon('i-x', 'icon-14') + '</button>'
        + (bad[i] ? '<div class="note">' + esc(bad[i]) + '</div>' : '')
        + '</div>';
    }).join('');
  }
  $('f-ports').addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest('[data-proto]'); if (!b) return;
    ports[+b.closest('.prow')!.getAttribute('data-i')!].proto = b.getAttribute('data-proto')!; checkL4();
  });
  $('f-ports').addEventListener('change', e => {
    const t = e.target as HTMLInputElement, f = t.getAttribute('data-f'); if (!f) return;
    (ports[+t.closest('.prow')!.getAttribute('data-i')!] as any)[f] = t.value === '' ? '' : +t.value; checkL4();
  });
  $('f-port-add').addEventListener('click', () => { ports.push({ proto: 'udp', from: '', to: '' }); checkL4(); const ins = $('f-ports').querySelectorAll<HTMLInputElement>('[data-f="from"]'); ins[ins.length - 1].focus(); });

  let checkSeq = 0;
  let checkPending = false;
  function invalidateL4Check() {
    checkSeq++;
    checkPending = false;
    standbyCheckSeq++;
    standbyCheckPending = false;
  }

  async function checkStandbyL4() {
    const seq = ++standbyCheckSeq;
    standbyCheckPending = false;
    if (layer !== 'L4' || standbyNodeId <= 0) {
      standbyL4Ok = true;
      standbyResolvedPool = '';
      $('f-standby-check').innerHTML = '';
      syncSaveDisabled();
      return;
    }
    const primaryId = +sel('f-fwd').value || 0;
    const sn = nodeOf(standbyNodeId);
    if (!sn || sn.id === primaryId) {
      standbyL4Ok = false;
      standbyResolvedPool = '';
      drawStandbyPorts();
      $('f-standby-check').innerHTML = '<div class="check err">' + icon('i-alert', 'icon-16') + '<div>' + esc(pwT('packetway_c.c3.standby_distinct')) + '</div></div>';
      syncSaveDisabled();
      return;
    }
    const valid = standbyPorts.filter(portOk);
    const badIdxs = invalidPortRows(standbyPorts);
    standbyCheckPending = true;
    syncSaveDisabled();
    let c: Check;
    try {
      c = await post<Check>('groups/check', {
        id: self ? self.id : 0,
        layer: 'L4',
        node_id: sn.id,
        pool_auto: standbyPoolPick === 'auto',
        pool_ip: standbyPoolPick === 'auto' ? '' : standbyPoolPick,
        ports: standbyPorts.map(p => ({ proto: p.proto, from: +p.from || 0, to: +(p.to || 0) })),
      });
    } catch (er) {
      if (seq !== standbyCheckSeq || layer !== 'L4' || $('m-group').hidden) return;
      standbyCheckPending = false;
      standbyL4Ok = false;
      syncSaveDisabled();
      fail(er);
      return;
    }
    if (seq !== standbyCheckSeq || layer !== 'L4' || $('m-group').hidden) return;

    const auto = c.ok && standbyPoolPick === 'auto' ? c.pool : (c.pools.find(p => !(p.clashes && p.clashes.length)) || { ip: '' }).ip;
    if (standbyPoolPick !== 'auto' && sn.pool.indexOf(standbyPoolPick) < 0) standbyPoolPick = 'auto';
    sel('f-standby-pool').innerHTML = '<option value="auto">' + esc(pwT('packetway_c.c3.auto')) + (auto ? ' (' + esc(auto) + ')' : '') + '</option>' + c.pools.map(p => {
      const cl = p.clashes || [];
      return '<option value="' + esc(p.ip) + '"' + (cl.length ? ' disabled' : '') + '>' + esc(p.ip) + (cl.length ? ' · ' + portText(cl[0].theirs) + ' used by ' + esc(cl[0].group) : ' · ' + esc(pwT('packetway_c.c3.free'))) + '</option>';
    }).join('');
    sel('f-standby-pool').value = standbyPoolPick;
    standbyResolvedPool = standbyPoolPick === 'auto' ? (c.pool || auto || '') : standbyPoolPick;

    let html: string;
    let ok = false;
    if (badIdxs.length > 0) {
      const bad: Record<number, string> = {};
      badIdxs.forEach(i => { bad[i] = 'Enter a valid port or range (1–65535)'; });
      drawStandbyPorts(bad);
      html = '<div class="check err">' + icon('i-alert', 'icon-16') + '<div>' + esc(pwT('packetway_c.c3.standby_invalid_port', { rows: badIdxs.map(i => i + 1).join(', ') })) + '</div></div>';
    } else if (!valid.length || (c.invalid && c.invalid.length)) {
      drawStandbyPorts();
      html = '<div class="check err">' + icon('i-alert', 'icon-16') + '<div>' + esc(c.error || pwT('packetway_c.c3.standby_need_port')) + '</div></div>';
    } else if (c.ok && standbyResolvedPool) {
      drawStandbyPorts();
      ok = true;
      html = '<div class="check ok">' + icon('i-check', 'icon-16') + '<div>' + esc(pwT('packetway_c.c3.standby_ok', { pool: standbyResolvedPool, ports: valid.map(portText).join(', ') })) + '</div></div>';
      // Also run combined server-side standby validation (capability/version/overlap) when primary ports are valid.
      const pValid = ports.filter(portOk);
      if (primaryL4Ok && pValid.length > 0 && invalidPortRows(ports).length === 0 && primaryId > 0) {
        try {
          const comb = await post<Check>('groups/check', {
            id: self ? self.id : 0,
            enabled: $<HTMLInputElement>('f-on').checked,
            layer: 'L4',
            node_id: primaryId,
            pool_auto: poolPick === 'auto',
            pool_ip: poolPick === 'auto' ? '' : poolPick,
            ports: pValid.map(p => ({ proto: p.proto, from: +p.from || 0, to: +(p.to || 0) })),
            standby_node_id: sn.id,
            standby_pool_ip: standbyResolvedPool,
            standby_ports: valid.map(p => ({ proto: p.proto, from: +p.from || 0, to: +(p.to || 0) })),
          });
          if (seq !== standbyCheckSeq || layer !== 'L4' || $('m-group').hidden) return;
          if (!comb.ok && comb.error) {
            ok = false;
            html = '<div class="check err">' + icon('i-alert', 'icon-16') + '<div>' + esc(pwT('packetway_c.c3.standby_cap_err', { err: comb.error })) + '</div></div>';
          }
        } catch { /* independent check already succeeded; server save still enforces */ }
      }
    } else if (c.pools.some(p => p.clashes && p.clashes.length)) {
      const bad: Record<number, string> = {};
      c.pools.forEach(p => (p.clashes || []).forEach(x => { if (!bad[x.row]) bad[x.row] = 'Used by ' + x.group + ' (' + portText(x.theirs) + ') on ' + p.ip; }));
      drawStandbyPorts(bad);
      const name = sn.local ? 'this server' : sn.name;
      html = '<div class="check err">' + icon('i-alert', 'icon-16') + '<div>' + esc(pwT('packetway_c.c3.standby_collision', { node: name })) + '</div></div>';
    } else {
      drawStandbyPorts();
      html = '<div class="check err">' + icon('i-alert', 'icon-16') + '<div>' + esc(c.error || pwT('packetway_c.c3.standby_need_pool')) + '</div></div>';
    }
    standbyCheckPending = false;
    standbyL4Ok = ok;
    $('f-standby-check').innerHTML = html;
    syncSaveDisabled();
  }

  async function checkL4() {
    const seq = ++checkSeq;
    checkPending = false;
    if (layer !== 'L4') { primaryL4Ok = true; standbyL4Ok = true; $('f-check').innerHTML = ''; $('f-standby-check').innerHTML = ''; syncSaveDisabled(); return; }
    const n = nodeOf(+sel('f-fwd').value);
    if (!n) { primaryL4Ok = false; syncSaveDisabled(); drawPorts(); $('f-check').innerHTML = '<div class="check err">' + icon('i-alert', 'icon-16') + '<div>No server forwards Layer 4 yet. Turn on Layer 4 and add a pool IP on the <a href="nodes">Nodes</a> page.</div></div>'; return; }
    const valid = ports.filter(portOk);
    const badIdxs = invalidPortRows(ports);
    checkPending = true;
    syncSaveDisabled();
    let c: Check;
    try {
      c = await post<Check>('groups/check', { id: self ? self.id : 0, layer: 'L4', node_id: n.id, pool_auto: poolPick === 'auto', pool_ip: poolPick === 'auto' ? '' : poolPick, ports: ports.map(p => ({ proto: p.proto, from: +p.from || 0, to: +(p.to || 0) })) });
    } catch (er) {
      if (seq !== checkSeq || layer !== 'L4' || $('m-group').hidden) return;
      checkPending = false;
      primaryL4Ok = false;
      syncSaveDisabled();
      fail(er);
      return;
    }
    if (seq !== checkSeq || layer !== 'L4' || $('m-group').hidden) return;
    checkPending = false;
    const auto = c.ok && poolPick === 'auto' ? c.pool : (c.pools.find(p => !(p.clashes && p.clashes.length)) || { ip: '' }).ip;
    if (poolPick !== 'auto' && n.pool.indexOf(poolPick) < 0) poolPick = 'auto';
    sel('f-pool').innerHTML = '<option value="auto">Auto' + (auto ? ' (' + esc(auto) + ')' : '') + '</option>' + c.pools.map(p => {
      const cl = p.clashes || [];
      return '<option value="' + esc(p.ip) + '"' + (cl.length ? ' disabled' : '') + '>' + esc(p.ip) + (cl.length ? ' · ' + portText(cl[0].theirs) + ' used by ' + esc(cl[0].group) : ' · free') + '</option>';
    }).join('');
    sel('f-pool').value = poolPick;
    let html: string;
    if (badIdxs.length > 0) {
      const bad: Record<number, string> = {};
      badIdxs.forEach(i => { bad[i] = 'Enter a valid port or range (1–65535)'; });
      drawPorts(bad);
      const rowsLabel = badIdxs.map(i => i + 1).join(', ');
      html = '<div class="check err">' + icon('i-alert', 'icon-16') + '<div>Invalid port ' + (badIdxs.length === 1 ? 'row ' : 'rows ') + esc(rowsLabel) + ': enter integer ports between 1 and 65535 with end ≥ start.</div></div>';
    } else if (!valid.length || (c.invalid && c.invalid.length)) {
      drawPorts();
      html = '<div class="check err">' + icon('i-alert', 'icon-16') + '<div>' + esc(c.error || 'Enter a port between 1 and 65535.') + '</div></div>';
    } else if (c.ok) {
      drawPorts();
      html = '<div class="check ok">' + icon('i-check', 'icon-16') + '<div>No collisions. Clients will get <span class="mono"><b>' + esc(c.pool || '') + '</b></span> for ' + valid.map(portText).join(', ') + '.</div></div>';
    } else if (c.pools.some(p => p.clashes && p.clashes.length)) {
      const bad: Record<number, string> = {};
      c.pools.forEach(p => (p.clashes || []).forEach(x => { if (!bad[x.row]) bad[x.row] = 'Used by ' + x.group + ' (' + portText(x.theirs) + ') on ' + p.ip; }));
      drawPorts(bad);
      const alt = Object.keys(c.alt).map(id => { const x = nodeOf(+id)!; return '<a data-alt="' + id + '">' + esc(x.local ? 'this server' : x.name) + '</a> (<span class="mono">' + esc(c.alt[id]) + '</span> is free)'; });
      const name = n.local ? 'this server' : n.name;
      html = '<div class="check err">' + icon('i-alert', 'icon-16') + '<div><b>Port collision.</b> ' + (poolPick === 'auto' ? 'Every pool IP of ' + esc(name) + ' already has the marked port. ' : 'The chosen pool IP already has the marked port. ')
        + 'Add a pool IP to ' + esc(name) + ' on the <a href="nodes">Nodes</a> page' + (alt.length ? ', or forward to ' + alt.join(' or ') : '') + '.</div></div>';
    } else {
      drawPorts();
      html = '<div class="check err">' + icon('i-alert', 'icon-16') + '<div>' + esc(c.error || 'Cannot use these ports.') + (n.pool.length ? '' : ' <a href="nodes">Add a pool IP</a>.') + '</div></div>';
    }
    $('f-check').innerHTML = html;
    primaryL4Ok = !!c.ok && badIdxs.length === 0;
    syncSaveDisabled();
    void checkStandbyL4();
  }
  sel('f-fwd').addEventListener('change', () => { poolPick = 'auto'; drawStandbySelect(); drawOutbound(); checkL4(); });
  sel('f-pool').addEventListener('change', () => { poolPick = sel('f-pool').value; checkL4(); });
  sel('f-standby-fwd').addEventListener('change', () => {
    standbyNodeId = +sel('f-standby-fwd').value || 0;
    standbyPoolPick = 'auto';
    standbyResolvedPool = '';
    if (standbyNodeId > 0 && !standbyPorts.some(portOk)) {
      const pValid = ports.filter(portOk);
      standbyPorts = pValid.length
        ? pValid.map(r => ({ proto: r.proto, from: r.from, to: r.to ?? '' }))
        : [{ proto: 'udp', from: '', to: '' }];
    }
    $('r-standby-detail').hidden = standbyNodeId <= 0;
    drawStandbyPorts();
    drawOutbound();
    void checkStandbyL4();
  });
  sel('f-standby-pool').addEventListener('change', () => { standbyPoolPick = sel('f-standby-pool').value; void checkStandbyL4(); });
  $<HTMLInputElement>('f-on').addEventListener('change', () => { if (layer === 'L4' && standbyNodeId > 0) void checkStandbyL4(); });
  $('m-group').addEventListener('click', e => {
    if (e.target === $('m-group') || (e.target as HTMLElement).closest('[data-close]')) invalidateL4Check();
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && !$('m-group').hidden) invalidateL4Check();
  });

  function fill(g: Group | null) {
    self = g;
    $('m-title').textContent = g ? 'Edit group' : 'New group';
    $<HTMLInputElement>('f-on').checked = g ? g.enabled : true;
    $<HTMLInputElement>('f-name').value = g ? g.name : '';
    doms = g ? g.domains.slice() : []; geo = g ? g.geosite.slice() : [];
    excl = g && g.exclude_domains ? g.exclude_domains.slice() : [];
    ports = g && g.ports.length ? g.ports.map(r => ({ proto: r.proto, from: r.from, to: r.to || '' })) : [{ proto: 'udp', from: '', to: '' }];
    layer = g ? g.layer : 'L7';
    poolPick = g && g.layer === 'L4' && !g.pool_auto && g.pool_ip ? g.pool_ip : 'auto';
    standbyNodeId = g && g.layer === 'L4' && g.standby_node_id ? g.standby_node_id : 0;
    standbyPoolPick = g && g.layer === 'L4' && g.standby_pool_ip ? g.standby_pool_ip : 'auto';
    standbyResolvedPool = g && g.layer === 'L4' && g.standby_pool_ip ? g.standby_pool_ip : '';
    standbyPorts = g && g.standby_ports && g.standby_ports.length
      ? g.standby_ports.map(r => ({ proto: r.proto, from: r.from, to: r.to || '' }))
      : [];
    if (g && g.layer === 'L7') {
      allNodes = !!g.all_nodes;
      if (g.node_ids && g.node_ids.length > 0) selectedNodes = g.node_ids.slice();
      else if (g.node_id) selectedNodes = [g.node_id];
      else selectedNodes = [];
    } else {
      allNodes = false;
      const curNode = g && g.node_id ? nodeOf(g.node_id) : undefined;
      const firstL7 = curNode && curNode.enabled && curNode.l7 ? curNode : nodes.find(n => n.enabled && n.l7);
      selectedNodes = firstL7 ? [firstL7.id] : [];
    }
    $<HTMLInputElement>('f-geo-q').value = ''; $<HTMLInputElement>('f-dom-q').value = ''; $<HTMLInputElement>('f-excl-q').value = '';
    sel('f-fwd').innerHTML = g && g.node_id ? '<option value="' + g.node_id + '"></option>' : '';
    if (g && g.node_id) sel('f-fwd').value = String(g.node_id);
    drawDoms(); drawGeo(); drawExcl(); drawPorts(); drawStandbyPorts();
    xrayTag = g?.xray_outbound || 'auto';
    tunnelId = g?.wt_tunnel_id || 0;
    failOpen.checked = !!tunnelId && !!g?.wt_fail_open;
    outbound.value = tunnelId ? 'wattunnel' : g?.xray_outbound ? 'xray' : 'direct';
    drawLayer();
  }
  $('f-save').addEventListener('click', e => {
    const pend = $<HTMLInputElement>('f-dom-q'); if (pend.value.trim()) pend.dispatchEvent(new Event('blur'));
    const pendExcl = $<HTMLInputElement>('f-excl-q'); if (pendExcl.value.trim()) pendExcl.dispatchEvent(new Event('blur'));
    if (layer === 'L7' && !allNodes && selectedNodes.length === 0) {
      fail('Choose at least one Layer 7 node or enable All L7 nodes');
      return;
    }
    let validPorts: { proto: string; from: number; to: number }[] = [];
    let validStandbyPorts: { proto: string; from: number; to: number }[] = [];
    let resolvedStandbyPool = '';
    if (layer === 'L4') {
      if (checkPending) {
        fail('Layer 4 port check is still in progress');
        return;
      }
      const badIdxs = invalidPortRows(ports);
      if (badIdxs.length > 0) {
        const bad: Record<number, string> = {};
        badIdxs.forEach(i => { bad[i] = 'Enter a valid port or range (1–65535)'; });
        drawPorts(bad);
        const rowsLabel = badIdxs.map(i => i + 1).join(', ');
        fail('Invalid port ' + (badIdxs.length === 1 ? 'row ' : 'rows ') + rowsLabel + ': ports must be integers between 1 and 65535 with end >= start');
        return;
      }
      validPorts = ports.filter(p => !isPortBlank(p)).map(p => ({ proto: p.proto, from: +p.from, to: p.to === '' || p.to == null ? 0 : +p.to }));
      if (validPorts.length === 0) {
        fail('Enter at least one valid Layer 4 port between 1 and 65535');
        return;
      }
      if (standbyNodeId > 0) {
        if (standbyCheckPending) {
          fail(pwT('packetway_c.c3.standby_checking'));
          return;
        }
        if (standbyNodeId === +sel('f-fwd').value) {
          fail(pwT('packetway_c.c3.standby_distinct'));
          return;
        }
        const badSIdxs = invalidPortRows(standbyPorts);
        if (badSIdxs.length > 0) {
          const bad: Record<number, string> = {};
          badSIdxs.forEach(i => { bad[i] = 'Enter a valid port or range (1–65535)'; });
          drawStandbyPorts(bad);
          fail(pwT('packetway_c.c3.standby_invalid_port', { rows: badSIdxs.map(i => i + 1).join(', ') }));
          return;
        }
        validStandbyPorts = standbyPorts.filter(p => !isPortBlank(p)).map(p => ({ proto: p.proto, from: +p.from, to: p.to === '' || p.to == null ? 0 : +p.to }));
        if (validStandbyPorts.length === 0) {
          fail(pwT('packetway_c.c3.standby_need_port'));
          return;
        }
        resolvedStandbyPool = standbyPoolPick === 'auto' ? standbyResolvedPool : standbyPoolPick;
        if (!resolvedStandbyPool) {
          fail(pwT('packetway_c.c3.standby_need_pool'));
          return;
        }
      }
    }
    drawOutbound();
    if (!outboundValid) return;
    const viaWT = outbound.value === 'wattunnel';
    const hasStandby = layer === 'L4' && standbyNodeId > 0;
    const body = {
      name: $<HTMLInputElement>('f-name').value, enabled: $<HTMLInputElement>('f-on').checked, domains: doms, geosite: geo, exclude_domains: excl, layer,
      node_id: layer === 'L4' ? +sel('f-fwd').value : (allNodes ? 0 : (selectedNodes[0] || 0)),
      node_ids: layer === 'L7' && !allNodes ? selectedNodes : [],
      all_nodes: layer === 'L7' ? allNodes : false,
      pool_auto: poolPick === 'auto', pool_ip: poolPick === 'auto' ? '' : poolPick,
      ports: layer === 'L4' ? validPorts : [],
      standby_node_id: hasStandby ? standbyNodeId : 0,
      standby_pool_ip: hasStandby ? resolvedStandbyPool : '',
      standby_ports: hasStandby ? validStandbyPorts : [],
      xray_outbound: outbound.value === 'xray' ? xrayTag : '',
      wt_tunnel_id: viaWT ? tunnelId : 0,
      wt_fail_open: viaWT && failOpen.checked,
    };
    busy(e.currentTarget as HTMLElement, async () => {
      await (self ? put('groups/' + self.id, body) : post('groups', body));
      invalidateL4Check();
      closeModals(); toast(body.name + ' saved'); await load();
    }).catch(fail);
  });

  // ---- flush cache & lookup (dig) ----
  $('b-flush').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    await post('dns/flush');
    toast('DNS cache flushed');
  }).catch(fail));

  function populateLookupNodes() {
    const localNode = nodes.find(n => n.local);
    const localId = localNode ? localNode.id : 0;
    const edgeDns = nodes.filter(n => !n.local && n.dns);
    const prev = sel('lk-node').value;
    sel('lk-node').innerHTML = '<option value="' + localId + '">This server (panel)</option>'
      + edgeDns.map(n => '<option value="' + n.id + '"' + (n.enabled ? '' : ' disabled') + '>' + esc(n.name) + (n.enabled ? '' : ' (off)') + '</option>').join('');
    if (prev && Array.from(sel('lk-node').options).some(o => o.value === prev)) sel('lk-node').value = prev;
    else sel('lk-node').value = String(localId);
  }

  $('b-lookup').addEventListener('click', () => {
    populateLookupNodes();
    $('lk-res').hidden = true;
    openModal('m-lookup');
  });

  async function runLookup(btn: HTMLElement) {
    const name = $<HTMLInputElement>('lk-name').value.trim();
    if (!name) { fail('Enter a domain name to look up'); return; }
    const type = sel('lk-type').value || 'A';
    const node_id = +sel('lk-node').value || 0;
    const client = $<HTMLInputElement>('lk-client').value.trim();
    await busy(btn, async () => {
      const payload: { name: string; type: string; node_id: number; client?: string } = { name, type, node_id };
      if (client) payload.client = client;
      const r = await post<LookupResult>('dns/lookup', payload);
      const rcodeOk = r.rcode === 'NOERROR';
      const grpHtml = r.group
        ? '<b>' + esc(r.group) + '</b>' + (r.layer ? ' <span class="tag ' + (r.layer === 'L7' ? 'tag--l7' : 'tag--l4') + '">' + esc(r.layer) + '</span>' : '')
        : '<span class="muted">Upstream (no group match)</span>';
      const ansText = r.answers && r.answers.length ? r.answers.join('\n') : '(no answers)';
      const errHtml = r.error ? '<div class="callout err">' + icon('i-alert', 'icon-16') + '<div>' + esc(r.error) + '</div></div>' : '';
      const resEl = $('lk-res');
      resEl.innerHTML = '<div class="lk-res">'
        + '<div class="lk-head">'
        + '<span class="badge ' + (rcodeOk ? 'ok' : 'err') + '">' + esc(r.rcode || (r.error ? 'ERROR' : 'OK')) + '</span>'
        + '<span class="mono" style="color:var(--text-3)">' + esc(r.name || name) + ' · ' + esc(r.type || type) + '</span>'
        + '<span class="mono" style="margin-left:auto;color:var(--text-2)">' + Math.round(r.ms) + ' ms</span>'
        + '</div>'
        + '<div style="font-size:calc(12.5px*var(--fs));color:var(--text-2)">Group: ' + grpHtml + '</div>'
        + errHtml
        + '<div class="lk-ans">' + esc(ansText) + '</div>'
        + '</div>';
      resEl.hidden = false;
    }).catch(fail);
  }

  $('lk-run').addEventListener('click', e => { runLookup(e.currentTarget as HTMLElement); });
  for (const id of ['lk-name', 'lk-client']) {
    $(id).addEventListener('keydown', e => {
      if (e.key === 'Enter') { e.preventDefault(); runLookup($('lk-run')); }
    });
  }

  async function moveGroup(idx: number, delta: number, btn: HTMLElement) {
    const target = idx + delta;
    if (target < 0 || target >= groups.length) return;
    const next = groups.slice();
    const tmp = next[idx];
    next[idx] = next[target];
    next[target] = tmp;
    await busy(btn, async () => {
      await post('groups/order', { ids: next.map(g => g.id) });
      groups = next;
      draw();
      await load();
    }).catch(fail);
  }

  const groupById = (id: number) => groups.find(g => g.id === id) || null;
  const groupIdx = (id: number) => groups.findIndex(g => g.id === id);

  document.addEventListener('click', async e => {
    const t = e.target as HTMLElement;
    const up = t.closest<HTMLElement>('[data-up]'); if (up) { const idx = groupIdx(+up.getAttribute('data-up')!); if (idx >= 0) moveGroup(idx, -1, up); return; }
    const dn = t.closest<HTMLElement>('[data-down]'); if (dn) { const idx = groupIdx(+dn.getAttribute('data-down')!); if (idx >= 0) moveGroup(idx, 1, dn); return; }
    const ed = t.closest('[data-edit]'); if (ed) { const g = groupById(+ed.getAttribute('data-edit')!); if (g) { fill(g); openModal('m-group'); } return; }
    const dl = t.closest('[data-del]');
    if (dl) {
      const g = groupById(+dl.getAttribute('data-del')!);
      if (!g) return;
      if (await confirmBox('Delete ' + g.name + '?', 'Its domains go back to normal answers from the upstream servers.')) {
        try { await del('groups/' + g.id); toast(g.name + ' deleted'); await load(); } catch (er) { fail(er); }
      }
      return;
    }
    if (t.closest('[data-new]')) fill(null);
    const add = t.closest('[data-add]'); if (add) { geo.push(add.getAttribute('data-add')!); $<HTMLInputElement>('f-geo-q').value = ''; drawGeo(); drawList(); $('f-geo-q').focus(); return; }
    const rm = t.closest('[data-rm]'); if (rm) { geo.splice(geo.indexOf(rm.getAttribute('data-rm')!), 1); drawGeo(); return; }
    const rmd = t.closest('[data-rmd]'); if (rmd) { doms.splice(+rmd.getAttribute('data-rmd')!, 1); drawDoms(); return; }
    const rme = t.closest('[data-rme]'); if (rme) { excl.splice(+rme.getAttribute('data-rme')!, 1); drawExcl(); return; }
    const rmp = t.closest('[data-rmp]'); if (rmp) { ports.splice(+rmp.getAttribute('data-rmp')!, 1); checkL4(); return; }
    const srmp = t.closest('[data-srmp]'); if (srmp) { standbyPorts.splice(+srmp.getAttribute('data-srmp')!, 1); void checkStandbyL4(); return; }
    const alt = t.closest('[data-alt]'); if (alt) { sel('f-fwd').value = alt.getAttribute('data-alt')!; poolPick = 'auto'; drawStandbySelect(); drawOutbound(); checkL4(); return; }
    const lb = t.closest('#f-layer button'); if (lb) { layer = lb.getAttribute('data-v')!; drawLayer(); return; }
    if (!t.closest('#picker')) $('f-geo-list').hidden = true;
  });
  window.addEventListener('dns-ui:lang', () => {
    applyStandbyLabels();
    labelOutbounds();
    if (!$('m-group').hidden) drawOutbound();
    draw();
    if (!$('m-group').hidden && layer === 'L4') {
      drawStandbySelect();
      void checkStandbyL4();
    }
  });
  document.addEventListener('change', async e => {
    const t = e.target as HTMLInputElement, id = t.getAttribute('data-toggle'); if (!id) return;
    try { await patch('groups/' + id, { enabled: t.checked }); await load(); } catch (er) { fail(er); t.checked = !t.checked; }
  });
  $('f-geo-q').addEventListener('focus', () => { drawList(); $('f-geo-list').hidden = false; });
  $('f-geo-q').addEventListener('input', () => { drawList(); $('f-geo-list').hidden = false; });
  $('f-geo-q').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); const f = $('f-geo-list').querySelector<HTMLElement>('[data-add]'); if (f) f.click(); } });
});
