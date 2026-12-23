import { getLang } from '../i18n';
import { mountDashboard } from '../dashboard';
import { $, bytes, bytesShort, clock, country, dateTime, esc, fmt, get, currentUser, isSuperadmin, pager, short, spark, start } from '../common';
import { bindSvc, setDnsStatus } from '../svc';

interface Server { id: number; name: string; cc: string; local: boolean; status: string; late: number; latency_ms: number; traffic_24h: number; spark: number[] }
interface Kpi { by: Record<string, number>; spark: Record<string, number[]> }
interface Overview {
  servers: Server[]; kpi: Record<string, Kpi>; throttled: number; hist: [number, number, number][];
  mix: { l7: number; l4: number; direct: number; total: number; nx: number; p50: number; p95: number };
  dns: {
    running: boolean; since: number; panel_dns?: boolean;
    dns_nodes?: { id: number; name: string; addr: string; online: boolean; dns_running: boolean; dns_total: number }[];
    listeners: { proto: string; ip: string; port: number; path?: string; enabled: boolean; up: boolean; error?: string }[];
  };
  host: { name: string; os: string; arch: string; cpu: number; cpus: number; ram_used: number; ram_total: number; disk_used: number; disk_total: number; net_bps: number };
  top_sni: { v: string; n: number }[]; local: number;
}
interface Q { id: number; ts: number; client: string; cc: string; name: string; type_name: string; group_id: number; node_id: number; layer_name: string; rcode_name: string; cache: boolean; answer: string; ms: number }

const tr = (en: string, fa: string) => getLang() === 'fa' ? fa : en;
const COLORS = ['#f59e0b', '#5b8def', '#c084fc', '#d16ba5', '#34d399', '#f87171', '#8e8e94', '#22d3ee'];
const LNAME: Record<string, string> = { udp: 'UDP', tcp: 'TCP', dot: 'DoT', doh: 'DoH', doq: 'DoQ' };

start(async () => {
  const role = currentUser()?.role;
  if (typeof role !== 'string') {
    $('scope').hidden = true;
    document.querySelector<HTMLElement>('.split')!.hidden = true;
    $('ribbon').textContent = getLang() === 'fa' ? 'نقش کاربری دریافت نشد. صفحه را دوباره بارگیری کنید.' : 'Unable to load your role. Reload the page to retry.';
    return;
  }
  if (!isSuperadmin()) {
    const scopeEl = $('scope');
    if (scopeEl) scopeEl.hidden = true;
    const splitEl = document.querySelector<HTMLElement>('.split');
    if (splitEl) splitEl.hidden = true;
    const r = await get<{ reseller?: boolean; client_count: number; max_clients: number; allocated_gb: number; max_traffic_gb: number; used_bytes: number }>('overview');
    const cLim = r.max_clients > 0 ? fmt(r.client_count) + ' / ' + fmt(r.max_clients) : fmt(r.client_count);
    const gbLim = r.max_traffic_gb > 0 ? r.allocated_gb.toFixed(1) + ' / ' + r.max_traffic_gb.toFixed(1) + ' GB' : r.allocated_gb.toFixed(1) + ' GB';
    $('ribbon').innerHTML = ''
      + '<div class="rb"><div class="kpi-l">'+tr('Clients','کاربران')+'</div><div class="kpi-v" dir="ltr">' + esc(cLim) + '</div><div class="rb-sub"><a href="clients">'+tr('Manage clients','مدیریت کاربران')+'</a></div></div>'
      + '<div class="rb"><div class="kpi-l">'+tr('Allocated quota','سهمیهٔ اختصاصی')+'</div><div class="kpi-v" dir="ltr">' + esc(gbLim) + '</div><div class="rb-sub">'+tr('Assigned across your clients','برای کاربران شما')+'</div></div>'
      + '<div class="rb"><div class="kpi-l">'+tr('Total traffic used','ترافیک مصرفی')+'</div><div class="kpi-v" dir="ltr">' + esc(bytes(r.used_bytes || 0)) + '</div><div class="rb-sub"><a href="settings#api">'+tr('API tokens','توکن‌های API')+'</a></div></div>';
    return;
  }
  const section = new URLSearchParams(location.search).get("view");
  if (section === 'domains' || section === 'services') {
    const { mountExplorer } = await import('../explorer');
    return mountExplorer(section);
  }
  const dashboard = mountDashboard();
  bindSvc();
  const [groups, nodes0] = await Promise.all([get<{ id: number; name: string }[]>('groups'), get<{ id: number; name: string; local: boolean }[]>('nodes')]);
  let nodes = nodes0;
  const gName = (id: number) => (groups.find(g => g.id === id) || { name: '' }).name;
  const nName = (id: number) => { const n = nodes.find(x => x.id === id); return n ? (n.local ? 'panel' : n.name) : ''; };

  // ---------- KPI ribbon ----------
  let scope = 'all', ov: Overview | null = null;
  const metrics = (): { k: string; label: string; unit?: string; color: string; pct?: boolean; sub?: string; global?: boolean; warn?: boolean; dec?: number }[] => [
    { k: 'dns', label: 'DNS', unit: 'q/s', color: 's1', sub: tr('answered by this server', 'پاسخ این سرور'), dec: 1 },
    { k: 'px', label: tr('Proxied', 'پراکسی‌شده'), unit: '%', color: 's1', pct: true, sub: tr('of DNS answers', 'از پاسخ‌های DNS') },
    { k: 'l7', label: tr('L7 conns', 'اتصال‌های L7'), color: 's2' },
    { k: 'l4', label: tr('L4 clients', 'کاربران L4'), color: 's3' },
    { k: 'tp', label: tr('Throughput', 'نرخ انتقال'), unit: 'Mbps', color: 's2', dec: 1 },
    { k: 'th', label: tr('Throttled', 'محدودشده'), color: 'warn', warn: true, global: true, sub: tr('over their limit', 'بیش از حد مجاز') },
  ];
  const num = (v: number, dec = 0) => v >= 100 || !dec ? fmt(v) : v.toFixed(dec);
  function drawRibbon() {
    if (!ov) return;
    const KPIS = metrics();
    const S = ov.servers, col = (i: number) => COLORS[i % COLORS.length];
    $('scope').innerHTML = '<span>'+tr('Totals of','آمار')+'</span><button type="button" class="sc' + (scope === 'all' ? ' on' : '') + '" data-scope="all">'+tr('All servers','همهٔ سرورها')+' <b class="mono" style="font-weight:600;opacity:.7">' + S.length + '</b></button>'
      + S.map((x, i) => '<button type="button" class="sc' + (scope === String(x.id) ? ' on' : '') + '" data-scope="' + x.id + '"><i style="background:' + col(i) + '"></i>' + esc(x.local ? tr('This server', 'همین سرور') : x.name) + (x.late ? ' <span class="late">late ' + x.late + ' s</span>' : x.status === 'down' ? ' <span class="late">down</span>' : '') + '</button>').join('');
    $('ribbon').innerHTML = KPIS.map(m => {
      let vals: number[], total: number, v: number, sp: number[];
      if (m.k === 'th') { vals = []; total = ov!.throttled; v = total; sp = []; }
      else {
        const K = ov!.kpi[m.k] || { by: {}, spark: {} };
        vals = S.map(x => K.by[x.id] || 0); total = vals.reduce((a, b) => a + b, 0);
        v = scope === 'all' ? total : (K.by[scope] || 0);
        const ids = scope === 'all' ? Object.keys(K.spark) : [scope];
        const len = Math.max(0, ...ids.map(id => (K.spark[id] || []).length));
        sp = Array.from({ length: len }, (_, i) => ids.reduce((a, id) => { const s = K.spark[id] || []; return a + (s[i - (len - s.length)] || 0); }, 0));
      }
      const K2 = m.k === 'th' ? null : ov!.kpi[m.k];
      const owners = K2 ? Object.keys(K2.by).length : 0, only = m.global || owners <= 1;
      const sub = m.global ? m.sub : scope !== 'all' ? (v ? Math.round(v / (total || 1) * 100) + tr('% of all servers', '٪ از کل سرورها') : (owners === 1 && K2 && !(scope in K2.by) ? tr('not on this server', 'روی این سرور نیست') : tr('nothing on this server', 'بدون داده'))) : (only ? (m.sub || '') : vals.filter(Boolean).length + tr(' servers', ' سرور'));
      const share = only ? '' : '<div class="share">' + S.map((x, i) => vals[i] ? '<i style="flex:' + vals[i] + ';background:' + col(i) + '"' + (scope !== 'all' && scope !== String(x.id) ? ' class="dim"' : '') + '></i>' : '').join('') + '</div>';
      const unitSuffix = m.unit ? (m.pct ? m.unit : ' ' + m.unit) : '';
      const tip = only ? '' : '<div class="rb-tip">' + S.map((x, i) => (K2 && !(String(x.id) in K2.by)) ? '' : '<div><i style="background:' + col(i) + '"></i><span>' + esc(x.local ? tr('This server', 'همین سرور') : x.name) + '</span><b>' + num(vals[i], m.dec) + unitSuffix + '</b></div>').join('')
        + '<div class="tot"><i></i><span>'+tr('Total','مجموع')+'</span><b>' + num(total, m.dec) + unitSuffix + '</b></div>' + (S.some(x => x.late) ? '<small>'+tr('Late servers show their last numbers','برای سرورهای دارای تأخیر آخرین مقدار ثبت‌شده نمایش داده می‌شود')+'</small>' : '') + '</div>';
      return '<div class="rb"><div class="kpi-l">' + m.label + '</div><div class="kpi-v"' + (m.warn && v ? ' style="color:var(--warn)"' : '') + '>' + num(v, m.dec) + (m.unit ? '<small>' + m.unit + '</small>' : '') + '</div>'
        + '<div class="rb-sub">' + esc(sub || '') + '</div>' + share + '<svg data-k="' + m.k + '"></svg>' + tip + '</div>';
    }).join('');
    KPIS.forEach(m => {
      const el = document.querySelector<SVGElement>('#ribbon svg[data-k="' + m.k + '"]'); if (!el) return;
      const K = ov!.kpi[m.k];
      if (m.k === 'th' || !K) { spark(el, [0, 0], m.color); return; }
      const ids = scope === 'all' ? Object.keys(K.spark) : [scope];
      const len = Math.max(0, ...ids.map(id => (K.spark[id] || []).length));
      spark(el, Array.from({ length: len }, (_, i) => ids.reduce((a, id) => { const s = K.spark[id] || []; return a + (s[i - (len - s.length)] || 0); }, 0)), m.color);
    });
  }
  document.addEventListener('click', e => { const b = (e.target as HTMLElement).closest('[data-scope]'); if (b) { scope = b.getAttribute('data-scope')!; drawRibbon(); } });

  // ---------- right column ----------
  function drawRight() {
    if (!ov) return;
    const panelDnsOn = ov.dns.panel_dns !== false;
    const dnsNodes = ov.dns.dns_nodes || [];
    setDnsStatus({ running: ov.dns.running, since: ov.dns.since, stopped: !ov.dns.running, panel_dns: panelDnsOn, dns_nodes: dnsNodes, listeners: ov.dns.listeners });
    const rows: string[] = [];
    if (panelDnsOn) {
      for (const l of ov.dns.listeners) {
        if (!l.enabled) {
          rows.push('<div class="ls off"><span class="dot"></span><b>' + LNAME[l.proto] + '</b><span>off</span></div>');
        } else {
          const dot = !ov!.dns.running ? 'dot--error' : l.up ? 'dot--ok' : 'dot--warn';
          rows.push('<div class="ls"' + (l.error ? ' title="' + esc(l.error) + '"' : '') + '><span class="dot ' + dot + '"></span><b>' + LNAME[l.proto] + '</b><span class="mono">' + esc(l.ip || '0.0.0.0') + '</span><span class="mono port">' + l.port + '</span>' + (l.proto === 'doh' ? '<span class="mono path">' + esc(l.path || '/dns-query') + '</span>' : '') + '</div>');
        }
      }
    } else {
      rows.push('<div class="ls off"><span class="dot"></span><b>Panel</b><span>off (Control Plane)</span></div>');
    }
    for (const dn of dnsNodes) {
      const dot = dn.online && dn.dns_running ? 'dot--ok dot--live' : dn.online ? 'dot--warn' : 'dot--error';
      const tip = dn.online ? (dn.dns_running ? 'DNS running on ' + dn.name : 'Node online, DNS stopped') : 'Node offline';
      rows.push('<div class="ls" title="' + esc(tip) + '"><span class="dot ' + dot + '"></span><b>' + esc(dn.name) + '</b><span class="mono">' + esc(dn.addr) + '</span><span class="mono port">53</span></div>');
    }
    $('lsn').innerHTML = rows.join('');
    const h = ov.host;
    $('host-t').innerHTML = 'Host · ' + esc(h.name) + ' <span>' + esc(h.os) + ' · ' + esc(h.arch) + '</span>';
    const row = (label: string, pct: number, val: string, cls = '') => '<div class="m-row"><b>' + label + '</b><div class="meter ' + cls + (pct > 85 ? ' meter--warn' : '') + '"><i style="width:' + Math.min(100, Math.max(0, pct)).toFixed(0) + '%"></i></div><span>' + val + '</span></div>';
    $('host').innerHTML = row('CPU', h.cpu, Math.round(h.cpu) + '%')
      + row('RAM', h.ram_total ? h.ram_used / h.ram_total * 100 : 0, bytesShort(h.ram_used))
      + row('Disk', h.disk_total ? h.disk_used / h.disk_total * 100 : 0, bytesShort(h.disk_used))
      + row('Net', Math.min(100, h.net_bps * 8 / 1e9 * 100), bytesShort(h.net_bps * 8).replace(/B$/, '') + 'bps', 'meter--l7');
    const remote = ov.servers.filter(x => !x.local);
    $('nodes-t').textContent = remote.length ? 'mTLS · ' + remote.filter(x => x.status === 'ok').length + '/' + remote.length : '';
    $('nodes').innerHTML = remote.length ? remote.map((x, i) => {
      const dot = x.status === 'ok' ? 'dot--ok' : x.status === 'warn' ? 'dot--warn' : 'dot--error';
      return '<div class="n-row"><span class="dot ' + dot + '"></span><b>' + esc(x.name) + '</b><svg data-ns="' + i + '"></svg><span>' + (x.status === 'ok' ? Math.round(x.latency_ms) + 'ms · ' + bytesShort(x.traffic_24h) : x.late ? 'late ' + x.late + 's' : 'down') + '</span></div>';
    }).join('') : '<div class="empty" style="padding:12px 0">No nodes yet. <a href="nodes">Add one</a> to forward from more servers.</div>';
    document.querySelectorAll<SVGElement>('[data-ns]').forEach(el => { const x = remote[+el.getAttribute('data-ns')!]; spark(el, x.spark, x.status === 'ok' ? ['s1', 's2', 's3'][+el.getAttribute('data-ns')! % 3] : 'warn'); });
    const m = ov.mix, t = m.total || 1, mix = $('mix').children as HTMLCollectionOf<HTMLElement>;
    const pc = [m.l7, m.l4, m.direct].map(v => Math.round(v / t * 100));
    if (!m.total) { pc[0] = pc[1] = 0; pc[2] = 100; }
    pc.forEach((v, i) => { mix[i].style.width = v + '%'; mix[i].textContent = v >= 8 && m.total ? v + '%' : ''; });
    $('mix-t').textContent = short(m.total) + ' answers';
    $('mix-up').textContent = m.p50 + ' / ' + m.p95 + ' ms';
    $('mix-nx').textContent = (m.total ? (m.nx / m.total * 100).toFixed(1) : '0') + '%';
    const top = ov.top_sni, max = top.length ? top[0].n : 1;
    $('sni').innerHTML = top.length ? top.map(x => '<div class="sni-row"><span class="mono" title="' + esc(x.v) + '">' + esc(x.v) + '</span><div class="meter meter--l7"><i style="width:' + Math.max(4, x.n / max * 100) + '%"></i></div><b>' + short(x.n) + '</b></div>').join('') : '<div class="empty" style="padding:12px 0">'+tr('No Layer 7 connections in the last hour','در ساعت گذشته اتصال لایهٔ هفت ثبت نشده است')+'</div>';
  }
  function drawHist() {
    if (!ov) return;
    const H = ov.hist, max = Math.max(1, ...H.map(c => c[0] + c[1] + c[2])), sc = 64 / max;
    $('hist').innerHTML = H.map(c => '<div class="col"><i style="height:' + (c[1] * sc) + 'px;background:var(--s2)"></i><i style="height:' + (c[2] * sc) + 'px;background:var(--s3)"></i><i style="height:' + (c[0] * sc) + 'px;background:var(--off);opacity:.55"></i></div>').join('');
  }
  async function loadOverview() {
    try {
      ov = await get<Overview>('overview');
      ov.servers ??= [];
      ov.top_sni ??= [];
      ov.dns.listeners ??= [];
      dashboard.update(ov);
      drawRibbon(); drawRight(); drawHist();
    } catch { dashboard.unavailable(); }
  }
  window.addEventListener('dns-ui:lang', () => { drawRibbon(); drawRight(); });
  await loadOverview();
  setInterval(() => { if (!document.hidden) loadOverview(); }, 3000);
  setInterval(async () => { if (document.hidden) return; try { nodes = await get('nodes'); } catch { /* ignore */ } }, 30000);

  // ---------- live log ----------
  const body = $('log'), bar = $('log-pg') as HTMLElement & { _bound?: boolean; _o?: any };
  let buf: Q[] = [], last = 0, mode: number | 'fit' = 'fit', size = 20, page = 1, snap: Q[] | null = null, fresh = 0, seg = '';
  const keep = (q: Q) => !seg || (seg === 'px' ? q.layer_name !== 'DIRECT' : q.layer_name === seg);
  function render(q: Q): string {
    const cls = q.layer_name === 'L7' ? 'l7' : q.layer_name === 'L4' ? 'l4' : 'direct';
    const ans = q.rcode_name !== 'NOERROR' ? '<span style="color:var(--error)">' + q.rcode_name + '</span>' : q.layer_name === 'DIRECT' ? 'direct' : q.layer_name + ' ' + esc(nName(q.node_id));
    const g = gName(q.group_id);
    return '<div class="log-row"><span class="mk ' + cls + '"></span><span class="t" title="' + dateTime(q.ts) + '">' + clock(q.ts) + '</span>' + country(q.cc) + '<span>' + esc(q.client) + '</span><span class="q" title="' + esc(q.answer) + '">' + esc(q.name) + (g ? '<span class="svc">' + esc(g) + '</span>' : '') + '</span><span class="t">' + esc(q.type_name) + '</span><span class="ans ' + cls + '">' + ans + '</span><span class="t">' + q.ms + '</span></div>';
  }
  function fit(): number {
    if (window.matchMedia('(max-width:1149px)').matches) return 20;
    body.innerHTML = '';
    const h = body.clientHeight;
    const sample: Q = buf[0] || { id: 0, ts: Date.now(), client: '0.0.0.0', cc: '', name: 'example.com', type_name: 'A', group_id: 0, node_id: 0, layer_name: 'DIRECT', rcode_name: 'NOERROR', cache: false, answer: '', ms: 0 };
    body.innerHTML = render(sample);
    const rh = (body.firstElementChild as HTMLElement).getBoundingClientRect().height || 29;
    body.innerHTML = '';
    return Math.max(5, Math.floor(h / rh));
  }
  function view(): Q[] { return (snap || buf).filter(keep); }
  function draw() {
    if (!bar._bound) pager(bar, { total: 0, page: 1, size: 20, mode, sizes: ['fit', 10, 20, 50, 100], live: true, onChange: () => { /* set below */ } });
    size = mode === 'fit' ? fit() : mode;
    const src = view(), rows = src.slice((page - 1) * size, page * size);
    body.innerHTML = rows.length ? rows.map(render).join('') : '<div class="log-empty" style="padding:40px 12px;text-align:center;color:var(--text-3)">No queries yet. Point a device\'s DNS at this server and they appear here.</div>';
    body.classList.toggle('frozen', !!snap);
    pager(bar, {
      total: src.length, page, size, mode, sizes: ['fit', 10, 20, 50, 100], live: !snap, fresh,
      onChange: (p, s) => { if (s !== mode) { mode = s; p = 1; } page = p; if (page === 1) { snap = null; fresh = 0; } else if (!snap) { snap = buf.slice(); fresh = 0; } draw(); },
      onLive: () => { page = 1; snap = null; fresh = 0; draw(); },
    });
  }
  async function poll() {
    try {
      const rows = await get<Q[]>('logs/live?after=' + last + '&n=' + (last ? 500 : 2000));
      if (!rows.length) return;
      last = rows[rows.length - 1].id;
      rows.reverse(); // newest first
      buf = rows.concat(buf).slice(0, 5000);
      if (snap) { fresh += rows.filter(keep).length; pager(bar, Object.assign({}, bar._o, { fresh })); return; }
      draw();
    } catch { /* retry */ }
  }
  await poll();
  draw();
  setInterval(() => { if (!document.hidden) poll(); }, 1000);
  let rt = 0;
  window.addEventListener('resize', () => { if (mode !== 'fit') return; clearTimeout(rt); rt = window.setTimeout(draw, 150); });
  $('lseg').addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest('button'); if (!b) return;
    seg = b.getAttribute('data-v') || '';
    $('lseg').querySelectorAll('button').forEach(x => x.classList.toggle('on', x === b));
    page = 1; snap = null; fresh = 0; draw();
  });
});
