import { $, busy, closeModals, confirmBox, del, esc, fail, flag, get, icon, openModal, patch, post, put, short, start, toast } from '../common';
import { t } from '../i18n';
import { mountProbes } from '../probes';

interface Port { proto: string; from: number | ''; to?: number | '' }
interface Group {
  id: number; name: string; enabled: boolean; position: number; domains: string[]; geosite: string[]; exclude_domains?: string[]; layer: string;
  node_id: number; node_ids?: number[]; all_nodes?: boolean;
  pool_ip: string; pool_auto: boolean; ports: Port[]; xray_outbound?: string; queries_24h: number;
}
interface Node { id: number; name: string; local: boolean; enabled: boolean; l7: boolean; l4: boolean; dns?: boolean; xray?: boolean; pool: string[]; cc: string; joined: boolean }
interface Clash { row: number; mine: Port; theirs: Port; group: string; pool: string }
interface Check { ok: boolean; error?: string; pool?: string; pools: { ip: string; groups: number; clashes: Clash[] | null }[]; alt: Record<string, string>; invalid?: number[] }
interface LookupResult {
  name: string; type: string; rcode: string; answers: string[];
  group?: string; group_id?: number; node_id?: number; layer?: string; ms: number; error?: string;
}

const PNAME: Record<string, string> = { tcp: 'TCP', udp: 'UDP', both: 'TCP+UDP' };
const CDN_PRESETS: Record<string, string[]> = {
  steam: ['*.steamcontent.com', '*.akamai.steamstatic.com', '*.cdn.steampipe.steamcontent.com'],
  xbox: ['assets1.xboxlive.com', 'assets2.xboxlive.com', 'dlassets.xboxlive.com', 'xvcf1.xboxlive.com', 'xvcf2.xboxlive.com'],
  playstation: ['gst.prod.dl.playstation.net', 'gs2.ww.prod.dl.playstation.net', '*.dl.playstation.net'],
  epic: ['fastly-download.epicgames.com', 'cloudflare.epicgamescdn.com', 'download.epicgames.com', 'download2.epicgames.com', 'download3.epicgames.com', 'download4.epicgames.com'],
  battlenet: ['level3.blizzard.com', 'blzddist1-a.akamaihd.net', 'blzddist2-a.akamaihd.net', '*.cdn.blizzard.com'],
  riot: ['l3cdn.riotgames.com', 'riotgamespatcher-a.akamaihd.net', '*.dyn.riotcdn.net'],
  ea: ['akamai.cdn.ea.com', 'lvlt.cdn.ea.com', 'eaassets-a.akamaihd.net', 'origin-a.akamaihd.net', 'blaze.ea.com', '*.blaze.ea.com', 'qoscoordinator.gameservices.ea.com'],
};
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
  let groups: Group[] = [], nodes: Node[] = [], sites: { name: string; rules: number }[] = [];
  let xrayEnabled = false;
  let xrayOutbounds: { tag: string; name: string; enabled: boolean }[] = [];
  const nodeOf = (id: number) => nodes.find(n => n.id === id);
  const nodeName = (n: Node) => n.local ? 'This server' : n.name;

  function fwdHtml(g: Group): string {
    const xrayBadge = g.xray_outbound ? ' <span class="dtag sm" style="background:var(--accent-weak);color:var(--accent)">Xray: ' + esc(g.xray_outbound) + '</span>' : '';
    if (g.layer === 'L7' && g.all_nodes) {
      return '<span class="fwd">' + icon('i-server', 'icon-14" style="color:var(--s2)') + 'All L7 nodes' + xrayBadge + '</span>';
    }
    if (g.layer === 'L7' && g.node_ids && g.node_ids.length > 1) {
      const list = g.node_ids.map(nodeOf).filter((x): x is Node => !!x);
      const first = list[0];
      const names = list.map(nodeName);
      const label = names.length <= 2 ? names.join(', ') : names[0] + ' +' + (names.length - 1);
      return '<span class="fwd" title="' + esc(names.join(', ')) + '">' + (first && !first.local && first.cc ? flag(first.cc) : icon('i-server', 'icon-14" style="color:var(--text-3)')) + esc(label) + xrayBadge + '</span>';
    }
    const targetId = (g.layer === 'L7' && g.node_ids && g.node_ids.length === 1) ? g.node_ids[0] : g.node_id;
    const n = nodeOf(targetId);
    let h = '<span class="fwd">' + (n && !n.local && n.cc ? flag(n.cc) : icon('i-server', 'icon-14" style="color:var(--text-3)')) + esc(n ? nodeName(n) : '?') + xrayBadge + '</span>';
    if (g.layer === 'L4') h += '<div class="fwd-sub" title="' + esc(g.ports.map(portText).join(', ')) + '"><b>' + esc(g.pool_ip) + '</b> · ' + g.ports.slice(0, 2).map(portText).join(', ') + (g.ports.length > 2 ? ' +' + (g.ports.length - 2) : '') + '</div>';
    return h;
  }
  function chipsHtml(g: Group): string {
    const all = g.geosite.map(x => '<span class="dtag sm geo">geosite:' + esc(x) + '</span>').concat(g.domains.map(d => '<span class="dtag sm ' + kind(d) + '">' + esc(d) + '</span>'));
    const ex = g.exclude_domains || [];
    const bypassBadge = ex.length > 0
      ? '<span class="dtag sm bypass" title="Direct bypass: ' + esc(ex.join(', ')) + '">' + ex.length + ' ' + esc(tr('dns.bypass_tag', 'bypass')) + '</span>'
      : '';
    return '<div class="chips">' + all.slice(0, 4).join('') + (all.length > 4 ? '<span class="more">+' + (all.length - 4) + '</span>' : '') + bypassBadge + '</div>';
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
    [groups, nodes] = await Promise.all([get<Group[]>('groups'), get<Node[]>('nodes')]);
    draw();
  }
  await load();
  mountProbes(load);
  get<{ sites: { name: string; rules: number }[] }>('geo/sites').then(r => { sites = r.sites; }).catch(fail);
  get<{ settings: { enabled?: boolean; outbounds: { tag: string; name: string; enabled: boolean }[] } }>('xray').then(r => {
    xrayEnabled = !!(r.settings && r.settings.enabled);
    xrayOutbounds = (r.settings && r.settings.outbounds) || [];
    if (!$('m-group').hidden) drawXraySelect(self ? (self.xray_outbound || '') : undefined);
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
    $('f-excl-presets').querySelectorAll<HTMLButtonElement>('[data-cdn]').forEach(btn => {
      const key = btn.getAttribute('data-cdn')!;
      const preset = CDN_PRESETS[key] || [];
      const active = preset.length > 0 && preset.every(d => excl.indexOf(d) > -1);
      btn.classList.toggle('on', active);
    });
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
    const preset = CDN_PRESETS[btn.getAttribute('data-cdn')!] || [];
    const allIn = preset.length > 0 && preset.every(d => excl.indexOf(d) > -1);
    if (allIn) {
      excl = excl.filter(d => preset.indexOf(d) < 0);
    } else {
      for (const d of preset) {
        if (excl.indexOf(d) < 0) excl.push(d);
      }
    }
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
    drawXraySelect();
  });
  $('f-node-list').addEventListener('change', e => {
    const t = e.target as HTMLInputElement, raw = t.getAttribute('data-nid');
    if (!raw) return;
    const id = +raw;
    const idx = selectedNodes.indexOf(id);
    if (t.checked && idx < 0) selectedNodes.push(id);
    if (!t.checked && idx > -1) selectedNodes.splice(idx, 1);
    drawXraySelect();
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

  function drawLayer() {
    $('f-layer').querySelectorAll('button').forEach(b => b.classList.toggle('on', b.getAttribute('data-v') === layer));
    $('i-l7').hidden = layer !== 'L7'; $('i-l4').hidden = layer !== 'L4';
    $('r-ports').hidden = layer !== 'L4'; $('r-pool').hidden = layer !== 'L4';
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
    }
    drawXraySelect();
    checkL4();
  }
  function drawXraySelect(want?: string) {
    const xrayReady = xrayEnabled || xrayOutbounds.some(o => o.enabled);
    const show = hasXrayTarget() && xrayReady;
    $('r-xray').hidden = !show;
    if (!show) return;
    const prev = want !== undefined ? want : sel('f-xray').value;
    sel('f-xray').innerHTML = '<option value="">None (direct)</option>'
      + '<option value="auto">Xray · Auto (active / failover)</option>'
      + xrayOutbounds.filter(o => o.enabled).map(o => '<option value="' + esc(o.tag) + '">Xray · ' + esc(o.name) + ' (' + esc(o.tag) + ')</option>').join('');
    sel('f-xray').value = prev || '';
  }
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
  }
  async function checkL4() {
    const seq = ++checkSeq;
    checkPending = false;
    const save = $<HTMLButtonElement>('f-save');
    if (layer !== 'L4') { save.disabled = false; $('f-check').innerHTML = ''; return; }
    const n = nodeOf(+sel('f-fwd').value);
    if (!n) { save.disabled = true; drawPorts(); $('f-check').innerHTML = '<div class="check err">' + icon('i-alert', 'icon-16') + '<div>No server forwards Layer 4 yet. Turn on Layer 4 and add a pool IP on the <a href="nodes">Nodes</a> page.</div></div>'; return; }
    const valid = ports.filter(portOk);
    const badIdxs = invalidPortRows(ports);
    checkPending = true;
    save.disabled = true;
    let c: Check;
    try {
      c = await post<Check>('groups/check', { id: self ? self.id : 0, layer: 'L4', node_id: n.id, pool_auto: poolPick === 'auto', pool_ip: poolPick === 'auto' ? '' : poolPick, ports: ports.map(p => ({ proto: p.proto, from: +p.from || 0, to: +(p.to || 0) })) });
    } catch (er) {
      if (seq !== checkSeq || layer !== 'L4' || $('m-group').hidden) return;
      checkPending = false;
      save.disabled = true;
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
    save.disabled = !c.ok || badIdxs.length > 0;
  }
  sel('f-fwd').addEventListener('change', () => { poolPick = 'auto'; drawXraySelect(); checkL4(); });
  sel('f-pool').addEventListener('change', () => { poolPick = sel('f-pool').value; checkL4(); });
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
    drawDoms(); drawGeo(); drawExcl(); drawPorts();
    drawLayer();
    drawXraySelect(g ? (g.xray_outbound || '') : '');
  }
  $('f-save').addEventListener('click', e => {
    const pend = $<HTMLInputElement>('f-dom-q'); if (pend.value.trim()) pend.dispatchEvent(new Event('blur'));
    const pendExcl = $<HTMLInputElement>('f-excl-q'); if (pendExcl.value.trim()) pendExcl.dispatchEvent(new Event('blur'));
    if (layer === 'L7' && !allNodes && selectedNodes.length === 0) {
      fail('Choose at least one Layer 7 node or enable All L7 nodes');
      return;
    }
    let validPorts: { proto: string; from: number; to: number }[] = [];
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
    }
    const xrayAllowed = hasXrayTarget() && (xrayEnabled || xrayOutbounds.some(o => o.enabled));
    const body = {
      name: $<HTMLInputElement>('f-name').value, enabled: $<HTMLInputElement>('f-on').checked, domains: doms, geosite: geo, exclude_domains: excl, layer,
      node_id: layer === 'L4' ? +sel('f-fwd').value : (allNodes ? 0 : (selectedNodes[0] || 0)),
      node_ids: layer === 'L7' && !allNodes ? selectedNodes : [],
      all_nodes: layer === 'L7' ? allNodes : false,
      pool_auto: poolPick === 'auto', pool_ip: poolPick === 'auto' ? '' : poolPick,
      ports: layer === 'L4' ? validPorts : [],
      xray_outbound: xrayAllowed ? sel('f-xray').value : '',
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
    const alt = t.closest('[data-alt]'); if (alt) { sel('f-fwd').value = alt.getAttribute('data-alt')!; poolPick = 'auto'; checkL4(); return; }
    const lb = t.closest('#f-layer button'); if (lb) { layer = lb.getAttribute('data-v')!; drawLayer(); return; }
    if (!t.closest('#picker')) $('f-geo-list').hidden = true;
  });
  document.addEventListener('change', async e => {
    const t = e.target as HTMLInputElement, id = t.getAttribute('data-toggle'); if (!id) return;
    try { await patch('groups/' + id, { enabled: t.checked }); await load(); } catch (er) { fail(er); t.checked = !t.checked; }
  });
  $('f-geo-q').addEventListener('focus', () => { drawList(); $('f-geo-list').hidden = false; });
  $('f-geo-q').addEventListener('input', () => { drawList(); $('f-geo-list').hidden = false; });
  $('f-geo-q').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); const f = $('f-geo-list').querySelector<HTMLElement>('[data-add]'); if (f) f.click(); } });
});
