import { $, busy, bytes, closeModals, confirmBox, copyText, del, duration, esc, fail, flag, get, icon, openModal, patch, post, put, spark, start, status, toast } from '../common';

interface Port { proto: string; from: number; to?: number }
interface SysStats { cpu_pct: number; mem_used: number; mem_total: number; disk_used: number; disk_total: number; load1: number }
interface XrayLive { installed: boolean; version: string; running: boolean; active_tag: string; error?: string }
interface Live { status: string; last_seen: number; latency_ms: number; error?: string; version?: string; started?: number; addrs?: string[]; open: number; l4_maps: number; spark: number[]; synced: boolean; updating?: boolean; update_error?: string; docker?: boolean; sys?: SysStats; xray?: XrayLive }
interface Node {
  id: number; name: string; local: boolean; enabled: boolean; drain?: boolean; addr: string; addr6: string; api_port: number; l7: boolean; l4: boolean; dns: boolean; xray: boolean; pool: string[];
  cert_expires: number; join_expires: number; joined: boolean; cc: string; live: Live; traffic_24h: number;
  pool_use: Record<string, { group: string; ports: Port[] }[]>; detected: string[]; install?: string; install_docker?: string;
}

const PNAME: Record<string, string> = { tcp: 'TCP', udp: 'UDP', both: 'TCP+UDP' };
const portText = (p: Port) => PNAME[p.proto] + ' ' + p.from + (p.to && p.to !== p.from ? '-' + p.to : '');

function fmtMem(used: number, total: number): string {
  if (total >= 1073741824) return (used / 1073741824).toFixed(1) + '/' + (total / 1073741824).toFixed(1) + ' GB';
  return bytes(used) + '/' + bytes(total);
}

function sysHtml(s?: SysStats): string {
  if (!s) return '';
  const parts: string[] = [];
  parts.push('CPU <b>' + Math.round(s.cpu_pct) + '%</b>');
  if (s.mem_total > 0) parts.push('RAM <b>' + fmtMem(s.mem_used, s.mem_total) + '</b>');
  if (s.disk_total > 0) parts.push('Disk <b>' + Math.round((s.disk_used / s.disk_total) * 100) + '%</b>');
  if (!parts.length) return '';
  const tip = s.load1 > 0 ? ' title="Load average (1m): ' + s.load1.toFixed(2) + '"' : '';
  return '<div class="n-sys"' + tip + '>' + parts.join(' · ') + '</div>';
}

start(async () => {
  let nodes: Node[] = [];

  function stateHtml(n: Node): string {
    const l = n.live;
    if (!n.enabled) return '<span class="st" style="color:var(--text-3)"><span class="dot"></span>Off</span>';
    if (!n.joined) return '<span class="st" style="color:var(--warn)"><span class="dot dot--warn dot--live"></span>Waiting to join</span>';
    if (l.status === 'ok') return '<span class="st" style="color:var(--text-2)"><span class="dot dot--ok dot--live"></span>Online</span>';
    const late = l.last_seen ? Math.round(Date.now() / 1000 - l.last_seen) : 0;
    if (l.status === 'warn') return '<span class="st" style="color:var(--warn)"><span class="dot dot--warn dot--live"></span>No contact ' + late + ' s</span>';
    return '<span class="st" style="color:var(--error)"><span class="dot dot--error dot--live"></span>' + (l.last_seen ? 'Down ' + duration(late) : 'Not reachable') + '</span>';
  }
  function card(n: Node, i: number): string {
    const l = n.live, ok = n.enabled && n.joined && l.status === 'ok';
    const ver = l.version || '-', vwarn = l.version && status && l.version !== status.version;
    const up = l.started ? duration(Date.now() / 1000 - l.started) : '-';
    const cls = !n.enabled ? '' : (!n.joined || l.status === 'warn') ? ' warn' : l.status === 'down' ? ' warn' : '';
    const certDays = n.cert_expires ? Math.floor((n.cert_expires - Date.now() / 1000) / 86400) : 0;
    let foot = n.local ? 'Runs on the panel server' : !n.joined ? 'Run the install command on the server' : 'mTLS · cert valid ' + certDays + ' d' + (l.error ? ' · ' + esc(l.error) : '');
    if (l.updating) foot = '<span style="color:var(--info)">Updating to ' + esc(status ? status.version : '') + '…</span>';
    else if (l.update_error) foot += ' · <span style="color:var(--warn)" title="' + esc(l.update_error) + '">update failed</span>';
    else if (vwarn && l.docker && !n.local) foot += ' · <span style="color:var(--warn)" title="docker compose pull &amp;&amp; docker compose up -d">pull the new image</span>';
    // another version than the panel's: it can be moved to the panel's now (it also happens on
    // its own). A node in Docker is updated by pulling its image instead.
    const canUpdate = !n.local && ok && !!vwarn && !l.updating && !l.docker;
    return '<div class="node' + cls + '">'
      + '<div class="n-head">' + flag(n.cc) + '<b>' + esc(n.name) + '</b>' + (n.local ? '<span class="badge">panel</span>' : '') + (n.drain ? '<span class="badge warn" title="Drain mode: no new DNS answers">Drain</span>' : '') + stateHtml(n) + '</div>'
      + '<div class="n-addr">' + esc(n.addr) + (n.l7 ? '<span class="tag tag--l7">L7</span>' : '') + (n.l4 ? '<span class="tag tag--l4">L4</span>' : '') + (n.dns ? '<span class="tag tag--dns">DNS</span>' : '') + (n.xray ? '<span class="tag tag--xray">Xray</span>' : '') + (l.docker ? '<span class="tag">Docker</span>' : '') + '</div>'
      + '<div class="n-stats"><div><small>Latency</small><span>' + (n.local ? '0 ms' : ok ? l.latency_ms.toFixed(l.latency_ms < 10 ? 1 : 0) + ' ms' : 'n/a') + '</span></div>'
      + '<div><small>Traffic 24h</small><span>' + bytes(n.traffic_24h) + '</span></div>'
      + '<div><small>Uptime</small><span>' + (ok ? up : 'n/a') + '</span></div>'
      + '<div><small>Version</small><span' + (vwarn ? ' style="color:var(--warn)" title="The panel runs ' + esc(status!.version) + '"' : '') + '>' + esc(ver) + '</span></div></div>'
      + sysHtml(l.sys)
      + '<svg data-sp="' + i + '"></svg>'
      + '<div class="n-pool">Pool IPs: ' + (n.pool.length ? '<span>' + n.pool.map(esc).join(', ') + '</span>' : 'none') + (l.l4_maps ? ' · ' + l.l4_maps + ' client mappings' : '') + '</div>'
      + '<div class="n-foot"><span class="grow">' + foot + '</span>'
      + '<button class="icon-btn" data-edit="' + i + '" aria-label="Edit">' + icon('i-edit', 'icon-16') + '</button>'
      + (canUpdate ? '<button class="icon-btn" data-update="' + i + '" aria-label="Update" title="Update to ' + esc(status!.version) + '">' + icon('i-download', 'icon-16') + '</button>' : '')
      + (n.joined || n.local ? '<button class="icon-btn" data-restart="' + i + '" aria-label="Restart" title="Restart">' + icon('i-refresh', 'icon-16') + '</button>' : '')
      + (n.local ? '' : '<button class="icon-btn danger" data-del="' + i + '" aria-label="Delete">' + icon('i-trash', 'icon-16') + '</button>')
      + '</div></div>';
  }
  function draw() {
    const cards = $('cards');
    if (cards.childElementCount) cards.classList.add('drawn'); // the entrance plays on the first draw only
    cards.innerHTML = nodes.map(card).join('') + '<button class="add-card" data-new>' + icon('i-plus', 'icon-20') + 'Add node</button>';
    document.querySelectorAll<SVGElement>('[data-sp]').forEach(el => {
      const n = nodes[+el.getAttribute('data-sp')!];
      spark(el, n.live.spark.length ? n.live.spark : [0, 0], n.enabled && n.live.status === 'ok' ? 's1' : 'warn');
    });
  }
  async function load() { nodes = await get<Node[]>('nodes'); draw(); }
  await load();
  setInterval(() => { if (document.querySelector('.modal:not([hidden])')) return; load().catch(() => { /* retry next time */ }); }, 5000);

  // ---- editor ----
  let self: Node | null = null, pool: string[] = [], joinDone = false;
  const inp = (id: string) => $<HTMLInputElement>(id);
  function poolVis() { $('n-pool-row').hidden = !inp('n-l4').checked; }
  function drawPool() {
    $('n-pool').innerHTML = pool.filter(p => !self || self.detected.indexOf(p) < 0).map(p => '<span class="dtag" style="background:color-mix(in srgb,var(--s3) 14%,transparent);color:var(--s3)">' + esc(p) + '<button type="button" data-rmp="' + esc(p) + '" aria-label="Remove">' + icon('i-x', 'icon-14') + '</button></span>').join('');
  }
  function drawDetected() {
    const n = self;
    if (!n || !n.detected.length) { $('n-detected').innerHTML = ''; return; }
    $('n-detected').innerHTML = '<div class="det-h">Addresses found on ' + (n.local ? 'this server' : esc(n.name)) + '. Tick the ones to use as pool IPs.</div><div class="det">'
      + n.detected.map(ip => {
        const isMain = ip === n.addr, use = n.pool_use[ip] || [], on = pool.indexOf(ip) > -1, locked = use.length > 0;
        const note = locked ? icon('i-lock', 'icon-14') + ' used by ' + use.length + ' group' + (use.length > 1 ? 's' : '') : on ? (isMain ? 'main address, pool IP' : 'pool IP, no groups yet') : (isMain ? 'main address' : 'unused');
        return '<div class="det-ip"><label' + (locked ? ' title="Move or delete the groups using it first"' : '') + '><input type="checkbox" data-pip="' + esc(ip) + '"' + (on ? ' checked' : '') + (locked ? ' disabled' : '') + '>' + esc(ip) + '<small>' + note + '</small></label>'
          + (use.length ? '<div class="det-use">' + use.map(u => '<div><b>' + esc(u.group) + '</b><span>' + u.ports.map(p => '<i>' + portText(p) + '</i>').join('') + '</span></div>').join('') + '</div>' : '')
          + '</div>';
      }).join('') + '</div>';
  }
  function commitPool(t: string) { t.split(/[\s,]+/).filter(Boolean).forEach(ip => { if (pool.indexOf(ip) < 0) pool.push(ip); }); drawPool(); }
  inp('n-pool-q').addEventListener('keydown', e => {
    const el = e.target as HTMLInputElement;
    if (e.key === ' ' || e.key === 'Enter' || e.key === ',') { e.preventDefault(); commitPool(el.value); el.value = ''; }
    else if (e.key === 'Backspace' && !el.value) {
      for (let i = pool.length - 1; i >= 0; i--) {
        const ip = pool[i];
        const isDetected = !!(self && self.detected.indexOf(ip) > -1);
        const isLocked = !!(self && self.pool_use[ip] && self.pool_use[ip].length > 0);
        if (!isDetected && !isLocked) { pool.splice(i, 1); drawPool(); break; }
      }
    }
  });
  inp('n-pool-q').addEventListener('blur', e => { const el = e.target as HTMLInputElement; if (el.value.trim()) { commitPool(el.value); el.value = ''; } });
  $('poolbox').addEventListener('click', e => { if (!(e.target as HTMLElement).closest('button')) inp('n-pool-q').focus(); });
  $('n-detected').addEventListener('change', e => {
    const t = e.target as HTMLInputElement, ip = t.getAttribute('data-pip'); if (!ip) return;
    const i = pool.indexOf(ip);
    if (t.checked && i < 0) pool.push(ip);
    if (!t.checked && i > -1) pool.splice(i, 1);
    drawDetected();
  });
  function showCmd(cmd: string, hint?: string, docker?: string) {
    $('n-cmd-t').textContent = cmd; $('n-cmd-row').hidden = !cmd;
    $('n-cmd-h').textContent = hint || 'Run on the node as root. The token is valid for 30 minutes.';
    $('n-dcmd-t').textContent = docker || ''; $('n-dcmd-row').hidden = !docker;
  }
  function fill(n: Node | null) {
    self = n;
    joinDone = false;
    $('n-title').textContent = n ? 'Edit ' + n.name : 'Add node';
    inp('n-on').checked = n ? n.enabled : true;
    inp('n-drain').checked = n ? !!n.drain : false;
    inp('n-name').value = n ? n.name : ''; inp('n-addr').value = n ? n.addr : '';
    inp('n-port').value = String(n && n.api_port ? n.api_port : 2097);
    inp('n-l7').checked = n ? n.l7 : true; inp('n-l4').checked = n ? n.l4 : false; inp('n-dns').checked = n ? !!n.dns : false; inp('n-xray').checked = n ? !!n.xray : false;
    $('n-dns-row').hidden = !!(n && n.local);
    pool = n ? n.pool.slice() : [];
    inp('n-name').disabled = !!(n && n.local); inp('n-addr').disabled = !!(n && n.local);
    $('n-port-row').hidden = !!(n && (n.local || n.joined));
    inp('n-on').closest('.frow')!.toggleAttribute('hidden', !!(n && n.local));
    $('n-token').hidden = !(n && !n.local);
    $('n-save').textContent = n ? 'Save' : 'Save and show install command';
    showCmd('');
    drawPool(); drawDetected(); poolVis();
  }
  inp('n-l4').addEventListener('change', poolVis);
  $('n-copy').addEventListener('click', () => {
    copyText($('n-cmd-t').textContent || '').then(() => toast('Install command copied'), () => toast('Select the command and copy it', 'err'));
  });
  $('n-dcopy').addEventListener('click', () => {
    copyText($('n-dcmd-t').textContent || '').then(() => toast('Docker command copied'), () => toast('Select the command and copy it', 'err'));
  });
  $('n-save').addEventListener('click', e => {
    if (joinDone) { joinDone = false; closeModals(); return; }
    busy(e.currentTarget as HTMLElement, async () => {
      const pending = inp('n-pool-q').value.trim(); if (pending) { commitPool(pending); inp('n-pool-q').value = ''; }
      const body = { name: inp('n-name').value, addr: inp('n-addr').value, enabled: inp('n-on').checked, drain: inp('n-drain').checked, l7: inp('n-l7').checked, l4: inp('n-l4').checked, dns: inp('n-dns').checked, xray: inp('n-xray').checked, pool, api_port: +inp('n-port').value || 2097 };
      if (self) {
        await put('nodes/' + self.id, body);
        closeModals(); toast((body.name || self.name) + ' saved'); await load();
      } else {
        const n = await post<Node>('nodes', body);
        await load();
        self = nodes.find(x => x.id === n.id) || n;
        $('n-title').textContent = 'Install ' + n.name;
        showCmd(n.install || '', undefined, n.install_docker);
        $('n-save').textContent = 'Done';
        $('n-token').hidden = false;
        joinDone = true;
      }
    }).catch(fail);
  });
  $('n-token').addEventListener('click', e => {
    if (!self) return;
    const cur = self;
    busy(e.currentTarget as HTMLElement, async () => {
      const r = await post<{ install: string; install_docker: string }>('nodes/' + cur.id + '/token');
      showCmd(r.install, cur.joined ? 'Running this on another server replaces ' + cur.name + '. The token is valid for 30 minutes.' : undefined, r.install_docker);
    }).catch(fail);
  });
  document.addEventListener('click', async e => {
    const t = e.target as HTMLElement;
    const ed = t.closest('[data-edit]'); if (ed) { fill(nodes[+ed.getAttribute('data-edit')!]); openModal('m-node'); return; }
    if (t.closest('[data-new]')) { fill(null); openModal('m-node'); return; }
    const rp = t.closest('[data-rmp]'); if (rp) { pool.splice(pool.indexOf(rp.getAttribute('data-rmp')!), 1); drawPool(); return; }
    const up = t.closest<HTMLButtonElement>('[data-update]');
    if (up) {
      const n = nodes[+up.getAttribute('data-update')!];
      up.disabled = true;
      try { await post('nodes/' + n.id + '/update'); toast(n.name + ' is updating to ' + (status ? status.version : 'the panel\'s version')); await load(); } catch (er) { fail(er); up.disabled = false; }
      return;
    }
    const rs = t.closest<HTMLElement>('[data-restart]');
    if (rs) {
      const n = nodes[+rs.getAttribute('data-restart')!];
      rs.classList.add('spin');
      try { await post('nodes/' + n.id + '/restart'); toast(n.local ? 'Forwarding restarted on this server' : n.name + ' is restarting'); } catch (er) { fail(er); }
      setTimeout(() => { rs.classList.remove('spin'); load(); }, 2500);
      return;
    }
    const dl = t.closest('[data-del]');
    if (dl) {
      const n = nodes[+dl.getAttribute('data-del')!];
      const how = n.live.docker ? 'Remove its container on the server: <span class="kbd">docker rm -f dns-ui</span>.' : 'Uninstall it on the server with <span class="kbd">dns-ui</span>, option 9.';
      if (await confirmBox('Delete ' + n.name + '?', 'The panel stops using it. ' + how)) {
        try { await del('nodes/' + n.id); toast(n.name + ' deleted'); await load(); } catch (er) { fail(er); }
      }
    }
  });
  document.addEventListener('change', async e => {
    const t = e.target as HTMLInputElement, id = t.getAttribute('data-ntoggle'); if (!id) return;
    try { await patch('nodes/' + id, { enabled: t.checked }); await load(); } catch (er) { fail(er); }
  });
});
