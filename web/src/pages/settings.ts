import { $, ago, busy, bytes, closeModals, confirmBox, copyText, dateOnly, del, esc, fail, get, icon, openModal, post, put, refreshStatus, start, toast } from '../common';
import { bindSvc, refresh as refreshDns } from '../svc';

interface Listener { proto: string; ip: string; port: number; path?: string; enabled: boolean }
interface Settings {
  general: { listen_ip: string; port: number; path: string; domain: string; whitelist: boolean; public_limit_gb: number; public_speed_mbps: number; retention: boolean; client_portal: boolean; portal_path: string };
  ssl: { method: string; email: string; http_port: number; cf_token: string; cert_path: string; key_path: string; auto_renew: boolean };
  cert: { domain: string; issuer: string; expires: number; days: number; valid: boolean; short: boolean };
  dns: { panel_dns?: boolean; listeners: Listener[]; upstreams: string[]; cache: boolean; ttl: number; global_bypass_domains?: string[]; auto_learn_ttl_h?: number };
  geo: { interval_h: number };
  telegram: { enabled: boolean; token: string; chat_id: string; via: number; notify: { login: boolean; failed_login: boolean; node_down: boolean; cert_expiry: boolean }; backup: boolean; backup_interval_h: number; backup_password: string };
  api: { enabled: boolean; mcp_enabled: boolean; mcp_read_only: boolean };
  update: { nodes_too: boolean; check_daily: boolean; last_check: number; latest: string; latest_date: string; notes: string[] };
  account: { username: string; totp: boolean };
  base_url: string; server_ip: string; version: string; built: string;
}

const BYPASS_PRESETS: Record<string, string[]> = {
  steam: ['*.steamcontent.com', '*.akamai.steamstatic.com', '*.cdn.steampipe.steamcontent.com'],
  xbox: ['assets1.xboxlive.com', 'assets2.xboxlive.com', 'dlassets.xboxlive.com', 'xvcf1.xboxlive.com', 'xvcf2.xboxlive.com'],
  playstation: ['gst.prod.dl.playstation.net', 'gs2.ww.prod.dl.playstation.net', '*.dl.playstation.net'],
  epic: ['fastly-download.epicgames.com', 'cloudflare.epicgamescdn.com', 'download.epicgames.com', 'download2.epicgames.com', 'download3.epicgames.com', 'download4.epicgames.com'],
  battlenet: ['level3.blizzard.com', 'blzddist1-a.akamaihd.net', 'blzddist2-a.akamaihd.net', '*.cdn.blizzard.com'],
  riot: ['l3cdn.riotgames.com', 'riotgamespatcher-a.akamaihd.net', '*.dyn.riotcdn.net'],
};

const inp = (id: string) => $<HTMLInputElement>(id);
const sel = (id: string) => $<HTMLSelectElement>(id);
const NAMES: Record<string, [string, string]> = { udp: ['UDP', 'Plain DNS'], tcp: ['TCP', 'Plain DNS'], dot: ['DoT', 'DNS over TLS'], doh: ['DoH', 'DNS over HTTPS'], doq: ['DoQ', 'DNS over QUIC'] };

start(async () => {
  // tabs
  const tabs = document.querySelectorAll<HTMLElement>('.vtab'), panes = document.querySelectorAll<HTMLElement>('.spane');
  function go(t: string) {
    if (!document.querySelector('.spane[data-pane="' + t + '"]')) t = 'general';
    tabs.forEach(b => b.classList.toggle('on', b.getAttribute('data-tab') === t));
    panes.forEach(p => p.classList.toggle('on', p.getAttribute('data-pane') === t));
    if (location.hash !== '#' + t) history.replaceState(null, '', '#' + t);
  }
  tabs.forEach(b => b.addEventListener('click', () => go(b.getAttribute('data-tab')!)));
  window.addEventListener('hashchange', () => go(location.hash.slice(1)));
  go(location.hash.slice(1) || 'general');

  let S: Settings = await get<Settings>('settings');
  let logInfo: {
    retention: boolean; size: number; free: number; per_month: number;
    dropped?: number; db_engine?: string; pgbouncer?: boolean;
    hypertables?: number; chunks?: number;
    compression_before_bytes?: number; compression_after_bytes?: number;
  } | null = null;

  // ---- general ----
  // the mode is switched from the top bar; here only the rows for the current one show
  function pub() {
    const wl = S.general.whitelist;
    document.querySelectorAll<HTMLElement>('[data-public]').forEach(r => { r.hidden = wl; });
    document.querySelectorAll<HTMLElement>('[data-wl]').forEach(r => { r.hidden = !wl; });
  }
  function fillGeneral() {
    const g = S.general;
    inp('g-ip').value = g.listen_ip; inp('g-port').value = String(g.port); inp('g-path').value = g.path; inp('g-domain').value = g.domain;
    inp('g-plimit').value = String(g.public_limit_gb); inp('g-pspeed').value = String(g.public_speed_mbps);
    inp('g-portal').checked = !!g.client_portal; inp('g-portal-path').value = g.portal_path || '/connect';
    inp('ret').checked = g.retention; retDraw(); pub();
  }
  function retDraw() {
    const on = inp('ret').checked, n = $('ret-note');
    n.textContent = on ? 'Keeps the database small. Turn off to keep every log forever.' : 'Off: every log is kept forever.' + (logInfo ? ' The database grows about ' + bytes(logInfo.per_month) + ' a month.' : '');
    n.style.color = on ? '' : 'var(--warn)';
  }
  async function saveGeneral(extra: Record<string, unknown> = {}) {
    const g = Object.assign({}, S.general, {
      listen_ip: inp('g-ip').value.trim(), port: +inp('g-port').value, path: inp('g-path').value.trim(), domain: inp('g-domain').value.trim(),
      public_limit_gb: +inp('g-plimit').value || 0, public_speed_mbps: +inp('g-pspeed').value || 0, retention: inp('ret').checked,
      client_portal: inp('g-portal').checked, portal_path: inp('g-portal-path').value.trim() || '/connect',
    }, extra);
    const r = await put<{ redirect?: string }>('settings/general', g);
    S.general = g;
    if (r.redirect) { toast('Saved. Moving to the new address…'); setTimeout(() => { location.href = r.redirect!; }, 1500); return; }
    toast('Saved');
    refreshStatus();
  }
  fillGeneral();
  get('logs/info').then(i => {
    logInfo = i;
    const isTS = i.db_engine === 'timescaledb';
    const eng = $('db-engine');
    eng.textContent = isTS ? 'TimescaleDB' : 'PostgreSQL';
    eng.className = 'pill ' + (isTS ? 'pill--ok' : 'pill--info');
    $('db-pgb').hidden = !i.pgbouncer;
    $('db-sub').textContent = i.pgbouncer ? 'Connected via PgBouncer transaction pooler.' : 'Direct PostgreSQL connection pool.';
    $('ret-size').textContent = bytes(i.size) + (i.free ? ' · ' + bytes(i.free) + ' free' : '');
    $('db-ts-row').hidden = !isTS;
    if (isTS) {
      let tsText = `${i.hypertables ?? 0} hypertables · ${i.chunks ?? 0} chunks`;
      if ((i.compression_before_bytes ?? 0) > 0) {
        const saved = Math.max(0, Math.round((1 - (i.compression_after_bytes || 0) / i.compression_before_bytes!) * 100));
        tsText += ` · ${bytes(i.compression_before_bytes!)} → ${bytes(i.compression_after_bytes || 0)} (${saved}% saved)`;
      } else {
        tsText += ' · compression pending';
      }
      $('db-ts-val').textContent = tsText;
    }
    const dropped = i.dropped ?? 0;
    const dr = $('db-dropped');
    dr.textContent = dropped.toLocaleString('en-US');
    dr.className = 'pill mono ' + (dropped > 0 ? 'pill--warn' : 'pill--ok');
    retDraw();
  }).catch(() => { /* ignore */ });
  inp('ret').addEventListener('change', () => {
    if (inp('ret').checked) {
      retDraw();
      saveGeneral({ retention: true }).catch(e => { inp('ret').checked = false; retDraw(); fail(e); });
      return;
    }
    inp('ret').checked = true;
    if (logInfo) {
      $('keep-grow').textContent = bytes(logInfo.per_month);
      $('keep-free').textContent = bytes(logInfo.free);
      $('keep-months').textContent = logInfo.per_month > 0 ? ', enough for about ' + Math.max(1, Math.floor(logInfo.free / logInfo.per_month)) + ' months' : '';
    }
    openModal('m-keep');
  });
  document.addEventListener('click', e => {
    if ((e.target as HTMLElement).closest('[data-keep-ok]')) {
      inp('ret').checked = false;
      retDraw();
      saveGeneral({ retention: false }).catch(er => { inp('ret').checked = true; retDraw(); fail(er); });
    }
  });
  $('p-restart').addEventListener('click', async () => {
    if (!await confirmBox('Restart panel?', 'The panel will restart and briefly disconnect. Active services will restart with it.', 'Restart', true)) return;
    await busy($('p-restart'), async () => {
      try {
        await post('panel/restart');
        toast('Restarting panel…');
        const wait = async () => { try { await get('status'); location.reload(); } catch { setTimeout(wait, 2000); } };
        setTimeout(wait, 2500);
      } catch (e) { fail(e); }
    });
  });

  // ---- SSL ----
  function sslFields() {
    const m = sel('ssl-m').value;
    document.querySelectorAll<HTMLElement>('[data-ssl]').forEach(r => { r.hidden = r.getAttribute('data-ssl')!.split(' ').indexOf(m) < 0; });
    $('ssl-go').textContent = m === 'custom' ? 'Load certificate' : 'Get certificate';
    $('ssl-go').hidden = m === 'none';
  }
  function fillSSL() {
    const s = S.ssl, c = S.cert;
    sel('ssl-m').value = s.method; inp('ssl-email').value = s.email; inp('ssl-port').value = String(s.http_port);
    inp('ssl-cf').value = s.cf_token; inp('ssl-cert').value = s.cert_path; inp('ssl-key').value = s.key_path; inp('ssl-renew').checked = s.auto_renew;
    if (c && c.domain) {
      $('cert-name').textContent = c.domain;
      $('cert-sub').textContent = c.issuer + ' · expires ' + dateOnly(c.expires) + (c.short ? ' · short-lived, renews every few days' : '');
      $('cert-pill').className = 'pill ' + (!c.valid ? 'pill--error' : c.days < (c.short ? 1 : 14) ? 'pill--warn' : 'pill--ok');
      $('cert-pill').textContent = c.valid ? 'Valid · ' + (c.days < 1 ? 'under a day' : c.days + (c.days === 1 ? ' day' : ' days')) : 'Expired';
    }
    const ip = S.server_ip;
    $('use-ip').hidden = !ip;
    $('use-ip').textContent = 'Use this server\'s IP (' + ip + ')';
    sslFields();
  }
  $('use-ip').addEventListener('click', () => { inp('g-domain').value = S.server_ip; inp('g-domain').focus(); });
  // the address lives in the general settings; it is saved with the SSL ones
  async function saveAddress() {
    const d = inp('g-domain').value.trim().toLowerCase();
    if (d === S.general.domain) return;
    await put('settings/general', { domain: d });
    S.general.domain = d;
  }
  fillSSL();
  sel('ssl-m').addEventListener('change', sslFields);
  const sslBody = () => ({ method: sel('ssl-m').value, email: inp('ssl-email').value.trim(), http_port: +inp('ssl-port').value || 80, cf_token: inp('ssl-cf').value, cert_path: inp('ssl-cert').value.trim(), key_path: inp('ssl-key').value.trim(), auto_renew: inp('ssl-renew').checked });
  $('ssl-go').addEventListener('click', async () => {
    const b = $('ssl-go'); b.classList.add('busy'); const old = b.textContent; b.textContent = sel('ssl-m').value === 'custom' ? 'Loading…' : 'Asking Let\'s Encrypt…';
    try {
      await saveAddress();
      await put('settings/ssl', sslBody());
      const r = await post<{ cert: Settings['cert']; reload: boolean }>('ssl/obtain');
      S.cert = r.cert; fillSSL();
      toast('Certificate ready for ' + r.cert.domain);
      if (r.reload) setTimeout(() => { location.href = location.href.replace(/^http:/, 'https:'); }, 1500);
    } catch (e) { fail(e); } finally { b.classList.remove('busy'); b.textContent = old; }
  });

  // ---- DNS server ----
  bindSvc();
  function bypassLines(): string[] {
    return $<HTMLTextAreaElement>('d-bypass').value.split('\n').map(x => x.trim()).filter(Boolean);
  }
  function syncBypassChips() {
    const set = new Set(bypassLines().map(x => x.toLowerCase()));
    document.querySelectorAll<HTMLElement>('[data-bypass-preset]').forEach(btn => {
      const k = btn.getAttribute('data-bypass-preset')!;
      const doms = BYPASS_PRESETS[k] || [];
      btn.classList.toggle('on', doms.length > 0 && doms.every(d => set.has(d.toLowerCase())));
    });
  }
  $('d-bypass').addEventListener('input', syncBypassChips);
  $('d-bypass-presets').addEventListener('click', e => {
    const btn = (e.target as HTMLElement).closest<HTMLElement>('[data-bypass-preset]');
    if (!btn) return;
    const doms = BYPASS_PRESETS[btn.getAttribute('data-bypass-preset')!] || [];
    if (!doms.length) return;
    const cur = bypassLines();
    const curLower = new Set(cur.map(x => x.toLowerCase()));
    const allPresent = doms.every(d => curLower.has(d.toLowerCase()));
    const domLower = new Set(doms.map(d => d.toLowerCase()));
    const next = allPresent
      ? cur.filter(x => !domLower.has(x.toLowerCase()))
      : cur.concat(doms.filter(d => !curLower.has(d.toLowerCase())));
    $<HTMLTextAreaElement>('d-bypass').value = next.join('\n');
    syncBypassChips();
  });
  function fillDNS() {
    inp('d-panel-dns').checked = S.dns.panel_dns !== false;
    $('lsn').innerHTML = S.dns.listeners.map((l, i) => '<tr><td><b>' + NAMES[l.proto][0] + '</b><small>' + NAMES[l.proto][1] + '</small></td>'
      + '<td><input class="input mono" data-l="' + i + '" data-k="ip" value="' + esc(l.ip) + '"></td>'
      + '<td><input class="input mono" data-l="' + i + '" data-k="port" value="' + l.port + '"></td>'
      + '<td>' + (l.proto === 'doh' ? '<input class="input mono" data-l="' + i + '" data-k="path" value="' + esc(l.path || '/dns-query') + '" aria-label="DoH path">' : '') + '</td>'
      + '<td class="r"><label class="switch"><input type="checkbox" data-l="' + i + '" data-k="enabled"' + (l.enabled ? ' checked' : '') + (l.proto === 'doq' ? ' disabled title="Not available in this version"' : '') + ' aria-label="' + NAMES[l.proto][0] + '"><i></i></label></td></tr>').join('');
    $<HTMLTextAreaElement>('d-ups').value = S.dns.upstreams.join('\n');
    inp('d-cache').checked = S.dns.cache; inp('d-ttl').value = String(S.dns.ttl);
    $<HTMLTextAreaElement>('d-bypass').value = (S.dns.global_bypass_domains || []).join('\n');
    inp('d-learn-ttl').value = String(S.dns.auto_learn_ttl_h ?? 6);
    syncBypassChips();
  }
  fillDNS();
  refreshDns();

  // ---- geo ----
  async function fillGeo() {
    const g = await get('geo');
    $('geo-ver').textContent = g.version || '-'; $('geo-bundled').textContent = g.bundled || 'none';
    $('geo-site').textContent = g.sites.toLocaleString('en-US') + ' categories · ' + bytes(g.site_size) + ' · used by DNS groups';
    $('geo-ip').textContent = g.ip_codes.toLocaleString('en-US') + ' codes · ' + bytes(g.ip_size) + ' · used for the client country and flag';
    sel('geo-int').value = String(g.settings.interval_h);
  }
  fillGeo().catch(fail);
  $('geo-now').addEventListener('click', () => busy($('geo-now'), async () => {
    const b = $('geo-now'); b.classList.add('spin');
    try { const r = await post<{ version: string; changed: boolean }>('geo/update'); toast(r.changed ? 'Geo files updated to ' + r.version + ', loaded live' : 'Already the newest files (' + r.version + ')'); fillGeo(); }
    catch (e) { fail(e); } finally { b.classList.remove('spin'); }
  }));

  // ---- backup ----
  $('rs-pick').addEventListener('click', () => $('rs-file').click());
  $('rs-file').addEventListener('change', () => {
    const f = inp('rs-file').files; if (!f || !f.length) return;
    $('rs-names').innerHTML = Array.from(f).map(x => esc(x.name) + ' · ' + bytes(x.size)).join('<br>');
    inp('rs-pw').value = '';
    openModal('m-restore');
  });
  $('rs-go').addEventListener('click', async () => {
    const f = inp('rs-file').files; if (!f) return;
    const fd = new FormData();
    Array.from(f).forEach(x => fd.append('file', x));
    fd.append('password', inp('rs-pw').value);
    const b = $('rs-go'); b.classList.add('busy'); b.textContent = 'Restoring…';
    try {
      await post('restore', fd);
      closeModals(); toast('Restored. The panel restarts now…');
      setTimeout(() => location.reload(), 5000);
    } catch (e) { fail(e); } finally { b.classList.remove('busy'); b.textContent = 'Restore'; inp('rs-file').value = ''; }
  });

  // ---- telegram ----
  async function fillTelegram() {
    const t = S.telegram;
    inp('tg-on').checked = t.enabled; inp('tg-token').value = t.token; inp('tg-chat').value = t.chat_id;
    const nodes = await get<{ id: number; name: string; local: boolean; l7: boolean; joined: boolean }[]>('nodes');
    sel('tg-via').innerHTML = '<option value="0">Direct</option>' + nodes.filter(n => !n.local && n.l7 && n.joined).map(n => '<option value="' + n.id + '">Node ' + esc(n.name) + '</option>').join('');
    sel('tg-via').value = String(t.via || 0);
    inp('tg-n-login').checked = t.notify.login; inp('tg-n-fail').checked = t.notify.failed_login; inp('tg-n-node').checked = t.notify.node_down; inp('tg-n-cert').checked = t.notify.cert_expiry;
    inp('tg-bk').checked = t.backup; sel('tg-int').value = String(t.backup_interval_h); inp('tg-pw').value = t.backup_password;
  }
  fillTelegram().catch(fail);
  const tgBody = () => ({
    enabled: inp('tg-on').checked, token: inp('tg-token').value, chat_id: inp('tg-chat').value, via: +sel('tg-via').value,
    notify: { login: inp('tg-n-login').checked, failed_login: inp('tg-n-fail').checked, node_down: inp('tg-n-node').checked, cert_expiry: inp('tg-n-cert').checked },
    backup: inp('tg-bk').checked, backup_interval_h: +sel('tg-int').value, backup_password: inp('tg-pw').value,
  });
  $('tg-test').addEventListener('click', async () => {
    const b = $('tg-test'); b.classList.add('busy');
    try { await put('settings/telegram', tgBody()); await post('telegram/test'); toast('Sent. Check the admin chat.'); }
    catch (e) { fail(e); } finally { b.classList.remove('busy'); }
  });

  // ---- API tokens & MCP ----
  inp('api-on').checked = S.api.enabled;
  inp('api-url').value = S.base_url + 'api/v1';
  inp('mcp-on').checked = !!S.api.mcp_enabled;
  inp('mcp-ro').checked = S.api.mcp_read_only !== false;
  const mcpUrl = S.base_url + 'api/v1/mcp';
  inp('mcp-url').value = mcpUrl;
  const mcpSnippet = JSON.stringify({
    mcpServers: {
      'dns-ui': {
        url: mcpUrl,
        headers: { Authorization: 'Bearer YOUR_TOKEN' },
      },
    },
  }, null, 2);
  $('mcp-snippet').textContent = mcpSnippet;
  const saveAPI = (el: HTMLInputElement, msg: string) => put('settings/api', {
    enabled: inp('api-on').checked,
    mcp_enabled: inp('mcp-on').checked,
    mcp_read_only: inp('mcp-ro').checked,
  }).then(() => toast(msg)).catch(e => { el.checked = !el.checked; fail(e); });
  inp('api-on').addEventListener('change', () => saveAPI(inp('api-on'), inp('api-on').checked ? 'API on' : 'API off'));
  inp('mcp-on').addEventListener('change', () => saveAPI(inp('mcp-on'), inp('mcp-on').checked ? 'MCP server on' : 'MCP server off'));
  inp('mcp-ro').addEventListener('change', () => saveAPI(inp('mcp-ro'), inp('mcp-ro').checked ? 'MCP read-only mode on' : 'MCP write tools enabled'));
  $('api-copy').addEventListener('click', () => copyText(inp('api-url').value).then(() => toast('Copied')));
  $('mcp-copy').addEventListener('click', () => copyText(mcpUrl).then(() => toast('MCP URL copied')));
  $('mcp-snip-copy').addEventListener('click', () => copyText(mcpSnippet).then(() => toast('MCP config copied')));
  async function fillTokens() {
    const ts = await get<{ id: number; name: string; last4: string; created: number; last_used: number; expires: number }[]>('tokens');
    $('toks').innerHTML = ts.length ? ts.map(t => '<tr><td>' + esc(t.name) + '</td><td class="tok">dns-ui_••••••' + esc(t.last4) + '</td><td class="mono muted">' + dateOnly(t.created) + '</td><td class="mono muted">' + ago(t.last_used) + '</td><td class="mono muted">' + (t.expires ? dateOnly(t.expires) : 'never') + '</td>'
      + '<td class="r"><button class="icon-btn danger" data-revoke="' + t.id + '" data-name="' + esc(t.name) + '" aria-label="Revoke">' + icon('i-trash', 'icon-16') + '</button></td></tr>').join('')
      : '<tr><td colspan="6" class="empty">No tokens yet</td></tr>';
  }
  fillTokens().catch(fail);
  $('tok-new').addEventListener('click', () => {
    inp('t-name').value = ''; sel('t-exp').value = '0'; $('t-out-row').hidden = true; $('t-create').hidden = false; $('t-cancel').textContent = 'Cancel';
    openModal('m-token');
  });
  $('t-create').addEventListener('click', () => busy($('t-create'), async () => {
    try {
      const r = await post<{ secret: string }>('tokens', { name: inp('t-name').value, days: +sel('t-exp').value });
      $('t-out').textContent = r.secret; $('t-out-row').hidden = false; $('t-create').hidden = true; $('t-cancel').textContent = 'Done';
      fillTokens();
    } catch (e) { fail(e); }
  }));
  $('t-copy').addEventListener('click', () => copyText($('t-out').textContent || '').then(() => toast('Token copied')));
  document.addEventListener('click', async e => {
    const b = (e.target as HTMLElement).closest('[data-revoke]'); if (!b) return;
    if (await confirmBox('Revoke ' + b.getAttribute('data-name') + '?', 'Programs using this token lose access at once.', 'Revoke')) {
      try { await del('tokens/' + b.getAttribute('data-revoke')); toast('Token revoked'); fillTokens(); } catch (er) { fail(er); }
    }
  });

  // ---- update ----
  let docker = false;
  function fillUpdate(u: Settings['update'], available: boolean, current: string, built?: string) {
    $('up-cur').textContent = current; $('up-built').textContent = built ? 'built ' + built.slice(0, 10) : '';
    $('up-arrow').hidden = $('up-av').hidden = !available;
    $('up-go').hidden = !available || docker; // a container is updated by pulling the image
    $('up-docker').hidden = !docker;
    $('up-badge').hidden = !available;
    $('up-new').textContent = u.latest; $('up-date').textContent = u.latest_date ? 'released ' + u.latest_date : '';
    $('up-notes-box').hidden = !available || !u.notes || !u.notes.length;
    $('up-notes-t').textContent = "What's new in " + u.latest;
    $('up-notes').innerHTML = (u.notes || []).map(n => '<li>' + esc(n) + '</li>').join('');
    $('upd-t').textContent = 'Update to ' + u.latest;
    $('up-last').textContent = u.last_check ? 'Last checked ' + ago(u.last_check) + '.' + (available ? '' : ' ' + current + ' is the newest.') : 'Not checked yet.';
    inp('up-nodes').checked = u.nodes_too; inp('up-daily').checked = u.check_daily;
  }
  get('update').then(r => { docker = !!r.docker; fillUpdate(r.settings, r.available, r.current, r.built); }).catch(fail);
  const saveUpd = (el: HTMLInputElement) => put('settings/update', { nodes_too: inp('up-nodes').checked, check_daily: inp('up-daily').checked }).catch(e => { el.checked = !el.checked; fail(e); });
  inp('up-nodes').addEventListener('change', () => saveUpd(inp('up-nodes'))); inp('up-daily').addEventListener('change', () => saveUpd(inp('up-daily')));
  $('upd-check').addEventListener('click', () => busy($('upd-check'), async () => {
    const b = $('upd-check'); b.classList.add('spin');
    try { const r = await post('update/check'); fillUpdate(r.settings, r.available, r.current); if (r.error) toast(r.error, 'err'); refreshStatus(); }
    catch (e) { fail(e); } finally { b.classList.remove('spin'); }
  }));
  $('up-go').addEventListener('click', () => { $('upd-ask').hidden = false; $('upd-steps').hidden = true; openModal('m-update'); });
  $('upd-go').addEventListener('click', async () => {
    const b = $<HTMLButtonElement>('upd-go'), steps = document.querySelectorAll('#upd-steps li');
    $('upd-ask').hidden = true; $('upd-steps').hidden = false; b.disabled = true; b.classList.add('spin'); b.textContent = 'Updating…';
    steps.forEach((s, i) => { s.className = i === 0 ? 'now' : ''; });
    try {
      await post('update/apply');
      steps.forEach(s => { s.className = 'done'; });
      b.textContent = 'Restarting…';
      const wait = async () => { try { await get('status'); location.reload(); } catch { setTimeout(wait, 2000); } };
      setTimeout(wait, 4000);
    } catch (e) { fail(e); b.disabled = false; b.textContent = 'Update now'; steps.forEach(s => { s.className = ''; }); }
    finally { b.classList.remove('spin'); }
  });

  // ---- account ----
  let secret = '', totpUrl = '';
  inp('ac-user').value = S.account.username; inp('ac-2fa').checked = S.account.totp;
  inp('ac-2fa').addEventListener('change', async () => {
    if (inp('ac-2fa').checked && !S.account.totp) {
      try {
        const r = await post<{ secret: string; url: string }>('account/totp');
        secret = r.secret; totpUrl = r.url || '';
        $('ac-secret').textContent = r.secret;
        $('ac-uri').textContent = totpUrl;
        $('ac-2fa-setup').hidden = false;
        inp('ac-code').focus();
      } catch (e) { fail(e); inp('ac-2fa').checked = false; }
    } else $('ac-2fa-setup').hidden = true;
  });
  $('ac-secret-copy').addEventListener('click', () => copyText(secret).then(() => toast('Secret copied')));
  $('ac-uri-copy').addEventListener('click', () => copyText(totpUrl).then(() => toast('otpauth URI copied')));
  $('ac-save').addEventListener('click', () => busy($('ac-save'), async () => {
    const body: Record<string, unknown> = { username: inp('ac-user').value, current: inp('ac-cur').value, password: inp('ac-new').value, totp: inp('ac-2fa').checked };
    if (inp('ac-2fa').checked && !S.account.totp) { body.secret = secret; body.code = inp('ac-code').value; }
    try {
      await put('account', body);
      S.account.totp = inp('ac-2fa').checked; S.account.username = inp('ac-user').value;
      inp('ac-cur').value = ''; inp('ac-new').value = ''; $('ac-2fa-setup').hidden = true;
      toast('Account saved');
    } catch (e) { fail(e); }
  }));

  // ---- save buttons ----
  document.addEventListener('click', async e => {
    const b = (e.target as HTMLElement).closest<HTMLElement>('[data-save]'); if (!b) return;
    const sec = b.getAttribute('data-save')!;
    b.classList.add('busy');
    try {
      if (sec === 'general') await saveGeneral();
      else if (sec === 'ssl') { await saveAddress(); const r = await put<{ reload?: boolean }>('settings/ssl', sslBody()); toast('Saved'); if (r.reload) setTimeout(() => location.reload(), 1500); }
      else if (sec === 'dns') {
        const ls = S.dns.listeners.map((l, i) => {
          const q = (k: string) => document.querySelector<HTMLInputElement>('[data-l="' + i + '"][data-k="' + k + '"]');
          return { proto: l.proto, ip: q('ip')!.value.trim(), port: +q('port')!.value, path: q('path') ? q('path')!.value.trim() : '', enabled: q('enabled')!.checked };
        });
        const body = {
          panel_dns: inp('d-panel-dns').checked,
          listeners: ls,
          upstreams: $<HTMLTextAreaElement>('d-ups').value.split('\n').map(x => x.trim()).filter(Boolean),
          cache: inp('d-cache').checked,
          ttl: +inp('d-ttl').value || 60,
          global_bypass_domains: bypassLines(),
          auto_learn_ttl_h: Math.max(1, +inp('d-learn-ttl').value || 6),
        };
        const r = await put<{ warning?: string }>('settings/dns', body);
        S.dns = Object.assign(S.dns, body);
        if (r.warning) toast(r.warning, 'err'); else toast('Saved, listeners restarted');
        setTimeout(refreshDns, 800);
      } else if (sec === 'geo') { await put('settings/geo', { interval_h: +sel('geo-int').value }); toast('Saved'); }
      else if (sec === 'telegram') { await put('settings/telegram', tgBody()); toast('Saved'); }
    } catch (er) { fail(er); } finally { b.classList.remove('busy'); }
  });
});
