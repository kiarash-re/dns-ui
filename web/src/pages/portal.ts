// Standalone client IP self-registration PWA (mounted outside the admin panel path).
const KEY_STORE = 'dns-ui-connect-key';

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

function fmtBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) n = 0;
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return (i === 0 ? Math.round(n) : n.toFixed(1)) + ' ' + u[i];
}

function fmtReset(r: string): string {
  switch ((r || '').toLowerCase()) {
    case 'month': return 'Monthly';
    case 'week': return 'Weekly';
    case 'day': return 'Daily';
    case 'never': case '': return 'Never';
    default: return r;
  }
}

async function copyText(text: string): Promise<void> {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch { /* fall back to execCommand on HTTP or restricted contexts */ }
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand('copy');
  ta.remove();
  if (!ok) window.prompt('Copy to clipboard:', text);
}

interface PortalDNSServer {
  label: string;
  ip: string;
  ip6?: string;
}

interface PortalStatus {
  name: string;
  enabled: boolean;
  blocked: boolean;
  current_ip: string;
  registered_ip: string;
  matched: boolean;
  dns_server?: string;
  dns_servers?: PortalDNSServer[];
  used_bytes: number;
  limit_gb: number;
  remaining_bytes?: number;
  expires: string;
  reset?: string;
  speed_mbps?: number;
}

function showMsg(text: string, kind: 'ok' | 'err' | '') {
  const el = $('p-msg');
  if (!text) { el.hidden = true; return; }
  el.textContent = text;
  el.className = 'p-msg ' + kind;
  el.hidden = false;
}

class RpcError extends Error {
  status: number;
  constructor(status: number, msg: string) { super(msg); this.status = status; }
}

async function rpc<T = any>(path: string, key: string): Promise<T> {
  const r = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-DNS-UI': '1' },
    body: JSON.stringify({ key }),
  });
  const txt = await r.text();
  let data: any = null;
  try { data = txt ? JSON.parse(txt) : null; } catch { /* ignore */ }
  if (!r.ok) throw new RpcError(r.status, (data && data.error) || txt || r.statusText);
  return data as T;
}

function initTheme() {
  const dark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
}

function boot() {
  initTheme();
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('sw.js').catch(() => { /* ignore */ });
  }

  let deferredInstall: any = null;
  window.addEventListener('beforeinstallprompt', (e: Event) => {
    e.preventDefault();
    deferredInstall = e;
    $('p-install').hidden = false;
  });
  $('p-install').addEventListener('click', async () => {
    if (!deferredInstall) return;
    deferredInstall.prompt();
    deferredInstall = null;
    $('p-install').hidden = true;
  });

  // Read key from URL fragment (#<key>), store locally, and strip fragment from address bar.
  let key = '';
  if (location.hash && location.hash.length > 1) {
    key = decodeURIComponent(location.hash.slice(1)).trim();
    try { localStorage.setItem(KEY_STORE, key); } catch { /* ignore */ }
    history.replaceState(null, '', location.pathname);
  } else {
    try { key = localStorage.getItem(KEY_STORE) || ''; } catch { /* ignore */ }
  }

  function showKeyView() {
    $('v-key').hidden = false;
    $('v-main').hidden = true;
    $<HTMLInputElement>('k-in').value = '';
    $<HTMLInputElement>('k-in').focus();
  }

  function renderDNSServers(servers: PortalDNSServer[], fallbackIP?: string) {
    const list = $('p-dns-list');
    list.innerHTML = '';
    const items: PortalDNSServer[] = servers && servers.length
      ? servers
      : (fallbackIP ? [{ label: 'Primary DNS', ip: fallbackIP }] : []);
    const ipsSummary = items.map(s => s.ip).filter(Boolean).slice(0, 2).join(' / ') || 'the DNS IPs above';
    document.querySelectorAll<HTMLElement>('[data-dns-list]').forEach(el => { el.textContent = ipsSummary; });
    if (!items.length) {
      const empty = document.createElement('div');
      empty.className = 'p-empty';
      empty.textContent = 'No active DNS servers configured.';
      list.appendChild(empty);
      return;
    }
    const makeRow = (label: string, ip: string) => {
      const row = document.createElement('div');
      row.className = 'p-row';
      const lbl = document.createElement('span');
      lbl.textContent = label;
      const val = document.createElement('div');
      val.className = 'p-dns-val';
      const b = document.createElement('b');
      b.textContent = ip;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn p-copy';
      btn.textContent = 'Copy';
      btn.addEventListener('click', async () => {
        await copyText(ip);
        showMsg(label + ' (' + ip + ') copied.', 'ok');
      });
      val.appendChild(b);
      val.appendChild(btn);
      row.appendChild(lbl);
      row.appendChild(val);
      return row;
    };
    for (const srv of items) {
      const wrap = document.createElement('div');
      wrap.className = 'p-dns-item';
      wrap.appendChild(makeRow(srv.label || 'DNS Server', srv.ip));
      if (srv.ip6) {
        wrap.appendChild(makeRow((srv.label || 'DNS') + ' (IPv6)', srv.ip6));
      }
      list.appendChild(wrap);
    }
  }

  function renderQuota(s: PortalStatus) {
    const used = s.used_bytes || 0;
    const limitGB = s.limit_gb || 0;
    const barWrap = $('p-bar-wrap');
    const resetRow = $('p-reset-row');
    const speedRow = $('p-speed-row');
    if (limitGB > 0) {
      const limitBytes = limitGB * 1e9;
      const rem = typeof s.remaining_bytes === 'number' && s.remaining_bytes >= 0
        ? s.remaining_bytes
        : Math.max(0, limitBytes - used);
      const pct = Math.min(100, Math.max(0, (used / limitBytes) * 100));
      $('p-use').textContent = fmtBytes(used) + ' / ' + limitGB + ' GB';
      $('p-rem').textContent = fmtBytes(rem) + ' remaining';
      $('p-pct').textContent = Math.round(pct) + '%';
      const fill = $('p-bar-fill');
      fill.style.width = pct.toFixed(1) + '%';
      fill.className = 'p-bar-fill' + (pct >= 95 ? ' err' : pct >= 80 ? ' warn' : '');
      barWrap.hidden = false;
      barWrap.style.display = 'flex';
      resetRow.hidden = false;
      $('p-reset').textContent = fmtReset(s.reset || 'never');
    } else {
      $('p-use').textContent = fmtBytes(used) + ' used · Unlimited';
      barWrap.hidden = true;
      barWrap.style.display = 'none';
      resetRow.hidden = true;
    }
    if (s.speed_mbps && s.speed_mbps > 0) {
      speedRow.hidden = false;
      $('p-speed').textContent = s.speed_mbps + ' Mbps';
    } else {
      speedRow.hidden = true;
    }
    $('p-exp').textContent = s.expires || 'Never';
  }

  let accountDisabled = false;
  let authenticated = false;

  async function refresh(keepMsg = false) {
    if (!key) { authenticated = false; showKeyView(); return; }
    if (!keepMsg) showMsg('', '');
    try {
      const s = await rpc<PortalStatus>('api/status', key);
      authenticated = true;
      $('v-key').hidden = true;
      $('v-main').hidden = false;
      $('p-name').textContent = s.name;
      $('p-cur').textContent = s.current_ip || '-';
      $('p-reg').textContent = s.registered_ip || 'Not registered yet';
      renderDNSServers(s.dns_servers || [], s.dns_server);
      renderQuota(s);
      const badge = $('p-badge');
      const btn = $<HTMLButtonElement>('p-reg-btn');
      if (!s.enabled || s.blocked) {
        accountDisabled = true;
        badge.className = 'p-badge err';
        badge.textContent = 'Account disabled or over limit';
        btn.disabled = true;
      } else if (s.matched) {
        accountDisabled = false;
        badge.className = 'p-badge ok';
        badge.textContent = 'Connected · Your IP is active';
        btn.disabled = false;
        btn.textContent = 'Re-register My IP';
      } else {
        accountDisabled = false;
        badge.className = 'p-badge warn';
        badge.textContent = 'IP changed · Tap below to update';
        btn.disabled = false;
        btn.textContent = 'Register My Current IP';
      }
    } catch (e: any) {
      const msg = e && e.message ? e.message : String(e);
      showMsg(msg, 'err');
      const authErr = e instanceof RpcError && (e.status === 401 || e.status === 403 || e.status === 404);
      if (!authenticated || authErr) {
        authenticated = false;
        showKeyView();
      }
    }
  }

  $('k-go').addEventListener('click', () => {
    const v = $<HTMLInputElement>('k-in').value.trim();
    if (!v) return;
    key = v;
    try { localStorage.setItem(KEY_STORE, key); } catch { /* ignore */ }
    refresh();
  });
  $<HTMLInputElement>('k-in').addEventListener('keydown', e => {
    if (e.key === 'Enter') $('k-go').click();
  });

  $('p-reg-btn').addEventListener('click', async () => {
    const btn = $<HTMLButtonElement>('p-reg-btn');
    btn.disabled = true;
    showMsg('', '');
    try {
      const r = await rpc<{ registered_ip: string }>('api/register', key);
      await refresh(true);
      showMsg('IP ' + r.registered_ip + ' registered successfully.', 'ok');
    } catch (e: any) {
      showMsg(e && e.message ? e.message : String(e), 'err');
    } finally {
      if (!accountDisabled) btn.disabled = false;
    }
  });

  $('p-refresh').addEventListener('click', () => refresh());
  $('p-forget').addEventListener('click', () => {
    key = '';
    authenticated = false;
    accountDisabled = false;
    try { localStorage.removeItem(KEY_STORE); } catch { /* ignore */ }
    showMsg('', '');
    showKeyView();
  });

  refresh();
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
else boot();
