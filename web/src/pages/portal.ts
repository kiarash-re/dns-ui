// Standalone client IP self-registration PWA (mounted outside the admin panel path).
const KEY_STORE = 'dns-ui-connect-key';

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

function fmtBytes(n: number): string {
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return (i === 0 ? Math.round(n) : n.toFixed(1)) + ' ' + u[i];
}

function showMsg(text: string, kind: 'ok' | 'err' | '') {
  const el = $('p-msg');
  if (!text) { el.hidden = true; return; }
  el.textContent = text;
  el.className = 'p-msg ' + kind;
  el.hidden = false;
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
  if (!r.ok) throw new Error((data && data.error) || txt || r.statusText);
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

  async function refresh() {
    if (!key) { showKeyView(); return; }
    showMsg('', '');
    try {
      const s = await rpc<{
        name: string; enabled: boolean; blocked: boolean; current_ip: string;
        registered_ip: string; matched: boolean; dns_server: string;
        used_bytes: number; limit_gb: number; expires: string;
      }>('api/status', key);
      $('v-key').hidden = true;
      $('v-main').hidden = false;
      $('p-name').textContent = s.name;
      $('p-cur').textContent = s.current_ip || '-';
      $('p-reg').textContent = s.registered_ip || 'Not registered yet';
      $('p-dns').textContent = s.dns_server || '-';
      if (s.limit_gb > 0) {
        $('p-use-row').hidden = false;
        $('p-use').textContent = fmtBytes(s.used_bytes) + ' / ' + s.limit_gb + ' GB';
      } else {
        $('p-use-row').hidden = true;
      }
      if (s.expires) {
        $('p-exp-row').hidden = false;
        $('p-exp').textContent = s.expires;
      } else {
        $('p-exp-row').hidden = true;
      }
      const badge = $('p-badge');
      const btn = $<HTMLButtonElement>('p-reg-btn');
      if (!s.enabled || s.blocked) {
        badge.className = 'p-badge err';
        badge.textContent = 'Account disabled or over limit';
        btn.disabled = true;
      } else if (s.matched) {
        badge.className = 'p-badge ok';
        badge.textContent = 'Connected · Your IP is active';
        btn.disabled = false;
        btn.textContent = 'Re-register My IP';
      } else {
        badge.className = 'p-badge warn';
        badge.textContent = 'IP changed · Tap below to update';
        btn.disabled = false;
        btn.textContent = 'Register My Current IP';
      }
    } catch (e: any) {
      showMsg(e && e.message ? e.message : String(e), 'err');
      showKeyView();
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
      showMsg('IP ' + r.registered_ip + ' registered successfully.', 'ok');
      await refresh();
    } catch (e: any) {
      showMsg(e && e.message ? e.message : String(e), 'err');
    } finally {
      btn.disabled = false;
    }
  });

  $('p-copy-dns').addEventListener('click', () => {
    const ip = $('p-dns').textContent || '';
    if (!ip || ip === '-') return;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(ip).then(() => showMsg('DNS server IP copied.', 'ok')).catch(() => { /* ignore */ });
      return;
    }
    const ta = document.createElement('textarea');
    ta.value = ip; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    if (document.execCommand('copy')) showMsg('DNS server IP copied.', 'ok');
    ta.remove();
  });
  $('p-refresh').addEventListener('click', () => refresh());
  $('p-forget').addEventListener('click', () => {
    key = '';
    try { localStorage.removeItem(KEY_STORE); } catch { /* ignore */ }
    showMsg('', '');
    showKeyView();
  });

  refresh();
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
else boot();
