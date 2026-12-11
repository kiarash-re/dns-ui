// Standalone client IP self-registration PWA (mounted outside the admin panel path).
import { applyI18n, getLang, t, toggleLang } from '../i18n';

const KEY_STORE = 'dns-ui-connect-key';

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

function esc(s: unknown): string {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function fmtBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) n = 0;
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return (i === 0 ? Math.round(n) : n.toFixed(1)) + ' ' + u[i];
}

function fmtReset(r: string): string {
  switch ((r || '').toLowerCase()) {
    case 'month': return t('portal.reset_month');
    case 'week': return t('portal.reset_week');
    case 'day': return t('portal.reset_day');
    case 'never': case '': return t('common.never');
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
  doh_base?: string;
  dot_domain?: string;
  doh_enabled?: boolean;
  dot_enabled?: boolean;
  mobileconfig_available?: boolean;
  max_devices?: number;
  active_devices?: number;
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
  applyI18n();
  const langBtn = $('p-lang');
  const syncLangBtn = () => { langBtn.textContent = getLang() === 'fa' ? 'EN' : 'فارسی'; };
  syncLangBtn();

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

  let lastStatus: PortalStatus | null = null;
  let currentDohUrl = '';
  let currentDotHost = '';

  function showKeyView() {
    $('v-key').hidden = false;
    $('v-main').hidden = true;
    $<HTMLInputElement>('k-in').value = '';
    $<HTMLInputElement>('k-in').focus();
  }

  function renderDNSServers(servers: PortalDNSServer[], fallbackIP?: string): string {
    const list = $('p-dns-list');
    list.innerHTML = '';
    const items: PortalDNSServer[] = servers && servers.length
      ? servers
      : (fallbackIP ? [{ label: t('portal.primary_dns'), ip: fallbackIP }] : []);
    const ipsSummary = items.map(s => s.ip).filter(Boolean).slice(0, 2).join(' / ') || t('portal.dns_fallback');
    if (!items.length) {
      const empty = document.createElement('div');
      empty.className = 'p-empty';
      empty.textContent = t('portal.no_dns_servers');
      list.appendChild(empty);
      return ipsSummary;
    }
    const makeRow = (label: string, ip: string) => {
      const row = document.createElement('div');
      row.className = 'p-row';
      const lbl = document.createElement('span');
      lbl.textContent = label;
      const val = document.createElement('div');
      val.className = 'p-dns-val';
      const b = document.createElement('b');
      b.className = 'ltr';
      b.textContent = ip;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn p-copy';
      btn.textContent = t('common.copy');
      btn.addEventListener('click', async () => {
        await copyText(ip);
        showMsg(t('portal.msg_copied', { label: label + ' (' + ip + ')' }), 'ok');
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
      wrap.appendChild(makeRow(srv.label || t('portal.dns_server'), srv.ip));
      if (srv.ip6) {
        wrap.appendChild(makeRow((srv.label || 'DNS') + ' (IPv6)', srv.ip6));
      }
      list.appendChild(wrap);
    }
    return ipsSummary;
  }

  function renderPrivateDNS(s: PortalStatus) {
    const sec = $('p-priv-sec');
    const hasDoh = !!(s.doh_enabled && s.doh_base);
    const hasDot = !!(s.dot_enabled && s.dot_domain);
    const hasMc = !!s.mobileconfig_available;
    if (!hasDoh && !hasDot) {
      sec.hidden = true;
      currentDohUrl = '';
      currentDotHost = '';
      return;
    }
    sec.hidden = false;

    const dohRow = $('p-doh-row');
    if (hasDoh && s.doh_base) {
      const base = s.doh_base.replace(/\/+$/, '');
      currentDohUrl = base + '/' + encodeURIComponent(key);
      $('p-doh-val').textContent = currentDohUrl;
      dohRow.hidden = false;
    } else {
      currentDohUrl = '';
      dohRow.hidden = true;
    }

    const dotRow = $('p-dot-row');
    if (hasDot && s.dot_domain) {
      currentDotHost = key.toLowerCase() + '.' + s.dot_domain.replace(/^\.+/, '');
      $('p-dot-val').textContent = currentDotHost;
      dotRow.hidden = false;
    } else {
      currentDotHost = '';
      dotRow.hidden = true;
    }

    const mcWrap = $('p-mc-wrap');
    const mcBtn = $<HTMLAnchorElement>('p-mc-btn');
    if (hasMc) {
      mcBtn.href = 'api/profile.mobileconfig?key=' + encodeURIComponent(key);
      mcWrap.hidden = false;
      mcWrap.style.display = 'flex';
    } else {
      mcWrap.hidden = true;
      mcWrap.style.display = 'none';
    }
  }

  function renderGuides(s: PortalStatus, ipsSummary: string) {
    const body = $('p-guides-body');
    const dnsCode = '<code class="ltr">' + esc(ipsSummary) + '</code>';
    const dotCode = currentDotHost ? '<code class="ltr">' + esc(currentDotHost) + '</code>' : '';
    const iosText = s.mobileconfig_available
      ? t('portal.guide_ios_profile_body', { dns: '__DNS__' }).replace('__DNS__', dnsCode)
      : t('portal.guide_ios_body', { dns: '__DNS__' }).replace('__DNS__', dnsCode);
    const androidText = dotCode
      ? t('portal.guide_android_dot_body', { dot: '__DOT__', dns: '__DNS__' }).replace('__DOT__', dotCode).replace('__DNS__', dnsCode)
      : t('portal.guide_android_body', { dns: '__DNS__' }).replace('__DNS__', dnsCode);
    const winText = t('portal.guide_win_body', { dns: '__DNS__' }).replace('__DNS__', dnsCode);
    const consoleText = t('portal.guide_console_body', { dns: '__DNS__' }).replace('__DNS__', dnsCode);

    body.innerHTML = ''
      + '<div class="p-guide"><b>' + esc(t('portal.guide_ios_title')) + '</b><p>' + iosText + '</p></div>'
      + '<div class="p-guide"><b>' + esc(t('portal.guide_android_title')) + '</b><p>' + androidText + '</p></div>'
      + '<div class="p-guide"><b>' + esc(t('portal.guide_win_title')) + '</b><p>' + winText + '</p></div>'
      + '<div class="p-guide"><b>' + esc(t('portal.guide_console_title')) + '</b><p>' + consoleText + '</p></div>';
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
      $('p-rem').textContent = t('portal.remaining', { rem: fmtBytes(rem) });
      $('p-pct').textContent = Math.round(pct) + '%';
      const fill = $('p-bar-fill');
      fill.style.width = pct.toFixed(1) + '%';
      fill.className = 'p-bar-fill' + (pct >= 95 ? ' err' : pct >= 80 ? ' warn' : '');
      barWrap.hidden = false;
      barWrap.style.display = 'flex';
      resetRow.hidden = false;
      $('p-reset').textContent = fmtReset(s.reset || 'never');
    } else {
      $('p-use').textContent = t('portal.used_unlimited', { used: fmtBytes(used) });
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
    $('p-exp').textContent = s.expires || t('common.never');
  }

  let accountDisabled = false;
  let authenticated = false;

  function renderStatus(s: PortalStatus) {
    lastStatus = s;
    $('p-name').textContent = s.name;
    $('p-cur').textContent = s.current_ip || '-';
    $('p-reg').textContent = s.registered_ip || t('portal.not_registered');

    const devRow = $('p-dev-row');
    if (typeof s.max_devices === 'number' && s.max_devices > 0) {
      devRow.hidden = false;
      $('p-dev').textContent = t('portal.devices_value', {
        active: s.active_devices ?? 0,
        max: s.max_devices,
      });
    } else {
      devRow.hidden = true;
    }

    const ipsSummary = renderDNSServers(s.dns_servers || [], s.dns_server);
    renderPrivateDNS(s);
    renderGuides(s, ipsSummary);
    renderQuota(s);

    const badge = $('p-badge');
    const btn = $<HTMLButtonElement>('p-reg-btn');
    if (!s.enabled || s.blocked) {
      accountDisabled = true;
      badge.className = 'p-badge err';
      badge.textContent = t('portal.status_disabled');
      btn.disabled = true;
    } else if (s.matched) {
      accountDisabled = false;
      badge.className = 'p-badge ok';
      badge.textContent = t('portal.status_connected');
      btn.disabled = false;
      btn.textContent = t('portal.btn_reregister');
    } else {
      accountDisabled = false;
      badge.className = 'p-badge warn';
      badge.textContent = t('portal.status_changed');
      btn.disabled = false;
      btn.textContent = t('portal.btn_register_current');
    }
  }

  async function refresh(keepMsg = false) {
    if (!key) { authenticated = false; lastStatus = null; showKeyView(); return; }
    if (!keepMsg) showMsg('', '');
    try {
      const s = await rpc<PortalStatus>('api/status', key);
      authenticated = true;
      $('v-key').hidden = true;
      $('v-main').hidden = false;
      renderStatus(s);
    } catch (e: any) {
      const msg = e && e.message ? e.message : String(e);
      showMsg(msg, 'err');
      const authErr = e instanceof RpcError && (e.status === 401 || e.status === 403 || e.status === 404);
      if (!authenticated || authErr) {
        authenticated = false;
        lastStatus = null;
        showKeyView();
      }
    }
  }

  langBtn.addEventListener('click', () => {
    toggleLang();
    syncLangBtn();
    applyI18n();
    if (lastStatus) renderStatus(lastStatus);
  });

  $('p-doh-copy').addEventListener('click', async () => {
    if (!currentDohUrl) return;
    await copyText(currentDohUrl);
    showMsg(t('portal.msg_copied', { label: t('portal.doh_url') }), 'ok');
  });

  $('p-dot-copy').addEventListener('click', async () => {
    if (!currentDotHost) return;
    await copyText(currentDotHost);
    showMsg(t('portal.msg_copied', { label: t('portal.dot_host') }), 'ok');
  });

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
      showMsg(t('portal.msg_registered', { ip: r.registered_ip }), 'ok');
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
    lastStatus = null;
    try { localStorage.removeItem(KEY_STORE); } catch { /* ignore */ }
    showMsg('', '');
    showKeyView();
  });

  refresh();
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
else boot();
