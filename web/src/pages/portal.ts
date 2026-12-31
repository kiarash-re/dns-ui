// Standalone client connection PWA (mounted outside the admin panel path).
import { applyI18n, getLang, t, toggleLang } from '../i18n';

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
  try {
    if (!document.execCommand('copy')) window.prompt(t('common.copy'), text);
  } finally { ta.remove(); }
}

interface PortalDNSServer {
  label: string;
  ip: string;
}

interface PortalStatus {
  name: string;
  plan?: string;
  plan_name?: string;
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
  remaining_days?: number | null;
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

function showMsg(message = '', kind: 'ok' | 'err' = 'err', el = $('p-msg')) {
  el.hidden = !message;
  if (!message) {
    el.removeAttribute('data-i18n');
    el.textContent = '';
    return;
  }
  el.setAttribute('data-i18n', message);
  el.textContent = t(message);
  el.className = 'p-msg ' + kind;
}

class RpcError extends Error {
  status: number;
  constructor(status: number, msg: string) { super(msg); this.status = status; }
}

async function post(path: string, key: string, fields: Record<string, string> = {}): Promise<Response> {
  const r = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-DNS-UI': '1' },
    body: JSON.stringify({ ...fields, key }),
  });
  if (!r.ok) throw new RpcError(r.status, r.statusText);
  return r;
}

async function rpc<T>(path: string, key: string, fields?: Record<string, string>): Promise<T> {
  return (await post(path, key, fields)).json();
}

function initTheme() {
  let dark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  const apply = () => document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
  apply();
  $('p-theme').addEventListener('click', () => { dark = !dark; apply(); });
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
    try { key = decodeURIComponent(location.hash.slice(1)).trim(); } catch { key = ''; }
    try { localStorage.setItem(KEY_STORE, key); } catch { /* ignore */ }
    history.replaceState(null, '', location.pathname);
  } else {
    try { key = localStorage.getItem(KEY_STORE) || ''; } catch { /* ignore */ }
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
      resetRow.hidden = false;
      $('p-reset').textContent = fmtReset(s.reset || 'never');
    } else {
      $('p-use').textContent = t('portal.used_unlimited', { used: fmtBytes(used) });
      barWrap.hidden = true;
      resetRow.hidden = true;
    }
    if (s.speed_mbps && s.speed_mbps > 0) {
      speedRow.hidden = false;
      $('p-speed').textContent = s.speed_mbps + ' Mbps';
    } else {
      speedRow.hidden = true;
    }
    $('p-exp').textContent = s.expires || t('common.never');
    const days = s.remaining_days;
    const remaining = $('p-days');
    if (typeof days === 'number' && Number.isInteger(days) && days >= 0) {
      remaining.textContent = days === 0 ? t('portal.expired') :
        t(days === 1 ? 'portal.day_left' : 'portal.days_left', { days: days.toLocaleString(getLang()) });
      remaining.hidden = false;
    } else {
      remaining.textContent = '';
      remaining.hidden = true;
    }
  }

  let account: PortalStatus | null = null;
  let registering = false;
  let session = 0;
  let checkId = 0;
  let lastCheck: PortalCheckResult | null = null;
  const checkButton = $<HTMLButtonElement>('p-check');
  const register = $<HTMLButtonElement>('p-reg-btn');
  const profile = $<HTMLButtonElement>('p-mc-btn');
  const send = $<HTMLButtonElement>('p-report-submit');
  const report = $<HTMLFormElement>('p-report-form');
  let platform: Platform = 'windows';
  let servers: PortalDNSServer[] = [];

  function renderCheck() {
    const badge = $('p-badge');
    const hints = $('p-hints');
    const result = lastCheck;
    hints.textContent = '';
    hints.hidden = true;
    $('p-checked').textContent = '';
    $('p-signals').hidden = !result;
    if (!result) {
      badge.className = 'p-badge warn';
      badge.textContent = t(checkButton.disabled ? 'portal.checking' : 'portal.unavailable');
      return;
    }
    const [label, tone] = states[result.status];
    badge.className = 'p-badge ' + tone;
    badge.textContent = t(label);
    const signal = (id: string, name: string, active: boolean, value?: string) => {
      const el = $(id);
      el.className = active ? 'signal ok' : 'signal';
      el.textContent = name + ' · ' + t(active ? 'portal.active' : 'portal.inactive');
      if (active && value) {
        const node = document.createElement('bdi');
        node.dir = 'ltr';
        node.textContent = value;
        el.appendChild(node);
      }
    };
    signal('p-resolver', t('portal.resolver'), result.dns_active, result.resolver_label);
    signal('p-edge', t('portal.edge'), result.edge_active, result.edge_label);
    signal('p-match', t('portal.registered_ip'), result.ip_matched);
    const time = new Date(result.checked_at).toLocaleTimeString(getLang() === 'fa' ? 'fa-IR' : 'en-US');
    $('p-checked').textContent = t('portal.checked', { time });
    for (const code of result.hints || []) {
      const message = hintKeys.get(code);
      if (!message) continue;
      const item = document.createElement('li');
      item.textContent = t(message);
      hints.appendChild(item);
      hints.hidden = false;
    }
  }

  async function check() {
    const id = ++checkId;
    checkButton.disabled = true;
    lastCheck = null;
    renderCheck();
    try {
      const result = await rpc<PortalCheckResult>('api/check', key);
      if (id === checkId && Object.prototype.hasOwnProperty.call(states, result.status)) lastCheck = result;
    } catch { /* Diagnostics can fail independently of the account request. */ }
    if (id !== checkId) return;
    checkButton.disabled = false;
    renderCheck();
  }
  checkButton.addEventListener('click', check);

  function renderGuide() {
    if (!account) return;
    for (const device of platforms) {
      $('p-guide-' + device).setAttribute('aria-pressed', String(device === platform));
    }
    const apple = (platform === 'ios' || platform === 'macos') &&
      account.enabled && !account.blocked && !!account.mobileconfig_available;
    $('p-mc-wrap').hidden = !apple;
    let guide = guides[platform];
    if (platform === 'ios' && apple) guide = 'portal.guide_ios_profile_body';
    if (platform === 'android' && $('p-dot-val').textContent) guide = 'portal.guide_android_dot_body';
    const ips = servers.map(server => server.ip);
    const command = routerCommand(platform, ips);
    $('p-command').textContent = command;
    $('p-command-wrap').hidden = !command;
    $('p-guide-text').textContent = !ips.length && (platform === 'mikrotik' || platform === 'openwrt')
      ? t('portal.no_dns_servers') : t(guide);
  }

  for (const device of platforms) {
    $('p-guide-' + device).addEventListener('click', () => { platform = device; renderGuide(); });
  }

  profile.addEventListener('click', async () => {
    if (profile.disabled || !account || $('p-mc-wrap').hidden) return;
    const id = session;
    profile.disabled = true;
    showMsg();
    try {
      const response = await post('api/profile.mobileconfig', key);
      const blob = await response.blob();
      if (session !== id || !account.enabled || account.blocked || !account.mobileconfig_available) return;
      const link = document.createElement('a');
      const url = URL.createObjectURL(blob);
      try {
        link.href = url;
        link.download = 'dns-ui-dns.mobileconfig';
        document.body.appendChild(link);
        link.click();
      } finally {
        link.remove();
        // Give the browser time to start reading the profile before releasing it.
        window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
    } catch {
      if (session === id) showMsg('portal.mobileconfig_error');
    } finally {
      if (session === id) profile.disabled = false;
    }
  });

  function enableCopy(button: HTMLElement, value: HTMLElement) {
    button.addEventListener('click', async () => {
      const text = value.textContent;
      if (!text) return;
      await copyText(text);
      button.textContent = t('common.copied');
      window.setTimeout(() => { button.textContent = t('common.copy'); }, 1600);
    });
  }
  enableCopy($('p-command-copy'), $('p-command'));
  enableCopy($('p-doh-copy'), $('p-doh-val'));
  enableCopy($('p-dot-copy'), $('p-dot-val'));

  function renderDNS(s: PortalStatus) {
    servers = (s.dns_servers || []).filter(server => isIP(server.ip));
    if (!servers.length && s.dns_server && isIP(s.dns_server)) servers = [{ ip: s.dns_server, label: '' }];
    const list = $('p-dns-list');
    list.textContent = servers.length ? '' : t('portal.no_dns_servers');
    servers.forEach((server, index) => {
      const row = document.createElement('div');
      row.className = 'readout';
      const data = document.createElement('div');
      const label = document.createElement('small');
      label.textContent = index === 0 ? t('portal.primary_dns') : index === 1 ? t('portal.secondary_dns')
        : server.label || t('portal.dns_server');
      const code = document.createElement('code');
      code.dir = 'ltr';
      code.textContent = server.ip;
      const button = document.createElement('button');
      button.className = 'btn';
      button.textContent = t('common.copy');
      enableCopy(button, code);
      data.appendChild(label);
      data.appendChild(code);
      row.appendChild(data);
      row.appendChild(button);
      list.appendChild(row);
    });
    const doh = s.doh_enabled && s.doh_base ? s.doh_base.replace(/\/+$/, '') + '/' + encodeURIComponent(key) : '';
    const dot = s.dot_enabled && s.dot_domain ? key.toLowerCase() + '.' + s.dot_domain.replace(/^\.+/, '') : '';
    $('p-doh-val').textContent = doh;
    $('p-dot-val').textContent = dot;
    $('p-doh-row').hidden = !doh;
    $('p-dot-row').hidden = !dot;
    $('p-priv-sec').hidden = !doh && !dot;
    renderGuide();
  }

  function renderStatus(s: PortalStatus) {
    $('p-name').textContent = s.name;
    $('p-plan').textContent = s.plan_name || s.plan || '';
    $('p-plan-row').hidden = !$('p-plan').textContent;
    $('p-cur').textContent = s.current_ip || '—';
    $('p-reg').textContent = s.registered_ip || t('portal.not_registered');
    $('p-dev-row').hidden = !s.max_devices || s.max_devices <= 0;
    $('p-dev').textContent = t('portal.devices_value', { active: s.active_devices ?? 0, max: s.max_devices ?? 0 });
    $('p-disabled').hidden = s.enabled && !s.blocked;
    register.disabled = !s.enabled || s.blocked || registering;
    renderDNS(s);
    renderQuota(s);
  }

  function resetReport() {
    report.reset();
    $('p-reported').hidden = true;
    $('p-receipt').textContent = '';
    showMsg('', 'err', $('p-report-error'));
    $<HTMLDetailsElement>('p-report').open = false;
    send.disabled = false;
  }

  function showKeyView() {
    session++;
    checkId++;
    account = null;
    lastCheck = null;
    registering = false;
    platform = 'windows';
    $('v-key').hidden = false;
    $('v-main').hidden = true;
    $('p-dot-val').textContent = '';
    $('p-doh-val').textContent = '';
    profile.disabled = false;
    resetReport();
    $<HTMLInputElement>('k-in').value = '';
    $('k-in').focus();
  }

  async function refresh() {
    if (!key) { showKeyView(); return; }
    const id = session;
    showMsg();
    const go = $<HTMLButtonElement>('k-go');
    go.disabled = true;
    try {
      const status = await rpc<PortalStatus>('api/status', key);
      if (session !== id) return;
      account = status;
      $('v-key').hidden = true;
      $<HTMLInputElement>('k-in').value = '';
      $('v-main').hidden = false;
      renderStatus(status);
      void check();
    } catch (e) {
      if (session !== id) return;
      showMsg('portal.status_error');
      if (!account || (e instanceof RpcError && [401, 403, 404].includes(e.status))) showKeyView();
    } finally { go.disabled = false; }
  }

  langBtn.addEventListener('click', () => {
    toggleLang();
    syncLangBtn();
    if (account) { renderStatus(account); renderCheck(); }
  });

  $('v-key').addEventListener('submit', event => {
    event.preventDefault();
    const value = $<HTMLInputElement>('k-in').value.trim();
    if (!value) return;
    key = value;
    session++;
    try { localStorage.setItem(KEY_STORE, key); } catch { /* private mode */ }
    void refresh();
  });

  register.addEventListener('click', async () => {
    const id = session;
    registering = register.disabled = true;
    showMsg();
    try {
      await rpc('api/register', key);
      if (session !== id) return;
      await refresh();
      if (session === id && $('p-msg').hidden) showMsg('portal.registered', 'ok');
    } catch {
      if (session === id) showMsg('portal.register_error');
    } finally {
      if (session === id) {
        registering = false;
        register.disabled = !account?.enabled || account.blocked;
      }
    }
  });

  report.addEventListener('submit', async event => {
    event.preventDefault();
    if (send.disabled || !account) return;
    const id = session;
    const error = $('p-report-error');
    error.hidden = true;
    $('p-reported').hidden = true;
    const domain = $<HTMLInputElement>('p-domain').value.trim().toLowerCase();
    const symptom = $<HTMLSelectElement>('p-symptom').value;
    const device = $<HTMLSelectElement>('p-device').value;
    const note = $<HTMLTextAreaElement>('p-note').value.trim();
    if (!validDomain(domain)) return showMsg('portal.invalid_domain', 'err', error);
    if (!symptom || !device || note.length > 400 || note.includes(key)) {
      return showMsg('portal.invalid_report', 'err', error);
    }
    send.disabled = true;
    try {
      const result = await rpc<PortalReportResponse>('api/report', key, { domain, symptom, device, note });
      if (id !== session) return;
      if (!result.receipt) throw new Error();
      report.reset();
      $('p-receipt').textContent = result.receipt;
      $('p-reported').hidden = false;
    } catch (e) {
      if (id !== session) return;
      showMsg(e instanceof RpcError && e.status === 429 ? 'portal.rate_limit' : 'portal.report_error', 'err', error);
    } finally {
      if (session === id) send.disabled = false;
    }
  });

  $('p-refresh').addEventListener('click', refresh);
  $('p-forget').addEventListener('click', () => {
    key = '';
    try { localStorage.removeItem(KEY_STORE); } catch { /* private mode */ }
    showMsg();
    showKeyView();
  });
  void refresh();
}

interface PortalCheckResult {
  status: 'connected' | 'partial' | 'not_detected';
  ip_matched: boolean;
  dns_active: boolean;
  edge_active: boolean;
  resolver_label?: string;
  edge_label?: string;
  checked_at: number;
  hints: string[];
}

interface PortalReportResponse {
  receipt: string;
  status: string;
  domain: string;
  deduplicated?: boolean;
}

const states = {
  connected: ['portal.connected', 'ok'],
  partial: ['portal.partial', 'warn'],
  not_detected: ['portal.not_detected', 'err'],
};
const hintKeys = new Map([
  ['ip_not_registered', 'portal.hint_ip'],
  ['no_recent_dns_queries', 'portal.hint_dns'],
  ['dns_active_no_proxied_traffic', 'portal.hint_edge'],
  ['account_disabled', 'portal.hint_disabled'],
  ['account_expired', 'portal.hint_expired'],
  ['quota_exceeded', 'portal.hint_quota'],
  ['all_good', 'portal.hint_ok'],
]);

const platforms = ['windows', 'macos', 'android', 'ios', 'ps5', 'xbox', 'mikrotik', 'openwrt'] as const;
type Platform = typeof platforms[number];
const guides: Record<Platform, string> = {
  windows: 'portal.guide_win_body',
  macos: 'portal.guide_macos_body',
  android: 'portal.guide_android_body',
  ios: 'portal.guide_ios_body',
  ps5: 'portal.guide_ps5_body',
  xbox: 'portal.guide_xbox_body',
  mikrotik: 'portal.guide_mikrotik_body',
  openwrt: 'portal.guide_openwrt_body',
};

// Only literal IPs may become part of a command copied into a router shell.
function isIP(ip: string): boolean {
  if (!/^[\da-f:.]+$/i.test(ip)) return false;
  try {
    if (ip.includes(':')) return !!new URL('http://[' + ip + ']/').hostname;
    return /^\d+(?:\.\d+){3}$/.test(ip) && new URL('http://' + ip).hostname === ip;
  } catch { return false; }
}

function routerCommand(platform: Platform, ips: string[]): string {
  if (!ips.length) return '';
  if (platform === 'mikrotik') return '/ip dns set servers=' + ips.join(',');
  if (platform === 'openwrt') return [
    "uci set network.wan.peerdns='0'",
    'uci -q delete network.wan.dns',
    ...ips.map(ip => "uci add_list network.wan.dns='" + ip + "'"),
    'uci commit network',
    '/etc/init.d/network reload',
  ].join('\n');
  return '';
}

function validDomain(domain: string): boolean {
  const labels = domain.split('.');
  return domain.length <= 253 && labels.length >= 2 &&
    !/\.(?:\d+|localhost|local|internal|onion|arpa|lan)$/.test(domain) &&
    labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
else boot();
