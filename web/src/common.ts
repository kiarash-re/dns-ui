// Shared code for every DNS-UI page: API calls, the rail and top bar, theme and theme editor,
// modals, toasts, paging and small formatters.
import { SPRITE } from './sprite';
import { applyI18n, getLang, t, toggleLang } from './i18n';

// ---------- API ----------

export class ApiError extends Error {
  status: number;
  data?: any;
  constructor(status: number, msg: string, data?: any) { super(msg); this.status = status; this.data = data; }
}

/** Calls api/v1/<path> (relative to the panel path). Throws ApiError with the server message. */
export async function api<T = any>(method: string, path: string, body?: unknown): Promise<T> {
  const init: RequestInit = { method, headers: { 'X-DNS-UI': '1' }, credentials: 'same-origin' };
  if (body instanceof FormData) init.body = body;
  else if (body !== undefined) {
    (init.headers as Record<string, string>)['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const r = await fetch('api/v1/' + path, init);
  if (r.status === 401 && !location.pathname.endsWith('/login')) {
    location.href = 'login';
    throw new ApiError(401, 'sign in first');
  }
  const text = await r.text();
  let data: any = null;
  try { data = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
  if (!r.ok) throw new ApiError(r.status, (data && data.error) || text || r.statusText, data);
  return data as T;
}

export const get = <T = any>(p: string) => api<T>('GET', p);
export const post = <T = any>(p: string, b?: unknown) => api<T>('POST', p, b ?? {});
export const put = <T = any>(p: string, b?: unknown) => api<T>('PUT', p, b ?? {});
export const patch = <T = any>(p: string, b?: unknown) => api<T>('PATCH', p, b ?? {});
export const del = <T = any>(p: string) => api<T>('DELETE', p);

// ---------- small helpers ----------

export const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
export function esc(s: unknown): string {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
export function icon(id: string, cls = ''): string { return '<svg class="icon ' + cls + '"><use href="#' + id + '"></use></svg>'; }
export const fmt = (n: number) => Math.round(n).toLocaleString('en-US');

/** 1234 -> 1.2k, 1234567 -> 1.2M */
export function short(n: number): string {
  if (n >= 1e9) return (n / 1e9).toFixed(n >= 1e10 ? 0 : 1) + 'B';
  if (n >= 1e6) return (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + 'M';
  if (n >= 1e3) return (n / 1e3).toFixed(n >= 1e4 ? 0 : 1) + 'k';
  return String(Math.round(n));
}

export function bytes(n: number, digits = 1): string {
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return (i === 0 ? String(Math.round(n)) : n.toFixed(n >= 100 ? 0 : digits)) + ' ' + u[i];
}

/** compact bytes for tight cells: 1.4T, 980G */
export function bytesShort(n: number): string {
  const u = ['B', 'K', 'M', 'G', 'T', 'P'];
  let i = 0;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return (n >= 100 || i === 0 ? Math.round(n) : n.toFixed(1)) + u[i];
}

export function duration(sec: number): string {
  sec = Math.max(0, Math.floor(sec));
  const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
  if (d) return d + ' d ' + h + ' h';
  if (h) return h + ' h ' + m + ' min';
  if (m) return m + ' min';
  return sec + ' s';
}

export function ago(unix: number): string {
  if (!unix) return 'never';
  const s = Date.now() / 1000 - unix;
  if (s < 5) return 'just now';
  if (s < 60) return Math.floor(s) + ' s ago';
  if (s < 3600) return Math.floor(s / 60) + ' min ago';
  if (s < 86400) return Math.floor(s / 3600) + ' h ago';
  return Math.floor(s / 86400) + ' d ago';
}

const p2 = (x: number) => (x < 10 ? '0' : '') + x;
export function clock(ms: number): string { const d = new Date(ms); return p2(d.getHours()) + ':' + p2(d.getMinutes()) + ':' + p2(d.getSeconds()); }
export function dateTime(ms: number): string { const d = new Date(ms); return d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()) + ' ' + p2(d.getHours()) + ':' + p2(d.getMinutes()); }
export function dateOnly(unix: number): string { const d = new Date(unix * 1000); return d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()); }

// ---------- countries and flags (flag-icons, country from geoip.dat) ----------

let regionNames: Intl.DisplayNames | null = null;
try { regionNames = new Intl.DisplayNames(['en'], { type: 'region' }); } catch { /* old browser */ }
export function countryName(cc: string): string {
  if (!cc) return 'Unknown';
  try { return (regionNames && regionNames.of(cc.toUpperCase())) || cc; } catch { return cc; }
}
export function flag(cc: string): string {
  if (!cc || !/^[A-Za-z]{2}$/.test(cc)) return '';
  const name = esc(countryName(cc));
  return '<img class="flag" src="assets/flags/' + cc.toLowerCase() + '.svg" alt="" title="' + name + '" loading="lazy">';
}
/** country cell: flag plus code, full name on hover */
export function country(cc: string): string {
  if (!cc) return '<span class="cc dim">-</span>';
  return '<span class="cc" title="' + esc(countryName(cc)) + '">' + flag(cc) + esc(cc) + '</span>';
}

// ---------- status (top bar) ----------

export interface Me {
  id: number;
  username: string;
  role?: string;
  enabled?: boolean;
  max_clients?: number;
  max_traffic_gb?: number;
  allowed_group_ids?: number[];
  totp?: boolean;
  theme?: (Style & { mode?: string }) | null;
}
export let me: Me | null = null;
export function currentUser(): Me | null { return me; }
// The server accepts an explicitly empty role on legacy administrator profiles.
export function isSuperadmin(): boolean { return me?.role === '' || me?.role === 'superadmin'; }

export interface Status {
  version: string; latest: string; update: boolean; whitelist: boolean; general_revision: string; host: string; arch: string;
  nodes: { total: number; ok: number; warn: number; down: number };
  dns: { running: boolean; since: number }; time: number;
}
export let status: Status | null = null;

const NAV = [
  ['work', [
    ['overview', 'i-grid', './'],
    ['services', 'i-grid', './?view=services'],
    ['domains', 'i-globe', './?view=domains'],
    ['clients', 'i-users', 'clients'],
  ]],
  ['network', [
    ['resolvers', 'i-globe', 'nodes?role=dns'],
    ['edges', 'i-server', 'nodes?role=edge'],
    ['routing', 'i-globe', 'dns'],
    ['xray', 'i-zap', 'xray'],
    ['wattunnel', 'i-wattunnel', 'wattunnel'],
  ]],
  ['monitor', [
    ['live', 'i-activity', 'dns#monitoring'],
    ['analytics', 'i-activity', 'analytics'],
    ['logs', 'i-file', 'logs'],
  ]],
  ['operations', [
    ['automation', 'i-activity', 'automation'],
    ['federation', 'i-server', 'federation'],
    ['alerts', 'i-send', 'settings#alerts'],
    ['settings', 'i-sliders', 'settings'],
    ['api', 'i-terminal', 'api-docs'],
  ]],
] as const;

const WATTUNNEL_ICON = '<symbol id="i-wattunnel" viewBox="0 0 24 24"><path d="M4 17a8 8 0 0 1 16 0"/><path d="M7.5 17a4.5 4.5 0 0 1 9 0"/><path d="M2.5 17h19"/><circle cx="12" cy="17" r="1.5" fill="currentColor" stroke="none"/></symbol>';

function injectSprite() {
  const d = document.createElement('div');
  d.innerHTML = '<svg style="position:absolute;width:0;height:0;overflow:hidden" aria-hidden="true"><defs>' + SPRITE + WATTUNNEL_ICON + '</defs></svg>';
  document.body.insertBefore(d.firstChild!, document.body.firstChild);
}

export function renderRail() {
  const el = document.querySelector<HTMLElement>('[data-rail]');
  if (!el) return;
  const view = new URLSearchParams(location.search).get("view");
  const currentPage = el.getAttribute('data-rail');
  const nodeRole = new URLSearchParams(location.search).get("role");
  const active = currentPage === 'settings' && location.hash === '#alerts' ? 'alerts'
    : currentPage === 'nodes' ? (nodeRole === 'dns' ? 'resolvers' : nodeRole === 'edge' ? 'edges' : 'nodes')
    : currentPage === 'dns' ? (['#monitoring','#packetway-monitoring'].includes(location.hash) ? 'live' : 'routing')
    : currentPage === 'overview' && isSuperadmin() && (view === 'services' || view === 'domains') ? view : currentPage;
  let h = '<div class="brand"><svg class="logo" viewBox="0 0 48 48" aria-hidden="true"><use href="#logo"></use></svg><span>DNS-UI</span></div><nav class="rail-nav" aria-label="Primary">';
  const superAdmin = isSuperadmin();
  for (const [section, entries] of NAV) {
    const visible = entries.filter(([key]) => superAdmin || ['overview', 'clients', 'settings', 'api'].includes(key));
    if (!visible.length) continue;
    h += '<span class="workspace-group">' + esc(t('workspace.' + section)) + '</span>';
    for (const [key, symbol, href] of visible) {
      const current = key === active ? ' is-active" aria-current="page' : '';
      h += '<a href="' + href + '" class="rail-item' + current + '">' + icon(symbol, 'icon-20') + '<span>' + esc(t('nav.' + key)) + '</span></a>';
    }
  }
  h += '</nav><div class="rail-spacer"></div>'
    + '<button type="button" class="rail-theme" data-theme-toggle aria-label="' + esc(t('nav.theme_aria')) + '"><span class="tsw"><i>' + icon('i-sun', 'icon-14 i-sun') + icon('i-moon', 'icon-14 i-moon') + '</i></span><span>' + esc(t('nav.theme')) + '</span></button>'
    + '<button type="button" class="rail-item rail-style" data-style-open aria-label="' + esc(t('nav.style_aria')) + '">' + icon('i-palette', 'icon-20') + '<span>' + esc(t('nav.style')) + '</span></button>'
    + '<a href="#" class="rail-item" data-logout title="' + esc(t('nav.logout_title')) + '">' + icon('i-lock', 'icon-20') + '<span>' + esc(t('nav.logout')) + '</span></a>';
  el.classList.add('rail');
  const previous = el.querySelector<HTMLElement>(':focus');
  const index = previous ? Array.from(el.querySelectorAll('a,button')).indexOf(previous) : -1;
  const nav = el.querySelector('nav');
  const horizontal = nav?.scrollLeft || 0;
  const scroll = el.scrollTop;
  el.innerHTML = h;
  el.scrollTop = scroll;
  el.querySelector('nav')!.scrollLeft = horizontal;
  if (index >= 0) el.querySelectorAll<HTMLElement>('a,button')[index]?.focus({ preventScroll: true });
}

export function renderTopbar() {
  const el = document.querySelector<HTMLElement>('[data-topbar]');
  if (!el) return;
  el.classList.add('topbar');
  const s = status;
  let nodes = '';
  if (s && s.nodes.total > 0) {
    const bad = s.nodes.total - s.nodes.ok;
    nodes = bad === 0
      ? '<span class="pill pill--ok"><span class="dot dot--ok dot--live"></span>' + esc(s.nodes.total === 1 ? t('top.healthy_one') : t('top.healthy_all', { total: s.nodes.total })) + '</span>'
      : '<a class="pill ' + (s.nodes.down ? 'pill--error' : 'pill--warn') + '" href="nodes" style="text-decoration:none"><span class="dot ' + (s.nodes.down ? 'dot--error' : 'dot--warn') + ' dot--live"></span>' + esc(t('top.healthy_partial', { ok: s.nodes.ok, total: s.nodes.total })) + '</a>';
  }
  const superAdmin = isSuperadmin();
  const langLabel = getLang() === 'fa' ? 'EN' : 'فارسی';
  const focused = el.querySelector(':focus')?.getAttributeNames().find(name => name.startsWith('data-'));
  el.innerHTML = '<div class="topbar-inner">'
    + '<span class="chip">' + icon('i-server', 'icon-16') + esc(s ? s.host : '') + '</span>'
    + (superAdmin ? nodes : '')
    + (s && superAdmin ? '<button type="button" class="pill pill-btn ' + (s.whitelist ? 'pill--accent' : 'pill--warn') + '" data-mode-toggle title="' + esc(t(s.whitelist ? 'top.switch_to_public' : 'top.switch_to_whitelist')) + '">'
      + (s.whitelist ? icon('i-shield', 'icon-14') + esc(t('top.whitelist')) : icon('i-globe', 'icon-14') + esc(t('top.public'))) + '</button>' : '')
    + (s && superAdmin ? (s.update
      ? '<a class="pill pill--update" href="settings#update" title="' + esc(t('top.update_to', { version: s.latest })) + '"><span class="dot dot--live"></span>' + esc(t('top.update_to', { version: s.latest })) + '</a>'
      : '<a class="pill pill--off" href="settings#update" style="text-decoration:none" title="' + esc(t('top.up_to_date')) + '">' + esc(s.version) + '</a>') : '')
    + '<span class="topbar-spacer"></span>'
    + (me ? '<button type="button" class="pill pill-btn" data-workspace-search aria-label="' + esc(t('common.search')) + '" aria-keyshortcuts="Control+k Meta+k">' + icon('i-search', 'icon-16') + '<span>' + esc(t('common.search')) + '</span><kbd dir="ltr">⌘ K</kbd></button>' : '')
    + '<button type="button" class="pill pill-btn pill--off" data-lang-toggle title="' + esc(t('top.lang_title')) + '">' + langLabel + '</button>'
    + '<button type="button" class="round-btn m-only" data-style-open aria-label="' + esc(t('nav.style_aria')) + '">' + icon('i-palette', 'icon-16') + '</button>'
    + '<button type="button" class="round-btn m-only" data-theme-toggle aria-label="' + esc(t('nav.theme_aria')) + '">' + icon('i-sun', 'icon-16 i-sun') + icon('i-moon', 'icon-16 i-moon') + '</button>'
    + '</div>';
  if (focused) el.querySelector<HTMLElement>('[' + focused + ']')?.focus({ preventScroll: true });
}

const STATUS_KEY = 'dns-ui-status';
export async function refreshStatus(): Promise<Status | null> {
  try {
    status = await get<Status>('status');
    try { sessionStorage.setItem(STATUS_KEY, JSON.stringify(status)); } catch { /* private mode */ }
    renderRail();
    renderTopbar();
  } catch { /* keep the old one */ }
  return status;
}
function cachedStatus(): Status | null {
  try { return JSON.parse(sessionStorage.getItem(STATUS_KEY) || 'null'); } catch { return null; }
}

/** whitelist or public mode, switched from the top bar pill (and the Clients page) */
async function toggleMode() {
  if (!status) return;
  const toPublic = status.whitelist, revision = status.general_revision;
  let none = false;
  if (!toPublic) { try { none = (await get<unknown[]>('clients')).length === 0; } catch { /* ask anyway */ } }
  const ok = await confirmBox(toPublic ? 'Switch to public mode?' : 'Switch to whitelist mode?',
    toPublic
      ? 'Anyone who can reach this server can use the resolver. Client limits stop applying; the limit per IP in Settings &gt; General applies to everyone.'
      : 'Only the IPs on the Clients page can use the resolver, each with its own limits.' + (none ? ' <b>You have no clients yet</b>, so nobody can use it until you add one.' : ''),
    toPublic ? 'Switch to public' : 'Switch to whitelist', toPublic);
  if (!ok) return;
  try {
    await put('settings/general', { whitelist: !toPublic, general_revision: revision });
    await refreshStatus();
    toast(toPublic ? 'Public mode is on' : 'Whitelist mode is on');
    setTimeout(() => location.reload(), 600);
  } catch (e) { fail(e); }
}

// ---------- theme and theme editor (stored per admin in the database) ----------

const docEl = document.documentElement;
const SKEY = 'dns-ui-style';
interface Style { accent: string; l7: string; l4: string; bgDark: string; bgLight: string; text: number; rail: number; mode?: string }
const SDEF: Style = { accent: '', l7: '', l4: '', bgDark: 'graphite', bgLight: 'paper', text: 100, rail: 140 };
let style: Style = (() => { try { return Object.assign({}, SDEF, JSON.parse(localStorage.getItem(SKEY) || '{}')); } catch { return Object.assign({}, SDEF); } })();
const ACCENTS: [string, string, string][] = [['', 'Blue', '#2563eb'], ['#4f46e5', 'Indigo', '#4f46e5'], ['#7c3aed', 'Violet', '#7c3aed'], ['#db2777', 'Pink', '#db2777'], ['#ea580c', 'Orange', '#ea580c'], ['#d97706', 'Amber', '#d97706'], ['#475569', 'Slate', '#475569']];
type Bg = [string, string, string, Record<string, string> | null];
const BGS: { dark: Bg[]; light: Bg[] } = {
  dark: [['graphite', 'Graphite', '#0c0c0d', null], ['black', 'Black', '#000000', { bg: '#000000', surface: '#0e0e0f', 'surface-2': '#17171a', border: '#232326', 'border-strong': '#333338' }],
    ['midnight', 'Midnight', '#0a0f1c', { bg: '#0a0f1c', surface: '#111827', 'surface-2': '#182236', border: '#26324a', 'border-strong': '#35435f' }]],
  light: [['paper', 'Paper', '#f4f6f8', null], ['white', 'White', '#ffffff', { bg: '#ffffff', surface: '#ffffff', 'surface-2': '#f3f4f6', border: '#e5e7eb', 'border-strong': '#d1d5db' }],
    ['warm', 'Warm', '#f6f3ee', { bg: '#f6f3ee', surface: '#fffdf9', 'surface-2': '#eee9e1', border: '#e4ddd2', 'border-strong': '#d3c9ba' }]],
};
function savedMode(): string { try { return localStorage.getItem('dns-ui-theme') || 'system'; } catch { return 'system'; } }
function effectiveTheme(): string {
  const m = savedMode();
  if (m === 'light' || m === 'dark') return m;
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}
function applyStyle() {
  const st = docEl.style, dark = effectiveTheme() === 'dark';
  docEl.setAttribute('data-theme', dark ? 'dark' : 'light');
  ['--accent', '--accent-strong', '--accent-weak', '--s2', '--s3', '--bg', '--surface', '--surface-2', '--border', '--border-strong'].forEach(k => st.removeProperty(k));
  if (style.accent) {
    st.setProperty('--accent-strong', style.accent);
    st.setProperty('--accent', dark ? 'color-mix(in srgb,' + style.accent + ' 62%,white)' : style.accent);
    st.setProperty('--accent-weak', 'color-mix(in srgb,' + style.accent + ' ' + (dark ? 20 : 11) + '%,transparent)');
  }
  if (style.l7) st.setProperty('--s2', style.l7);
  if (style.l4) st.setProperty('--s3', style.l4);
  const bg = (dark ? BGS.dark : BGS.light).filter(b => b[0] === (dark ? style.bgDark : style.bgLight))[0];
  if (bg && bg[3]) for (const k of Object.keys(bg[3])) st.setProperty('--' + k, bg[3][k]);
  st.setProperty('--fs', (1.1 * style.text / 100).toFixed(3));
  st.setProperty('--rail-zoom', (style.rail / 100).toFixed(3));
}
applyStyle(); // as early as possible: the first paint already has the admin's look
window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => { if (savedMode() === 'system') applyStyle(); });

let saveTimer = 0;
function saveStyle(sizeChanged = false) {
  const full = Object.assign({}, style, { mode: savedMode() });
  try { localStorage.setItem(SKEY, JSON.stringify(style)); } catch { /* private mode */ }
  applyStyle();
  clearTimeout(saveTimer);
  saveTimer = window.setTimeout(() => {
    put('ui/theme', full).then(() => {
      const sv = document.querySelector('[data-saved]');
      if (sv) { sv.classList.remove('flash'); void (sv as HTMLElement).offsetWidth; sv.classList.add('flash'); }
    }).catch(() => { /* signed out */ });
  }, 400);
  if (sizeChanged) setTimeout(() => window.dispatchEvent(new Event('resize')), 120);
}
function setMode(v: string) {
  try { if (v === 'system') localStorage.removeItem('dns-ui-theme'); else localStorage.setItem('dns-ui-theme', v); } catch { /* ignore */ }
  docEl.classList.add('theme-anim');
  applyStyle();
  setTimeout(() => docEl.classList.remove('theme-anim'), 350);
  saveStyle();
}
/** loads the admin's profile and theme from the database (after sign-in on a new browser) */
async function loadTheme() {
  try {
    const profile = document.querySelector<HTMLMetaElement>('meta[name="dns-ui-profile"]');
    const res: Me = profile ? JSON.parse(profile.content) : await get<Me>('me');
    me = res;
    renderRail();
    renderTopbar();
    if (res && res.theme) {
      const th = res.theme;
      if (th.mode) { try { if (th.mode === 'system') localStorage.removeItem('dns-ui-theme'); else localStorage.setItem('dns-ui-theme', th.mode); } catch { /* ignore */ } }
      delete th.mode;
      style = Object.assign({}, SDEF, th);
      try { localStorage.setItem(SKEY, JSON.stringify(style)); } catch { /* ignore */ }
      applyStyle();
    }
  } catch { /* not signed in */ }
}
function cssVar(k: string) { return getComputedStyle(docEl).getPropertyValue(k).trim(); }
function toHex(c: string): string {
  const d = document.createElement('div'); d.style.color = c; document.body.appendChild(d);
  const m = getComputedStyle(d).color.match(/\d+/g); d.remove();
  return m ? '#' + m.slice(0, 3).map(x => (+x < 16 ? '0' : '') + (+x).toString(16)).join('') : '#000000';
}
function drawEditor() {
  const el = $('te'); if (!el || el.hidden) return;
  const dark = effectiveTheme() === 'dark', mode = savedMode();
  const sw = (list: [string, string, string, ...unknown[]][], cur: string, key: string) => list.map(a => '<button type="button" class="te-sw' + (cur === a[0] ? ' on' : '') + '" data-k="' + key + '" data-v="' + a[0] + '" title="' + a[1] + '" style="background:' + a[2] + '"></button>').join('');
  el.innerHTML = '<div class="te-h"><b>Theme</b><button type="button" class="icon-btn" data-te-close aria-label="Close">' + icon('i-x', 'icon-16') + '</button></div>'
    + '<div class="te-sec"><label>Mode</label><div class="radios te-mode">' + [['light', 'Light'], ['dark', 'Dark'], ['system', 'System']].map(m => '<button type="button" data-mode="' + m[0] + '"' + (mode === m[0] ? ' class="on"' : '') + '>' + m[1] + '</button>').join('') + '</div></div>'
    + '<div class="te-sec"><label>Highlight colour</label><div class="te-sws">' + sw(ACCENTS, style.accent, 'accent')
    + '<label class="te-sw te-custom' + (style.accent && !ACCENTS.some(a => a[0] === style.accent) ? ' on' : '') + '" title="Custom colour"><input type="color" data-k="accent" value="' + (style.accent || '#2563eb') + '">' + icon('i-plus', 'icon-14') + '</label></div></div>'
    + '<div class="te-sec"><label>Background (' + (dark ? 'dark' : 'light') + ' mode)</label><div class="te-sws">' + sw(dark ? BGS.dark : BGS.light, dark ? style.bgDark : style.bgLight, dark ? 'bgDark' : 'bgLight').replace(/te-sw/g, 'te-sw te-bg') + '</div></div>'
    + '<div class="te-sec te-two"><div><label>Layer 7 colour</label><input type="color" class="te-color" data-k="l7" value="' + toHex(cssVar('--s2')) + '"></div><div><label>Layer 4 colour</label><input type="color" class="te-color" data-k="l4" value="' + toHex(cssVar('--s3')) + '"></div></div>'
    + '<div class="te-sec"><label>Text size <span class="mono" data-out="text">' + style.text + '%</span></label><input type="range" min="85" max="140" step="5" value="' + style.text + '" data-k="text"></div>'
    + '<div class="te-sec"><label>Sidebar size <span class="mono" data-out="rail">' + style.rail + '%</span></label><input type="range" min="100" max="180" step="10" value="' + style.rail + '" data-k="rail"></div>'
    + '<div class="te-f"><button type="button" class="btn" data-te-reset>Reset</button><span class="te-saved" data-saved>' + icon('i-db', 'icon-14') + 'Saved to the panel</span><button type="button" class="btn btn--primary" data-te-close>Done</button></div>';
}
function bindEditor() {
  const el = document.createElement('div'); el.id = 'te'; el.className = 'te'; el.hidden = true;
  el.setAttribute('role', 'dialog'); el.setAttribute('aria-label', 'Theme editor');
  document.body.appendChild(el);
  document.addEventListener('click', e => {
    const t = e.target as HTMLElement;
    if (t.closest('[data-theme-toggle]')) { setMode(effectiveTheme() === 'dark' ? 'light' : 'dark'); drawEditor(); return; }
    if (t.closest('[data-style-open]')) { el.hidden = !el.hidden; drawEditor(); return; }
    if (!el.hidden && !el.contains(t)) el.hidden = true;
  });
  el.addEventListener('click', e => {
    const t = e.target as HTMLElement;
    if (t.closest('[data-te-close]')) { el.hidden = true; return; }
    if (t.closest('[data-te-reset]')) { style = Object.assign({}, SDEF); try { localStorage.removeItem('dns-ui-theme'); } catch { /* ignore */ } saveStyle(true); drawEditor(); return; }
    const m = t.closest('[data-mode]'); if (m) { setMode(m.getAttribute('data-mode')!); drawEditor(); return; }
    const b = t.closest<HTMLElement>('button.te-sw'); if (b) { (style as any)[b.getAttribute('data-k')!] = b.getAttribute('data-v'); saveStyle(); drawEditor(); }
  });
  el.addEventListener('input', e => {
    const t = e.target as HTMLInputElement, k = t.getAttribute('data-k'); if (!k) return;
    const v = t.type === 'range' ? +t.value : t.value;
    (style as any)[k] = v; saveStyle(k === 'text' || k === 'rail');
    const out = el.querySelector('[data-out="' + k + '"]'); if (out) out.textContent = v + '%';
    if (k === 'accent') { el.querySelectorAll('[data-k="accent"].te-sw').forEach(x => x.classList.remove('on')); el.querySelector('.te-custom')!.classList.add('on'); }
  });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') el.hidden = true; });
}

// ---------- modals ----------

const closeTimers = new WeakMap<HTMLElement, number>();
export function openModal(id: string) {
  const m = $(id); if (!m) return;
  const t = closeTimers.get(m);
  if (t !== undefined) { clearTimeout(t); closeTimers.delete(m); }
  m.classList.remove('closing');
  m.hidden = false; document.body.style.overflow = 'hidden';
  m.dispatchEvent(new Event('modal:open'));
  const f = m.querySelector<HTMLElement>('input:not([type=checkbox]):not([disabled]),select,textarea');
  if (f) f.focus();
}
export function closeModals() {
  document.querySelectorAll<HTMLElement>('.modal:not([hidden])').forEach(m => {
    const prev = closeTimers.get(m);
    if (prev !== undefined) clearTimeout(prev);
    m.classList.add('closing');
    const t = window.setTimeout(() => { closeTimers.delete(m); m.hidden = true; m.classList.remove('closing'); }, 160);
    closeTimers.set(m, t);
  });
  document.body.style.overflow = '';
}
function bindModals() {
  document.addEventListener('click', e => {
    const t = e.target as HTMLElement;
    const o = t.closest('[data-modal]'); if (o) { e.preventDefault(); openModal(o.getAttribute('data-modal')!); return; }
    if (t.closest('[data-close]') || t.classList.contains('modal')) closeModals();
  });
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && !document.querySelector('dialog[open]')) closeModals(); });
  document.addEventListener('click', e => { if ((e.target as HTMLElement).closest('[data-mode-toggle]')) toggleMode(); });
  document.addEventListener('click', e => {
    if (!(e.target as HTMLElement).closest('[data-lang-toggle]')) return;
    toggleLang();
    renderRail();
    renderTopbar();
    applyI18n();
  });
  document.addEventListener('click', e => {
    if (!(e.target as HTMLElement).closest('[data-logout]')) return;
    e.preventDefault();
    post('logout').finally(() => { location.href = 'login'; });
  });
}

/** a yes/no dialog built on the modal styles; resolves true when confirmed */
export function confirmBox(title: string, text: string, ok = 'Delete', danger = true): Promise<boolean> {
  return new Promise(res => {
    let m = $('m-confirm');
    if (!m) {
      m = document.createElement('div'); m.className = 'modal'; m.id = 'm-confirm'; m.hidden = true;
      document.body.appendChild(m);
    }
    m.innerHTML = '<div class="dialog" role="dialog" aria-modal="true" style="max-width:420px"><div class="dialog-head"><h2>' + esc(title) + '</h2><button class="icon-btn" data-close aria-label="Close">' + icon('i-x', 'icon-16') + '</button></div>'
      + '<div class="dialog-body"><p style="font-size:calc(13px*var(--fs));color:var(--text-2);margin-bottom:12px;line-height:1.5">' + text + '</p></div>'
      + '<div class="dialog-foot"><button class="btn" data-close>Cancel</button><button class="btn ' + (danger ? 'btn--danger-solid' : 'btn--primary') + '" data-yes data-close>' + esc(ok) + '</button></div></div>';
    let done = false;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') finish(false); };
    const finish = (v: boolean) => {
      if (!done) {
        done = true;
        document.removeEventListener('keydown', onKey);
        m!.onclick = null;
        res(v);
      }
    };
    m.querySelector<HTMLElement>('[data-yes]')!.onclick = () => finish(true);
    m.onclick = e => { if ((e.target as HTMLElement).closest('[data-close]') || e.target === m) setTimeout(() => finish(false), 0); };
    document.addEventListener('keydown', onKey);
    openModal('m-confirm');
  });
}

// ---------- toasts ----------

export function toast(msg: string, kind: 'ok' | 'err' = 'ok') {
  let box = document.querySelector('.toasts');
  if (!box) { box = document.createElement('div'); box.className = 'toasts'; document.body.appendChild(box); }
  const t = document.createElement('div');
  t.className = 'toast ' + kind;
  t.setAttribute('role', kind === 'err' ? 'alert' : 'status');
  t.innerHTML = icon(kind === 'err' ? 'i-alert' : 'i-check', 'icon-16') + '<div>' + esc(msg) + '</div>';
  box.appendChild(t);
  setTimeout(() => { t.classList.add('out'); setTimeout(() => t.remove(), 250); }, kind === 'err' ? 6000 : 2600);
}
export function fail(e: unknown) { toast(e instanceof Error ? e.message : String(e), 'err'); }

/** copies text to clipboard, falling back to execCommand on plain HTTP origins where navigator.clipboard is unavailable */
export async function copyText(text: string): Promise<void> {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch { /* fall back to execCommand when clipboard permission is denied */ }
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

/** runs fn with the button showing it is busy */
export async function busy<T>(btn: HTMLElement | null, fn: () => Promise<T>): Promise<T> {
  if (btn) btn.classList.add('busy');
  try { return await fn(); } finally { if (btn) btn.classList.remove('busy'); }
}

// ---------- sparklines ----------

/** draws a small line chart into an <svg>; vals are plotted left to right */
export function spark(el: SVGElement, vals: number[], color = 's1', bars = false) {
  const w = 200, h = 40;
  if (!vals.length) vals = [0];
  if (vals.length === 1) vals = [vals[0], vals[0]];
  const max = Math.max(...vals) * 1.1 || 1;
  el.setAttribute('viewBox', '0 0 ' + w + ' ' + h); el.setAttribute('preserveAspectRatio', 'none');
  el.classList.add('spark');
  const col = color.startsWith('#') ? color : 'var(--' + color + ')';
  if (bars) {
    const bw = w / vals.length;
    el.innerHTML = vals.map((v, i) => { const bh = Math.max(1.5, v / max * (h - 2)); return '<rect x="' + (i * bw + .6).toFixed(1) + '" y="' + (h - bh).toFixed(1) + '" width="' + (bw - 1.2).toFixed(1) + '" height="' + bh.toFixed(1) + '" rx="1" fill="' + col + '" opacity="' + (i === vals.length - 1 ? 1 : .55) + '"/>'; }).join('');
    return;
  }
  const step = w / (vals.length - 1);
  let d = '';
  vals.forEach((v, i) => { d += (i ? 'L' : 'M') + (i * step).toFixed(1) + ' ' + (h - 2 - v / max * (h - 4)).toFixed(1); });
  el.innerHTML = '<path class="area" d="' + d + 'L' + w + ' ' + h + 'L0 ' + h + 'Z" fill="' + col + '" opacity=".13"/><path class="line" d="' + d + '" stroke="' + col + '"/>';
}

// ---------- paging ----------

export interface PagerOpts {
  total: number; page: number; size: number; mode?: number | 'fit'; sizes: (number | 'fit')[];
  live?: boolean; fresh?: number; more?: boolean; approx?: boolean;
  onChange: (page: number, size: number | 'fit') => void; onLive?: () => void;
}
function pageNums(page: number, pages: number): (number | string)[] {
  const out: number[] = [];
  const add = (n: number) => { if (out.indexOf(n) < 0 && n >= 1 && n <= pages) out.push(n); };
  add(1); for (let i = page - 1; i <= page + 1; i++) add(i); add(pages);
  out.sort((a, b) => a - b);
  const res: (number | string)[] = [];
  out.forEach((n, i) => { if (i && n - out[i - 1] > 1) res.push('…'); res.push(n); });
  return res;
}
type PagerEl = HTMLElement & { _bound?: boolean; _o?: PagerOpts };
export function pager(el: PagerEl, o: PagerOpts) {
  const pages = Math.max(1, Math.ceil(o.total / o.size)), from = o.total ? (o.page - 1) * o.size + 1 : 0, to = Math.min(o.total, o.page * o.size);
  if (!el._bound) {
    el._bound = true; el.classList.add('pg');
    el.innerHTML = '<label class="pg-size">Rows per page <select class="select" aria-label="Rows per page">' + o.sizes.map(n => '<option value="' + n + '">' + (n === 'fit' ? 'Fit' : n) + '</option>').join('') + '</select></label>'
      + '<span class="pg-info"></span><span class="pg-livewrap"></span><span class="pg-spacer"></span><nav class="pg-nav" aria-label="Pages"></nav>';
    el.addEventListener('click', e => {
      const t = e.target as HTMLElement;
      const b = t.closest<HTMLButtonElement>('[data-pg]'); if (b && !b.disabled) { el._o!.onChange(+b.getAttribute('data-pg')!, el._o!.mode || el._o!.size); return; }
      if (t.closest('[data-pg-live]') && el._o!.onLive) el._o!.onLive();
    });
    el.addEventListener('change', e => { const s = e.target as HTMLSelectElement; if (s.tagName === 'SELECT') el._o!.onChange(1, s.value === 'fit' ? 'fit' : +s.value); });
  }
  el._o = o;
  const sel = el.querySelector('select')!, want = String(o.mode || o.size); if (sel.value !== want) sel.value = want;
  el.querySelector('.pg-info')!.textContent = fmt(from) + '-' + fmt(to) + ' of ' + fmt(o.total) + (o.approx ? '+' : '');
  const lw = el.querySelector('.pg-livewrap')!;
  const liveHtml = o.live === false && o.onLive ? '<button type="button" class="btn pg-live" data-pg-live><span class="dot dot--ok"></span>Back to live' + (o.fresh ? ' · ' + fmt(o.fresh) + ' new' : '') + '</button>' : '';
  if (lw.innerHTML !== liveHtml) lw.innerHTML = liveHtml;
  const last = o.more ? o.page + 1 : pages;
  const nav = '<button type="button" class="pg-btn" data-pg="' + (o.page - 1) + '"' + (o.page <= 1 ? ' disabled' : '') + ' aria-label="Previous page">‹</button>'
    + pageNums(o.page, Math.max(last, pages)).map(n => n === '…' ? '<span class="pg-gap">…</span>' : '<button type="button" class="pg-btn' + (n === o.page ? ' on' : '') + '" data-pg="' + n + '"' + (n === o.page ? ' aria-current="page"' : '') + '>' + fmt(n as number) + '</button>').join('')
    + '<button type="button" class="pg-btn" data-pg="' + (o.page + 1) + '"' + (o.page >= Math.max(last, pages) ? ' disabled' : '') + ' aria-label="Next page">›</button>';
  const nv = el.querySelector('.pg-nav') as HTMLElement & { _h?: string };
  if (nv._h !== nav) { nv.innerHTML = nav; nv._h = nav; }
}

/** pages a fixed list of row HTML */
export function pagedList(body: HTMLElement, bar: HTMLElement, items: string[], o: { size?: number; sizes?: number[]; empty?: string } = {}) {
  const sizes = o.sizes || [10, 20, 50, 100];
  const state = { size: o.size || 10, page: 1 };
  const b = bar as PagerEl;
  const draw = () => {
    const pages = Math.max(1, Math.ceil(items.length / state.size));
    if (state.page > pages) state.page = pages;
    body.innerHTML = items.length ? items.slice((state.page - 1) * state.size, state.page * state.size).join('') : (o.empty || '');
    pager(b, { total: items.length, page: state.page, size: state.size, sizes, onChange: (p, s) => { if (s !== state.size) { state.size = s as number; p = 1; } state.page = p; draw(); } });
  };
  draw();
  return { set(list: string[]) { items = list; draw(); } };
}

// ---------- downloads ----------

export function download(name: string, data: BlobPart, mime: string) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([data], { type: mime })); a.download = name;
  document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
}

/** posts JSON and saves the streamed answer as a file */
export async function downloadPost(path: string, body: unknown, fallbackName: string) {
  const r = await fetch('api/v1/' + path, { method: 'POST', headers: { 'X-DNS-UI': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(body), credentials: 'same-origin' });
  if (r.status === 401 && !location.pathname.endsWith('/login')) {
    location.href = 'login';
    throw new ApiError(401, 'sign in first');
  }
  if (!r.ok) { let m = r.statusText; try { m = (await r.json()).error || m; } catch { /* ignore */ } throw new Error(m); }
  const cd = r.headers.get('Content-Disposition') || '';
  const name = (/filename="([^"]+)"/.exec(cd) || [])[1] || fallbackName;
  download(name, await r.blob(), r.headers.get('Content-Type') || 'application/octet-stream');
}

// ---------- page start ----------

function labelTables() {
  document.querySelectorAll('table.lt, table.dt').forEach(t => {
    const h = Array.from(t.querySelectorAll('thead th')).map(th => th.textContent!.trim());
    t.querySelectorAll('tbody tr').forEach(tr => Array.from(tr.children).forEach((td, i) => { if (h[i] && !td.hasAttribute('data-label')) td.setAttribute('data-label', h[i]); }));
  });
}

/** sets up the page chrome, then runs the page. */
export function start(page: (s: Status | null) => void | Promise<void>, opts: { chrome?: boolean } = {}) {
  const go = async () => {
    injectSprite();
    if (!document.querySelector('link[rel="icon"]')) {
      const l = document.createElement('link'); l.rel = 'icon'; l.type = 'image/svg+xml'; l.href = 'assets/logo.svg'; document.head.appendChild(l);
    }
    bindModals();
    bindEditor();
    // a country without a flag file: drop the broken image (inline handlers are blocked by the CSP)
    document.addEventListener('error', e => { const t = e.target as HTMLElement; if (t && t.tagName === 'IMG' && t.classList.contains('flag')) t.remove(); }, true);
    if (opts.chrome !== false) {
      // the status of the last page in this tab draws the rail and top bar at once; the page's
      // own requests do not wait for a fresh one (that wait was a full round trip per page)
      status = cachedStatus();
      renderRail(); renderTopbar();
      const themeReady = loadTheme();
      const fresh = refreshStatus();
      await Promise.all([themeReady, status ? Promise.resolve() : fresh]);
      if (me) {
        const superadmin = isSuperadmin();
        void import('./workspace-search').then(({ bindWorkspaceSearch }) => bindWorkspaceSearch(superadmin)).catch(fail);
      }
      setInterval(refreshStatus, 15000);
    }
    applyI18n();
    let lt = 0;
    new MutationObserver(() => { clearTimeout(lt); lt = window.setTimeout(labelTables, 30); }).observe(document.body, { childList: true, subtree: true });
    try { await page(status); } catch (e) { fail(e); }
    labelTables();
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', go); else go();
}
