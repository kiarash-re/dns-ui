// A-like global search native <dialog> for DNS-UI admin chrome (Stage 1).
import { openDomainDetail } from './domain-detail';
import { getLang, type Lang } from './i18n';
import { searchWorkspace, type WorkspaceItem } from './workspace-data';

type ResultKind = WorkspaceItem['kind'] | 'page';

interface StaticPage {
  id: string;
  href: string;
  superadminOnly: boolean;
  label: Record<Lang, string>;
  detail: Record<Lang, string>;
  keywords: string[];
}

interface SearchEntry {
  kind: ResultKind;
  label: string;
  detail: string;
  href?: string;
  technical?: boolean;
}

interface Copy {
  title: string;
  placeholderSuper: string;
  placeholderAdmin: string;
  closeAria: string;
  clearAria: string;
  loading: string;
  empty: string;
  emptyHint: string;
  minCharsHint: string;
  partial: string;
  error: string;
  retry: string;
  footerKeys: string;
  resultsCount: (n: number) => string;
  group: Record<ResultKind, string>;
  badge: Record<ResultKind, string>;
}

const COPY: Record<Lang, Copy> = {
  en: {
    title: 'Global search',
    placeholderSuper: 'Search domains, services, nodes, clients, or pages…',
    placeholderAdmin: 'Search clients or pages…',
    closeAria: 'Close search',
    clearAria: 'Clear search',
    loading: 'Searching…',
    empty: 'No matching results found.',
    emptyHint: 'Try another domain, service, node, client, or page name.',
    minCharsHint: 'Type at least 2 characters for live search.',
    partial: 'Some sources were unavailable; results may be partial.',
    error: 'Search failed. Please try again.',
    retry: 'Retry',
    footerKeys: '↑↓ Navigate · Enter Open · Esc Close',
    resultsCount: (n) => (n === 1 ? '1 result' : `${n} results`),
    group: {
      domain: 'Domains',
      service: 'Services',
      node: 'Nodes',
      client: 'Clients',
      page: 'Pages',
    },
    badge: {
      domain: 'Domain',
      service: 'Service',
      node: 'Node',
      client: 'Client',
      page: 'Page',
    },
  },
  fa: {
    title: 'جست‌وجوی سراسری',
    placeholderSuper: 'جست‌وجوی دامنه، سرویس، نود، کاربر یا صفحه…',
    placeholderAdmin: 'جست‌وجوی کاربر یا صفحه…',
    closeAria: 'بستن جست‌وجو',
    clearAria: 'پاک کردن جست‌وجو',
    loading: 'در حال جست‌وجو…',
    empty: 'نتیجه‌ای یافت نشد.',
    emptyHint: 'نام دامنه، سرویس، نود، کاربر یا صفحهٔ دیگری را امتحان کنید.',
    minCharsHint: 'برای جست‌وجوی زنده حداقل ۲ نویسه وارد کنید.',
    partial: 'برخی منابع در دسترس نبودند؛ نتایج ممکن است ناقص باشند.',
    error: 'جست‌وجو ناموفق بود. دوباره تلاش کنید.',
    retry: 'تلاش دوباره',
    footerKeys: '↑↓ جابه‌جایی · Enter باز کردن · Esc بستن',
    resultsCount: (n) => `${n} نتیجه`,
    group: {
      domain: 'دامنه‌ها',
      service: 'سرویس‌ها',
      node: 'نودها',
      client: 'کاربران',
      page: 'صفحه‌ها',
    },
    badge: {
      domain: 'دامنه',
      service: 'سرویس',
      node: 'نود',
      client: 'کاربر',
      page: 'صفحه',
    },
  },
};

const STATIC_PAGES: readonly StaticPage[] = [
  {
    id: 'overview',
    href: './',
    superadminOnly: false,
    label: { en: 'Overview', fa: 'نمای کلی' },
    detail: { en: 'Dashboard & live status', fa: 'داشبورد و وضعیت زنده' },
    keywords: ['overview', 'dashboard', 'home', 'status', 'نمای کلی', 'داشبورد', 'خانه'],
  },
  {
    id: 'services', href: './?view=services', superadminOnly: true,
    label: { en: 'Services', fa: 'سرویس‌ها' },
    detail: { en: 'Hosts and service health', fa: 'دامنه‌ها و سلامت سرویس‌ها' },
    keywords: ['services', 'سرویس'],
  },
  {
    id: 'domains', href: './?view=domains', superadminOnly: true,
    label: { en: 'Domains', fa: 'دامنه‌ها' },
    detail: { en: 'Traffic and effective rules', fa: 'مصرف و قوانین مؤثر' },
    keywords: ['domains', 'دامنه'],
  },
  {
    id: 'analytics',
    href: 'analytics',
    superadminOnly: true,
    label: { en: 'Analytics', fa: 'تحلیل ترافیک' },
    detail: { en: 'Traffic, domains & QoE', fa: 'ترافیک، دامنه‌ها و کیفیت مسیر' },
    keywords: ['analytics', 'traffic', 'bandwidth', 'qoe', 'domains', 'تحلیل', 'ترافیک', 'آمار'],
  },
  {
    id: 'alerts', href: 'settings#alerts', superadminOnly: true,
    label: { en: 'Alerts', fa: 'هشدارها' },
    detail: { en: 'Saved notification channels', fa: 'کانال‌های اعلان ذخیره‌شده' },
    keywords: ['alerts', 'telegram', 'webhooks', 'هشدار', 'تلگرام'],
  },
  {
    id: 'automation',
    href: 'automation',
    superadminOnly: true,
    label: { en: 'Automation', fa: 'خودکارسازی' },
    detail: { en: 'Controlled routing automation', fa: 'خودکارسازی کنترل‌شدهٔ مسیریابی' },
    keywords: ['automation', 'auto', 'policy', 'recommendations', 'failover', 'خودکارسازی', 'پیشنهاد'],
  },
  {
    id: 'dns',
    href: 'dns',
    superadminOnly: true,
    label: { en: 'DNS', fa: 'DNS' },
    detail: { en: 'Groups, services & routing rules', fa: 'گروه‌ها، سرویس‌ها و قوانین مسیریابی' },
    keywords: ['dns', 'groups', 'services', 'rules', 'routing', 'bypass', 'گروه', 'سرویس', 'قوانین'],
  },
  {
    id: 'live', href: 'dns#monitoring', superadminOnly: true,
    label: { en: 'Live Monitor', fa: 'پایش زنده' },
    detail: { en: 'Resolver and edge paths', fa: 'کیفیت مسیرهای شبکه' },
    keywords: ['monitoring', 'resolver', 'edge', 'packetway', 'پایش', 'مسیر'],
  },
  {
    id: 'nodes',
    href: 'nodes',
    superadminOnly: true,
    label: { en: 'Nodes', fa: 'نودها' },
    detail: { en: 'Edge servers & health', fa: 'نودهای لبه و سلامت سرورها' },
    keywords: ['nodes', 'servers', 'edge', 'health', 'gre', 'نود', 'نودها', 'سرور'],
  },
  {
    id: 'xray',
    href: 'xray',
    superadminOnly: true,
    label: { en: 'Xray', fa: 'Xray' },
    detail: { en: 'Proxy core & outbounds', fa: 'هسته پروکسی و خروجی‌ها' },
    keywords: ['xray', 'proxy', 'tunnel', 'outbound', 'پروکسی', 'تونل'],
  },
  {
    id: 'clients',
    href: 'clients',
    superadminOnly: false,
    label: { en: 'Clients', fa: 'کاربران' },
    detail: { en: 'Client accounts, IPs & quotas', fa: 'حساب کاربران، IPها و سهمیه‌ها' },
    keywords: ['clients', 'users', 'accounts', 'whitelist', 'ip', 'quota', 'کاربر', 'کاربران', 'سهمیه'],
  },
  {
    id: 'settings',
    href: 'settings',
    superadminOnly: false,
    label: { en: 'Settings', fa: 'تنظیمات' },
    detail: { en: 'Panel configuration & updates', fa: 'پیکربندی پنل و به‌روزرسانی' },
    keywords: ['settings', 'config', 'configuration', 'update', 'backup', 'تنظیمات', 'پیکربندی'],
  },
  {
    id: 'logs',
    href: 'logs',
    superadminOnly: true,
    label: { en: 'Logs', fa: 'گزارش‌ها' },
    detail: { en: 'DNS queries & connection logs', fa: 'گزارش درخواست‌های DNS و اتصال‌ها' },
    keywords: ['logs', 'queries', 'connections', 'history', 'گزارش', 'لاگ'],
  },
  {
    id: 'api',
    href: 'api-docs',
    superadminOnly: false,
    label: { en: 'API', fa: 'API' },
    detail: { en: 'REST API documentation', fa: 'مستندات API' },
    keywords: ['api', 'api-docs', 'docs', 'rest', 'endpoints', 'token', 'مستندات'],
  },
];

const GROUP_ORDER: readonly ResultKind[] = ['domain', 'service', 'node', 'client', 'page'];
const DEBOUNCE_MS = 180;
const SVG_NS = 'http://www.w3.org/2000/svg';

let bound = false;
let superadminMode = false;

let dialogEl: HTMLDialogElement | null = null;
let titleEl: HTMLHeadingElement | null = null;
let inputEl: HTMLInputElement | null = null;
let clearBtn: HTMLButtonElement | null = null;
let escBtn: HTMLButtonElement | null = null;
let statusBarEl: HTMLDivElement | null = null;
let resultsEl: HTMLDivElement | null = null;
let footerKeysEl: HTMLSpanElement | null = null;
let footerCountEl: HTMLSpanElement | null = null;

let openerEl: HTMLElement | null = null;
let openerWasSearchBtn = false;
let restoreFocusOnClose = true;
let pointerDownInsidePanel = false;

let debounceTimer = 0;
let requestSeq = 0;
let loading = false;
let partial = false;
let errorMessage: string | null = null;
let remoteItems: WorkspaceItem[] = [];
let flatEntries: SearchEntry[] = [];
let optionEls: HTMLElement[] = [];
let activeIndex = -1;

function copy(): Copy {
  return COPY[getLang() === 'fa' ? 'fa' : 'en'];
}

function createSearchIcon(): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('class', 'ws-search-icon');

  const circle = document.createElementNS(SVG_NS, 'circle');
  circle.setAttribute('cx', '11');
  circle.setAttribute('cy', '11');
  circle.setAttribute('r', '7');

  const line = document.createElementNS(SVG_NS, 'line');
  line.setAttribute('x1', '16.65');
  line.setAttribute('y1', '16.65');
  line.setAttribute('x2', '21');
  line.setAttribute('y2', '21');

  svg.appendChild(circle);
  svg.appendChild(line);
  return svg;
}

function createClearIcon(): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', '15');
  svg.setAttribute('height', '15');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('aria-hidden', 'true');

  const l1 = document.createElementNS(SVG_NS, 'line');
  l1.setAttribute('x1', '18');
  l1.setAttribute('y1', '6');
  l1.setAttribute('x2', '6');
  l1.setAttribute('y2', '18');

  const l2 = document.createElementNS(SVG_NS, 'line');
  l2.setAttribute('x1', '6');
  l2.setAttribute('y1', '6');
  l2.setAttribute('x2', '18');
  l2.setAttribute('y2', '18');

  svg.appendChild(l1);
  svg.appendChild(l2);
  return svg;
}

function itemHref(item: WorkspaceItem): string | undefined {
  if (item.kind === 'client') {
    return 'clients?q=' + encodeURIComponent(item.label);
  }
  if (item.kind === 'service') {
    return './?service=' + encodeURIComponent(item.detail);
  }
  if (item.kind === 'node') {
    if (typeof item.id === 'number' && Number.isFinite(item.id) && item.id > 0) {
      return 'nodes?node=' + encodeURIComponent(String(item.id));
    }
    return 'nodes';
  }
  return undefined;
}

function matchStaticPages(query: string): SearchEntry[] {
  const lang: Lang = getLang() === 'fa' ? 'fa' : 'en';
  const q = query.trim().toLowerCase();
  const out: SearchEntry[] = [];
  for (const page of STATIC_PAGES) {
    if (page.superadminOnly && !superadminMode) continue;
    const label = page.label[lang];
    const detail = page.detail[lang];
    if (q) {
      const hay = [
        page.id,
        page.href,
        page.label.en,
        page.label.fa,
        page.detail.en,
        page.detail.fa,
        ...page.keywords,
      ].join(' ').toLowerCase();
      if (!hay.includes(q)) continue;
    }
    out.push({
      kind: 'page',
      label,
      detail,
      href: page.href,
      technical: false,
    });
  }
  return out;
}

function mapRemoteItems(items: WorkspaceItem[]): SearchEntry[] {
  const out: SearchEntry[] = [];
  for (const item of items) {
    if (!item || typeof item.label !== 'string' || !item.label.trim()) continue;
    if (!superadminMode && item.kind !== 'client') continue;
    const entry: SearchEntry = {
      kind: item.kind,
      label: item.label,
      detail: typeof item.detail === 'string' ? item.detail : '',
      technical: item.kind === 'domain' || item.kind === 'node' || item.kind === 'client',
    };
    const href = itemHref(item);
    if (href) entry.href = href;
    out.push(entry);
  }
  return out;
}

function applyLocalization(): void {
  if (!dialogEl || !titleEl || !inputEl || !clearBtn || !escBtn || !footerKeysEl) return;
  const lang: Lang = getLang() === 'fa' ? 'fa' : 'en';
  const c = copy();
  dialogEl.lang = lang;
  dialogEl.dir = lang === 'fa' ? 'rtl' : 'ltr';
  titleEl.textContent = c.title;
  inputEl.placeholder = superadminMode ? c.placeholderSuper : c.placeholderAdmin;
  inputEl.setAttribute('aria-label', c.title);
  clearBtn.setAttribute('aria-label', c.clearAria);
  escBtn.setAttribute('aria-label', c.closeAria);
  footerKeysEl.textContent = c.footerKeys;
}

function updateClearButton(): void {
  if (!clearBtn || !inputEl) return;
  clearBtn.hidden = inputEl.value.length === 0;
}

function updateActiveOption(scrollIntoView: boolean): void {
  if (!inputEl) return;
  for (let i = 0; i < optionEls.length; i++) {
    const selected = i === activeIndex;
    optionEls[i].setAttribute('aria-selected', selected ? 'true' : 'false');
  }
  if (activeIndex >= 0 && activeIndex < optionEls.length) {
    const activeEl = optionEls[activeIndex];
    inputEl.setAttribute('aria-activedescendant', activeEl.id);
    if (scrollIntoView) {
      activeEl.scrollIntoView({ block: 'nearest' });
    }
  } else {
    inputEl.removeAttribute('aria-activedescendant');
  }
}

function renderStatusBar(query: string): void {
  if (!statusBarEl) return;
  const c = copy();
  statusBarEl.replaceChildren();
  statusBarEl.className = 'ws-search-status-bar';

  if (loading) {
    statusBarEl.hidden = false;
    statusBarEl.classList.add('is-loading');
    statusBarEl.setAttribute('role', 'status');
    statusBarEl.setAttribute('aria-live', 'polite');

    const wrap = document.createElement('span');
    wrap.className = 'ws-search-status-text';
    const spinner = document.createElement('span');
    spinner.className = 'ws-search-spinner';
    spinner.setAttribute('aria-hidden', 'true');
    const txt = document.createElement('span');
    txt.textContent = c.loading;
    wrap.appendChild(spinner);
    wrap.appendChild(txt);
    statusBarEl.appendChild(wrap);
    return;
  }

  if (errorMessage) {
    statusBarEl.hidden = false;
    statusBarEl.classList.add('is-error');
    statusBarEl.setAttribute('role', 'alert');
    statusBarEl.setAttribute('aria-live', 'assertive');

    const txt = document.createElement('span');
    txt.className = 'ws-search-status-text';
    txt.textContent = c.error;

    const retry = document.createElement('button');
    retry.type = 'button';
    retry.className = 'ws-search-retry';
    retry.textContent = c.retry;
    retry.addEventListener('click', () => {
      if (inputEl) {
        triggerRemoteSearch(inputEl.value.trim(), true);
        inputEl.focus();
      }
    });

    statusBarEl.appendChild(txt);
    statusBarEl.appendChild(retry);
    return;
  }

  if (partial) {
    statusBarEl.hidden = false;
    statusBarEl.classList.add('is-warn');
    statusBarEl.setAttribute('role', 'status');
    statusBarEl.setAttribute('aria-live', 'polite');

    const txt = document.createElement('span');
    txt.className = 'ws-search-status-text';
    txt.textContent = c.partial;

    const retry = document.createElement('button');
    retry.type = 'button';
    retry.className = 'ws-search-retry';
    retry.textContent = c.retry;
    retry.addEventListener('click', () => {
      if (inputEl) {
        triggerRemoteSearch(inputEl.value.trim(), true);
        inputEl.focus();
      }
    });

    statusBarEl.appendChild(txt);
    statusBarEl.appendChild(retry);
    return;
  }

  if (query.length === 1) {
    statusBarEl.hidden = false;
    statusBarEl.setAttribute('role', 'status');
    statusBarEl.setAttribute('aria-live', 'polite');

    const txt = document.createElement('span');
    txt.className = 'ws-search-status-text';
    txt.textContent = c.minCharsHint;
    statusBarEl.appendChild(txt);
    return;
  }

  statusBarEl.hidden = true;
}

function resolveOpener(saved: HTMLElement | null, wasSearchBtn: boolean): HTMLElement | null {
  if (saved && saved.isConnected) return saved;
  if (wasSearchBtn) return document.querySelector<HTMLElement>('[data-workspace-search]');
  return null;
}

function activateEntry(entry: SearchEntry): void {
  if (entry.kind === 'domain') {
    if (!superadminMode) return;
    // Synchronously close and restore focus to opener before opening domain detail,
    // so domain-detail records a live page opener and our async close event won't steal focus.
    const targetOpener = resolveOpener(openerEl, openerWasSearchBtn);
    closeDialog(false);
    if (targetOpener) {
      try {
        targetOpener.focus({ preventScroll: true });
      } catch {
        /* ignore non-focusable opener */
      }
    }
    openDomainDetail(entry.label);
    return;
  }
  if (entry.href) {
    closeDialog(false);
    window.location.assign(entry.href);
  }
}

function renderResults(): void {
  if (!resultsEl || !inputEl || !footerCountEl) return;
  const c = copy();
  const q = inputEl.value.trim();

  renderStatusBar(q);
  resultsEl.setAttribute('aria-busy', loading ? 'true' : 'false');

  const pageEntries = matchStaticPages(q);
  const dynamicEntries = q.length >= 2 ? mapRemoteItems(remoteItems) : [];

  const grouped = new Map<ResultKind, SearchEntry[]>();
  for (const kind of GROUP_ORDER) grouped.set(kind, []);
  for (const entry of dynamicEntries) grouped.get(entry.kind)?.push(entry);
  for (const entry of pageEntries) grouped.get("page")?.push(entry);

  flatEntries = [];
  optionEls = [];
  const frag = document.createDocumentFragment();

  for (const kind of GROUP_ORDER) {
    const list = grouped.get(kind);
    if (!list || list.length === 0) continue;

    const groupEl = document.createElement('div');
    groupEl.className = 'ws-search-group';
    groupEl.setAttribute('role', 'presentation');
    groupEl.textContent = c.group[kind];
    frag.appendChild(groupEl);

    for (const entry of list) {
      const idx = flatEntries.length;
      flatEntries.push(entry);

      let rowEl: HTMLElement;
      if (entry.href) {
        const link = document.createElement('a');
        link.href = entry.href;
        link.addEventListener('click', (e) => {
          if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) {
            return;
          }
          closeDialog(false);
        });
        rowEl = link;
      } else {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.addEventListener('click', () => activateEntry(entry));
        rowEl = btn;
      }

      rowEl.id = 'ws-search-opt-' + idx;
      rowEl.className = 'ws-search-item';
      rowEl.setAttribute('role', 'option');
      rowEl.setAttribute('tabindex', '-1');
      rowEl.setAttribute('aria-selected', 'false');

      rowEl.addEventListener('mouseenter', () => {
        if (activeIndex !== idx) {
          activeIndex = idx;
          updateActiveOption(false);
        }
      });

      const mainEl = document.createElement('span');
      mainEl.className = 'ws-search-item-main';

      const labelWrap = document.createElement('span');
      labelWrap.className = 'ws-search-item-label';
      if (entry.technical) {
        const bdi = document.createElement('bdi');
        bdi.className = 'ws-search-tech';
        bdi.textContent = entry.label;
        labelWrap.appendChild(bdi);
      } else {
        labelWrap.textContent = entry.label;
      }
      mainEl.appendChild(labelWrap);

      if (entry.detail) {
        const detailWrap = document.createElement('span');
        detailWrap.className = 'ws-search-item-detail';
        if (entry.technical) {
          const bdi = document.createElement('bdi');
          bdi.className = 'ws-search-tech';
          bdi.textContent = entry.detail;
          detailWrap.appendChild(bdi);
        } else {
          detailWrap.textContent = entry.detail;
        }
        mainEl.appendChild(detailWrap);
      }

      const badgeEl = document.createElement('span');
      badgeEl.className = 'ws-search-badge ws-search-badge--' + entry.kind;
      badgeEl.textContent = c.badge[entry.kind];

      rowEl.appendChild(mainEl);
      rowEl.appendChild(badgeEl);

      optionEls.push(rowEl);
      frag.appendChild(rowEl);
    }
  }

  if (flatEntries.length === 0) {
    if (!loading && !errorMessage) {
      const emptyEl = document.createElement('div');
      emptyEl.className = 'ws-search-empty';
      emptyEl.setAttribute('role', 'status');

      const p1 = document.createElement('div');
      p1.textContent = c.empty;
      const p2 = document.createElement('div');
      p2.className = 'ws-search-empty-sub';
      p2.textContent = c.emptyHint;

      emptyEl.appendChild(p1);
      emptyEl.appendChild(p2);
      frag.appendChild(emptyEl);
    }
    activeIndex = -1;
  } else if (activeIndex < 0 || activeIndex >= flatEntries.length) {
    activeIndex = 0;
  }

  resultsEl.replaceChildren(frag);
  footerCountEl.textContent = c.resultsCount(flatEntries.length);
  updateActiveOption(false);
}

function cancelPendingSearch(): void {
  if (debounceTimer) {
    window.clearTimeout(debounceTimer);
    debounceTimer = 0;
  }
  requestSeq += 1;
}

function triggerRemoteSearch(query: string, immediate = false): void {
  cancelPendingSearch();
  if (query.length < 2) {
    remoteItems = [];
    loading = false;
    partial = false;
    errorMessage = null;
    activeIndex = 0;
    renderResults();
    return;
  }

  const seq = requestSeq;
  remoteItems = [];
  loading = true;
  partial = false;
  errorMessage = null;
  activeIndex = 0;
  renderResults();

  const run = async (): Promise<void> => {
    debounceTimer = 0;
    try {
      const res = await searchWorkspace(query, superadminMode);
      if (seq !== requestSeq || !dialogEl?.open) return;
      remoteItems = Array.isArray(res?.items) ? res.items : [];
      partial = Boolean(res?.partial);
      loading = false;
      errorMessage = null;
      activeIndex = 0;
      renderResults();
    } catch (err) {
      if (seq !== requestSeq || !dialogEl?.open) return;
      remoteItems = [];
      partial = false;
      loading = false;
      errorMessage = err instanceof Error ? err.message : String(err);
      renderResults();
    }
  };

  if (immediate) {
    void run();
  } else {
    debounceTimer = window.setTimeout(() => {
      void run();
    }, DEBOUNCE_MS);
  }
}

function handleDialogClose(): void {
  cancelPendingSearch();
  loading = false;
  pointerDownInsidePanel = false;
  if (inputEl) inputEl.setAttribute('aria-expanded', 'false');
  if (restoreFocusOnClose) {
    const targetOpener = resolveOpener(openerEl, openerWasSearchBtn);
    if (targetOpener) {
      try {
        targetOpener.focus({ preventScroll: true });
      } catch {
        /* ignore non-focusable opener */
      }
    }
  }
  openerEl = null;
  openerWasSearchBtn = false;
  restoreFocusOnClose = true;
}

function closeDialog(restoreFocus = true): void {
  if (!dialogEl) return;
  restoreFocusOnClose = restoreFocus;
  if (dialogEl.open) {
    if (typeof dialogEl.close === 'function') {
      dialogEl.close();
    } else {
      dialogEl.removeAttribute('open');
      handleDialogClose();
    }
  }
}

function ensureDialog(): HTMLDialogElement {
  if (dialogEl) return dialogEl;

  const dialog = document.createElement('dialog');
  dialog.className = 'ws-search';
  dialog.setAttribute('aria-labelledby', 'ws-search-title');

  const panel = document.createElement('div');
  panel.className = 'ws-search-panel';

  const title = document.createElement('h2');
  title.id = 'ws-search-title';
  title.className = 'ws-search-sr';

  const head = document.createElement('div');
  head.className = 'ws-search-head';

  const input = document.createElement('input');
  input.type = 'text';
  input.inputMode = 'search';
  input.autocomplete = 'off';
  input.spellcheck = false;
  input.className = 'ws-search-input';
  input.setAttribute('role', 'combobox');
  input.setAttribute('aria-autocomplete', 'list');
  input.setAttribute('aria-controls', 'ws-search-results');
  input.setAttribute('aria-expanded', 'false');

  const clear = document.createElement('button');
  clear.type = 'button';
  clear.className = 'ws-search-clear';
  clear.hidden = true;
  clear.appendChild(createClearIcon());

  const esc = document.createElement('button');
  esc.type = 'button';
  esc.className = 'ws-search-esc';
  esc.textContent = 'ESC';

  head.appendChild(createSearchIcon());
  head.appendChild(input);
  head.appendChild(clear);
  head.appendChild(esc);

  const statusBar = document.createElement('div');
  statusBar.className = 'ws-search-status-bar';
  statusBar.hidden = true;

  const results = document.createElement('div');
  results.id = 'ws-search-results';
  results.className = 'ws-search-results';
  results.setAttribute('role', 'listbox');
  results.setAttribute('aria-labelledby', 'ws-search-title');

  const foot = document.createElement('div');
  foot.className = 'ws-search-foot';

  const footKeys = document.createElement('span');
  footKeys.className = 'ws-search-foot-keys';
  const footCount = document.createElement('span');
  footCount.className = 'ws-search-foot-count';

  foot.appendChild(footKeys);
  foot.appendChild(footCount);

  panel.appendChild(title);
  panel.appendChild(head);
  panel.appendChild(statusBar);
  panel.appendChild(results);
  panel.appendChild(foot);
  dialog.appendChild(panel);
  document.body.appendChild(dialog);

  dialogEl = dialog;
  titleEl = title;
  inputEl = input;
  clearBtn = clear;
  escBtn = esc;
  statusBarEl = statusBar;
  resultsEl = results;
  footerKeysEl = footKeys;
  footerCountEl = footCount;

  input.addEventListener('input', () => {
    updateClearButton();
    triggerRemoteSearch(input.value.trim(), false);
  });

  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') {
      if (flatEntries.length > 0) {
        e.preventDefault();
        activeIndex = (activeIndex + 1 + flatEntries.length) % flatEntries.length;
        updateActiveOption(true);
      }
      return;
    }
    if (e.key === 'ArrowUp') {
      if (flatEntries.length > 0) {
        e.preventDefault();
        activeIndex = activeIndex <= 0 ? flatEntries.length - 1 : activeIndex - 1;
        updateActiveOption(true);
      }
      return;
    }
    if (e.key === 'Enter') {
      if (activeIndex >= 0 && activeIndex < flatEntries.length) {
        e.preventDefault();
        activateEntry(flatEntries[activeIndex]);
      }
      return;
    }
    if (e.key === 'Escape') {
      e.preventDefault();
      closeDialog(true);
    }
  });

  clear.addEventListener('click', () => {
    input.value = '';
    updateClearButton();
    triggerRemoteSearch('', false);
    input.focus();
  });

  esc.addEventListener('click', () => closeDialog(true));

  dialog.addEventListener('pointerdown', (e) => {
    pointerDownInsidePanel = e.target !== dialog;
  });

  dialog.addEventListener('click', (e) => {
    const fromInside = pointerDownInsidePanel;
    pointerDownInsidePanel = false;
    if (!fromInside && e.target === dialog) {
      closeDialog(true);
    }
  });

  dialog.addEventListener('cancel', () => {
    restoreFocusOnClose = true;
  });

  dialog.addEventListener('close', handleDialogClose);

  applyLocalization();
  return dialog;
}

function openDialog(trigger: HTMLElement | null): void {
  const dialog = ensureDialog();
  if (dialog.open) return;

  openerEl = trigger ?? (document.activeElement instanceof HTMLElement ? document.activeElement : null);
  openerWasSearchBtn = Boolean(openerEl?.matches('[data-workspace-search]'));
  restoreFocusOnClose = true;

  applyLocalization();
  cancelPendingSearch();
  remoteItems = [];
  loading = false;
  partial = false;
  errorMessage = null;
  activeIndex = 0;

  if (inputEl) {
    inputEl.value = '';
    inputEl.setAttribute('aria-expanded', 'true');
  }
  updateClearButton();
  renderResults();

  if (typeof dialog.showModal === 'function') {
    dialog.showModal();
  } else {
    dialog.setAttribute('open', '');
  }

  inputEl?.focus();
}

export function bindWorkspaceSearch(superadmin: boolean): void {
  superadminMode = superadmin === true;
  if (dialogEl) {
    applyLocalization();
    if (dialogEl.open) renderResults();
  }
  if (bound) return;
  bound = true;

  document.addEventListener('click', (e) => {
    const target = e.target;
    if (!(target instanceof Element)) return;
    const btn = target.closest<HTMLElement>('[data-workspace-search]');
    if (!btn) return;
    e.preventDefault();
    openDialog(btn);
  });

  document.addEventListener('keydown', (e) => {
    if (!(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey) return;
    if (e.key.toLowerCase() !== 'k') return;

    if (dialogEl?.open) {
      e.preventDefault();
      closeDialog(true);
      return;
    }

    if (document.querySelector('dialog[open]') || document.querySelector('.modal:not([hidden]), #te:not([hidden])')) {
      return;
    }

    e.preventDefault();
    const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    openDialog(active);
  });

  window.addEventListener('dns-ui:lang', () => {
    if (!dialogEl) return;
    applyLocalization();
    if (dialogEl.open) renderResults();
  });
}
