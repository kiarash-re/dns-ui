// Lightweight zero-dependency i18n runtime (English + Persian RTL).
import { packetway } from './admission';
import { en } from './en';
import { automationEn, automationFa } from './automation';
import { dnsUpstreamsEn, dnsUpstreamsFa } from './dns-upstreams';
import { probesEn, probesFa } from './probes';
import { fa } from './fa';
import { analyticsEn, analyticsFa } from './analytics';
import { commercialEn, commercialFa } from './commercial';
import { wattunnelEn, wattunnelFa } from './wattunnel';

export type Lang = 'en' | 'fa';

const STORE_KEY = 'dns-ui-lang';
const dict: Record<Lang, Record<string, string>> = {
  en: { ...en, ...packetway.en, ...analyticsEn, ...probesEn, ...commercialEn, ...automationEn, ...dnsUpstreamsEn, ...wattunnelEn },
  fa: { ...fa, ...packetway.fa, ...analyticsFa, ...probesFa, ...commercialFa, ...automationFa, ...dnsUpstreamsFa, ...wattunnelFa },
};

function readSavedLang(): Lang {
  try {
    const v = localStorage.getItem(STORE_KEY);
    if (v === 'fa' || v === 'en') return v;
  } catch { /* private mode */ }
  return 'en';
}

let currentLang: Lang = readSavedLang();

function applyDocDir(lang: Lang): void {
  if (typeof document === 'undefined') return;
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'fa' ? 'rtl' : 'ltr';
}

// Apply immediately on module load to avoid RTL/LTR flash.
applyDocDir(currentLang);

export function getLang(): Lang {
  return currentLang;
}

export function t(key: string, vars?: Record<string, string | number>): string {
  let out = dict[currentLang][key] ?? dict.en[key] ?? key;
  if (vars) {
    for (const k of Object.keys(vars)) {
      out = out.split('{' + k + '}').join(String(vars[k]));
    }
  }
  return out;
}

export function applyI18n(root: ParentNode = document): void {
  if (typeof document === 'undefined') return;
  root.querySelectorAll<HTMLElement>('[data-i18n]').forEach(el => {
    const key = el.getAttribute('data-i18n');
    if (key) el.textContent = t(key);
  });
  root.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>('[data-i18n-placeholder]').forEach(el => {
    const key = el.getAttribute('data-i18n-placeholder');
    if (key) el.placeholder = t(key);
  });
  root.querySelectorAll<HTMLElement>('[data-i18n-title]').forEach(el => {
    const key = el.getAttribute('data-i18n-title');
    if (key) el.title = t(key);
  });
  root.querySelectorAll<HTMLElement>('[data-i18n-aria]').forEach(el => {
    const key = el.getAttribute('data-i18n-aria');
    if (key) el.setAttribute('aria-label', t(key));
  });
}

export function setLang(lang: Lang): void {
  currentLang = lang;
  try { localStorage.setItem(STORE_KEY, lang); } catch { /* private mode */ }
  applyDocDir(lang);
  applyI18n();
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent<Lang>('dns-ui:lang', { detail: lang }));
  }
}

export function toggleLang(): Lang {
  const next: Lang = currentLang === 'fa' ? 'en' : 'fa';
  setLang(next);
  return next;
}
