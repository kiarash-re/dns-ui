import { $, clock, esc, get, short } from './common';
import { domainDetailButton } from './domain-detail';
import { getLang, t } from './i18n';
import { pwFormatTime, pwt } from './i18n/packetway';
import { loadCatalog, serviceName, type CatalogEntry } from './service-catalog';
import { loadWorkspaceHealth } from './workspace-data';

interface Snapshot {
  dns: { running: boolean; panel_dns?: boolean; dns_nodes?: { online: boolean; dns_running: boolean }[] };
  servers: { local: boolean; status: string }[];
  mix: { p95: number; total: number };
}

const tr = (en: string, fa: string) => getLang() === 'fa' ? fa : en;
const failure = () => tr('Unavailable · try refreshing', 'دریافت اطلاعات ناموفق بود. دوباره تلاش کنید.');
const unavailable = () => '<p class="wd-note">' + failure() + '</p>';
const empty = (message: string) => '<p class="wd-note">' + esc(message) + '</p>';

function serviceRows(services: CatalogEntry[]) {
  const states: Record<string, string> = {
    healthy: tr('Healthy', 'سالم'), degraded: tr('Degraded', 'افت کیفیت'),
    down: tr('Down', 'قطع'), unknown: tr('Unknown', 'نامشخص'),
  };
  return services.map(s => {
    const o = s.observation;
    const state = o?.coverage !== 'none' && o?.last_observed_at ? o.state : 'unknown';
    const hosts = (s.hostnames || []).map(host => '<bdi dir="ltr">' + domainDetailButton(host) + '</bdi>').join(' ');
    const when = o?.last_observed_at ? pwFormatTime(o.last_observed_at) : tr('No observations', 'بدون مشاهده');
    return `<details class="wd-row" data-service-id="${esc(s.id)}"><summary><bdi>${esc(serviceName(s))}</bdi>
      <span class="wd-state" data-state="${esc(state)}">${esc(states[state] || states.unknown)}</span></summary>
      <p>${esc(when)} ${o?.coverage === 'partial' ? tr('· Partial coverage', '· پوشش ناقص') : ''}</p>
      <div class="wd-hosts">${hosts || tr('No hosts mapped', 'دامنه‌ای ثبت نشده است')}</div></details>`;
  }).join('') || empty(tr('No services configured', 'سرویسی تعریف نشده است'));
}

type Health = Awaited<ReturnType<typeof loadWorkspaceHealth>>;
// The panel discards snapshots after two minutes. A focused tab can outlive that window.
function fresh(health: Health) {
  const age = Date.now() / 1000 - health.observedAt;
  return health.mode !== 'off' && health.observedAt > 0 && age >= -5 && age < 120;
}
function pathRows(health: Health) {
  const { paths, observedAt } = health;
  if (health.mode === 'off') return empty(pwt('pw.link.off'));
  if (!paths.length) return empty(tr('No resolver measurements', 'مسیر اندازه‌گیری‌شده‌ای وجود ندارد'));
  return empty((fresh(health) ? tr('Snapshot', 'زمان گزارش') : tr('Stale or undated snapshot','گزارش قدیمی یا بدون تاریخ')) + ' · ' + (observedAt ? pwFormatTime(observedAt) : '—')) +
    paths.map(p => {
      const flags = [p.preferred && tr('Preferred', 'ترجیحی'), p.proposed && tr('Proposed', 'پیشنهادی')].filter(Boolean);
      return `<details class="wd-row"><summary><bdi dir="ltr">${esc(p.resolver)} → ${esc(p.edge)}</bdi>
        <span class="wd-state" data-state="${esc(p.state)}">${esc(pwt('pw.link.' + p.state))}</span>
        <bdi dir="ltr">TLS application p95 · ${p.p95 === null ? '—' : Math.round(p.p95) + ' ms'}</bdi></summary>
        <p>${flags.join(' · ')} · ${tr('Actual traffic path unknown', 'مسیر واقعی ترافیک نامشخص است')}</p>
        <p>${[health.mode, p.reason].filter(Boolean).map(k => esc(pwt('pw.link.' + k))).join(' · ')}
        ${p.cooldownUntil > Date.now()/1000 ? esc(pwt('pw.link.until') + ' ' + pwFormatTime(p.cooldownUntil)) : ''}</p>
        <p dir="ltr">Jitter ${p.jitter === null ? '—' : Math.round(p.jitter) + ' ms'} ·
        ${tr('Error', 'خطا')} ${p.error === null ? '—' : p.error.toFixed(1) + '%'} · n=${p.samples}</p></details>`;
    }).join('');
}

export function mountDashboard() {
  $('workspace-dashboard').hidden = false;
  const refresh = $<HTMLButtonElement>('wd-refresh');
  let snapshot: Snapshot | undefined, updated = 0, failed = false;
  let catalog: CatalogEntry[] | null | undefined;
  let health: Health | null | undefined;
  type AuditEntry = { ts: number; event: string };
  let audit: AuditEntry[] | null | undefined;
  let received = 0;
  function summary() {
    $('wd-time').textContent = failed ? failure() : updated ? tr('Overview updated', 'آخرین دریافت نمای کلی') + ' · ' + clock(updated) : t('common.loading');
    if (health?.paths.length && !fresh(health) && $('wd-health').querySelector('[data-state]')) {
      const note = $('wd-health').querySelector('.wd-note');
      if (note) note.textContent = tr('Stale or undated snapshot','گزارش قدیمی یا بدون تاریخ') + ' · ' + (health.observedAt ? pwFormatTime(health.observedAt) : '—');
    }
    const alerts: string[] = [];
    if (snapshot && !failed) {
      const { dns, servers } = snapshot;
      if (dns.panel_dns !== false && !dns.running) alerts.push(tr('Panel DNS stopped', 'DNS پنل متوقف است'));
      const offline = (dns.dns_nodes || []).filter(n => !n.online || !n.dns_running).length;
      if (offline) alerts.push(tr('Unavailable resolvers', 'DNS خارج از دسترس') + ' · ' + offline);
      const down = servers.filter(n => !n.local && n.status === 'down').length;
      if (down) alerts.push(tr('Offline nodes', 'نود آفلاین') + ' · ' + down);
    }
    const affected = catalog?.filter(s => s.observation?.last_observed_at && s.observation.coverage !== 'none' && ['down','degraded'].includes(s.observation.state));
    if (affected?.length) alerts.push(tr('Affected services', 'سرویس‌های دارای مشکل') + ' · ' + affected.map(serviceName).join('، '));
    const degraded = health && fresh(health) && health.paths.filter(p => p.state === 'degraded' || p.state === 'offline').length;
    if (degraded) alerts.push(tr('Poor paths', 'مسیر ضعیف') + ' · ' + degraded);
    const mix = snapshot?.mix;
    const text = alerts.length ? '▲ ' + alerts.join('  ·  ') : tr('Network overview', 'نمای کلی شبکه');
    const strip = `<div class="wd-strip ${alerts.length ? 'wd-warning' : ''}"><strong>${esc(text)}</strong>
      <span dir="ltr">DNS · 5 min · ${!failed && mix?.total ? short(mix.total) + ' · upstream p95 ' + (mix.p95 > 0 ? esc(mix.p95) + ' ms' : '—') : '—'}</span>
      <a href="./?view=domains&amp;downloads=1">${tr('Top downloads · 24h', 'بیشترین دانلودها · ۲۴ ساعت')}</a>
      <a href="analytics">${esc(t('nav.analytics'))}</a></div>`;
    const alertsBox = $('wd-alerts');
    if (!alertsBox.contains(document.activeElement) && alertsBox.innerHTML !== strip) alertsBox.innerHTML = strip;
  }
  let requested = new URLSearchParams(location.search).get("service");
  function cards() {
    const expanded = new Set(Array.from(document.querySelectorAll<HTMLDetailsElement>('[data-service-id][open]'), el => el.dataset.serviceId));
    $('wd-services').innerHTML = catalog === undefined ? t('common.loading') : catalog ? serviceRows(catalog) : unavailable();
    for (const row of document.querySelectorAll<HTMLDetailsElement>('[data-service-id]')) {
      if (expanded.has(row.dataset.serviceId)) row.open = true;
      if (requested && requested === row.dataset.serviceId) {
        row.open = true;
        row.querySelector('summary')?.focus();
        requested = null;
      }
    }
    $('wd-received').textContent = received ? tr('Checks fetched', 'دریافت پایش‌ها') + ' · ' + clock(received) : '';
    $('wd-audit').innerHTML = audit === undefined ? t('common.loading') : audit ? audit.map(entry =>
      '<li><time>' + esc(pwFormatTime(entry.ts)) + '</time> <bdi>' + esc(entry.event) + '</bdi></li>').join('') || '<li>—</li>' : '<li>' + failure() + '</li>';
    const pathOpen = new Set(Array.from($('wd-health').querySelectorAll('details[open]'), r => r.querySelector('bdi')?.textContent));
    $('wd-health').innerHTML = health === undefined ? t('common.loading') : health ? pathRows(health) : unavailable();
    for (const row of $('wd-health').querySelectorAll('details')) {
      row.open = pathOpen.has(row.querySelector('bdi')?.textContent);
    }
    summary();
  }
  async function reload() {
    if (refresh.disabled) return;
    refresh.disabled = true;
    try {
      [catalog, health, audit] = await Promise.all([
        loadCatalog(true).catch(() => null),
        loadWorkspaceHealth().catch(() => null),
        get<{rows: AuditEntry[]}>('logs/audit?kind=change&limit=3').then(r => r.rows || []).catch(() => null),
      ]);
      received = Date.now();
      cards();
    } finally { refresh.disabled = false; }
  }
  cards();
  void reload();
  refresh.addEventListener('click', reload);
  setInterval(() => {
    if (!document.hidden && !document.querySelector('dialog[open], .wd-grid :focus')) void reload();
  }, 60000);
  window.addEventListener('dns-ui:lang', cards);
  return {
    update(data: Snapshot) { snapshot = data; updated = Date.now(); failed = false; summary(); },
    unavailable() { failed = true; summary(); },
  };
}
