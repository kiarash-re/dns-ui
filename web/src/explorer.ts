import { checkDirect } from './direct-check';
import { $, bytes, esc, fmt, get } from './common';
import { domainDetailButton, exactDomain, probeLabel } from './domain-detail';
import { getLang, t } from './i18n';
import { pwFormatTime, pwt } from './i18n/packetway';
import { loadCatalog, serviceName, type CatalogEntry } from './service-catalog';
import { averageBytes, loadDomainRows, type DomainRow } from './domain-workspace-data';

const tr = (en: string, fa: string) => getLang() === 'fa' ? fa : en;
const volume = (v: number | null) => v == null ? '—' : bytes(v);
const link = (host: string) => 'dns?q=' + encodeURIComponent(host);
const failure = () => tr('Data unavailable. Retry the request.', 'دریافت اطلاعات ناموفق بود. دوباره تلاش کنید.');
const retry = () => '<button class="btn" id="ex-retry">' + tr('Retry', 'تلاش دوباره') + '</button>';

function renderService(s: CatalogEntry, names: Map<number, string>): string {
  const o = s.observation;
  const state = o?.last_observed_at && o.coverage !== 'none' ? o.state : 'unknown';
  const hosts = (s.hostnames || []).map(host => `<div class="ex-host">
    <bdi dir="ltr">${domainDetailButton(host)}</bdi><a href="${link(host)}">${tr('Rules', 'قوانین')}</a></div>`).join('');
  const groups = (s.group_ids || []).map(id => {
    const name = names.get(id);
    return name ? `<a href="${link(name)}"><bdi>${esc(name)}</bdi></a>` : '#' + id;
  });
  return `<article class="c-card"><div class="wd-head"><h2><bdi>${esc(serviceName(s))}</bdi></h2>
    <span class="wd-state" data-state="${esc(state)}">${esc(pwt('pw.reports.health_' + state))}</span></div>
    <p class="wd-note">${o?.last_observed_at ? esc(pwFormatTime(o.last_observed_at)) : tr('No observations', 'بدون مشاهده')}
    ${o?.coverage === 'partial' ? tr('· Partial coverage', '· پوشش ناقص') : ''}</p>
    ${hosts || tr('No mapped hosts', 'دامنه‌ای ثبت نشده است')}
    <p class="wd-note">${t('detail.group')} · ${groups.join(' · ') || '—'}</p></article>`;
}

function traffic(row: DomainRow, nodes: Map<number, string>, partial: boolean) {
  const amounts = (r: Pick<DomainRow,'up'|'down'|'connections'|'l4Samples'>) => {
    const total = r.up == null || r.down == null ? null : r.up + r.down;
    const avg = averageBytes(r);
    return [volume(r.down), volume(r.up), volume(total), r.connections == null ? '—' : fmt(r.connections), r.l4Samples == null ? "—" : fmt(r.l4Samples), volume(avg)]
      .map(v => '<td dir="ltr">' + esc(v) + '</td>').join('');
  };
  return `<div class="ex-scroll" tabindex="0"><table><thead><tr>
    ${[t('detail.node'),tr('Download','دانلود'),tr('Upload','آپلود'),tr('Total','مجموع'),tr('Closed L7 connections','اتصال‌های بسته‌شدهٔ L7'),tr('L4 samples','نمونه‌های L4'),tr('Avg / connection','میانگین هر اتصال')].map(h => '<th scope="col">'+esc(h)+'</th>').join('')}
    </tr></thead><tbody>${row.nodes.map(n => `<tr><th scope="row"><bdi>${esc(nodes.get(n.id) || '#'+n.id)}</bdi></th>${amounts(n)}</tr>`).join('')}
    </tbody><tfoot><tr><th scope="row">${partial ? tr('Partial subtotal','جمع ناقص') : tr('All nodes','همهٔ نودها')}</th>${amounts(row)}</tr></tfoot></table></div>`;
}

export async function mountExplorer(view: 'domains' | 'services') {
  const root = document.querySelector<HTMLElement>('main.content')!;
  const params = new URLSearchParams(location.search);
  const domains = view === 'domains';
  let range: '6h' | '24h' = params.get("range") === '6h' ? '6h' : '24h';
  let query = params.get("q") || '', downloads = params.has('downloads');
  let sort = params.get("sort") === 'name' ? 'name' : 'down';
  let page = Math.max(1, Number.parseInt(params.get("page") || '1', 10) || 1);
  let rows: DomainRow[] = [], catalog: CatalogEntry[] = [], partial = false;
  const names = new Map<number, string>();
  let seq = 0, debounce = 0, loading = false, error = false;
  const size = 25;
  function chrome() {
    document.title = 'DNS-UI · ' + t('nav.' + view);
    root.innerHTML = `<section class="explorer"><div class="wd-head"><h1>${t('nav.'+view)}</h1>
      <a href="${domains ? 'dns' : 'settings#packetway'}">${domains ? tr('Routing rules','قوانین مسیریابی') : t('workspace.manage')}</a></div>
      <div class="ex-tools"><input id="ex-query" class="input" type="search" dir="auto" aria-label="${t('common.search')}" placeholder="${t('common.search')}">
      ${domains ? `<select class="select" dir="ltr" id="ex-range" aria-label="${tr('Time range','بازه زمانی')}"><option>24h</option><option>6h</option></select>
      <button class="btn" id="ex-download" aria-pressed="${downloads}">${tr('Likely downloads','دانلودهای احتمالی')}</button>
      <select class="select" id="ex-sort" aria-label="${tr('Sort','مرتب‌سازی')}"><option value="down">${tr('Download ↓','دانلود ↓')}</option><option value="name">${tr('Domain ↑','دامنه ↑')}</option></select>` : ''}
      <button class="btn" id="ex-refresh">${t('workspace.refresh')}</button></div>
      <p class="wd-note" id="ex-status" role="status"></p><div id="ex-results"></div><div class="ex-paging" id="ex-paging"></div></section>`;
    const q = $<HTMLInputElement>('ex-query');
    q.value = query;
    q.oninput = () => {
      query = q.value; page = 1;
      if (!domains) { draw(); return; }
      clearTimeout(debounce);
      seq++; loading = true; draw();
      debounce = window.setTimeout(load, 260);
    };
    $('ex-refresh').onclick = load;
    if (domains) {
      const r = $<HTMLSelectElement>('ex-range'), s = $<HTMLSelectElement>('ex-sort');
      r.value = range; s.value = sort;
      r.onchange = () => { range = r.value === '6h' ? '6h' : '24h'; page = 1; void load(); };
      s.onchange = () => { sort = s.value; page = 1; draw(); };
      $('ex-download').onclick = () => { downloads = !downloads; page = 1; draw(); };
    }
  }
  function draw() {
    const result = $('ex-results'), status = $('ex-status');
    $('ex-paging').replaceChildren();
    if (domains) $('ex-download').setAttribute('aria-pressed', String(downloads));
    if (loading || error) {
      result.innerHTML = loading ? '' : retry();
      status.textContent = loading ? t('common.loading') : failure();
      if (!loading) $('ex-retry').onclick = load;
      return;
    }
    const q = query.trim().toLowerCase();
    const filtered = rows.filter(r => !downloads || r.likelyDownload).sort((a,b) => sort === 'name' ? a.host.localeCompare(b.host) : (b.down ?? -1) - (a.down ?? -1));
    const services = catalog.filter(s => [s.label_en, s.label_fa, s.id, ...s.hostnames || []].some(v => v?.toLowerCase().includes(q)));
    const count = domains ? filtered.length : services.length;
    const pages = Math.max(1, Math.ceil(count / size));
    page = Math.min(page, pages);
    const start = (page - 1) * size;
    const url = new URLSearchParams({ view });
    if (query) url.set('q', query);
    if (page > 1) url.set('page', String(page));
    if (domains) {
      url.set('range', range); url.set('sort', sort);
      if (downloads) url.set('downloads','1');
    }
    history.replaceState(null, '', '?' + url);
    status.textContent = fmt(count) + ' · ' + (partial ? tr('Partial results · sorted within loaded records only · ', 'نتایج ناقص · مرتب‌سازی فقط بر اساس داده‌های دریافتی · ') : '') +
      (domains ? tr('Measured traffic only. Unmeasured DIRECT traffic is unknown. Open a host for its effective rule.', 'فقط مصرف ثبت‌شده. حجم اندازه‌گیری‌نشدهٔ DIRECT نامعلوم است. برای دیدن قانون مؤثر، دامنه را باز کنید.')
        : tr('Only explicitly mapped hosts are shown.', 'فقط دامنه‌هایی نمایش داده می‌شوند که به سرویس نسبت داده شده‌اند.'));
    if (!count) {
      result.innerHTML = '<div class="c-card">' + tr('No matches','نتیجه‌ای پیدا نشد') + '</div>';
      if (domains && exactDomain(query)) result.innerHTML += domainDetailButton(query.trim());
      return;
    }
    if (domains) result.innerHTML = filtered.slice(start,start+size).map(r => {
      const host = exactDomain(r.host);
      return `<article class="ex-row"><div class="ex-main"><div><bdi dir="ltr">${domainDetailButton(r.host)}</bdi>
        <p class="wd-note">${esc(r.groups.join(' · ') || '—')}</p></div>
        <span>${tr('Direct','مستقیم')} · ${esc(r.status === 'unknown' ? t('detail.unknown') : probeLabel(r.status))}</span>
        <bdi dir="ltr">↓ ${volume(r.down)}</bdi>${partial ? '<small>'+tr('Partial','ناقص')+'</small>' : ''}
        ${r.bypassed ? '<span>Bypass</span>' : ''}
        <a href="${link(r.host)}">${tr('Rules','قوانین')}</a></div>
        <details><summary>${tr('Traffic by node','مصرف هر نود')} · ${range}</summary>${traffic(r,names,partial)}</details>
        ${host ? `<div class="ex-host"><button type="button" class="btn" data-retest="${esc(r.host)}">${tr('Retest direct path','آزمون دوبارهٔ مسیر مستقیم')}</button>
          <a href="analytics?q=${encodeURIComponent(r.host)}#analytics-domains-title">${tr('Policy review','بررسی سیاست')}</a></div>
          <p role="status" class="wd-note"></p>` : ''}
        </article>`;
    }).join('');
    else result.innerHTML = '<div class="wd-grid">' + services.slice(start,start+size).map(s => renderService(s,names)).join('') + '</div>';
    if (pages > 1) {
      $('ex-paging').innerHTML = `<button class="btn" id="ex-prev" ${page===1?'disabled':''}>${t('detail.prev')}</button> ${page} / ${pages} <button class="btn" id="ex-next" ${page===pages?'disabled':''}>${t('detail.next')}</button>`;
      const move = (offset: number) => { page += offset; draw(); $('ex-query').focus(); };
      $('ex-prev').onclick = () => move(-1);
      $('ex-next').onclick = () => move(1);
    }
  }
  async function load() {
    clearTimeout(debounce);
    const current = ++seq;
    loading = true; error = false; draw();
    try {
      if (domains) {
        const response = await loadDomainRows(range, query.trim());
        if (seq !== current) return;
        rows = response.rows; partial = response.partial;
      } else {
        const response = await loadCatalog(true);
        if (seq !== current) return;
        catalog = response;
      }
    } catch { if (seq === current) error = true; }
    if (seq === current) { loading = false; draw(); }
  }
  chrome();
  window.addEventListener('dns-ui:lang', () => { chrome(); draw(); });
  root.addEventListener('click', event => {
    const button = (event.target as Element).closest<HTMLButtonElement>('[data-retest]');
    const host = button?.dataset.retest;
    if (!button || !host || !exactDomain(host) || loading) return;
    const output = button.closest('article')!.querySelector<HTMLElement>('[role=status]')!;
    checkDirect(button, output, host, probeLabel);
  });
  const labels = await get<{id:number;name:string}[]>(domains ? 'nodes' : 'groups').catch(() => []);
  for (const n of labels || []) names.set(n.id,n.name);
  await load();
}
