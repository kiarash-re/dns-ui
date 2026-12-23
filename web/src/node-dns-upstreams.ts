import { closeModals, dateTime, del, esc, fail, get, icon, openModal, post, put, toast } from './common';
import { getLang, t } from './i18n';

type Mode = 'inherit' | 'custom';
type Layer = 'dns' | 'engine';
type Target = Layer | 'candidate';
type TestMode = 'individual' | 'effective';
interface LayerConfig { mode?: Mode; upstreams?: string[] }
interface Config extends LayerConfig { engine?: LayerConfig }
interface Effective {
  global_upstreams: string[];
  node_mode: Mode;
  engine_mode: Mode;
  effective_dns_upstreams: string[];
  effective_engine_upstreams: string[];
  dns_source: 'global' | 'node_custom';
  engine_source: 'global' | 'node_custom' | 'engine_custom';
}
interface Probe {
  upstream: string; protocol: string; status: string; latency_ms: number;
  timeout?: boolean; rcode?: string; a_records?: string[]; aaaa_records?: string[]; cname_records?: string[];
  transport_error?: string; tls_error?: string; truncated?: boolean; tcp_retry?: boolean; cache_bypassed: boolean;
}
interface Health {
  status: string; tested_at?: number; latency_ms?: number; origin_node_name?: string;
  domain?: string; qtype?: string; selected_upstream?: string; error?: string; results?: Probe[];
}
interface TestResponse extends Health {
  timestamp: number; execution_origin: string; cache_bypassed: boolean;
}
interface NodeResponse {
  node_id: number; node_name: string; configured: Config; effective: Effective;
  sync_status: string; diagnostics_supported?: boolean; health?: Health | null;
}
interface Overview { inheriting_count: number; custom_count: number; nodes: NodeResponse[] }
export interface NodeDNSFields {
  id: number;
  dns_upstreams?: Config;
  effective_dns_upstreams?: Effective | string[];
  dns_upstreams_health?: Health | null;
  dns_upstreams_sync_status?: string;
}

export function detectUpstreamProtocol(value: string) {
  const address = value.trim();
  if (address.startsWith('https://')) return 'DoH';
  if (address.startsWith('tls://')) return 'DoT';
  if (address.startsWith('tcp://')) return 'TCP';
  return 'UDP';
}

// Compare canonical endpoints, but preserve the user's original string for the API.
function endpointKey(value: string): string {
  if (!value || /[\s\\#\p{Cc}]/u.test(value)) return '';
  const scheme = /^(udp|tcp|tls|https):\/\//.exec(value);
  const protocol = scheme?.[1] || 'udp';
  const address = value.slice(scheme?.[0].length || 0);
  const authority = address.split(/[/?]/, 1)[0];
  const https = protocol === 'https';
  if (!https && authority !== address) return '';
  const bareV6 = !https && !authority.startsWith('[') && authority.split(':').length > 2;
  const hostPort = bareV6 ? '[' + authority + ']' : authority;
  const match = /^(\[[\da-fA-F:.]+\]|[\w.-]+)(?::(\d+))?$/.exec(hostPort);
  if (!match || (match[2] && (+match[2] < 1 || +match[2] > 65535))) return '';
  let host = match[1].toLowerCase();
  if (host.startsWith('[')) {
    try { host = new URL('https://' + host).hostname; } catch { return ''; }
  } else if (/^[\d.]+$/.test(host)) {
    const parts = host.split('.');
    if (parts.length !== 4 || parts.some(p => !/^(0|[1-9]\d{0,2})$/.test(p) || +p > 255)) return '';
  } else {
    const labels = host.replace(/\.$/, '').split('.');
    if (host.length > 253 || labels.some(p => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p))) return '';
  }
  if (https) {
    if (/%(?![\da-f]{2})/i.test(address.split('?')[0])) return '';
    try {
      const parsed = new URL(value);
      const normPort = parsed.port && parsed.port !== '443' ? ':' + parsed.port : '';
      return 'https://' + parsed.hostname.toLowerCase() + normPort + (parsed.pathname || '/') + parsed.search;
    } catch { return ''; }
  }
  const port = Number(match[2] || (protocol === 'tls' ? 853 : 53));
  return protocol + '://' + host + ':' + port;
}

export function validateUpstreamInput(input: string, existing: string[] = []) {
  const key = endpointKey(input.trim());
  if (!key) return 'ndns.diag_empty_error';
  if (existing.some(other => endpointKey(other.trim()) === key)) return 'ndns.diag_duplicate_error';
  return '';
}

export function reorderList(list: string[], from: number, to: number) {
  const copy = list.slice();
  if (from >= 0 && from < list.length && to >= 0 && to < list.length) copy.splice(to, 0, ...copy.splice(from, 1));
  return copy;
}

export function computeLocalEffectivePreview(global: string[], config: Config): Effective {
  const custom = config.mode === 'custom', override = config.engine?.mode === 'custom';
  const dns = custom ? config.upstreams || [] : global;
  const source = custom ? 'node_custom' : 'global';
  return {
    global_upstreams: global, node_mode: config.mode || 'inherit', engine_mode: config.engine?.mode || 'inherit',
    effective_dns_upstreams: dns, dns_source: source,
    effective_engine_upstreams: override ? config.engine?.upstreams || [] : dns,
    engine_source: override ? 'engine_custom' : source,
  };
}

const millis = (time: number) => time < 1e12 ? time * 1000 : time;
export function isHealthStale(time?: number, now = Date.now()) {
  return !!time && now - millis(time) > 86400000;
}

export function classifyStatusTone(status: string) {
  switch (status) {
    case 'applied': case 'healthy': return 'ok';
    case 'degraded': case 'pending': case 'stale': return 'warn';
    case 'failed': case 'timeout': case 'unreachable': case 'dns_error': return 'error';
    default: return 'off';
  }
}

const label = (key: string) => esc(t('ndns.' + key));
const mono = (value: string) => `<bdi class="mono" dir="ltr">${esc(value)}</bdi>`;
const pill = (text: string, tone = 'off') => `<span class="pill pill--${tone}">${text}</span>`;
const modeBadge = (mode?: Mode) => mode === 'custom' ? pill(label('mode_custom'), 'accent') : pill(label('mode_global'), 'info');
function statusBadge(prefix: 'sync' | 'health', status = 'unknown') {
  const key = 'ndns.' + prefix + '_' + status;
  return pill(t(key) === key ? label(prefix + '_unknown') : esc(t(key)), classifyStatusTone(status));
}
function latency(ms?: number) {
  return ms == null ? '' : mono(new Intl.NumberFormat(getLang(), {
    style: 'unit', unit: 'millisecond', maximumFractionDigits: 2,
  }).format(ms));
}
function tested(time?: number, relative = false) {
  if (!time) return '';
  const seconds = Math.max(0, Math.floor((Date.now() - millis(time)) / 1000));
  const unit = seconds >= 86400 ? 'day' : seconds >= 3600 ? 'hour' : seconds >= 60 ? 'minute' : 'second';
  const amount = Math.floor(seconds / { day: 86400, hour: 3600, minute: 60, second: 1 }[unit]);
  const date = dateTime(millis(time));
  const text = relative ? new Intl.RelativeTimeFormat(getLang(), { style: 'short' }).format(-amount, unit) : mono(date);
  return `<span class="help" title="${label('diag_last_tested')} · ${esc(date)}">${text}</span>`
    + (isHealthStale(time) ? pill(label('health_stale'), 'warn') + (relative ? '' : label('diag_stale_hint')) : '');
}

export function renderNodeDNSCard(node: NodeDNSFields) {
  const effective = node.effective_dns_upstreams;
  const data = Array.isArray(effective) ? undefined : effective;
  const mode = data?.node_mode ?? node.dns_upstreams?.mode;
  const addresses = (Array.isArray(effective) ? effective : data?.effective_dns_upstreams)
    ?? (mode === 'custom' ? node.dns_upstreams?.upstreams : undefined);
  const override = (data?.engine_mode ?? node.dns_upstreams?.engine?.mode) === 'custom';
  const health = node.dns_upstreams_health;
  const list = esc(addresses?.join(', ') || '—');
  return `<section class="ndns-strip">
    <div class="ndns-line"><strong>${label('title')}</strong>${modeBadge(mode)}${override ? pill(label('engine_override'), 'accent') : ''}</div>
    <div class="ndns-clip mono" dir="ltr" title="${list}">${list}</div>
    <div class="ndns-line">${statusBadge('sync', node.dns_upstreams_sync_status)}
      ${health?.status ? statusBadge('health', health.status) + latency(health.latency_ms) + tested(health.tested_at, true)
        : '<span class="help">' + label('diag_never_tested') + '</span>'}</div>
    <div class="ndns-line">${['test_dns', 'configure'].map(key =>
      `<button type="button" class="btn" data-ndns="${node.id}" data-action="${key}" aria-label="${label(key)}">${label(key)}</button>`).join('')}</div>
  </section>`;
}

export function renderDNSOverview(data: Overview) {
  const nodes = data.nodes || [];
  const names = nodes.filter(n => n.effective.node_mode !== 'custom').map(n => mono(n.node_name));
  return `<div class="ndns-line"><strong>${label('global_overview_title')}</strong>
    ${pill(label('global_inheriting_count') + ' · ' + data.inheriting_count, 'info')}
    ${pill(label('global_custom_count') + ' · ' + data.custom_count, 'accent')}</div>
    <div class="ndns-hint">${label('global_affected_hint')}${names.length ? '<div>' + names.join(' · ') + '</div>' : ''}</div>
    <div class="ndns-nodes">${nodes.map(n => `<div class="ndns-line">${mono(n.node_name)}${modeBadge(n.effective.node_mode)}
      ${mono(n.effective.effective_dns_upstreams.join(', ') || '—')}</div>`).join('') || label('global_no_nodes')}</div>`;
}

export function mountDNSOverview(input: HTMLTextAreaElement) {
  input.dir = 'ltr';
  const box = document.createElement('section');
  box.className = 'ndns-panel ndns-overview';
  input.closest('.set-row')!.after(box);
  let data: Overview | undefined;
  let generation = 0;
  function draw() {
    if (data) box.innerHTML = renderDNSOverview(data);
  }
  async function refresh() {
    const request = ++generation;
    box.textContent = t('common.loading');
    data = undefined;
    try {
      const result = await get<Overview>('dns/upstreams/overview');
      if (request !== generation) return;
      data = result;
      draw();
    } catch (error) {
      if (request !== generation) return;
      box.innerHTML = `<div class="ndns-line" role="alert">${label('global_overview_title')} · ${mono(String(error))}
        <button type="button" class="btn">${esc(t('common.refresh'))}</button></div>`;
      box.querySelector('button')!.onclick = refresh;
    }
  }
  window.addEventListener('dns-ui:lang', draw);
  void refresh();
  return refresh;
}

function banner(message: string, detail?: unknown) {
  return `<div class="ndns-error" role="alert">${message} ${detail ? mono(detail instanceof Error ? detail.message : String(detail)) : ''}</div>`;
}

export function renderDNSResults(report: Health | TestResponse) {
  const live = 'timestamp' in report;
  const origin = live
    ? ((report as TestResponse & { node_name?: string }).node_name || (report.execution_origin === 'local_panel' ? label('source_global') : report.execution_origin))
    : report.origin_node_name;
  const time = live ? report.timestamp : report.tested_at;
  const bypass = live && report.cache_bypassed;
  return `<div class="ndns-line">${statusBadge('health', report.status)} ${latency(report.latency_ms)}
    ${report.domain ? mono(report.domain + ' ' + (report.qtype || '')) : ''}
    ${bypass ? pill(label('diag_cache_bypass'), 'info') : ''}</div>
    <div class="ndns-line help">${origin ? label('diag_origin') + ' ' + mono(origin) : ''}
      ${time ? label('diag_last_tested') + ' ' + tested(time) : ''}</div>
    ${report.error ? banner(label('test_err'), report.error) : ''}
    ${(report.results || []).map(result => {
      const selected = report.selected_upstream === result.upstream;
      const records = [['A', result.a_records], ['AAAA', result.aaaa_records], ['CNAME', result.cname_records]] as const;
      const answers = records.map(([type, values]) => values?.length ? mono(type + ' ' + values.join(', ')) : '').filter(Boolean);
      return `<article class="ndns-panel${selected ? ' ndns-selected' : ''}">
        <div class="ndns-line">${mono(result.upstream)} ${pill(detectUpstreamProtocol(result.upstream))}
          ${selected ? pill(label('diag_selected'), 'accent') : ''}</div>
        <div class="ndns-line">${statusBadge('health', result.timeout ? 'timeout' : result.status)}
          ${label('diag_latency')} ${latency(result.latency_ms)}
          ${result.rcode ? label('diag_rcode') + ' ' + mono(result.rcode) : ''}
          ${result.tcp_retry ? pill(label('diag_tcp_retry'), 'warn') : ''}
          ${!bypass && result.cache_bypassed ? pill(label('diag_cache_bypass'), 'info') : ''}</div>
        <div class="ndns-line help">${label('diag_answers')} ${answers.join(' · ') || label('diag_no_answers')}</div>
        ${result.tls_error || result.transport_error ? banner(label('test_err'), result.tls_error || result.transport_error) : ''}
      </article>`;
    }).join('')}`;
}

function previewHTML(e: Effective) {
  return (['dns', 'engine'] as const).map(layer =>
    `<div class="ndns-line">${label('effective_' + layer)} ${pill(label('source_' + e[`${layer}_source`]), 'info')}
      ${mono(e[`effective_${layer}_upstreams`].join(', ') || '—')}</div>`).join('');
}

function editorHTML(layer: Layer, config: LayerConfig) {
  const engine = layer === 'engine';
  const modes = engine ? ['engine_inherit', 'engine_custom'] : ['inherit_global', 'custom_upstream'];
  return `<div data-layer="${layer}" class="ndns-stack">
    <div class="radios" role="group" aria-label="${label(engine ? 'engine_override' : 'title')}">
      ${['inherit', 'custom'].map((mode, i) => {
        const active = (config.mode || 'inherit') === mode;
        return `<button type="button" class="${active ? 'on' : ''}" aria-pressed="${active}" data-mode="${mode}">${label(modes[i])}</button>`;
      }).join('')}
    </div>
    <div class="ndns-stack" data-custom ${config.mode === 'custom' ? '' : 'hidden'}>
      <div data-list></div>
      <form class="ndns-line">
        <input class="input mono ndns-grow" dir="ltr" spellcheck="false" autocomplete="off" aria-label="${label('add_upstream')}" placeholder="${label('upstream_placeholder')}">
        <span data-protocol></span>
        <button type="submit" class="btn">${icon('i-plus', 'icon-14')}${label('add_upstream')}</button>
      </form>
      <div data-validation role="alert" class="ndns-error" hidden></div>
    </div>
  </div>`;
}

function listHTML(list: string[], supported: boolean) {
  return list.map((value, i) => {
    const action = (key: string, symbol: string, disabled: boolean) =>
      `<button type="button" class="${symbol ? 'icon-btn' : 'btn btn--ghost'}${key === 'remove' ? ' danger' : ''}"
        data-ndns-edit="${key}" aria-label="${label(key)} ${i + 1}" title="${label(key)}" ${disabled ? 'disabled' : ''}>
        ${symbol ? icon(symbol, 'icon-16') : label(key)}</button>`;
    return `<div class="ndns-line ndns-item" data-index="${i}"><span class="help">${i + 1}</span>
      <bdi class="mono ndns-grow" dir="ltr">${esc(value)}</bdi>${pill(detectUpstreamProtocol(value))}
      <div class="ndns-line">${action('move_up', 'i-up', i === 0)}${action('move_down', 'i-down', i === list.length - 1)}
        ${action('test_one', '', !supported)}${action('remove', 'i-trash', false)}</div></div>`;
  }).join('');
}

export function renderDNSEditor(data: NodeResponse) {
  const { configured, diagnostics_supported: supported, health } = data;
  return `<div class="dialog-body ndns-stack">
    ${editorHTML('dns', configured)}
    <details><summary>${label('advanced_engine')}</summary>
      <p class="help">${label('advanced_engine_hint')}</p>
      ${editorHTML('engine', configured.engine || {})}
    </details>
    <section class="ndns-panel" aria-live="polite" data-preview></section>
    <section class="ndns-stack">
      <strong>${label('diag_title')}</strong>
      ${supported === false ? statusBadge('health', 'unsupported') : ''}
      <div class="ndns-line" ${supported === false ? 'hidden' : ''}>
        <label class="field ndns-grow">${label('test_domain')}
          <input class="input mono" dir="ltr" data-domain required spellcheck="false" value="example.com" placeholder="${label('test_domain_placeholder')}"></label>
        <label class="field">${label('query_type')}<select class="select" dir="ltr" data-qtype><option>A</option><option>AAAA</option></select></label>
        <label class="field">${label('target_label')}<select class="select" data-target>
          <option value="dns">${label('target_dns')}</option><option value="engine">${label('target_engine')}</option>
          <option value="candidate">${label('target_candidate')} · DNS</option>
          <option value="candidate-engine">${label('target_candidate')} · L4/L7</option>
        </select></label>
      </div>
      <div class="ndns-line" ${supported === false ? 'hidden' : ''}>
        <button type="button" class="btn" data-test="individual">${label('test_all')}</button>
        <button type="button" class="btn" data-test="effective">${label('test_effective')}</button>
      </div>
      <div class="ndns-stack" data-results tabindex="-1" aria-live="polite">${health?.status ? renderDNSResults(health) : label('diag_never_tested')}</div>
    </section>
    <div data-error hidden></div>
  </div>
  <div class="dialog-foot" data-footer>
    <button type="button" class="btn btn--danger" data-reset>${label('reset_global')}</button>
    <button type="button" class="btn" data-close>${label('cancel')}</button>
    <button type="button" class="btn btn--primary" data-save>${label('save')}</button>
  </div>
  <div class="dialog-foot" data-confirm hidden>
    <strong>${label('reset_confirm')}</strong>
    <button type="button" class="btn" data-back>${label('cancel')}</button>
    <button type="button" class="btn btn--danger-solid" data-delete>${label('reset_global')}</button>
  </div>`;
}

const nodePath = (id: number) => `nodes/${id}/dns-upstreams`;

export function testNodeDNS(id: number, mode: TestMode, target: Target, domain: string, qtype: string, upstreams?: string[]) {
  return post<TestResponse>(nodePath(id) + '/test', {
    mode, target, domain, qtype, upstreams: target === 'candidate' ? upstreams : undefined,
    save_health: target === 'dns',
  });
}

export function saveNodeDNS(id: number, config: Config | null) {
  if (!config) return del<NodeResponse>(nodePath(id));
  const layer = (value?: LayerConfig) => ({
    mode: value?.mode || 'inherit', upstreams: value?.mode === 'custom' ? value.upstreams : [],
  });
  return put<NodeResponse>(nodePath(id), { ...layer(config), engine: layer(config.engine) });
}

export async function openNodeDNS(id: number, testNow: boolean, refresh: () => Promise<void>) {
  const trigger = document.activeElement as HTMLElement | null;
  const modal = document.createElement('div');
  modal.className = 'modal ndns-modal';
  modal.id = 'm-node-dns';
  modal.hidden = true;
  modal.innerHTML = `<div class="dialog" role="dialog" aria-modal="true" aria-labelledby="ndns-heading">
    <div class="dialog-head"><h2 id="ndns-heading">${label('title')}</h2>
      <button type="button" class="icon-btn" data-close aria-label="${esc(t('common.close'))}">${icon('i-x', 'icon-16')}</button>
    </div><div data-body><div class="dialog-body" role="status">${esc(t('common.loading'))}</div></div></div>`;
  document.body.appendChild(modal);
  const find = <T extends HTMLElement = HTMLElement>(selector: string) => modal.querySelector<T>(selector)!;
  const body = find('[data-body]');
  const active = () => !modal.hidden && !modal.classList.contains('closing');
  openModal(modal.id);
  find('[data-close]').focus();
  // Shared closeModals handles Escape, backdrop and data-close, then hides after the animation.
  const observer = new MutationObserver(() => {
    if (!modal.hidden) return;
    observer.disconnect();
    modal.remove();
    if (trigger?.isConnected) trigger.focus({ preventScroll: true });
    else document.querySelector<HTMLElement>(`[data-ndns="${id}"][data-action="${testNow ? 'test_dns' : 'configure'}"]`)?.focus({ preventScroll: true });
  });
  observer.observe(modal, { attributes: true, attributeFilter: ['hidden'] });
  modal.onkeydown = event => {
    if (event.key !== 'Tab') return;
    const items = [...modal.querySelectorAll<HTMLElement>('button:enabled,input:enabled,select:enabled,summary')]
      .filter(el => !el.closest('[inert]') && el.getClientRects().length);
    const first = items[0], last = items[items.length - 1];
    if (document.activeElement === (event.shiftKey ? first : last)) {
      event.preventDefault();
      (event.shiftKey ? last : first).focus();
    }
  };

  let data: NodeResponse;
  try {
    data = await get<NodeResponse>(nodePath(id));
  } catch (error) {
    if (active()) body.innerHTML = `<div class="dialog-body">${banner(label('title'), error)}</div>`;
    return;
  }
  if (!active()) return;
  find('h2').insertAdjacentHTML('beforeend', ' · ' + mono(data.node_name));
  body.innerHTML = renderDNSEditor(data);
  const draft = (config?: LayerConfig): Required<LayerConfig> => ({
    mode: config?.mode || 'inherit', upstreams: [...(config?.upstreams || [])],
  });
  const dns = draft(data.configured), engine = draft(data.configured.engine);
  const config = () => ({ ...dns, engine });
  const effective = () => computeLocalEffectivePreview(data.effective.global_upstreams || [], config());
  const target = find<HTMLSelectElement>('[data-target]');
  const domain = find<HTMLInputElement>('[data-domain]');
  const results = find('[data-results]');
  const preview = find('[data-preview]');
  const supported = data.diagnostics_supported !== false;
  const errorBox = find('[data-error]');
  let testing = false, saving = false;

  async function runTest(mode: TestMode, single?: string) {
    if (testing || saving || !supported) return;
    domain.value = domain.value.trim();
    if (!domain.reportValidity()) return;
    const selected = single ? 'candidate' : target.value;
    const kind = selected === 'candidate-engine' ? 'candidate' : selected as Target;
    const list = single ? [single] : selected === 'candidate-engine' ? effective().effective_engine_upstreams : effective().effective_dns_upstreams;
    if (kind === 'candidate' && !list.length) {
      results.innerHTML = banner(label('diag_empty_error'));
      results.scrollIntoView({ block: 'nearest' });
      return;
    }
    testing = true;
    results.textContent = t('ndns.testing');
    results.focus({ preventScroll: true });
    results.scrollIntoView({ block: 'nearest' });
    const disableTests = (disabled: boolean) => {
      modal.querySelectorAll<HTMLButtonElement>('[data-test], [data-ndns-edit="test_one"], [data-save], [data-reset], [data-delete]')
        .forEach(button => button.disabled = disabled);
    };
    disableTests(true);
    try {
      const report = await testNodeDNS(id, mode, kind, domain.value, find<HTMLSelectElement>('[data-qtype]').value, list);
      results.innerHTML = renderDNSResults(report);
      if (kind === 'dns') refresh().catch(fail);
    } catch (error) {
      results.innerHTML = banner(label('test_err'), error);
    } finally {
      testing = false;
      disableTests(false);
    }
  }

  function bindLayer(layer: Layer, state: Required<LayerConfig>) {
    const section = find(`[data-layer="${layer}"]`);
    const custom = section.querySelector<HTMLElement>('[data-custom]')!;
    const input = section.querySelector('input')!;
    const rows = section.querySelector<HTMLElement>('[data-list]')!;
    const validation = section.querySelector<HTMLElement>('[data-validation]')!;
    const protocol = section.querySelector<HTMLElement>('[data-protocol]')!;
    const modes = section.querySelectorAll<HTMLButtonElement>('[data-mode]');
    function invalid(key: string) {
      if (layer === 'engine') find<HTMLDetailsElement>('details').open = true;
      validation.textContent = t(key);
      validation.hidden = false;
      input.setAttribute('aria-invalid', 'true');
      input.focus();
    }
    function draw() {
      custom.hidden = state.mode !== 'custom';
      modes.forEach(button => {
        const on = button.dataset.mode === state.mode;
        button.classList.toggle('on', on);
        button.setAttribute('aria-pressed', String(on));
      });
      rows.innerHTML = listHTML(state.upstreams, supported && !testing);
      validation.hidden = true;
      input.removeAttribute('aria-invalid');
      preview.innerHTML = previewHTML(effective());
      target.value = layer === 'dns' ? 'candidate' : 'candidate-engine';
      errorBox.hidden = true;
    }
    rows.innerHTML = listHTML(state.upstreams, supported);
    modes.forEach(button => button.onclick = () => {
      state.mode = button.dataset.mode as Mode;
      draw();
    });
    input.oninput = () => {
      protocol.innerHTML = endpointKey(input.value.trim()) ? pill(detectUpstreamProtocol(input.value)) : '';
      validation.hidden = true;
      input.removeAttribute('aria-invalid');
    };
    function add() {
      const problem = validateUpstreamInput(input.value, state.upstreams);
      if (problem) { invalid(problem); return false; }
      state.upstreams.push(input.value.trim());
      input.value = '';
      protocol.textContent = '';
      draw();
      input.focus();
      return true;
    }
    section.querySelector('form')!.onsubmit = event => { event.preventDefault(); add(); };
    rows.onclick = event => {
      const button = (event.target as HTMLElement).closest<HTMLButtonElement>('[data-ndns-edit]');
      if (!button) return;
      const i = Number(button.closest<HTMLElement>('[data-index]')!.dataset.index);
      const action = button.dataset.ndnsEdit;
      if (action === 'test_one') { void runTest('individual', state.upstreams[i]); return; }
      let next = i;
      if (action === 'remove') state.upstreams.splice(i, 1);
      else {
        next += action === 'move_up' ? -1 : 1;
        state.upstreams = reorderList(state.upstreams, i, next);
      }
      draw();
      const row = rows.children[Math.min(next, state.upstreams.length - 1)];
      (row?.querySelector<HTMLElement>(`[data-ndns-edit="${action}"]:enabled`) ?? row?.querySelector<HTMLElement>('button:enabled') ?? input).focus();
    };
    return () => {
      if (state.mode !== 'custom') return true;
      if (input.value.trim()) return add();
      if (state.upstreams.length) return true;
      invalid('ndns.diag_empty_error');
      return false;
    };
  }

  const checkDNS = bindLayer('dns', dns), checkEngine = bindLayer('engine', engine);
  preview.innerHTML = previewHTML(effective());
  modal.querySelectorAll<HTMLButtonElement>('[data-test]').forEach(button => {
    button.onclick = () => runTest(button.dataset.test as TestMode);
  });
  function confirmReset(show: boolean) {
    find('[data-footer]').hidden = show;
    find('[data-confirm]').hidden = !show;
    find(show ? '[data-back]' : '[data-reset]').focus();
  }
  async function persist(reset: boolean) {
    if (saving || testing || (!reset && (!checkDNS() || !checkEngine()))) return;
    saving = true;
    const button = find(reset ? '[data-delete]' : '[data-save]');
    button.textContent = t('ndns.saving');
    find('[data-close]').focus({ preventScroll: true });
    body.inert = true;
    errorBox.hidden = true;
    try {
      await saveNodeDNS(id, reset ? null : config());
      if (active()) closeModals();
      toast(t(reset ? 'ndns.reset_ok' : 'ndns.save_ok'));
      refresh().catch(fail);
    } catch (error) {
      if (!active()) { fail(error); return; }
      body.inert = false;
      saving = false;
      button.textContent = t(reset ? 'ndns.reset_global' : 'ndns.save');
      confirmReset(false);
      errorBox.innerHTML = banner(label('save_err'), error);
      errorBox.hidden = false;
      errorBox.scrollIntoView({ block: 'nearest' });
    }
  }
  find('[data-reset]').onclick = () => confirmReset(true);
  find('[data-back]').onclick = () => confirmReset(false);
  find('[data-delete]').onclick = () => persist(true);
  find('[data-save]').onclick = () => persist(false);
  if (testNow && supported) { domain.focus(); void runTest('effective'); }
  else find('[data-layer="dns"] .on').focus();
}
