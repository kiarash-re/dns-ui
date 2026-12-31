import {
  $, busy, bytes, closeModals, del, esc, fail, fmt, get, openModal, post, put, start, toast,
} from '../common';
import { t } from '../i18n';

interface Shard {
  id: number;
  name: string;
  base_url: string;
  region: string;
  enabled: boolean;
  has_token: boolean;
  max_clients: number;
  weight: number;
  last_status: string;
  last_latency_ms: number;
  last_version: string;
  last_clients: number;
  last_error?: string;
  stale?: boolean;
  circuit_open?: boolean;
}

interface Overview {
  total_shards: number;
  healthy_shards: number;
  total_clients: number;
  headroom: number;
  shards: Shard[];
}

interface Client {
  external_id: string;
  username: string;
  shard_id: number;
  plan_name: string;
  status: string;
}

interface Directory {
  items: Client[];
  total: number;
}

interface Usage {
  used_bytes: number;
  remaining_bytes: number;
  limit_gb: number;
}

const label = (key: string) => esc(t(key));
const count = (value: number) => Number.isFinite(value) ? fmt(value) : '—';
const healthy = (s: Shard) => s.enabled && s.last_status === 'ok' && !s.circuit_open && !s.stale;
const field = (id: string) => $<HTMLInputElement>(id);
const pageSize = 25;

export function renderOverview(data: Overview): string {
  const shards = data.shards || [];
  const metrics: [string, number][] = [
    ['fed.total', data.total_shards ?? shards.length],
    ['fed.healthy', data.healthy_shards ?? shards.filter(healthy).length],
    ['fed.clients', data.total_clients],
    ['fed.headroom', data.headroom],
  ];
  return metrics.map(([key, value]) =>
    `<div class="fed-card"><small>${label(key)}</small><strong dir="ltr">${count(value)}</strong></div>`,
  ).join('');
}

function statusPill(key: string, tone: 'ok' | 'off' | 'warn' | 'error') {
  return `<span class="pill pill--${tone}"><span class="dot dot--${tone}"></span>${label(key)}</span>`;
}

export function renderShard(s: Shard): string {
  const badge = !s.enabled ? statusPill('common.disabled', 'off')
    : healthy(s) ? statusPill('fed.ok', 'ok')
    : s.last_status === 'unknown' ? statusPill('fed.unknown', 'warn') : statusPill('fed.down', 'error');
  const latency = s.last_latency_ms > 0 ? count(s.last_latency_ms) + ' ms' : '—';
  const measured = s.last_status !== 'unknown' && Number.isFinite(s.last_clients);
  const clients = measured ? count(s.last_clients) : '—';
  const percent = measured && s.max_clients > 0
    ? Math.max(0, Math.min(100, 100 * s.last_clients / s.max_clients)) : 0;
  return `<article class="fed-card fed-shard" data-shard="${esc(s.id)}">
    <div><div class="fed-row"><h3 dir="auto">${esc(s.name)}</h3>${badge}</div>
      <bdi dir="ltr" class="fed-url mono">${esc(s.base_url)}</bdi></div>
    <div class="fed-row fed-muted"><bdi>${esc(s.region || '—')}</bdi>
      <bdi dir="ltr" class="mono">${esc(s.last_version || '—')} · ${latency}</bdi></div>
    <div><div class="fed-row fed-muted"><span>${label('fed.capacity')}</span>
      <bdi dir="ltr" class="mono">${clients} / ${count(s.max_clients)}</bdi></div>
      <progress class="${percent >= 90 ? 'full' : ''}" value="${percent}" max="100" aria-label="${label('fed.capacity')}"></progress></div>
    ${s.stale ? `<span class="fed-muted">${label('fed.stale')}</span>` : ''}
    ${s.last_error ? `<div class="fed-error" dir="ltr">${esc(s.last_error)}</div>` : ''}
    <div class="btn-row">
      <button class="btn" data-action="test">${label('fed.test')}</button>
      <button class="btn" data-action="edit">${label('common.edit')}</button>
      <button class="btn btn--danger" data-action="delete">${label('common.delete')}</button>
    </div></article>`;
}

export function renderClient(client: Client, shard?: Shard): string {
  const suspended = client.status === 'suspended';
  const badge = suspended ? statusPill('fed.suspended', 'warn')
    : client.status === 'active' ? statusPill('fed.active', 'ok')
    : client.status === 'pending' ? statusPill('fed.pending', 'off')
    : ['expired', 'limited', 'on_hold'].includes(client.status) ? statusPill('fed.' + client.status, 'warn')
    : `<span class="pill pill--off">${esc(client.status)}</span>`;
  const actions = client.status === 'pending' ? [] : ['renew', suspended ? 'unsuspend' : 'suspend', 'usage'];
  return `<article data-client="${esc(client.external_id)}">
    <div><bdi>${esc(client.username || '—')}</bdi>
      <bdi class="mono fed-muted" dir="ltr">${esc(client.external_id)}</bdi></div>
    <div><span class="pill pill--off"><bdi>${esc(shard?.name || '#' + client.shard_id)}</bdi></span>
      <bdi class="fed-muted">${esc(client.plan_name || '—')}</bdi></div>
    <div>${badge}</div>
    <div class="btn-row">${actions.map(action =>
      `<button class="btn" data-action="${action}">${label('fed.' + action)}</button>`,
    ).join('')}</div>
  </article>`;
}

function runPage() {
  let overview: Overview | undefined;
  let directory: Directory | undefined;
  let editing: Shard | undefined;
  let page = 1;
  let searchVersion = 0;
  let overviewVersion = 0;
  const query = field('fed-query');
  const shardForm = $('fed-shard').querySelector('form')!;
  const clientForm = $('fed-new').querySelector('form')!;
  const shards = () => overview?.shards || [];
  const inFlight = new Set<string>();

  function drawDirectory() {
    if (!directory) return;
    const byId = new Map(shards().map(s => [s.id, s]));
    $('fed-clients').innerHTML = directory.items?.map(c => renderClient(c, byId.get(c.shard_id))).join('')
      || `<div class="empty">${label('fed.no_clients')}</div>`;
    $<HTMLButtonElement>('fed-prev').disabled = page <= 1;
    $<HTMLButtonElement>('fed-next').disabled = page * pageSize >= directory.total;
  }

  function drawOverview() {
    if (!overview) return;
    $('fed-summary').innerHTML = renderOverview(overview);
    $('fed-shards').innerHTML = shards().map(renderShard).join('')
      || `<div class="fed-card empty">${label('fed.empty')}</div>`;
    drawDirectory();
  }

  async function loadOverview() {
    const version = ++overviewVersion;
    try {
      const data = await get<Overview>('federation/overview');
      if (version !== overviewVersion) return;
      overview = data;
      drawOverview();
    } catch (error) {
      if (version !== overviewVersion) return;
      if (!overview) $('fed-summary').textContent = t('fed.failed');
      fail(error);
    }
  }

  async function search(target = 1) {
    const version = ++searchVersion;
    const params = new URLSearchParams({ q: query.value.trim(), page: String(target), limit: String(pageSize) });
    try {
      const data = await get<Directory>('federation/clients?' + params);
      if (version !== searchVersion) return;
      page = target;
      directory = data;
      drawDirectory();
    } catch (error) {
      if (version !== searchVersion) return;
      directory = undefined;
      $('fed-clients').textContent = t('fed.failed');
      fail(error);
    }
  }

  async function refresh() { await Promise.all([loadOverview(), search(page)]); }
  let debounce = 0;
  query.addEventListener('input', () => {
    ++searchVersion;
    clearTimeout(debounce);
    debounce = window.setTimeout(() => void search(), 250);
  });
  $('fed-prev').onclick = () => void search(page - 1);
  $('fed-next').onclick = () => void search(page + 1);
  $('fed-refresh').onclick = () => void busy($('fed-refresh'), refresh);

  function tokenHint() {
    const changed = editing && field('sh-url').value.trim() !== editing.base_url;
    field('sh-token').required = !editing?.has_token || !!changed;
    $('sh-token-hint').textContent = t(changed ? 'fed.new_token' : editing?.has_token ? 'fed.has_token' : 'fed.no_token');
  }

  function editShard(shard?: Shard) {
    editing = shard;
    $('fed-shard-title').textContent = t(shard ? 'fed.edit' : 'fed.add');
    field('sh-name').value = shard?.name || '';
    field('sh-url').value = shard?.base_url || '';
    field('sh-region').value = shard?.region || '';
    field('sh-max').value = String(shard?.max_clients ?? 10000);
    field('sh-weight').value = String(shard?.weight ?? 100);
    field('sh-enabled').checked = shard?.enabled ?? true;
    field('sh-token').value = '';
    tokenHint();
    openModal('fed-shard');
  }

  new MutationObserver(() => {
    if ($('fed-shard').hidden) field('sh-token').value = '';
  }).observe($('fed-shard'), { attributes: true, attributeFilter: ['hidden'] });
  $('fed-add').onclick = () => editShard();
  $('sh-url').oninput = tokenHint;
  $('fed-provision').onclick = () => {
    clientForm.reset();
    const select = $<HTMLSelectElement>('cl-shard');
    select.replaceChildren(new Option(t('fed.auto'), '0'));
    for (const s of shards().filter(s => s.enabled)) select.add(new Option(s.name, String(s.id)));
    openModal('fed-new');
  };

  function bindForm(form: HTMLFormElement, save: () => Promise<string>) {
    const button = form.querySelector<HTMLButtonElement>('[type=submit]')!;
    form.onsubmit = e => {
      e.preventDefault();
      if (button.disabled) return;
      button.disabled = true;
      void busy(button, async () => {
        const name = await save();
        closeModals();
        form.reset();
        toast(t('fed.updated', { name }));
        await refresh();
      }).catch(fail).finally(() => { button.disabled = false; });
    };
  }

  bindForm(shardForm, async () => {
    const token = field('sh-token').value.trim();
    const payload = {
      name: field('sh-name').value.trim(), base_url: field('sh-url').value.trim(),
      region: field('sh-region').value.trim(), enabled: field('sh-enabled').checked,
      max_clients: field('sh-max').valueAsNumber, weight: field('sh-weight').valueAsNumber,
      ...(token && { api_token: token }),
    };
    if (editing) await put(`federation/shards/${editing.id}`, payload);
    else await post('federation/shards', payload);
    return payload.name;
  });

  bindForm(clientForm, async () => {
    const id = field('cl-id').value.trim();
    const username = field('cl-user').value.trim();
    await post('federation/clients/provision', {
      external_id: id, order_id: id, username, plan_name: field('cl-plan').value.trim(),
      days: field('cl-days').valueAsNumber, limit_gb: Number(field('cl-limit').value),
      shard_id: Number($<HTMLSelectElement>('cl-shard').value),
    });
    return username;
  });

  async function shardAction(s: Shard, action: string) {
    const path = `federation/shards/${s.id}`;
    if (action === 'edit') return editShard(s);
    if (action === 'delete') {
      if (!window.confirm(t('fed.confirm', { name: s.name }))) return;
      await del(path);
      toast(t('fed.deleted', { name: s.name }));
      await refresh();
    } else if (action === 'test') {
      const result = await post<Shard>(path + '/test');
      const ok = result.last_status === 'ok' && !result.stale;
      toast(ok ? t('fed.ok') : result.last_error || t('fed.down'), ok ? 'ok' : 'err');
      await loadOverview();
    }
  }

  async function clientAction(id: string, action: string) {
    const path = `federation/clients/${encodeURIComponent(id)}/${action}`;
    if (action === 'usage') {
      const data = await get<Usage>(path);
      $('fed-result-title').innerHTML = `${label('fed.usage')} · <bdi dir="ltr">${esc(id)}</bdi>`;
      const size = (n: number) => Number.isFinite(n) ? bytes(n) : '—';
      $('fed-result-body').innerHTML = [
        ['fed.used', size(data.used_bytes)],
        ['fed.limit', String(data.limit_gb || '—')],
        ['fed.remaining', data.limit_gb ? size(data.remaining_bytes) : '—'],
      ].map(([key, value]) => `<div class="fed-row"><span>${label(key)}</span><bdi class="mono" dir="ltr">${esc(value)}</bdi></div>`).join('');
      openModal('fed-result');
      return;
    }
    const renewOrderId = action === 'renew'
      ? `ui-renew-${id}-${typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function' ? crypto.randomUUID() : Date.now()}`
      : '';
    await post(path, action === 'renew' ? { add_days: 30, order_id: renewOrderId } : {});
    toast(t('fed.updated', { name: id }));
    await search(page);
  }

  for (const id of ['fed-shards', 'fed-clients']) {
    $(id).onclick = e => {
      const button = (e.target as Element).closest<HTMLButtonElement>('button[data-action]');
      const row = button?.closest('article');
      if (!button || !row) return;
      const key = id + '/' + (row.dataset.client ?? row.dataset.shard);
      if (inFlight.has(key)) return;
      inFlight.add(key);
      const action = button.dataset.action!;
      row.setAttribute('aria-busy', 'true');
      void busy(button, async () => {
        if (row.dataset.client) return clientAction(row.dataset.client, action);
        const shard = shards().find(s => s.id === Number(row.dataset.shard));
        if (shard) await shardAction(shard, action);
      }).catch(fail).finally(() => {
        inFlight.delete(key);
        row.removeAttribute('aria-busy');
      });
    };
  }
  window.addEventListener('dns-ui:lang', () => {
    drawOverview();
    if (!overview) drawDirectory();
    const auto = $<HTMLSelectElement>('cl-shard').options[0];
    if (auto) auto.text = t('fed.auto');
    $('fed-shard-title').textContent = t(editing ? 'fed.edit' : 'fed.add');
    tokenHint();
  });
  return refresh();
}

if (typeof document !== 'undefined' && $('fed-summary')) start(runPage);
