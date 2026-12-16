import { confirmBox, currentUser, esc, fail, toast } from './common';
import { pwFormatTime, pwt } from './i18n/packetway';
import { packetwayFetch } from './packetway-api';

const limits = {
  p95_ms: [1, 60000], jitter_ms: [1, 60000], error_percent: [1, 100], min_samples: [2, 3],
  bad_windows: [2, 60], good_windows: [2, 60], cooldown_seconds: [60, 86400], failback_seconds: [60, 86400],
};
type Field = keyof typeof limits;
type Config = Record<Field, number> & { mode: 'off' | 'observe' | 'auto' };
interface Link {
  edge_id: number; edge_name: string; state: 'unknown' | 'watch' | 'healthy' | 'degraded' | 'offline';
  eligible: boolean; samples: number; p95_ms: number; jitter_ms: number; error_percent: number;
  bad_windows: number; good_windows: number;
}
interface Resolver {
  resolver_id: number; resolver_name: string; preferred_edge_id: number; original_edge_id: number;
  proposed_edge_id: number; reason: string; cooldown_until: number; last_switch: number; edges: Link[];
}
interface Status { config: Config; revision: string; observed_at: number; resolvers: Resolver[] }

const fields = Object.keys(limits) as Field[];
const label = (key: string) => esc(pwt('pw.link.' + key));
const tones = { healthy: 'ok', degraded: 'error', offline: 'off', watch: 'warn', unknown: 'off' };

function renderResolver(r: Resolver) {
  const edges = r.edges ?? [];
  const name = (id: number) => id ? esc(edges.find(e => e.edge_id === id)?.edge_name || '#' + id) : '—';
  const info = (key: string, value: string) => `<div class="pw-kv"><small>${label(key)}</small><b><bdi>${value}</bdi></b></div>`;
  const rows = edges.map(e => {
    const hasTiming = e.samples > 0 && e.error_percent < 100;
    return `<tr><th scope="row"><bdi>${name(e.edge_id)}</bdi></th>
      <td><span class="pill pill--${tones[e.state] || 'off'}">${label(e.state)}</span></td>
      <td>${esc(pwt(e.eligible ? 'pw.yes' : 'pw.no'))}</td>
      <td>${esc(e.samples)}</td>
      <td>${hasTiming ? Math.round(e.p95_ms) : '—'}</td>
      <td>${hasTiming ? Math.round(e.jitter_ms) : '—'}</td>
      <td>${e.samples ? Math.round(e.error_percent) + '%' : '—'}</td>
      <td>${esc(e.bad_windows)}</td><td>${esc(e.good_windows)}</td></tr>`;
  }).join('');
  return `<article class="pw-tile">
    <div class="pw-tile-head"><h3 class="pw-tile-title"><bdi>${esc(r.resolver_name || '#' + r.resolver_id)}</bdi></h3>
      <span>${label(r.reason)}</span></div>
    <div class="pw-kv-grid">
      ${info('current', name(r.preferred_edge_id))}
      ${info('proposed', name(r.proposed_edge_id))}
      ${r.original_edge_id ? info('original', name(r.original_edge_id)) : ''}
      ${r.last_switch ? info('last', esc(pwFormatTime(r.last_switch))) : ''}
      ${r.cooldown_until > Date.now()/1000 ? info('until', esc(pwFormatTime(r.cooldown_until))) : ''}
    </div>
    ${rows ? `<div class="pw-table-wrap"><table class="pw-table">
      <thead><tr>${['edge','state','eligible','samples','p95_ms','jitter_ms','error_percent','bad_windows','good_windows'].map(k => `<th scope="col">${label(k)}</th>`).join('')}</tr></thead>
      <tbody>${rows}</tbody></table></div>` : label('insufficient_evidence')}
  </article>`;
}

export function renderEdgeQuality({ config, resolvers, observed_at }: Status) {
  return `<div class="pw-head"><div><h2>${label('title')} · ${label(config.mode)}</h2>
    <p class="pw-sub">${label('help')}</p>
    ${observed_at ? `<small>${label('observed')} · ${esc(pwFormatTime(observed_at))}</small>` : ''}</div>
    <button type="button" class="btn" data-refresh>${esc(pwt('pw.refresh'))}</button></div>
    <div class="pw-stack">
      <details><summary>${label('settings')}</summary>
        <form><p class="pw-sub">${label('limits')}</p>
        <div class="pw-form-grid">
          <label class="pw-field">${label('mode')}<select class="select" name="mode">
            ${['off','observe','auto'].map(m => `<option value="${m}"${m === config.mode ? ' selected' : ''}>${label(m)}</option>`).join('')}
          </select></label>
          ${fields.map(k => `<label class="pw-field">${label(k)}<input class="input" type="number" name="${k}" required min="${limits[k][0]}" max="${limits[k][1]}" value="${esc(config[k])}"></label>`).join('')}
        </div>
        <button class="btn btn--primary" type="submit">${esc(pwt('pw.save'))}</button></form>
      </details>
      ${config.mode === 'off' ? '' : resolvers?.length ? resolvers.map(renderResolver).join('') : label('insufficient_evidence')}
    </div>`;
}

export function mountEdgeQuality() {
  const root = document.getElementById('edge-quality');
  if (!root || currentUser()?.role !== 'superadmin') return;
  root.hidden = false;
  root.className = 'c-card pw-card';
  let status: Status | undefined;
  let pending = false;
  async function load(config?: Config) {
    if (!root || pending) return;
    pending = true;
    root.inert = true;
    try {
      status = await packetwayFetch<Status>(config ? 'PUT' : 'GET', 'edge-quality',
        config ? { revision: status?.revision, config } : undefined);
      root.innerHTML = renderEdgeQuality(status);
      if (config) toast(pwt('pw.saved'));
    } catch (error) {
      if (!status) root.innerHTML = `<button class="btn" data-refresh>${label('title')} · ${esc(pwt('pw.refresh'))}</button>`;
      fail(error);
    } finally {
      root.inert = false;
      pending = false;
    }
  }
  root.addEventListener('click', e => {
    if ((e.target as Element).closest('[data-refresh]')) void load();
  });
  root.addEventListener('submit', async e => {
    e.preventDefault();
    if (!status || pending) return;
    const data = Object.fromEntries(new FormData(e.target as HTMLFormElement));
    const config = { ...status.config, mode: data.mode as Config['mode'] };
    for (const k of fields) config[k] = Number(data[k]);
    if (config.mode === 'auto' && !await confirmBox(pwt('pw.link.auto'), pwt('pw.link.confirm'), pwt('pw.save'))) return;
    await load(config);
  });
  window.addEventListener('dns-ui:lang', () => {
    if (status && !pending) root.innerHTML = renderEdgeQuality(status);
  });
  window.setInterval(() => {
    if (status && status.config.mode !== 'off' && !document.hidden &&
        root.closest('.pane.on') && !root.querySelector('details[open]') && !root.contains(document.activeElement)) {
      void load();
    }
  }, 60000);
  void load();
}
