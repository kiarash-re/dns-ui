import { $, busy, copyText, esc, fail, get, icon, toast } from '../common';
import { t } from '../i18n';
import { formatEventLines, formatLogLines } from './format';
import type { TunnelState } from './state';
import type { TunnelLogsResponse } from './types';

export function renderLogsViewer(state: TunnelState) {
  const errEl = $('l-err');
  const viewer = $('l-viewer');
  if (!state.logsData) {
    errEl.hidden = true;
    viewer.textContent = t('common.loading');
    return;
  }
  if (state.activeLogsTab === 'entry') {
    if (state.logsData.entry_error) {
      errEl.innerHTML = icon('i-alert', 'icon-16') + `<div class="mono" dir="ltr">${esc(t('wt.logs.error_prefix') + state.logsData.entry_error)}</div>`;
      errEl.hidden = false;
    } else {
      errEl.hidden = true;
    }
    viewer.textContent = formatLogLines(state.logsData.entry);
  } else if (state.activeLogsTab === 'exit') {
    if (state.logsData.exit_error) {
      errEl.innerHTML = icon('i-alert', 'icon-16') + `<div class="mono" dir="ltr">${esc(t('wt.logs.error_prefix') + state.logsData.exit_error)}</div>`;
      errEl.hidden = false;
    } else {
      errEl.hidden = true;
    }
    viewer.textContent = formatLogLines(state.logsData.exit);
  } else {
    errEl.hidden = true;
    viewer.textContent = formatEventLines(state.logsData.events);
  }
  viewer.scrollTop = viewer.scrollHeight;
}

export async function fetchTunnelLogs(state: TunnelState) {
  if (!state.logsTunnelId) return;
  state.logsData = await get<TunnelLogsResponse>(`wattunnel/tunnels/${state.logsTunnelId}/logs?limit=200`);
  renderLogsViewer(state);
}

export function bindLogs(state: TunnelState) {
  // Logs modal controls
  $('l-tabs').addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest<HTMLElement>('[data-ltab]');
    if (!b) return;
    state.activeLogsTab = b.getAttribute('data-ltab') as 'entry' | 'exit' | 'events';
    $('l-tabs').querySelectorAll('button').forEach(x => x.classList.toggle('on', x === b));
    renderLogsViewer(state);
  });
  $('l-refresh').addEventListener('click', e => busy(e.currentTarget as HTMLElement, () => fetchTunnelLogs(state)).catch(fail));
  $('l-copy').addEventListener('click', async () => {
    await copyText($('l-viewer').textContent || '');
    toast(t('wt.logs.copied'));
  });
}
