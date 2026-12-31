import { $, confirmBox, esc, fail, get, icon, post, toast } from '../common';
import { t } from '../i18n';
import { tr } from './format';

interface RollingUpdate {
  active: boolean; halted: boolean; halt_reason?: string; target_version?: string;
  started_at?: number; finished_at?: number;
  nodes: {
    node_id: number; name: string; status: string; reason?: string; reason_code?: string;
    from_version?: string; to_version?: string; rolled_back?: boolean;
  }[] | null;
}

const rollingTones = {
  queued: 'off', updating: 'info', verifying: 'info', completed: 'ok', rolled_back: 'error',
  failed: 'error', halted: 'error', skipped: 'off', unknown: 'off', active: 'info',
};
function rollingPill(status: string) {
  const phase = Object.prototype.hasOwnProperty.call(rollingTones, status) ? status as keyof typeof rollingTones : 'unknown';
  return '<span class="pill pill--' + rollingTones[phase] + '">' + esc(t('nodes.rolling.' + phase)) + '</span>';
}

function rollingReason(reason = '', code = '') {
  // Older panels send the skip reason as English text without a code.
  const key = code || reason.toLowerCase().replace(/ /g, '_');
  return tr('nodes.rolling.reason.' + key, reason || code);
}

export function renderRollingUpdate(state: RollingUpdate): string {
  const nodes = state.nodes || [];
  if (!state.active && !state.halted && !state.started_at && !nodes.length) return '';
  const rollback = nodes.some(n => n.rolled_back || n.status === 'rolled_back');
  const halted = state.halted || nodes.some(n => n.status === 'halted');
  // The backend prefixes the halt alert and remaining rows with the failed node's name.
  const halt = state.halt_reason || '';
  const failed = nodes.find(n => n.reason && halt === n.name + ': ' + n.reason);
  const haltText = failed ? failed.name + ': ' + rollingReason(failed.reason, failed.reason_code) : rollingReason(halt);
  const overall = halted ? 'halted' : rollback ? 'rolled_back' : nodes.some(n => n.status === 'failed') ? 'failed'
    : state.active ? 'active' : nodes.every(n => n.status === 'skipped') ? 'skipped' : 'completed';
  const version = (value: string) => '<bdi class="mono" dir="ltr">' + esc(value) + '</bdi>';
  const header = '<div class="rolling-row"><strong>' + esc(t('nodes.rolling.title')) + '</strong>'
    + (state.target_version ? '<span>' + esc(t('nodes.rolling.target')) + '</span>' + version(state.target_version) : '')
    + rollingPill(overall) + '</div>';
  const alert = halted || rollback
    ? '<div class="callout err rolling-alert" role="alert">' + icon('i-alert', 'icon-16') + '<div>'
      + (halted ? '<strong>' + esc(t('nodes.rolling.halted')) + '</strong> ' : '')
      + (rollback ? esc(t('nodes.rolling.rollback')) + ' ' : '')
      + '<bdi>' + esc(haltText) + '</bdi></div></div>' : '';
  const rows = nodes.map(n => {
    const phase = n.rolled_back ? 'rolled_back' : n.status === 'updated' ? 'completed' : n.status;
    const versions = [n.from_version, n.to_version].filter(Boolean).join(' → ');
    const reason = halt && n.reason === halt ? haltText : rollingReason(n.reason, n.reason_code);
    return '<li class="rolling-row"><bdi>' + esc(n.name || '#' + n.node_id) + '</bdi>'
      + (versions ? version(versions) : '') + rollingPill(phase)
      + (reason ? '<div class="rolling-reason" dir="auto">' + esc(reason) + '</div>' : '') + '</li>';
  });
  return header + alert + (rows.length ? '<ul class="rolling-list">' + rows.join('') + '</ul>' : '');
}

export function mountRollingUpdate() {
  const path = 'nodes/rolling-update';
  const button = $<HTMLButtonElement>('btn-rolling');
  const panel = $('rolling-status');
  let state: RollingUpdate | undefined;
  let polling = false, starting = false, unavailable = false;
  let generation = 0;
  let previous = '';
  button.hidden = false;

  function render() {
    button.disabled = starting || unavailable || !state || state.active;
    const html = (unavailable ? '<div class="callout warn">' + esc(t('nodes.rolling.unavailable')) + '</div>' : '')
      + (state ? renderRollingUpdate(state) : '');
    panel.hidden = !html;
    // Keep scroll position and avoid announcing unchanged polls.
    if (html !== previous) {
      panel.innerHTML = html;
      previous = html;
    }
  }
  async function refresh() {
    if (starting || polling) return;
    polling = true;
    const request = generation;
    try {
      const current = await get<RollingUpdate>(path);
      if (request !== generation) return;
      state = current;
      unavailable = false;
    } catch {
      if (request === generation) unavailable = true;
    } finally {
      polling = false;
      render();
    }
  }

  button.addEventListener('click', async () => {
    if (button.disabled) return;
    const confirmed = await confirmBox(t('nodes.rolling.title'), esc(t('nodes.rolling.confirm')), t('nodes.rolling.start'), false);
    if (!confirmed || button.disabled) return;
    generation++;
    starting = true;
    render();
    try {
      state = await post<RollingUpdate>(path);
      unavailable = false;
      toast(t(state.active ? 'nodes.rolling.started' : 'nodes.rolling.idle'));
    } catch (e) {
      fail(e);
      unavailable = true;
    } finally {
      starting = false;
      render();
    }
  });
  window.addEventListener('dns-ui:lang', render);
  return refresh;
}
