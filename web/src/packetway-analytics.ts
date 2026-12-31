// PacketWay Phase A Analytics admin controls (A2 abuse review/release + A1/A3 observability).
import { $, busy, confirmBox, esc, fail, toast } from './common';
import {
  defaultPacketWayClient,
  formatPacketWayError,
  formatRemaining,
  formatStringList,
  formatTimestamp,
  pwT,
  renderAdmissionStatsTable,
  renderHealthPanel,
  syncPacketWayI18n,
  validateAbuse,
  type PacketWayAbuseAction,
  type PacketWayClient,
  type PacketWayResponse,
  type PacketWaySettings,
} from './packetway';

export interface PacketWayAnalyticsDeps {
  client?: PacketWayClient;
  confirm?: (title: string, body: string, okText?: string, danger?: boolean) => Promise<boolean>;
  toast?: (msg: string) => void;
  fail?: (err: unknown) => void;
  now?: () => number;
  root?: ParentNode;
}

const ANALYTICS_I18N_FALLBACKS: Record<string, string> = {
  'packetway.abuse_heading': 'PacketWay abuse containment & review queue (A2)',
  'packetway.revision': 'Revision',
  'packetway.refresh': 'Refresh',
  'packetway.abuse_mode': 'Abuse enforcement mode',
  'packetway.abuse_report': 'Report only',
  'packetway.abuse_throttle': 'Temporary throttle',
  'packetway.abuse_block': 'Short block',
  'packetway.abuse_off': 'Off (disabled)',
  'packetway.abuse_exclusions': 'Operator exclusions (one IP or CIDR per line)',
  'packetway.abuse_exclusions_placeholder': '198.51.100.20\n203.0.113.0/24',
  'packetway.save_abuse': 'Save abuse policy',
  'packetway.disable_abuse': 'Emergency disable',
  'packetway.queue_heading': 'Active containment review queue',
  'packetway.queue_search': 'Filter by subject, reason, or ID…',
  'packetway.observability_heading': 'PacketWay admission & path health (A1 / A3)',
  'packetway.stats_heading': 'Admission counters by resolver & protocol',
  'packetway.health_heading': 'User path health (A3 · v1)',
  'packetway.health_filter_all': 'All outcomes',
  'packetway.health_pass': 'Pass',
  'packetway.health_fail': 'Fail',
  'packetway.health_unknown': 'Unknown',
  'packetway.health_stale': 'Stale',
  'packetway.health_filter_vantage': 'Filter by vantage…',
};

export interface MountedPacketWayAnalytics {
  reload: (resetForm?: boolean) => Promise<void>;
  getState: () => PacketWayResponse | null;
}

function actionBadgeClass(action: string): string {
  const a = action.toLowerCase();
  if (a.includes('block')) return 'pill--error';
  if (a.includes('throttle') || a.includes('limit')) return 'pill--warn';
  if (a.includes('report')) return 'pill--info';
  return 'pill--off';
}

export function renderAbuseQueueTable(
  actions: readonly PacketWayAbuseAction[],
  opts: { filter?: string; nowMs?: number } = {},
): string {
  if (!actions.length) {
    return '<p class="analytics-empty">' + esc(pwT('packetway.queue_empty', 'No active containment actions in the review queue.')) + '</p>';
  }
  const q = (opts.filter || '').trim().toLowerCase();
  const filtered = q
    ? actions.filter(a => [a.id, a.subject, a.reason, a.action, a.issuer].some(v => v.toLowerCase().includes(q)))
    : actions;

  if (!filtered.length) {
    return '<p class="analytics-empty">' + esc(pwT('packetway.queue_no_match', 'No containment actions match the current filter.')) + '</p>';
  }

  const nowMs = opts.nowMs ?? Date.now();
  const rows = filtered.map(a => {
    const rem = formatRemaining(a.expires_at, nowMs);
    const isReleased = Boolean(a.released_at);
    const expiryStatus = isReleased
      ? '<span class="pill pill--ok">' + esc(pwT('packetway.status_released', 'Released')) + '</span>'
      : '<span class="pill ' + (rem.expired ? 'pill--off' : 'pill--warn') + '">' + esc(rem.text) + '</span>';
    const releaseControl = isReleased
      ? '<span class="pw-sub">' + esc(formatTimestamp(a.released_at || '')) + '</span>'
      : '<button type="button" class="btn btn--danger" data-pw-release-id="' + esc(a.id) + '">'
        + esc(pwT('packetway.release', 'Release')) + '</button>';
    return '<tr>'
      + '<td class="mono"><bdi dir="ltr">' + esc(a.id) + '</bdi></td>'
      + '<td class="mono"><bdi dir="ltr">' + esc(a.subject || '—') + '</bdi></td>'
      + '<td><bdi class="pill ' + actionBadgeClass(a.action) + '" dir="ltr">' + esc(a.action || '—') + '</bdi></td>'
      + '<td><bdi>' + esc(a.reason || '—') + '</bdi></td>'
      + '<td class="mono"><bdi dir="ltr">' + esc(a.issuer || '—') + '</bdi></td>'
      + '<td class="mono pw-times" dir="ltr"><div>' + esc(formatTimestamp(a.expires_at)) + '</div>'
      + '<div class="pw-sub">' + expiryStatus + '</div></td>'
      + '<td>' + releaseControl + '</td>'
      + '</tr>';
  }).join('');

  return '<table class="analytics-table pw-table">'
    + '<thead><tr>'
    + '<th>' + esc(pwT('packetway.col_action_id', 'Action ID')) + '</th>'
    + '<th>' + esc(pwT('packetway.col_subject', 'Subject')) + '</th>'
    + '<th>' + esc(pwT('packetway.col_action', 'Action')) + '</th>'
    + '<th>' + esc(pwT('packetway.col_reason', 'Reason')) + '</th>'
    + '<th>' + esc(pwT('packetway.col_issuer', 'Issuer')) + '</th>'
    + '<th>' + esc(pwT('packetway.col_expires', 'Expires')) + '</th>'
    + '<th>' + esc(pwT('packetway.col_controls', 'Controls')) + '</th>'
    + '</tr></thead>'
    + '<tbody>' + rows + '</tbody>'
    + '</table>';
}

export function mountPacketWayAnalytics(deps: PacketWayAnalyticsDeps = {}): MountedPacketWayAnalytics | null {
  const root = deps.root ?? document;
  const byId = <T extends HTMLElement = HTMLElement>(id: string): T => (
    root === document ? $<T>(id) : root.querySelector<T>('#' + id)!
  );

  const abuseSection = byId<HTMLElement>('pw-analytics-abuse');
  const obsSection = byId<HTMLElement>('pw-analytics-observability');
  if (!abuseSection || !obsSection) return null;

  const client = deps.client ?? defaultPacketWayClient;
  const confirmFn = deps.confirm ?? confirmBox;
  const toastFn = deps.toast ?? toast;
  const failFn = deps.fail ?? fail;
  const nowFn = deps.now ?? (() => Date.now());

  const revEl = byId<HTMLElement>('pw-an-rev');
  const statusEl = byId<HTMLElement>('pw-an-status');
  const refreshBtn = byId<HTMLButtonElement>('pw-an-refresh');
  const modeEl = byId<HTMLSelectElement>('pw-abuse-mode');
  const exclusionsEl = byId<HTMLTextAreaElement>('pw-abuse-exclusions');
  const saveBtn = byId<HTMLButtonElement>('pw-abuse-save');
  const disableBtn = byId<HTMLButtonElement>('pw-abuse-disable');
  const queueSearchEl = byId<HTMLInputElement>('pw-queue-q');
  const queueWrapEl = byId<HTMLElement>('pw-queue-wrap');
  const statsEl = byId<HTMLElement>('pw-an-stats');
  const healthEl = byId<HTMLElement>('pw-an-health');
  const healthOutcomeEl = byId<HTMLSelectElement>('pw-an-health-outcome');
  const healthVantageEl = byId<HTMLInputElement>('pw-an-health-vantage');

  let state: PacketWayResponse | null = null;

  function setStatus(msg: string, kind: '' | 'err' | 'ok' | 'warn' = ''): void {
    statusEl.textContent = msg;
    statusEl.className = 'pw-status' + (kind ? ' pw-status--' + kind : '');
    statusEl.hidden = !msg;
  }

  function renderTables(): void {
    if (!state) {
      queueWrapEl.innerHTML = '<p class="analytics-empty">' + esc(pwT('packetway.unavailable', 'PacketWay data is currently unavailable. Retry when the service responds.')) + '</p>';
      statsEl.innerHTML = '<p class="analytics-empty">' + esc(pwT('packetway.unavailable', 'PacketWay data is currently unavailable. Retry when the service responds.')) + '</p>';
      healthEl.innerHTML = '<div class="pw-callout pw-callout--warn" role="status">' + esc(pwT('packetway.health_unavailable', 'Path health telemetry is unavailable. Existing routing is preserved until fresh end-to-end samples arrive.')) + '</div>';
      return;
    }
    queueWrapEl.innerHTML = renderAbuseQueueTable(state.actions, {
      filter: queueSearchEl.value,
      nowMs: nowFn(),
    });
    statsEl.innerHTML = renderAdmissionStatsTable(state.stats);
    healthEl.innerHTML = renderHealthPanel(state.health, {
      outcomeFilter: healthOutcomeEl.value,
      vantageFilter: healthVantageEl.value,
      nowMs: nowFn(),
    });
  }

  function applyFormFromState(): void {
    if (!state) return;
    revEl.textContent = '#' + state.settings.revision;
    modeEl.value = state.settings.abuse.mode;
    exclusionsEl.value = formatStringList(state.settings.abuse.exclusions);
    saveBtn.disabled = false;
    disableBtn.disabled = state.settings.abuse.mode === 'off';
  }

  async function reload(resetForm = true): Promise<void> {
    setStatus(pwT('packetway.loading', 'Loading PacketWay state…'));
    try {
      const next = await client.fetchState();
      state = next;
      if (resetForm) applyFormFromState();
      else {
        revEl.textContent = '#' + next.settings.revision;
        saveBtn.disabled = false;
        disableBtn.disabled = next.settings.abuse.mode === 'off';
      }
      renderTables();
      setStatus('');
    } catch (err) {
      if (!state) {
        saveBtn.disabled = true;
        disableBtn.disabled = true;
        renderTables();
      }
      setStatus(formatPacketWayError(err), 'err');
    }
  }

  saveBtn.addEventListener('click', () => {
    if (!state) return;
    const res = validateAbuse({
      mode: modeEl.value,
      exclusionsText: exclusionsEl.value,
    });
    if (!res.ok || !res.value) {
      setStatus(res.error || pwT('packetway.err_abuse_mode', 'Invalid abuse control mode.'), 'err');
      return;
    }
    const payload: PacketWaySettings = {
      revision: state.settings.revision,
      admission: structuredClone(state.settings.admission),
      abuse: res.value,
      path: structuredClone(state.settings.path),
    };
    void busy(saveBtn, async () => {
      try {
        await client.saveSettings(payload);
        await reload(true);
        const msg = pwT('packetway.abuse_saved', 'Abuse containment policy saved.');
        setStatus(msg, 'ok');
        toastFn(msg);
      } catch (err) {
        setStatus(formatPacketWayError(err), 'err');
        failFn(err);
      }
    });
  });

  disableBtn.addEventListener('click', () => {
    if (!state) return;
    void busy(disableBtn, async () => {
      const confirmed = await confirmFn(
        pwT('packetway.disable_abuse', 'Emergency disable'),
        esc(pwT('packetway.disable_abuse_confirm', 'Set abuse enforcement to off immediately? Active containment actions can still be released individually.')),
        pwT('packetway.disable_abuse', 'Emergency disable'),
        true,
      );
      if (!confirmed || !state) return;
      const payload: PacketWaySettings = {
        revision: state.settings.revision,
        admission: structuredClone(state.settings.admission),
        abuse: { ...structuredClone(state.settings.abuse), mode: 'off' },
        path: structuredClone(state.settings.path),
      };
      try {
        await client.saveSettings(payload);
        await reload(true);
        const msg = pwT('packetway.abuse_disabled', 'Abuse enforcement disabled.');
        setStatus(msg, 'ok');
        toastFn(msg);
      } catch (err) {
        setStatus(formatPacketWayError(err), 'err');
        failFn(err);
      }
    });
  });

  queueWrapEl.addEventListener('click', e => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-pw-release-id]');
    const id = btn?.dataset.pwReleaseId;
    if (!btn || !id || !state) return;
    const action = state.actions.find(a => a.id === id);
    const subject = action?.subject || id;
    void busy(btn, async () => {
      const confirmed = await confirmFn(
        pwT('packetway.release_confirm_title', 'Release containment action?'),
        esc(pwT('packetway.release_confirm_body', 'Immediately release {subject} (action {id})? Unrelated operator limits remain unchanged.', { subject, id })),
        pwT('packetway.release', 'Release'),
        true,
      );
      if (!confirmed) return;
      try {
        await client.releaseAction(id);
        await reload(false);
        const msg = pwT('packetway.released', 'Containment action {id} released.', { id });
        setStatus(msg, 'ok');
        toastFn(msg);
      } catch (err) {
        setStatus(formatPacketWayError(err), 'err');
        failFn(err);
      }
    });
  });

  refreshBtn.addEventListener('click', () => {
    void busy(refreshBtn, () => reload(true));
  });

  queueSearchEl.addEventListener('input', renderTables);
  healthOutcomeEl.addEventListener('change', renderTables);
  healthVantageEl.addEventListener('input', renderTables);

  const onLang = () => {
    syncPacketWayI18n(abuseSection, ANALYTICS_I18N_FALLBACKS);
    syncPacketWayI18n(obsSection, ANALYTICS_I18N_FALLBACKS);
    renderTables();
  };
  if (typeof window !== 'undefined') {
    window.addEventListener('dns-ui:lang', onLang);
  }

  syncPacketWayI18n(abuseSection, ANALYTICS_I18N_FALLBACKS);
  syncPacketWayI18n(obsSection, ANALYTICS_I18N_FALLBACKS);
  saveBtn.disabled = true;
  disableBtn.disabled = true;
  void reload(true);

  return {
    reload,
    getState: () => state,
  };
}
