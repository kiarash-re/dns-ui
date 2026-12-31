// PacketWay Phase A DNS admin controls (A1 admission settings/stats + A3 path JSON editor & health).
import { $, busy, confirmBox, esc, fail, toast } from './common';
import {
  defaultPacketWayClient,
  formatPacketWayError,
  formatPathJson,
  formatStringList,
  parsePathJson,
  pwT,
  renderAdmissionStatsTable,
  renderHealthPanel,
  syncPacketWayI18n,
  validateAdmission,
  type PacketWayClient,
  type PacketWayResponse,
  type PacketWaySettings,
} from './packetway';

export interface PacketWayDNSDeps {
  client?: PacketWayClient;
  confirm?: (title: string, body: string, okText?: string, danger?: boolean) => Promise<boolean>;
  toast?: (msg: string) => void;
  fail?: (err: unknown) => void;
  now?: () => number;
  root?: ParentNode;
}

const DNS_I18N_FALLBACKS: Record<string, string> = {
  'packetway.dns_title': 'PacketWay admission & path health',
  'packetway.revision': 'Revision',
  'packetway.admission_heading': 'DNS request admission (A1)',
  'packetway.admission_mode': 'Admission mode',
  'packetway.mode_off': 'Off',
  'packetway.mode_observe': 'Observe',
  'packetway.mode_enforce': 'Enforce',
  'packetway.qps': 'Per-IP QPS',
  'packetway.burst': 'Burst',
  'packetway.ceiling': 'Node-wide ceiling',
  'packetway.exceptions': 'Trusted exceptions (one IP or CIDR per line)',
  'packetway.exceptions_placeholder': '198.51.100.10\n203.0.113.0/24',
  'packetway.disable_admission': 'Disable enforcement',
  'packetway.path_heading': 'Path verification config (A3 · Advanced JSON)',
  'packetway.path_hint': 'Edit the path verification JSON object. Invalid JSON prevents saving.',
  'packetway.path_format': 'Format JSON',
  'packetway.path_reset': 'Reset',
  'packetway.save': 'Save PacketWay settings',
  'packetway.refresh': 'Refresh',
  'packetway.stats_heading': 'Admission counters by resolver & protocol',
  'packetway.health_heading': 'User path health (A3 · v1)',
  'packetway.health_filter_all': 'All outcomes',
  'packetway.health_pass': 'Pass',
  'packetway.health_fail': 'Fail',
  'packetway.health_unknown': 'Unknown',
  'packetway.health_stale': 'Stale',
  'packetway.health_filter_vantage': 'Filter by vantage…',
};

export interface MountedPacketWayDNS {
  reload: (resetForm?: boolean) => Promise<void>;
  getState: () => PacketWayResponse | null;
}

export function mountPacketWayDNS(deps: PacketWayDNSDeps = {}): MountedPacketWayDNS | null {
  const root = deps.root ?? document;
  const byId = <T extends HTMLElement = HTMLElement>(id: string): T => (
    root === document ? $<T>(id) : root.querySelector<T>('#' + id)!
  );

  const panel = byId<HTMLDetailsElement>('pw-settings');
  if (!panel) return null;

  const client = deps.client ?? defaultPacketWayClient;
  const confirmFn = deps.confirm ?? confirmBox;
  const toastFn = deps.toast ?? toast;
  const failFn = deps.fail ?? fail;
  const nowFn = deps.now ?? (() => Date.now());

  const modeEl = byId<HTMLSelectElement>('pw-adm-mode');
  const qpsEl = byId<HTMLInputElement>('pw-adm-qps');
  const burstEl = byId<HTMLInputElement>('pw-adm-burst');
  const ceilingEl = byId<HTMLInputElement>('pw-adm-ceiling');
  for (const field of [qpsEl, burstEl, ceilingEl]) field.dir = 'ltr';
  const exceptionsEl = byId<HTMLTextAreaElement>('pw-adm-exceptions');
  const pathJsonEl = byId<HTMLTextAreaElement>('pw-path-json');
  const pathStatusEl = byId<HTMLElement>('pw-path-status');
  const pathFormatBtn = byId<HTMLButtonElement>('pw-path-format');
  const pathResetBtn = byId<HTMLButtonElement>('pw-path-reset');
  const revEl = byId<HTMLElement>('pw-rev');
  const statusEl = byId<HTMLElement>('pw-dns-status');
  const saveBtn = byId<HTMLButtonElement>('pw-save');
  const disableBtn = byId<HTMLButtonElement>('pw-disable-adm');
  const refreshBtn = byId<HTMLButtonElement>('pw-refresh');
  const statsEl = byId<HTMLElement>('pw-dns-stats');
  const healthEl = byId<HTMLElement>('pw-dns-health');
  const healthOutcomeEl = byId<HTMLSelectElement>('pw-dns-health-outcome');
  const healthVantageEl = byId<HTMLInputElement>('pw-dns-health-vantage');

  let state: PacketWayResponse | null = null;
  let loaded = false;
  let pathValid = true;

  function setStatus(msg: string, kind: '' | 'err' | 'ok' | 'warn' = ''): void {
    statusEl.textContent = msg;
    statusEl.className = 'pw-status' + (kind ? ' pw-status--' + kind : '');
    statusEl.hidden = !msg;
  }

  function updatePathStatus(): boolean {
    const res = parsePathJson(pathJsonEl.value);
    pathValid = res.ok;
    pathJsonEl.setAttribute('aria-invalid', res.ok ? 'false' : 'true');
    if (res.ok && res.value) {
      const count = Object.keys(res.value).length;
      pathStatusEl.className = 'pw-json-status pw-ok';
      pathStatusEl.textContent = pwT('packetway.path_valid', 'Valid JSON object ({n} keys)', { n: count });
    } else {
      pathStatusEl.className = 'pw-json-status pw-err';
      pathStatusEl.textContent = res.error || pwT('packetway.err_path_object', 'Path configuration must be a JSON object ({ ... }).');
    }
    saveBtn.disabled = !state || !pathValid;
    return res.ok;
  }

  function renderObservability(): void {
    if (!state) {
      statsEl.innerHTML = '<p class="pw-empty">' + esc(pwT('packetway.unavailable', 'PacketWay data is currently unavailable. Retry when the service responds.')) + '</p>';
      healthEl.innerHTML = '<div class="pw-callout pw-callout--warn" role="status">' + esc(pwT('packetway.health_unavailable', 'Path health telemetry is unavailable. Existing routing is preserved until fresh end-to-end samples arrive.')) + '</div>';
      return;
    }
    statsEl.innerHTML = renderAdmissionStatsTable(state.stats);
    healthEl.innerHTML = renderHealthPanel(state.health, {
      outcomeFilter: healthOutcomeEl.value,
      vantageFilter: healthVantageEl.value,
      nowMs: nowFn(),
    });
  }

  function applyFormFromState(): void {
    if (!state) return;
    const { settings } = state;
    revEl.textContent = '#' + settings.revision;
    modeEl.value = settings.admission.mode;
    qpsEl.value = String(settings.admission.qps);
    burstEl.value = String(settings.admission.burst);
    ceilingEl.value = String(settings.admission.ceiling);
    exceptionsEl.value = formatStringList(settings.admission.exceptions);
    pathJsonEl.value = formatPathJson(settings.path);
    disableBtn.disabled = settings.admission.mode === 'off';
    updatePathStatus();
  }

  async function reload(resetForm = true): Promise<void> {
    setStatus(pwT('packetway.loading', 'Loading PacketWay state…'));
    try {
      const next = await client.fetchState();
      state = next;
      loaded = true;
      if (resetForm) applyFormFromState();
      else {
        revEl.textContent = '#' + next.settings.revision;
        disableBtn.disabled = next.settings.admission.mode === 'off';
        saveBtn.disabled = !pathValid;
      }
      renderObservability();
      setStatus('');
    } catch (err) {
      if (!state) {
        saveBtn.disabled = true;
        disableBtn.disabled = true;
        renderObservability();
      }
      setStatus(formatPacketWayError(err), 'err');
      failFn(err);
    }
  }

  function buildSettingsPayload(): PacketWaySettings | null {
    if (!state) return null;
    const adm = validateAdmission({
      mode: modeEl.value,
      qps: qpsEl.value,
      burst: burstEl.value,
      ceiling: ceilingEl.value,
      exceptionsText: exceptionsEl.value,
    });
    if (!adm.ok || !adm.value) {
      setStatus(adm.error || pwT('packetway.err_admission_mode', 'Invalid admission mode.'), 'err');
      return null;
    }
    const pathRes = parsePathJson(pathJsonEl.value);
    if (!pathRes.ok || !pathRes.value) {
      updatePathStatus();
      setStatus(pathRes.error || pwT('packetway.err_path_object', 'Path configuration must be a JSON object ({ ... }).'), 'err');
      return null;
    }
    return {
      revision: state.settings.revision,
      admission: adm.value,
      abuse: structuredClone(state.settings.abuse),
      path: pathRes.value,
    };
  }

  panel.addEventListener('toggle', () => {
    if (panel.open && !loaded) {
      loaded = true;
      void reload(true).catch(() => { loaded = false; });
    }
  });

  pathJsonEl.addEventListener('input', () => {
    updatePathStatus();
  });

  pathFormatBtn.addEventListener('click', () => {
    const res = parsePathJson(pathJsonEl.value);
    if (res.ok && res.value) {
      pathJsonEl.value = formatPathJson(res.value);
    }
    updatePathStatus();
  });

  pathResetBtn.addEventListener('click', () => {
    if (!state) return;
    pathJsonEl.value = formatPathJson(state.settings.path);
    updatePathStatus();
  });

  saveBtn.addEventListener('click', () => {
    const payload = buildSettingsPayload();
    if (!payload) return;
    void busy(saveBtn, async () => {
      try {
        await client.saveSettings(payload);
        await reload(true);
        const msg = pwT('packetway.saved', 'PacketWay settings saved.');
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
        pwT('packetway.disable_admission', 'Disable enforcement'),
        esc(pwT('packetway.disable_admission_confirm', 'Turn off DNS admission enforcement immediately without restarting listeners?')),
        pwT('packetway.disable_admission', 'Disable enforcement'),
        true,
      );
      if (!confirmed || !state) return;
      const payload: PacketWaySettings = {
        revision: state.settings.revision,
        admission: { ...structuredClone(state.settings.admission), mode: 'off' },
        abuse: structuredClone(state.settings.abuse),
        path: structuredClone(state.settings.path),
      };
      try {
        await client.saveSettings(payload);
        await reload(true);
        const msg = pwT('packetway.admission_disabled', 'Admission enforcement turned off.');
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

  healthOutcomeEl.addEventListener('change', renderObservability);
  healthVantageEl.addEventListener('input', renderObservability);

  const onLang = () => {
    syncPacketWayI18n(panel, DNS_I18N_FALLBACKS);
    if (state) {
      updatePathStatus();
      renderObservability();
    }
  };
  if (typeof window !== 'undefined') {
    window.addEventListener('dns-ui:lang', onLang);
  }

  syncPacketWayI18n(panel, DNS_I18N_FALLBACKS);
  saveBtn.disabled = true;
  disableBtn.disabled = true;

  return {
    reload,
    getState: () => state,
  };
}
