import { runPolicyReviewFlow } from '../policy-review';
import { alertSummary } from '../alert-summary';
import { renderRail, $, ago, busy, bytes, closeModals, confirmBox, copyText, currentUser, dateOnly, dateTime, del, esc, fail, get, icon, openModal, post, put, refreshStatus, start, toast } from '../common';
import { mountEncryptedDns } from '../encrypted-dns';
import { mountDNSOverview } from '../node-dns-upstreams';
import { getLang, t } from '../i18n';
import { renderPresetGroups, togglePresetDomains } from '../presets';
import { bindSvc, onDnsStatus, refresh as refreshDns } from '../svc';
import { applyPacketWayI18n } from '../i18n/packetway';
import { mountPacketWaySettings } from '../packetway-settings';

interface Listener { proto: string; ip: string; port: number; path?: string; http3?: boolean; enabled: boolean }
interface Settings {
  general_revision: string;
  general: { listen_ip: string; port: number; path: string; domain: string; whitelist: boolean; public_limit_gb: number; public_speed_mbps: number; retention: boolean; client_portal: boolean; portal_path: string };
  ssl: { method: string; email: string; http_port: number; cf_token: string; cert_path: string; key_path: string; auto_renew: boolean };
  cert: { domain: string; issuer: string; expires: number; days: number; valid: boolean; short: boolean };
  dns: { panel_dns?: boolean; listeners: Listener[]; upstreams: string[]; cache: boolean; ttl: number; global_bypass_domains?: string[]; bypass_guard_enabled?: boolean; auto_learn_ttl_h?: number };
  geo: { interval_h: number };
  telegram: { enabled: boolean; token: string; chat_id: string; via: number; notify: { login: boolean; failed_login: boolean; node_down: boolean; cert_expiry: boolean }; backup: boolean; backup_interval_h: number; backup_password: string; digest_mode?: string };
  api: { enabled: boolean; mcp_enabled: boolean; mcp_read_only: boolean; metrics_enabled?: boolean };
  update: { nodes_too: boolean; check_daily: boolean; last_check: number; latest: string; latest_date: string; notes: string[] };
  account: { username: string; totp: boolean };
  base_url: string; server_ip: string; version: string; built: string;
}

const inp = (id: string) => $<HTMLInputElement>(id);
const sel = (id: string) => $<HTMLSelectElement>(id);
const NAMES: Record<string, string> = { udp: 'UDP', tcp: 'TCP', dot: 'DoT', doh: 'DoH', doq: 'DoQ', h3: 'HTTP/3' };
const listenerText = (key: string) => t('settings.listener.' + key);

type ListenerInput = Omit<Listener, 'ip' | 'port'> & { ip?: string; port?: string | number };

export function serializeListener(row: ListenerInput): Listener {
  const { proto, enabled } = row;
  const port = Number(row.port ?? 0);
  return {
    proto, ip: row.ip?.trim() ?? '0.0.0.0', port: proto === 'doq' && port === 0 ? 853 : port, enabled,
    ...(proto === 'doh' ? { path: row.path?.trim() || '/dns-query', http3: !!row.http3 } : {}),
  };
}

export function normalizeListeners(listeners: ListenerInput[]): Listener[] {
  const rows = listeners.map(serializeListener);
  if (!rows.some(row => row.proto === 'doq')) {
    rows.push({ proto: 'doq', ip: '0.0.0.0', port: 853, enabled: false });
  }
  return rows;
}

export function renderListenerRows(listeners: Listener[]): string {
  return listeners.map((row, i) => {
    const name = esc(NAMES[row.proto] || row.proto);
    const description = ['dot', 'doh', 'doq'].includes(row.proto) ? row.proto : 'plain';
    const field = (key: string) => `data-l="${i}" data-k="${key}"`;
    const label = (key: string) => `data-i18n-aria="settings.listener.${key}" aria-label="${esc(listenerText(key))}"`;
    const options = row.proto === 'doh'
      ? `<input class="input mono" dir="ltr" ${field('path')} value="${esc(row.path)}" ${label('path')}>
         <label class="lsn-h3"><input type="checkbox" ${field('http3')}${row.http3 ? ' checked' : ''}>
           <span data-i18n="settings.listener.http3">${esc(listenerText('http3'))}</span></label>`
      : '';
    return `<tr>
      <td><b dir="ltr">${name}</b><small data-i18n="settings.listener.${description}">${esc(listenerText(description))}</small></td>
      <td><input class="input mono" dir="ltr" ${field('ip')} value="${esc(row.ip)}" ${label('ip')}></td>
      <td><input class="input mono" dir="ltr" type="number" min="${row.proto === 'doh' ? 0 : 1}" max="65535"
        ${field('port')} value="${esc(row.port)}" ${row.proto === 'doq' ? 'placeholder="853"' : 'required'} ${label('port')}></td>
      <td>${options}</td>
      <td class="r"><label class="switch"><input type="checkbox" ${field('enabled')}${row.enabled ? ' checked' : ''} aria-label="${name}"><i></i></label></td>
    </tr>`;
  }).join('');
}

function hostPort(host: string, port: number): string {
  return (host.includes(':') && !host.startsWith('[') ? '[' + host + ']' : host) + ':' + port;
}

export function renderDoqSetup(listeners: Listener[], domain: string): string {
  if (!domain.trim()) return '';
  return listeners.filter(row => row.enabled && row.proto === 'doq').map(row => {
    const uri = esc('quic://' + hostPort(domain.trim(), row.port || 853));
    return `<div class="lsn-line"><span>${esc(listenerText('setup'))}</span>
      <code class="mono" dir="ltr">${uri}</code>
      <button type="button" class="icon-btn" data-doq-copy="${uri}" aria-label="${esc(t('common.copy'))}">${icon('i-copy', 'icon-14')}</button></div>`;
  }).join('');
}

function requestedSockets(listeners: Listener[], panelPort: number) {
  return listeners.filter(row => row.enabled).flatMap(row => {
    const ip = row.ip || '0.0.0.0';
    const port = row.proto === 'doh' && !row.port ? panelPort || 443 : row.port;
    const transport = row.proto === 'udp' || row.proto === 'doq' ? 'UDP' : 'TCP';
    const sockets = [{ name: NAMES[row.proto] || row.proto, ip, port, transport }];
    // Port zero shares TCP with the panel, but the edge HTTP/3 listener defaults to UDP 443.
    if (row.proto === 'doh' && row.http3) sockets.push({ name: NAMES.h3, ip, port: row.port || 443, transport: 'UDP' });
    return sockets;
  });
}

export function listenerConflicts(listeners: Listener[], panelPort: number): string[] {
  const sockets = requestedSockets(listeners, panelPort);
  const warnings: string[] = [];
  sockets.forEach((a, i) => {
    if (a.name === 'DoQ' && a.port === 53) warnings.push(listenerText('reserved'));
    for (const b of sockets.slice(i + 1)) {
      if (a.transport !== b.transport || a.port !== b.port) continue;
      if (a.ip !== b.ip && a.ip !== '0.0.0.0' && b.ip !== '0.0.0.0') continue;
      warnings.push(t('settings.listener.conflict', { first: a.name, second: b.name, transport: a.transport, port: a.port }));
    }
  });
  return warnings;
}

// dns returns configured ip/port on older panels and addr on raw listener status records.
interface ListenerStatus {
  proto: string; addr?: string; ip?: string; port?: number; up: boolean; error?: string;
}

export function renderListenerStatus(listeners: Listener[], status: ListenerStatus[] | undefined, panelPort: number): string {
  const badge = (text: string, tone: string) => `<span class="pill mono pill--${tone}" dir="ltr">${esc(text)}</span>`;
  const line = (key: string, body: string) => `<div class="lsn-line"><span>${esc(listenerText(key))}</span>${body || '—'}</div>`;
  const bound = new Set<string>();
  const errors: string[] = [];
  for (const row of status || []) {
    const address = row.addr || hostPort(row.ip || '0.0.0.0', row.port || panelPort);
    const endpoint = (NAMES[row.proto] || row.proto) + ' ' + address;
    if (row.up) bound.add(endpoint);
    if (row.error) errors.push(`<div class="lsn-warning" dir="auto"><bdi dir="ltr">${esc(endpoint)}</bdi> · ${esc(row.error)}</div>`);
  }
  // An up DoH listener alone cannot establish that its UDP socket was bound.
  const requested = requestedSockets(listeners, panelPort).map(socket => {
    const endpoint = socket.name + ' ' + hostPort(socket.ip, socket.port);
    return badge(endpoint, !status || socket.name === 'HTTP/3' || bound.has(endpoint) ? 'info' : 'warn');
  });
  return line('requested', requested.join('')) +
    line('bound', status ? [...bound].map(endpoint => badge(endpoint, 'ok')).join('') : esc(listenerText('unknown'))) +
    errors.join('');
}

interface ScheduleFields {
  enabled: boolean;
  cadence: string;
  retention: number;
  s3: {
    enabled: boolean; endpoint: string; region: string; bucket: string; prefix: string; path_style: boolean;
  };
  telegram: { enabled: boolean; chat_id: string };
}
interface ScheduleDraft extends ScheduleFields {
  passphrase: string;
  s3: ScheduleFields['s3'] & { access_key: string; secret_key: string };
}
interface BackupLastRun {
  last_run_at?: number; last_status?: string; last_error?: string; last_size_bytes?: number; last_archive_name?: string;
}
interface BackupSchedule extends ScheduleFields, BackupLastRun {
  has_passphrase: boolean;
  s3: ScheduleFields['s3'] & { has_access_key: boolean; has_secret_key: boolean };
}

function backupDestinations({ s3, telegram }: ScheduleDraft) {
  const { access_key, secret_key, ...storage } = s3;
  return {
    s3: { ...storage, ...(access_key.trim() && { access_key }), ...(secret_key.trim() && { secret_key }) },
    telegram,
  };
}

export function buildBackupSchedule(draft: ScheduleDraft, hasPassphrase: boolean) {
  const { passphrase, enabled, cadence, retention } = draft;
  if (enabled && !hasPassphrase && !passphrase.trim()) throw new Error(t('settings.schedule.required'));
  if (!Number.isInteger(retention) || retention < 1 || retention > 90) {
    throw new Error(t('settings.schedule.range'));
  }
  // Missing fields preserve stored secrets. Never send a placeholder as a replacement.
  return {
    enabled, cadence, retention,
    ...(passphrase.trim() && { passphrase }),
    ...backupDestinations(draft),
  };
}

export function renderBackupLastRun(run: BackupLastRun): string {
  const state = run.last_status === 'ok' ? 'ok' : run.last_status === 'failed' || run.last_status === 'error' ? 'failed' : 'never';
  const tone = { ok: 'ok', failed: 'error', never: 'off' }[state];
  const mono = (value: string) => '<bdi class="mono" dir="ltr">' + esc(value) + '</bdi>';
  return '<span class="pill pill--' + tone + '">' + esc(t('settings.schedule.' + state)) + '</span>'
    + (run.last_run_at ? mono(dateTime(run.last_run_at * 1000)) : '')
    + (run.last_archive_name ? mono(run.last_archive_name) : '')
    + (run.last_size_bytes ? mono(bytes(run.last_size_bytes)) : '')
    + (run.last_error ? '<div class="callout err" dir="auto">' + esc(run.last_error) + '</div>' : '');
}

export async function mountBackupSchedule() {
  const path = 'backup/schedule';
  const fields = $<HTMLFieldSetElement>('schedule-fields');
  const retry = $('schedule-retry');
  const input = (key: string) => inp('schedule-' + key);
  let saved: BackupSchedule | undefined;

  function destinations() {
    $('schedule-storage').hidden = !input('s3').checked;
    $('schedule-chat-row').hidden = !input('telegram').checked;
  }
  function renderStatus() {
    if (!saved) return;
    $('schedule-last').innerHTML = renderBackupLastRun(saved);
    const configured = { passphrase: saved.has_passphrase, access: saved.s3.has_access_key, secret: saved.s3.has_secret_key };
    for (const [key, set] of Object.entries(configured)) {
      $('schedule-' + key + '-set').hidden = !set;
      input(key).placeholder = set ? t('settings.schedule.keep') : '';
    }
  }
  async function load() {
    fields.disabled = true;
    retry.hidden = true;
    try {
      saved = await get<BackupSchedule>(path);
      input('enabled').checked = saved.enabled;
      sel('schedule-cadence').value = saved.cadence || 'daily';
      input('retention').value = String(saved.retention || 7);
      input('s3').checked = saved.s3.enabled;
      input('path').checked = saved.s3.path_style;
      for (const key of ['endpoint', 'region', 'bucket', 'prefix'] as const) input(key).value = saved.s3[key] || '';
      input('telegram').checked = saved.telegram.enabled;
      input('chat').value = saved.telegram.chat_id || '';
      destinations();
      renderStatus();
      fields.disabled = false;
    } catch (e) {
      saved = undefined;
      retry.hidden = false;
      fail(e);
    }
  }
  function readDraft(): ScheduleDraft {
    return {
      enabled: input('enabled').checked, cadence: sel('schedule-cadence').value,
      retention: input('retention').valueAsNumber, passphrase: input('passphrase').value,
      s3: {
        enabled: input('s3').checked, endpoint: input('endpoint').value.trim(), region: input('region').value.trim(),
        bucket: input('bucket').value.trim(), prefix: input('prefix').value.trim(), path_style: input('path').checked,
        access_key: input('access').value, secret_key: input('secret').value,
      },
      telegram: { enabled: input('telegram').checked, chat_id: input('chat').value.trim() },
    };
  }
  async function perform(action: 'save' | 'test' | 'run') {
    if (fields.disabled || !saved) return;
    fields.disabled = true;
    const button = $('schedule-' + action);
    button.classList.toggle('busy', true);
    try {
      if (action === 'save') {
        await put(path, buildBackupSchedule(readDraft(), saved.has_passphrase));
        for (const key of ['passphrase', 'access', 'secret']) input(key).value = '';
        toast(t('settings.schedule.saved'));
        await load();
      } else {
        await post(path + '/' + action, action === 'test' ? backupDestinations(readDraft()) : undefined);
        toast(t(action === 'test' ? 'settings.schedule.tested' : 'settings.schedule.ran'));
      }
    } catch (e) {
      fail(e);
    } finally {
      // A failed delivery also changes last-run details. Preserve any unsaved edits.
      if (action === 'run') {
        try {
          saved = await get<BackupSchedule>(path);
          renderStatus();
        } catch (e) { fail(e); }
      }
      fields.disabled = !saved;
      button.classList.toggle('busy', false);
    }
  }
  for (const action of ['save', 'test', 'run'] as const) {
    $('schedule-' + action).addEventListener('click', () => perform(action));
  }
  input('s3').addEventListener('change', destinations);
  input('telegram').addEventListener('change', destinations);
  retry.addEventListener('click', load);
  window.addEventListener('dns-ui:lang', renderStatus);
  await load();
}

start(async () => {
  // Check role first so resellers only see API tokens + Account without hitting superadmin-only endpoints
  let meObj = currentUser();
  if (!meObj) {
    try { meObj = await get('me'); } catch { /* ignore */ }
  }
  const superAdmin = meObj?.role === '' || meObj?.role === 'superadmin';
  const tabs = document.querySelectorAll<HTMLElement>('.vtab'), panes = document.querySelectorAll<HTMLElement>('.spane');
  if (!superAdmin) {
    tabs.forEach(b => {
      const k = b.getAttribute('data-tab') || '';
      if (k !== 'api' && k !== 'account') b.hidden = true;
    });
    document.querySelectorAll<HTMLElement>('[data-super-only]').forEach(el => { el.hidden = true; });
  }
  let scheduleMounted = false;
  function go(tab: string) {
    if (!superAdmin && tab !== 'api' && tab !== 'account') tab = 'api';
    if (!Array.from(panes).some(p => p.dataset.pane === tab)) tab = superAdmin ? 'general' : 'api';
    if (tab === 'backup' && !scheduleMounted) {
      scheduleMounted = true;
      void mountBackupSchedule();
    }
    tabs.forEach(b => b.classList.toggle('on', b.getAttribute('data-tab') === tab));
    panes.forEach(p => p.classList.toggle('on', p.getAttribute('data-pane') === tab));
    if (location.hash !== '#' + tab) history.replaceState(null, '', '#' + tab);
    renderRail();
  }
  tabs.forEach(b => b.addEventListener('click', () => go(b.getAttribute('data-tab')!)));
  window.addEventListener('hashchange', () => go(location.hash.slice(1)));
  applyPacketWayI18n();
  window.addEventListener('dns-ui:lang', () => applyPacketWayI18n());
  go(location.hash.slice(1) || (superAdmin ? 'general' : 'api'));

  function bindTokens() {
    const fillTokens = async () => {
      const ts = await get<{ id: number; name: string; last4: string; created: number; last_used: number; expires: number }[]>('tokens');
      $('toks').innerHTML = ts.length ? ts.map(tk => '<tr><td>' + esc(tk.name) + '</td><td class="tok" dir="ltr">dns-ui_••••••' + esc(tk.last4) + '</td><td class="mono muted" dir="ltr">' + dateOnly(tk.created) + '</td><td class="mono muted">' + ago(tk.last_used) + '</td><td class="mono muted" dir="ltr">' + (tk.expires ? dateOnly(tk.expires) : 'never') + '</td>'
        + '<td class="r"><button class="icon-btn danger" data-revoke="' + tk.id + '" data-name="' + esc(tk.name) + '" aria-label="Revoke">' + icon('i-trash', 'icon-16') + '</button></td></tr>').join('')
        : '<tr><td colspan="6" class="empty">No tokens yet</td></tr>';
    };
    fillTokens().catch(fail);
    $('tok-new').addEventListener('click', () => {
      inp('t-name').value = ''; sel('t-exp').value = '0'; $('t-out-row').hidden = true; $('t-create').hidden = false; $('t-cancel').textContent = 'Cancel';
      openModal('m-token');
    });
    $('t-create').addEventListener('click', () => busy($('t-create'), async () => {
      try {
        const r = await post<{ secret: string }>('tokens', { name: inp('t-name').value, days: +sel('t-exp').value });
        $('t-out').textContent = r.secret; $('t-out-row').hidden = false; $('t-create').hidden = true; $('t-cancel').textContent = 'Done';
        fillTokens();
      } catch (e) { fail(e); }
    }));
    $('t-copy').addEventListener('click', () => copyText($('t-out').textContent || '').then(() => toast('Token copied')));
    document.addEventListener('click', async e => {
      const b = (e.target as HTMLElement).closest('[data-revoke]'); if (!b) return;
      if (await confirmBox('Revoke ' + b.getAttribute('data-name') + '?', 'Programs using this token lose access at once.', 'Revoke')) {
        try { await del('tokens/' + b.getAttribute('data-revoke')); toast('Token revoked'); fillTokens(); } catch (er) { fail(er); }
      }
    });
  }

  function bindAccount(acct: { username: string; totp: boolean }) {
    let secret = '', totpUrl = '';
    inp('ac-user').value = acct.username; inp('ac-2fa').checked = acct.totp;
    inp('ac-2fa').addEventListener('change', async () => {
      if (inp('ac-2fa').checked && !acct.totp) {
        try {
          const r = await post<{ secret: string; url: string }>('account/totp');
          secret = r.secret; totpUrl = r.url || '';
          $('ac-secret').textContent = r.secret;
          $('ac-uri').textContent = totpUrl;
          $('ac-2fa-setup').hidden = false;
          inp('ac-code').focus();
        } catch (e) { fail(e); inp('ac-2fa').checked = false; }
      } else $('ac-2fa-setup').hidden = true;
    });
    $('ac-secret-copy').addEventListener('click', () => copyText(secret).then(() => toast('Secret copied')));
    $('ac-uri-copy').addEventListener('click', () => copyText(totpUrl).then(() => toast('otpauth URI copied')));
    $('ac-save').addEventListener('click', () => busy($('ac-save'), async () => {
      const body: Record<string, unknown> = { username: inp('ac-user').value, current: inp('ac-cur').value, password: inp('ac-new').value, totp: inp('ac-2fa').checked };
      if (inp('ac-2fa').checked && !acct.totp) { body.secret = secret; body.code = inp('ac-code').value; }
      try {
        await put('account', body);
        acct.totp = inp('ac-2fa').checked; acct.username = inp('ac-user').value;
        inp('ac-cur').value = ''; inp('ac-new').value = ''; $('ac-2fa-setup').hidden = true;
        toast('Account saved');
      } catch (e) { fail(e); }
    }));
  }

  if (!superAdmin) {
    bindTokens();
    bindAccount({ username: meObj?.username || '', totp: !!meObj?.totp });
    return;
  }

  mountPacketWaySettings();

  let S: Settings = await get<Settings>('settings');
  let logInfo: {
    retention: boolean; size: number; free: number; per_month: number;
    dropped?: number; db_engine?: string; pgbouncer?: boolean;
    hypertables?: number; chunks?: number;
    compression_before_bytes?: number; compression_after_bytes?: number;
  } | null = null;

  // ---- general ----
  // the mode is switched from the top bar; here only the rows for the current one show
  function pub() {
    const wl = S.general.whitelist;
    document.querySelectorAll<HTMLElement>('[data-public]').forEach(r => { r.hidden = wl; });
    document.querySelectorAll<HTMLElement>('[data-wl]').forEach(r => { r.hidden = !wl; });
  }
  function fillGeneral() {
    const g = S.general;
    inp('g-ip').value = g.listen_ip; inp('g-port').value = String(g.port); inp('g-path').value = g.path; inp('g-domain').value = g.domain;
    inp('g-plimit').value = String(g.public_limit_gb); inp('g-pspeed').value = String(g.public_speed_mbps);
    inp('g-portal').checked = !!g.client_portal; inp('g-portal-path').value = g.portal_path || '/connect';
    inp('ret').checked = g.retention; retDraw(); pub();
  }
  function retDraw() {
    const on = inp('ret').checked, n = $('ret-note');
    n.textContent = on ? 'Keeps the database small. Turn off to keep every log forever.' : 'Off: every log is kept forever.' + (logInfo ? ' The database grows about ' + bytes(logInfo.per_month) + ' a month.' : '');
    n.style.color = on ? '' : 'var(--warn)';
  }
  async function patchGeneral(patch: Partial<Settings['general']>) {
    const r = await put<Pick<Settings, 'general' | 'general_revision'> & { redirect?: string }>(
      'settings/general', { ...patch, general_revision: S.general_revision });
    S.general = r.general;
    S.general_revision = r.general_revision;
    showListeners();
    return r;
  }
  async function saveGeneral(retention?: boolean) {
    // A retention toggle must never submit unsaved address or quota fields.
    const fields: Partial<Settings['general']> = retention === undefined ? {
      listen_ip: inp('g-ip').value.trim(), port: +inp('g-port').value, path: inp('g-path').value.trim(), domain: inp('g-domain').value.trim().toLowerCase(),
      public_limit_gb: +inp('g-plimit').value || 0, public_speed_mbps: +inp('g-pspeed').value || 0,
      client_portal: inp('g-portal').checked, portal_path: inp('g-portal-path').value.trim() || '/connect',
    } : { retention };
    for (const key of Object.keys(fields) as (keyof Settings['general'])[]) {
      if (fields[key] === S.general[key]) delete fields[key];
    }
    if (!Object.keys(fields).length) return;
    const r = await patchGeneral(fields);
    if (r.redirect) { toast('Saved. Moving to the new address…'); setTimeout(() => { location.href = r.redirect!; }, 1500); return; }
    toast('Saved');
    refreshStatus();
  }
  fillGeneral();
  get('logs/info').then(i => {
    logInfo = i;
    const isTS = i.db_engine === 'timescaledb';
    const eng = $('db-engine');
    eng.textContent = isTS ? 'TimescaleDB' : 'PostgreSQL';
    eng.className = 'pill ' + (isTS ? 'pill--ok' : 'pill--info');
    $('db-pgb').hidden = !i.pgbouncer;
    $('db-sub').textContent = i.pgbouncer ? 'Connected via PgBouncer transaction pooler.' : 'Direct PostgreSQL connection pool.';
    $('ret-size').textContent = bytes(i.size) + (i.free ? ' · ' + bytes(i.free) + ' free' : '');
    $('db-ts-row').hidden = !isTS;
    if (isTS) {
      let tsText = `${i.hypertables ?? 0} hypertables · ${i.chunks ?? 0} chunks`;
      if ((i.compression_before_bytes ?? 0) > 0) {
        const saved = Math.max(0, Math.round((1 - (i.compression_after_bytes || 0) / i.compression_before_bytes!) * 100));
        tsText += ` · ${bytes(i.compression_before_bytes!)} → ${bytes(i.compression_after_bytes || 0)} (${saved}% saved)`;
      } else {
        tsText += ' · compression pending';
      }
      $('db-ts-val').textContent = tsText;
    }
    const dropped = i.dropped ?? 0;
    const dr = $('db-dropped');
    dr.textContent = dropped.toLocaleString('en-US');
    dr.className = 'pill mono ' + (dropped > 0 ? 'pill--warn' : 'pill--ok');
    retDraw();
  }).catch(() => { /* ignore */ });
  inp('ret').addEventListener('change', () => {
    if (inp('ret').checked) {
      retDraw();
      saveGeneral(true).catch(e => { inp('ret').checked = false; retDraw(); fail(e); });
      return;
    }
    inp('ret').checked = true;
    if (logInfo) {
      $('keep-grow').textContent = bytes(logInfo.per_month);
      $('keep-free').textContent = bytes(logInfo.free);
      $('keep-months').textContent = logInfo.per_month > 0 ? ', enough for about ' + Math.max(1, Math.floor(logInfo.free / logInfo.per_month)) + ' months' : '';
    }
    openModal('m-keep');
  });
  document.addEventListener('click', e => {
    if ((e.target as HTMLElement).closest('[data-keep-ok]')) {
      inp('ret').checked = false;
      retDraw();
      saveGeneral(false).catch(er => { inp('ret').checked = true; retDraw(); fail(er); });
    }
  });
  $('p-restart').addEventListener('click', async () => {
    if (!await confirmBox('Restart panel?', 'The panel will restart and briefly disconnect. Active services will restart with it.', 'Restart', true)) return;
    await busy($('p-restart'), async () => {
      try {
        await post('panel/restart');
        toast('Restarting panel…');
        const wait = async () => { try { await get('status'); location.reload(); } catch { setTimeout(wait, 2000); } };
        setTimeout(wait, 2500);
      } catch (e) { fail(e); }
    });
  });

  // ---- SSL ----
  function sslFields() {
    const m = sel('ssl-m').value;
    document.querySelectorAll<HTMLElement>('[data-ssl]').forEach(r => { r.hidden = r.getAttribute('data-ssl')!.split(' ').indexOf(m) < 0; });
    $('ssl-go').textContent = m === 'custom' ? 'Load certificate' : 'Get certificate';
    $('ssl-go').hidden = m === 'none';
  }
  function fillSSL() {
    const s = S.ssl, c = S.cert;
    sel('ssl-m').value = s.method; inp('ssl-email').value = s.email; inp('ssl-port').value = String(s.http_port);
    inp('ssl-cf').value = s.cf_token; inp('ssl-cert').value = s.cert_path; inp('ssl-key').value = s.key_path; inp('ssl-renew').checked = s.auto_renew;
    if (c && c.domain) {
      $('cert-name').textContent = c.domain;
      $('cert-sub').textContent = c.issuer + ' · expires ' + dateOnly(c.expires) + (c.short ? ' · short-lived, renews every few days' : '');
      $('cert-pill').className = 'pill ' + (!c.valid ? 'pill--error' : c.days < (c.short ? 1 : 14) ? 'pill--warn' : 'pill--ok');
      $('cert-pill').textContent = c.valid ? 'Valid · ' + (c.days < 1 ? 'under a day' : c.days + (c.days === 1 ? ' day' : ' days')) : 'Expired';
    }
    const ip = S.server_ip;
    $('use-ip').hidden = !ip;
    $('use-ip').textContent = 'Use this server\'s IP (' + ip + ')';
    sslFields();
  }
  $('use-ip').addEventListener('click', () => { inp('g-domain').value = S.server_ip; inp('g-domain').focus(); });
  // the address lives in the general settings; it is saved with the SSL ones
  async function saveAddress() {
    const d = inp('g-domain').value.trim().toLowerCase();
    if (d === S.general.domain) return;
    await patchGeneral({ domain: d });
  }
  fillSSL();
  sel('ssl-m').addEventListener('change', sslFields);
  const sslBody = () => ({ method: sel('ssl-m').value, email: inp('ssl-email').value.trim(), http_port: +inp('ssl-port').value || 80, cf_token: inp('ssl-cf').value, cert_path: inp('ssl-cert').value.trim(), key_path: inp('ssl-key').value.trim(), auto_renew: inp('ssl-renew').checked });
  $('ssl-go').addEventListener('click', async () => {
    const b = $('ssl-go'); b.classList.add('busy'); const old = b.textContent; b.textContent = sel('ssl-m').value === 'custom' ? 'Loading…' : 'Asking Let\'s Encrypt…';
    try {
      await saveAddress();
      await put('settings/ssl', sslBody());
      const r = await post<{ cert: Settings['cert']; reload: boolean }>('ssl/obtain');
      S.cert = r.cert; fillSSL();
      void encryptedDns.refresh();
      toast('Certificate ready for ' + r.cert.domain);
      if (r.reload) setTimeout(() => { location.href = location.href.replace(/^http:/, 'https:'); }, 1500);
    } catch (e) { fail(e); } finally { b.classList.remove('busy'); b.textContent = old; }
  });

  // ---- DNS server ----
  bindSvc();
  function bypassLines(): string[] {
    return $<HTMLTextAreaElement>('d-bypass').value.split('\n').map(x => x.trim()).filter(Boolean);
  }
  function syncBypassChips() {
    const box = $('d-bypass-presets');
    const guarded = !!S.dns.bypass_guard_enabled;
    $('d-guard-review').hidden = !guarded;
    box.style.display = guarded ? 'none' : 'flex';
    box.style.flexDirection = 'column';
    box.style.gap = '10px';
    box.innerHTML = renderPresetGroups('bypass-preset', bypassLines());
  }
  $('d-guard-preview').addEventListener('click', async () => {
    if (bypassLines().join('\n') !== (S.dns.global_bypass_domains || []).join('\n')) {
      toast(t('dns.save_bypass_first'), 'err');
      return;
    }
    const domain = inp('d-guard-host').value.trim();
    const pattern = inp('d-guard-pattern').value.trim() || domain;
    try {
      const result = await runPolicyReviewFlow({ action: 'global_bypass', domain, pattern });
      if (!result?.persisted) return;
      const dns = (await get<Settings>('settings')).dns;
      S.dns.global_bypass_domains = dns.global_bypass_domains;
      $<HTMLTextAreaElement>('d-bypass').value = (dns.global_bypass_domains || []).join('\n');
      syncBypassChips();
    } catch (e) { fail(e); }
  });
  $('d-bypass').addEventListener('input', syncBypassChips);
  $('d-bypass-presets').addEventListener('click', e => {
    const btn = (e.target as HTMLElement).closest<HTMLElement>('[data-bypass-preset]');
    if (!btn) return;
    const next = togglePresetDomains(bypassLines(), btn.getAttribute('data-bypass-preset')!);
    $<HTMLTextAreaElement>('d-bypass').value = next.join('\n');
    syncBypassChips();
  });
  let listenerRows: Listener[] = [];
  let listenerStatus: ListenerStatus[] | undefined;
  let listenerWarning = '';

  function readListeners() {
    return listenerRows.map((row, i) => {
      const field = (key: string) => $('lsn').querySelector<HTMLInputElement>(`[data-l="${i}"][data-k="${key}"]`);
      return serializeListener({
        proto: row.proto, ip: field('ip')!.value, port: field('port')!.value, enabled: field('enabled')!.checked,
        path: field('path')?.value, http3: field('http3')?.checked,
      });
    });
  }

  function showListeners() {
    const draft = readListeners();
    const port = inp('d-panel-dns').checked ? S.general.port : 443;
    $('lsn-status').innerHTML = renderListenerStatus(draft, listenerStatus, port);
    $('lsn-warnings').textContent = [...listenerConflicts(draft, port), listenerWarning].filter(Boolean).join('\n');
    $('lsn-setup').innerHTML = renderDoqSetup(listenerRows, S.general.domain || S.cert?.domain || S.server_ip);
  }

  function fillListeners() {
    listenerRows = normalizeListeners(S.dns.listeners || []);
    $('lsn').innerHTML = renderListenerRows(listenerRows);
    showListeners();
  }

  onDnsStatus(status => {
    listenerStatus = status.listeners || [];
    showListeners();
  });
  $('lsn').addEventListener('input', () => { listenerWarning = ''; showListeners(); });
  inp('d-panel-dns').addEventListener('change', () => { listenerWarning = ''; showListeners(); });
  window.addEventListener('dns-ui:lang', () => {
    // Mobile table labels are cached separately from the translated headers.
    $('lsn').querySelectorAll('td[data-label]').forEach(cell => cell.removeAttribute('data-label'));
    showListeners();
  });
  $('lsn-setup').addEventListener('click', event => {
    const uri = (event.target as Element).closest<HTMLElement>('[data-doq-copy]')?.dataset.doqCopy;
    if (uri) copyText(uri).then(() => toast(t('common.copied'))).catch(fail);
  });

  function fillDNS() {
    inp('d-panel-dns').checked = S.dns.panel_dns !== false;
    fillListeners();
    $<HTMLTextAreaElement>('d-ups').value = S.dns.upstreams.join('\n');
    inp('d-bypass-guard').checked = !!S.dns.bypass_guard_enabled;
    inp('d-cache').checked = S.dns.cache; inp('d-ttl').value = String(S.dns.ttl);
    $<HTMLTextAreaElement>('d-bypass').value = (S.dns.global_bypass_domains || []).join('\n');
    inp('d-learn-ttl').value = String(S.dns.auto_learn_ttl_h ?? 6);
    syncBypassChips();
  }
  fillDNS();
  const refreshDNSOverview = mountDNSOverview($<HTMLTextAreaElement>('d-ups'));
  refreshDns();
  const encryptedDns = mountEncryptedDns({ isRemoteOnly: () => S.dns.panel_dns === false });

  // ---- geo ----
  async function fillGeo() {
    const g = await get('geo');
    $('geo-ver').textContent = g.version || '-'; $('geo-bundled').textContent = g.bundled || 'none';
    $('geo-site').textContent = g.sites.toLocaleString('en-US') + ' categories · ' + bytes(g.site_size) + ' · used by DNS groups';
    $('geo-ip').textContent = g.ip_codes.toLocaleString('en-US') + ' codes · ' + bytes(g.ip_size) + ' · used for the client country and flag';
    sel('geo-int').value = String(g.settings.interval_h);
  }
  fillGeo().catch(fail);
  $('geo-now').addEventListener('click', () => busy($('geo-now'), async () => {
    const b = $('geo-now'); b.classList.add('spin');
    try { const r = await post<{ version: string; changed: boolean }>('geo/update'); toast(r.changed ? 'Geo files updated to ' + r.version + ', loaded live' : 'Already the newest files (' + r.version + ')'); fillGeo(); }
    catch (e) { fail(e); } finally { b.classList.remove('spin'); }
  }));

  // ---- backup ----
  $('rs-pick').addEventListener('click', () => $('rs-file').click());
  $('rs-file').addEventListener('change', () => {
    const f = inp('rs-file').files; if (!f || !f.length) return;
    $('rs-names').innerHTML = Array.from(f).map(x => esc(x.name) + ' · ' + bytes(x.size)).join('<br>');
    inp('rs-pw').value = '';
    openModal('m-restore');
  });
  $('rs-go').addEventListener('click', async () => {
    const f = inp('rs-file').files; if (!f) return;
    const fd = new FormData();
    Array.from(f).forEach(x => fd.append('file', x));
    fd.append('password', inp('rs-pw').value);
    const b = $('rs-go'); b.classList.add('busy'); b.textContent = 'Restoring…';
    try {
      await post('restore', fd);
      closeModals(); toast('Restored. The panel restarts now…');
      setTimeout(() => location.reload(), 5000);
    } catch (e) { fail(e); } finally { b.classList.remove('busy'); b.textContent = 'Restore'; inp('rs-file').value = ''; }
  });

  // ---- telegram ----
  async function fillTelegram() {
    const t = S.telegram;
    inp('tg-on').checked = t.enabled; inp('tg-token').value = t.token; inp('tg-chat').value = t.chat_id;
    const nodes = await get<{ id: number; name: string; local: boolean; l7: boolean; joined: boolean }[]>('nodes');
    sel('tg-via').innerHTML = '<option value="0">Direct</option><option value="-1">Panel Xray (local)</option>' + nodes.filter(n => !n.local && n.l7 && n.joined).map(n => '<option value="' + n.id + '">Node ' + esc(n.name) + '</option>').join('');
    sel('tg-via').value = String(t.via ?? 0);
    inp('tg-n-login').checked = t.notify.login; inp('tg-n-fail').checked = t.notify.failed_login; inp('tg-n-node').checked = t.notify.node_down; inp('tg-n-cert').checked = t.notify.cert_expiry;
    sel('tg-digest').value = t.digest_mode || 'off';
    inp('tg-bk').checked = t.backup; sel('tg-int').value = String(t.backup_interval_h); inp('tg-pw').value = t.backup_password;
  }
  fillTelegram().catch(fail);
  const tgBody = () => ({
    enabled: inp('tg-on').checked, token: inp('tg-token').value, chat_id: inp('tg-chat').value, via: +sel('tg-via').value,
    notify: { login: inp('tg-n-login').checked, failed_login: inp('tg-n-fail').checked, node_down: inp('tg-n-node').checked, cert_expiry: inp('tg-n-cert').checked },
    backup: inp('tg-bk').checked, backup_interval_h: +sel('tg-int').value, backup_password: inp('tg-pw').value,
    digest_mode: sel('tg-digest').value || 'off',
  });
  $('tg-test').addEventListener('click', async () => {
    const b = $('tg-test'); b.classList.add('busy');
    try { await saveTelegram(); await post('telegram/test'); toast('Sent. Check the admin chat.'); }
    catch (e) { fail(e); } finally { b.classList.remove('busy'); }
  });

  // ---- API tokens, MCP & Prometheus /metrics ----
  inp('api-on').checked = S.api.enabled;
  inp('api-url').value = S.base_url + 'api/v1';
  inp('mcp-on').checked = !!S.api.mcp_enabled;
  inp('mcp-ro').checked = S.api.mcp_read_only !== false;
  inp('metrics-on').checked = !!S.api.metrics_enabled;
  inp('metrics-url').value = location.origin + '/metrics';
  $('metrics-copy').addEventListener('click', () => copyText(inp('metrics-url').value).then(() => toast('Copied')));
  const mcpUrl = S.base_url + 'api/v1/mcp';
  inp('mcp-url').value = mcpUrl;
  const mcpSnippet = JSON.stringify({
    mcpServers: {
      'dns-ui': {
        url: mcpUrl,
        headers: { Authorization: 'Bearer YOUR_TOKEN' },
      },
    },
  }, null, 2);
  $('mcp-snippet').textContent = mcpSnippet;
  const saveAPI = (el: HTMLInputElement, msg: string) => put('settings/api', {
    enabled: inp('api-on').checked,
    mcp_enabled: inp('mcp-on').checked,
    mcp_read_only: inp('mcp-ro').checked,
    metrics_enabled: inp('metrics-on').checked,
  }).then(() => toast(msg)).catch(e => { el.checked = !el.checked; fail(e); });
  inp('api-on').addEventListener('change', () => saveAPI(inp('api-on'), inp('api-on').checked ? 'API on' : 'API off'));
  inp('mcp-on').addEventListener('change', () => saveAPI(inp('mcp-on'), inp('mcp-on').checked ? 'MCP server on' : 'MCP server off'));
  inp('mcp-ro').addEventListener('change', () => saveAPI(inp('mcp-ro'), inp('mcp-ro').checked ? 'MCP read-only mode on' : 'MCP write tools enabled'));
  inp('metrics-on').addEventListener('change', () => saveAPI(inp('metrics-on'), inp('metrics-on').checked ? 'Prometheus /metrics on' : 'Prometheus /metrics off'));
  $('api-copy').addEventListener('click', () => copyText(inp('api-url').value).then(() => toast('Copied')));
  $('mcp-copy').addEventListener('click', () => copyText(mcpUrl).then(() => toast('MCP URL copied')));
  $('mcp-snip-copy').addEventListener('click', () => copyText(mcpSnippet).then(() => toast('MCP config copied')));
  bindTokens();

  // ---- update ----
  let docker = false;
  function fillUpdate(u: Settings['update'], available: boolean, current: string, built?: string) {
    $('up-cur').textContent = current; $('up-built').textContent = built ? 'built ' + built.slice(0, 10) : '';
    $('up-arrow').hidden = $('up-av').hidden = !available;
    $('up-go').hidden = !available || docker; // a container is updated by pulling the image
    $('up-docker').hidden = !docker;
    $('up-badge').hidden = !available;
    $('up-new').textContent = u.latest; $('up-date').textContent = u.latest_date ? 'released ' + u.latest_date : '';
    $('up-notes-box').hidden = !available || !u.notes || !u.notes.length;
    $('up-notes-t').textContent = "What's new in " + u.latest;
    $('up-notes').innerHTML = (u.notes || []).map(n => '<li>' + esc(n) + '</li>').join('');
    $('upd-t').textContent = 'Update to ' + u.latest;
    $('up-last').textContent = u.last_check ? 'Last checked ' + ago(u.last_check) + '.' + (available ? '' : ' ' + current + ' is the newest.') : 'Not checked yet.';
    inp('up-nodes').checked = u.nodes_too; inp('up-daily').checked = u.check_daily;
  }
  get('update').then(r => { docker = !!r.docker; fillUpdate(r.settings, r.available, r.current, r.built); }).catch(fail);
  const saveUpd = (el: HTMLInputElement) => put('settings/update', { nodes_too: inp('up-nodes').checked, check_daily: inp('up-daily').checked }).catch(e => { el.checked = !el.checked; fail(e); });
  inp('up-nodes').addEventListener('change', () => saveUpd(inp('up-nodes'))); inp('up-daily').addEventListener('change', () => saveUpd(inp('up-daily')));
  $('upd-check').addEventListener('click', () => busy($('upd-check'), async () => {
    const b = $('upd-check'); b.classList.add('spin');
    try { const r = await post('update/check'); fillUpdate(r.settings, r.available, r.current); if (r.error) toast(r.error, 'err'); refreshStatus(); }
    catch (e) { fail(e); } finally { b.classList.remove('spin'); }
  }));
  $('up-go').addEventListener('click', () => { $('upd-ask').hidden = false; $('upd-steps').hidden = true; openModal('m-update'); });
  $('upd-go').addEventListener('click', async () => {
    const b = $<HTMLButtonElement>('upd-go'), steps = document.querySelectorAll('#upd-steps li');
    $('upd-ask').hidden = true; $('upd-steps').hidden = false; b.disabled = true; b.classList.add('spin'); b.textContent = 'Updating…';
    steps.forEach((s, i) => { s.className = i === 0 ? 'now' : ''; });
    try {
      await post('update/apply');
      steps.forEach(s => { s.className = 'done'; });
      b.textContent = 'Restarting…';
      const wait = async () => { try { await get('status'); location.reload(); } catch { setTimeout(wait, 2000); } };
      setTimeout(wait, 4000);
    } catch (e) { fail(e); b.disabled = false; b.textContent = 'Update now'; steps.forEach(s => { s.className = ''; }); }
    finally { b.classList.remove('spin'); }
  });

  // ---- account ----
  bindAccount(S.account);

  // ---- save buttons ----
  document.addEventListener('click', async e => {
    const b = (e.target as HTMLElement).closest<HTMLElement>('[data-save]'); if (!b) return;
    const sec = b.getAttribute('data-save')!;
    b.classList.add('busy');
    try {
      if (sec === 'general') await saveGeneral();
      else if (sec === 'ssl') { await saveAddress(); const r = await put<{ reload?: boolean }>('settings/ssl', sslBody()); toast('Saved'); if (r.reload) setTimeout(() => location.reload(), 1500); }
      else if (sec === 'dns') {
        for (const port of $('lsn').querySelectorAll<HTMLInputElement>('[data-k="port"]')) {
          if (!port.reportValidity()) return;
        }
        const ls = readListeners();
        const body = {
          panel_dns: inp('d-panel-dns').checked,
          listeners: ls,
          upstreams: $<HTMLTextAreaElement>('d-ups').value.split('\n').map(x => x.trim()).filter(Boolean),
          cache: inp('d-cache').checked,
          ttl: +inp('d-ttl').value || 60,
          // Leave untouched rules out of the request so an old form cannot undo a policy review.
          ...(bypassLines().join('\n') !== (S.dns.global_bypass_domains || []).join('\n') ? { global_bypass_domains: bypassLines() } : {}),
          ...(inp('d-bypass-guard').checked !== !!S.dns.bypass_guard_enabled ? { bypass_guard_enabled: inp('d-bypass-guard').checked } : {}),
          auto_learn_ttl_h: Math.max(1, +inp('d-learn-ttl').value || 6),
        };
        const r = await put<{ warning?: string; dns?: Settings['dns'] }>('settings/dns', body);
        S.dns = r.dns || Object.assign(S.dns, body);
        listenerStatus = undefined;
        listenerWarning = r.warning || '';
        fillListeners();
        void refreshDNSOverview();
        inp('d-bypass-guard').checked = !!S.dns.bypass_guard_enabled;
        $<HTMLTextAreaElement>('d-bypass').value = (S.dns.global_bypass_domains || []).join('\n');
        syncBypassChips();
        if (r.warning) toast(r.warning, 'err'); else toast(listenerText('saved'));
        setTimeout(() => { refreshDns(); void encryptedDns.refresh(); }, 800);
      } else if (sec === 'geo') { await put('settings/geo', { interval_h: +sel('geo-int').value }); toast('Saved'); }
      else if (sec === 'telegram') { await saveTelegram(); toast('Saved'); }
    } catch (er) {
      if (sec === 'dns') {
        listenerWarning = er instanceof Error ? er.message : String(er);
        showListeners();
        void encryptedDns.refresh();
      }
      fail(er);
    } finally { b.classList.remove('busy'); }
  });

  // ---- Webhooks (superadmin) ----
  interface WebhookRow { id: number; name: string; url: string; has_secret: boolean; enabled: boolean; events: string[] }
  let webhooks: WebhookRow[] = [], editWh: WebhookRow | null = null;
  let hooksKnown = false;
  function showAlerts() {
    const summary = alertSummary(S.telegram, hooksKnown ? webhooks : null);
    const tr = (en: string, fa: string) => getLang() === 'fa' ? fa : en;
    const channel = (tab: string, label: string, state: string, events: string[]) =>
      `<div class="set-row"><div><b>${label} · ${esc(state)}</b><small><bdi dir="ltr">${esc(events.join(' · ') || '—')}</bdi></small></div>
        <a href="#${tab}">${t('workspace.manage')}</a></div>`;
    $('alert-summary').innerHTML = channel('telegram', 'Telegram', summary.telegramEnabled == null ? t('detail.unknown') : t(summary.telegramEnabled ? 'common.enabled' : 'common.disabled'), summary.telegramEvents)
      + channel('webhooks', 'Webhooks', summary.enabledHooks == null ? t('detail.unknown') : tr('Enabled','فعال') + ' ' + summary.enabledHooks + ' / ' + summary.totalHooks, summary.webhookEvents)
      + `<p>${tr('Saved settings only. Last successful delivery is unavailable.','فقط تنظیمات ذخیره‌شده نمایش داده می‌شود. زمان آخرین ارسال موفق در دسترس نیست.')}</p>
         <p><a href="automation#history">${tr('Automation history','تاریخچهٔ خودکارسازی')}</a> · <a href="logs#audit">${tr('Audit log','گزارش تغییرات')}</a></p>`;
  }
  showAlerts();
  window.addEventListener('dns-ui:lang', showAlerts);
  async function saveTelegram() {
    const submitted = tgBody();
    await put('settings/telegram', submitted);
    S.telegram = submitted;
    showAlerts();
  }
  async function loadWebhooks() {
    try {
      webhooks = await get<WebhookRow[]>('webhooks');
      hooksKnown = true;
    } catch (error) {
      hooksKnown = false;
      fail(error);
      return;
    } finally { showAlerts(); }
    $('wh-rows').innerHTML = webhooks.length ? webhooks.map(h =>
      '<tr><td><b>' + esc(h.name) + '</b>' + (h.has_secret ? ' <span class="badge">HMAC</span>' : '') + '</td>'
      + '<td class="mono muted" dir="ltr" style="max-width:240px;overflow:hidden;text-overflow:ellipsis">' + esc(h.url) + '</td>'
      + '<td>' + (h.events.length ? h.events.map(ev => '<span class="tag" dir="ltr">' + esc(ev) + '</span>').join(' ') : '<span class="tag">*</span>') + '</td>'
      + '<td><span class="pill ' + (h.enabled ? 'pill--ok' : 'pill--off') + '">' + esc(h.enabled ? 'on' : 'off') + '</span></td>'
      + '<td class="r"><button class="btn" style="padding:3px 8px;font-size:12px" data-wh-test="' + h.id + '">' + esc(t('webhooks.test')) + '</button> '
      + '<button class="icon-btn" data-wh-edit="' + h.id + '" aria-label="Edit">' + icon('i-edit', 'icon-16') + '</button>'
      + '<button class="icon-btn danger" data-wh-del="' + h.id + '" aria-label="Delete">' + icon('i-trash', 'icon-16') + '</button></td></tr>'
    ).join('') : '<tr><td colspan="5" class="empty">' + esc(t('webhooks.empty')) + '</td></tr>';
  }
  loadWebhooks().catch(() => { /* ignore */ });
  $('wh-new').addEventListener('click', () => {
    editWh = null; $('wh-title').textContent = t('webhooks.add');
    inp('wh-on').checked = true; inp('wh-name').value = ''; inp('wh-url').value = ''; inp('wh-secret').value = '';
    inp('wh-events').value = 'quota_warning,quota_reached,expired,activated_from_hold,plan_renewed,node_down,xray_failover';
    openModal('m-webhook');
  });
  $('wh-save').addEventListener('click', () => busy($('wh-save'), async () => {
    const body = {
      name: inp('wh-name').value.trim(),
      url: inp('wh-url').value.trim(),
      secret: inp('wh-secret').value,
      enabled: inp('wh-on').checked,
      events: inp('wh-events').value.split(',').map(x => x.trim()).filter(Boolean),
    };
    try {
      await (editWh ? put('webhooks/' + editWh.id, body) : post('webhooks', body));
      closeModals(); toast('Webhook saved'); loadWebhooks();
    } catch (e) { fail(e); }
  }));

  // ---- Resellers & Admins (superadmin) ----
  interface AdminRow { id: number; username: string; role: string; enabled: boolean; max_clients: number; max_traffic_gb: number; allowed_group_ids: number[]; client_count: number; allocated_gb: number; used_bytes: number }
  let admins: AdminRow[] = [], editAdm: AdminRow | null = null;
  async function loadAdmins() {
    admins = await get<AdminRow[]>('admins');
    $('adm-rows').innerHTML = admins.map(a => {
      const cQuota = a.max_clients > 0 ? a.client_count + ' / ' + a.max_clients : String(a.client_count);
      const gbQuota = a.max_traffic_gb > 0 ? a.allocated_gb.toFixed(1) + ' / ' + a.max_traffic_gb + ' GB' : a.allocated_gb.toFixed(1) + ' GB';
      return '<tr><td><b>' + esc(a.username) + '</b></td>'
        + '<td><span class="badge">' + esc(a.role || 'superadmin') + '</span></td>'
        + '<td class="mono muted" dir="ltr">' + esc(cQuota) + ' clients · ' + esc(gbQuota) + '</td>'
        + '<td><span class="pill ' + (a.enabled ? 'pill--ok' : 'pill--error') + '">' + esc(a.enabled ? 'active' : 'disabled') + '</span></td>'
        + '<td class="r"><button class="icon-btn" data-adm-edit="' + a.id + '" aria-label="Edit">' + icon('i-edit', 'icon-16') + '</button>'
        + '<button class="icon-btn danger" data-adm-del="' + a.id + '" aria-label="Delete">' + icon('i-trash', 'icon-16') + '</button></td></tr>';
    }).join('');
  }
  loadAdmins().catch(() => { /* ignore */ });
  $('adm-new').addEventListener('click', () => {
    editAdm = null; $('adm-title').textContent = t('admins.add');
    inp('adm-on').checked = true; inp('adm-user').value = ''; inp('adm-pass').value = '';
    sel('adm-role').value = 'reseller'; inp('adm-max-c').value = '50'; inp('adm-max-gb').value = '500'; inp('adm-groups').value = '';
    openModal('m-admin');
  });
  $('adm-save').addEventListener('click', () => busy($('adm-save'), async () => {
    const groups = inp('adm-groups').value.split(',').map(x => +x.trim()).filter(Boolean);
    const body: Record<string, unknown> = {
      username: inp('adm-user').value.trim(),
      role: sel('adm-role').value,
      enabled: inp('adm-on').checked,
      max_clients: +inp('adm-max-c').value || 0,
      max_traffic_gb: +inp('adm-max-gb').value || 0,
      allowed_group_ids: groups,
    };
    if (inp('adm-pass').value) body.password = inp('adm-pass').value;
    try {
      await (editAdm ? put('admins/' + editAdm.id, body) : post('admins', body));
      closeModals(); toast('Account saved'); loadAdmins();
    } catch (e) { fail(e); }
  }));

  document.addEventListener('click', async e => {
    const el = e.target as HTMLElement;
    const wt = el.closest<HTMLElement>('[data-wh-test]');
    if (wt) {
      const id = +wt.getAttribute('data-wh-test')!;
      busy(wt, async () => {
        try { const r = await post<{ status: number }>('webhooks/' + id + '/test'); toast('Webhook OK (HTTP ' + r.status + ')'); } catch (er) { fail(er); }
      });
      return;
    }
    const we = el.closest('[data-wh-edit]');
    if (we) {
      const h = webhooks.find(x => x.id === +we.getAttribute('data-wh-edit')!);
      if (!h) return;
      editWh = h; $('wh-title').textContent = t('webhooks.edit');
      inp('wh-on').checked = h.enabled; inp('wh-name').value = h.name; inp('wh-url').value = h.url; inp('wh-secret').value = '';
      inp('wh-events').value = (h.events || []).join(',');
      openModal('m-webhook');
      return;
    }
    const wd = el.closest('[data-wh-del]');
    if (wd) {
      const id = +wd.getAttribute('data-wh-del')!;
      if (await confirmBox('Delete webhook?', 'This webhook will stop receiving events.', 'Delete', true)) {
        try { await del('webhooks/' + id); toast('Deleted'); loadWebhooks(); } catch (er) { fail(er); }
      }
      return;
    }
    const ae = el.closest('[data-adm-edit]');
    if (ae) {
      const a = admins.find(x => x.id === +ae.getAttribute('data-adm-edit')!);
      if (!a) return;
      editAdm = a; $('adm-title').textContent = t('admins.edit');
      inp('adm-on').checked = a.enabled; inp('adm-user').value = a.username; inp('adm-pass').value = '';
      sel('adm-role').value = a.role || 'superadmin';
      inp('adm-max-c').value = String(a.max_clients || 0);
      inp('adm-max-gb').value = String(a.max_traffic_gb || 0);
      inp('adm-groups').value = (a.allowed_group_ids || []).join(',');
      openModal('m-admin');
      return;
    }
    const ad = el.closest('[data-adm-del]');
    if (ad) {
      const id = +ad.getAttribute('data-adm-del')!;
      if (await confirmBox('Delete account?', 'This account and its API tokens will be removed.', 'Delete', true)) {
        try { await del('admins/' + id); toast('Deleted'); loadAdmins(); } catch (er) { fail(er); }
      }
    }
  });
});
