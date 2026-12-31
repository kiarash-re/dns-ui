import { $, ApiError, busy, bytes, esc, icon, post } from '../common';
import { t } from '../i18n';
import { buildBenchmarkRequest, renderBenchmarkResultHTML } from './benchmark';
import { renderTunnelCards } from './cards';
import {
  diagnosticHintForType, formatCheckDetail, formatExitIP, formatLatencyMs, parseSpeedtestResult,
  stageLabel,
} from './format';
import { populateBenchmarkTunnels } from './selectors';
import type { TunnelState } from './state';
import type { BenchmarkResponse, FullCheckResponse } from './types';

export function renderBenchmarkResult(state: TunnelState) {
  const pill = $('d-bench-pill');
  const body = $('d-bench-body');
  if (!state.lastBenchmark) {
    pill.innerHTML = '';
    body.innerHTML = `<div class="empty">${esc(t('wt.diag.bench_empty'))}</div>`;
    return;
  }
  if (state.lastBenchmark.error) {
    pill.innerHTML = `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(t('wt.diag.fail'))}</span>`;
    body.innerHTML = renderBenchmarkResultHTML(null, state.lastBenchmark.error);
    return;
  }
  const r = state.lastBenchmark.result;
  const availCount = (r?.paths || []).filter(p => p.available).length;
  const totalCount = (r?.paths || []).length;
  pill.innerHTML = availCount > 0
    ? `<span class="pill pill--ok"><span class="dot dot--ok"></span>${availCount}/${totalCount} ${esc(t('wt.diag.bench_available'))}</span>`
    : `<span class="pill pill--warn"><span class="dot dot--warn"></span>0/${totalCount} ${esc(t('wt.diag.bench_available'))}</span>`;
  body.innerHTML = renderBenchmarkResultHTML(r);
}

export function renderFullCheckResult(state: TunnelState) {
  const pill = $('d-full-pill');
  const body = $('d-full-body');
  if (!state.lastFullCheck) {
    pill.innerHTML = '';
    body.innerHTML = `<div class="empty">${esc(t('wt.diag.full_empty'))}</div>`;
    return;
  }
  if (state.lastFullCheck.error) {
    pill.innerHTML = `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(t('wt.diag.fail'))}</span>`;
    body.innerHTML = `<div class="callout err">${icon('i-alert', 'icon-16')}<div class="mono" dir="ltr">${esc(state.lastFullCheck.error)}</div></div>`;
    return;
  }
  const r = state.lastFullCheck.result!;
  pill.innerHTML = `<span class="pill ${r.ok ? 'pill--ok' : 'pill--error'}"><span class="dot ${r.ok ? 'dot--ok' : 'dot--error'}"></span>${esc(t(r.ok ? 'wt.diag.pass' : 'wt.diag.fail'))} · ${esc(t('wt.diag.full_total_ms', { ms: Math.round(r.total_ms || 0) }))}</span>`;
  const rows = (r.checks || []).map(c => {
    const det = formatCheckDetail(c.detail);
    return `<div class="wt-check-row ${c.ok ? 'ok' : 'err'}">`
      + `<span class="wt-check-ic">${icon(c.ok ? 'i-check' : 'i-alert', 'icon-16')}</span>`
      + `<div>`
      + `<div><b>${esc(stageLabel(c.name))}</b></div>`
      + (c.summary ? `<div class="wt-check-sum">${esc(c.summary)}</div>` : '')
      + (det ? `<div class="wt-check-det" dir="ltr">${esc(det)}</div>` : '')
      + `</div>`
      + `<span class="mono muted" dir="ltr" style="font-size:calc(11.5px*var(--fs));white-space:nowrap">${typeof c.duration_ms === 'number' ? `${Math.round(c.duration_ms)} ms` : '—'}</span>`
      + `</div>`;
  }).join('');
  body.innerHTML = `<div class="wt-check-list">${rows || `<div class="empty">${esc(t('wt.diag.full_empty'))}</div>`}</div>`;
}

export function renderSpeedtestResult(state: TunnelState) {
  const pill = $('d-speed-pill');
  const body = $('d-speed-body');
  if (!state.lastSpeedtest) {
    pill.innerHTML = '';
    body.innerHTML = `<div class="empty">${esc(t('wt.diag.speed_empty'))}</div>`;
    return;
  }
  if (state.lastSpeedtest.error) {
    pill.innerHTML = `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(t('wt.diag.fail'))}</span>`;
    body.innerHTML = `<div class="callout err">${icon('i-alert', 'icon-16')}<div class="mono" dir="ltr">${esc(state.lastSpeedtest.error)}</div></div>`;
    return;
  }
  const parsed = parseSpeedtestResult(state.lastSpeedtest.data, state.lastSpeedtest.dir);
  pill.innerHTML = parsed.ok
    ? `<span class="pill pill--ok"><span class="dot dot--ok"></span>${esc(t('wt.diag.pass'))}</span>`
    : `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(t('wt.diag.fail'))}</span>`;
  if (!parsed.ok) {
    body.innerHTML = `<div class="callout err">${icon('i-alert', 'icon-16')}<div class="mono" dir="ltr">${esc(parsed.error || t('wt.unavailable'))}</div></div>`;
    return;
  }
  const mbpsText = parsed.mbps !== null ? `${parsed.mbps >= 100 ? parsed.mbps.toFixed(0) : parsed.mbps.toFixed(1)} Mbps` : '—';
  const gaugePct = parsed.mbps !== null ? Math.min(100, Math.max(4, Math.round((Math.log10(parsed.mbps + 1) / Math.log10(1001)) * 100))) : 0;
  const durText = parsed.durationMs !== null
    ? (parsed.durationMs >= 1000 ? `${(parsed.durationMs / 1000).toFixed(2)} s` : `${Math.round(parsed.durationMs)} ms`)
    : '—';
  const bytesText = parsed.bytesTotal !== null ? bytes(parsed.bytesTotal) : '—';
  const dirLabel = parsed.dir === 'up' ? t('wt.diag.speed_up') : t('wt.diag.speed_down');

  body.innerHTML = `<div class="wt-speed-box">`
    + `<div class="wt-speed-hero">`
    + `<span class="wt-speed-mbps" dir="ltr">${esc(mbpsText)}</span>`
    + `<span class="tag">${esc(dirLabel)}</span>`
    + `</div>`
    + `<div class="wt-gauge"><i style="width:${gaugePct}%"></i></div>`
    + `<div class="wt-diag-grid" style="margin-top:4px">`
    + `<div class="wt-diag-item"><small>${esc(t('wt.diag.speed_mbps'))}</small><b class="mono" dir="ltr">${esc(mbpsText)}</b></div>`
    + `<div class="wt-diag-item"><small>${esc(t('wt.diag.speed_duration'))}</small><b class="mono" dir="ltr">${esc(durText)}</b></div>`
    + `<div class="wt-diag-item"><small>${esc(t('wt.diag.speed_bytes'))}</small><b class="mono" dir="ltr">${esc(bytesText)}</b></div>`
    + `</div>`
    + `</div>`;
}

export function renderDiagnosticResult(state: TunnelState) {
  const pill = $('d-result-pill');
  const body = $('d-result-body');
  if (!state.lastDiagResult) {
    pill.innerHTML = '';
    body.innerHTML = `<div class="empty">${esc(t('wt.diag.result_empty'))}</div>`;
    return;
  }
  const { tunnelId, type, data, error } = state.lastDiagResult;
  const tun = state.tunnels.find(x => x.id === tunnelId);
  let passed = !error;
  if (!error && data && typeof data === 'object') {
    if (typeof data.ok === 'boolean') passed = data.ok;
    else if (typeof data.wg_handshake === 'boolean' && type === 'wg_handshake') passed = data.wg_handshake;
    else if (typeof data.connected === 'boolean') passed = data.connected;
  }
  pill.innerHTML = passed
    ? `<span class="pill pill--ok"><span class="dot dot--ok"></span>${esc(t('wt.diag.pass'))}</span>`
    : `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(t('wt.diag.fail'))}</span>`;

  const boolBadge = (val: unknown) => {
    if (typeof val !== 'boolean') return `<span class="wt-unavail">— (${esc(t('wt.unavailable'))})</span>`;
    return val
      ? `<span class="pill pill--ok"><span class="dot dot--ok"></span>${esc(t('wt.diag.pass'))}</span>`
      : `<span class="pill pill--error"><span class="dot dot--error"></span>${esc(t('wt.diag.fail'))}</span>`;
  };

  const items: string[] = [];
  const addItem = (label: string, html: string) => {
    items.push(`<div class="wt-diag-item"><small>${esc(label)}</small><b>${html}</b></div>`);
  };

  addItem(t('wt.diag.field.status'), passed ? `<span style="color:var(--ok)">${esc(t('wt.diag.pass'))}</span>` : `<span style="color:var(--error)">${esc(t('wt.diag.fail'))}</span>`);

  if (data && typeof data === 'object') {
    if ('carrier' in data) addItem(t('wt.diag.field.carrier'), `<span class="mono" dir="ltr">${esc(data.carrier || '—')}</span>`);
    if ('latency_ms' in data) {
      const l = formatLatencyMs(data.latency_ms, true);
      addItem(t('wt.diag.field.latency'), l === '—' ? `<span class="wt-unavail">—</span>` : `<span class="mono" dir="ltr">${esc(l)}</span>`);
    }
    if ('wg_handshake' in data) addItem(t('wt.diag.field.handshake'), boolBadge(data.wg_handshake));
    if ('exit_ip' in data || type === 'exit_ip') {
      const ip = formatExitIP(data.exit_ip);
      addItem(t('wt.diag.field.exit_ip'), ip.available ? `<span class="mono" dir="ltr">${esc(ip.value)}</span>` : `<span class="wt-unavail">${esc(ip.value)}</span>`);
    }
    if ('routing_ok' in data || type === 'routing') {
      const val = 'routing_ok' in data ? data.routing_ok : data.ok;
      addItem(t('wt.diag.field.routing'), boolBadge(val));
    }
    if ('firewall_ok' in data || type === 'firewall') {
      const val = 'firewall_ok' in data ? data.firewall_ok : data.ok;
      addItem(t('wt.diag.field.firewall'), boolBadge(val));
    }
    if ('wg_mtu' in data) addItem(t('wt.diag.field.wg_mtu'), `<span class="mono" dir="ltr">${esc(data.wg_mtu)}</span>`);
    if ('echo_bytes' in data) addItem(t('wt.diag.field.echo_bytes'), `<span class="mono" dir="ltr">${esc(data.echo_bytes)} B</span>`);
  }

  let extraHtml = '';
  if (type === 'carrier' && tun && state.capabilities?.carriers) {
    const baseCarrier = (tun.carrier || 'udp').split('+')[0].split(':')[0].replace(/-rev$/, '');
    const cap = state.capabilities.carriers.find(c => c.name === baseCarrier);
    if (cap) {
      extraHtml += `<div class="wt-stages" style="margin-top:12px"><div class="wt-stages-head"><span>${esc(t('wt.diag.carrier_caps_title'))}: <b class="mono" dir="ltr">${esc(cap.name)}</b></span><span class="tag">${esc(cap.stability)}</span></div>`
        + `<div class="wt-diag-grid">`
        + `<div class="wt-diag-item"><small>${esc(t('wt.diag.cap_raw'))}</small><b>${esc(cap.needs_raw_cap ? t('wt.diag.yes') : t('wt.diag.no'))}</b></div>`
        + `<div class="wt-diag-item"><small>${esc(t('wt.diag.cap_reverse'))}</small><b>${esc(cap.supports_reverse ? t('wt.diag.yes') : t('wt.diag.no'))}</b></div>`
        + `<div class="wt-diag-item"><small>${esc(t('wt.diag.cap_bond'))}</small><b>${esc(cap.supports_bond ? t('wt.diag.yes') : t('wt.diag.no'))}</b></div>`
        + `<div class="wt-diag-item"><small>${esc(t('wt.diag.cap_port'))}</small><b class="mono" dir="ltr">${cap.default_port > 0 ? cap.default_port : '—'}</b></div>`
        + `</div><div class="help" style="margin-top:8px">${esc(cap.description)}</div></div>`;
    }
  }

  const errText = error || (data && typeof data === 'object' ? data.error : '');
  const errHtml = errText
    ? `<div class="callout err" style="margin-top:12px">${icon('i-alert', 'icon-16')}<div><div><b>${esc(t('wt.diag.field.error'))}:</b> <span class="mono" dir="ltr">${esc(errText)}</span></div></div></div>`
    : '';

  const hintsHtml = !passed
    ? `<div class="callout warn" style="margin-top:10px">${icon('i-shield', 'icon-16')}<div><div><b>${esc(t('wt.diag.hints_title'))}</b></div><ul style="list-style:disc;padding-inline-start:18px;margin-top:4px">${diagnosticHintForType(type, errText || '').map(h => `<li>${esc(h)}</li>`).join('')}</ul></div></div>`
    : '';

  body.innerHTML = `<div class="wt-diag-grid">${items.join('')}</div>${extraHtml}${errHtml}${hintsHtml}`;
}

// ---------- Full Check Runner (with graceful fallback to /test) ----------

export async function executeFullCheck(tunnelId: number): Promise<FullCheckResponse> {
  try {
    return await post<FullCheckResponse>(`wattunnel/tunnels/${tunnelId}/full-check`, {});
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || err.status === 405 || err.status === 501)) {
      const t0 = Date.now();
      try {
        const r = await post<any>(`wattunnel/tunnels/${tunnelId}/test`, {});
        const dur = Date.now() - t0;
        const ok = r?.ok !== false && r?.connected !== false;
        const summary = [r?.exit_ip, typeof r?.latency_ms === 'number' ? `${Math.round(r.latency_ms)} ms` : ''].filter(Boolean).join(' · ') || (ok ? 'OK' : 'Failed');
        return {
          ok,
          total_ms: dur,
          checks: [{ name: 'connectivity', ok, duration_ms: dur, summary, detail: r?.error || '' }],
        };
      } catch (testErr) {
        const dur = Date.now() - t0;
        const msg = testErr instanceof Error ? testErr.message : String(testErr);
        return {
          ok: false,
          total_ms: dur,
          checks: [{ name: 'connectivity', ok: false, duration_ms: dur, summary: t('wt.diag.fail'), detail: msg }],
        };
      }
    }
    throw err;
  }
}

export function bindDiagnostics(state: TunnelState) {
  // Diagnostics controls: Full Check, Speedtest, Targeted Probe
  $('d-full-run').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const tunnelId = Number($<HTMLSelectElement>('d-tunnel').value);
    if (!tunnelId) return;
    $('d-full-pill').innerHTML = '';
    $('d-full-body').innerHTML = `<div class="callout">${icon('i-refresh', 'icon-16')}<div>${esc(t('wt.diag.full_running'))}</div></div>`;
    try {
      const result = await executeFullCheck(tunnelId);
      state.lastFullCheck = { tunnelId, result };
      state.cardFullChecks.set(tunnelId, result);
      renderTunnelCards(state);
    } catch (err) {
      state.lastFullCheck = { tunnelId, error: err instanceof Error ? err.message : String(err) };
    }
    renderFullCheckResult(state);
  }));

  $('d-speed-run').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const tunnelId = Number($<HTMLSelectElement>('d-tunnel').value);
    if (!tunnelId) return;
    const dir = $<HTMLSelectElement>('d-speed-dir').value || 'down';
    const mb = Math.max(1, Math.min(256, Number($<HTMLInputElement>('d-speed-mb').value) || 8));
    $('d-speed-pill').innerHTML = '';
    $('d-speed-body').innerHTML = `<div class="wt-speed-box">`
      + `<div style="font-size:calc(12.5px*var(--fs));font-weight:600">${esc(t('wt.diag.speed_running', { mb, dir }))}</div>`
      + `<div class="wt-gauge indeterminate"><i></i></div>`
      + `</div>`;
    try {
      const data = await post<Record<string, any>>(`wattunnel/tunnels/${tunnelId}/speedtest`, { dir, mb });
      state.lastSpeedtest = { tunnelId, dir, mb, data };
    } catch (err) {
      state.lastSpeedtest = { tunnelId, dir, mb, error: err instanceof Error ? err.message : String(err) };
    }
    renderSpeedtestResult(state);
  }));

  $<HTMLSelectElement>('d-bench-node').addEventListener('change', e => {
    const nodeId = Number((e.currentTarget as HTMLSelectElement).value) || 0;
    populateBenchmarkTunnels(state, nodeId);
  });

  $('d-bench-run').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const edgeNodeId = Number($<HTMLSelectElement>('d-bench-node').value) || 0;
    const tunnelId = Number($<HTMLSelectElement>('d-bench-tunnel').value) || 0;
    if (!edgeNodeId && !tunnelId) return;
    const mb = Math.max(1, Math.min(256, Math.floor(Number($<HTMLInputElement>('d-bench-mb').value) || 8)));
    $('d-bench-pill').innerHTML = '';
    $('d-bench-body').innerHTML = `<div class="wt-speed-box">`
      + `<div style="font-size:calc(12.5px*var(--fs));font-weight:600">${esc(t('wt.diag.bench_running', { mb }))}</div>`
      + `<div class="wt-gauge indeterminate"><i></i></div>`
      + `</div>`;
    try {
      const req = buildBenchmarkRequest({ edgeNodeId, tunnelId, mb });
      const result = await post<BenchmarkResponse>(state.routes.benchmark, req);
      state.lastBenchmark = { result };
    } catch (err) {
      state.lastBenchmark = { error: err instanceof Error ? err.message : String(err) };
    }
    renderBenchmarkResult(state);
  }));

  $('d-run').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const tunnelId = Number($<HTMLSelectElement>('d-tunnel').value);
    if (!tunnelId) return;
    const type = $<HTMLSelectElement>('d-type').value;
    $('d-result-pill').innerHTML = '';
    $('d-result-body').innerHTML = `<div class="callout">${icon('i-refresh', 'icon-16')}<div>${esc(t('wt.diag.running'))}</div></div>`;
    try {
      const data = await post<any>('wattunnel/diagnostics', { tunnel_id: tunnelId, type });
      state.lastDiagResult = { tunnelId, type, data };
    } catch (err) {
      state.lastDiagResult = { tunnelId, type, error: err instanceof Error ? err.message : String(err) };
    }
    renderDiagnosticResult(state);
  }));
}
