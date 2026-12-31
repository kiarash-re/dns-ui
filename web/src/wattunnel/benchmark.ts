import { dateTime, esc, icon } from '../common';
import { t } from '../i18n';
import { formatLatencyMs } from './format';
import type { BenchmarkRequest, BenchmarkResponse } from './types';

export function buildBenchmarkRequest(opts: {
  edgeNodeId?: number;
  tunnelId?: number;
  mb?: number;
  xrayTag?: string;
  targetUrl?: string;
}): BenchmarkRequest {
  const rawMb = typeof opts.mb === 'number' && Number.isFinite(opts.mb) ? Math.floor(opts.mb) : 8;
  const clampedMb = Math.max(1, Math.min(256, rawMb));
  const req: BenchmarkRequest = {
    bytes: clampedMb * 1024 * 1024,
  };
  if (typeof opts.edgeNodeId === 'number' && opts.edgeNodeId > 0) {
    req.edge_node_id = opts.edgeNodeId;
  }
  if (typeof opts.tunnelId === 'number' && opts.tunnelId > 0) {
    req.tunnel_id = opts.tunnelId;
  }
  if (opts.xrayTag && opts.xrayTag.trim()) {
    req.xray_tag = opts.xrayTag.trim();
  }
  if (opts.targetUrl && opts.targetUrl.trim()) {
    req.target_url = opts.targetUrl.trim();
  }
  return req;
}

export function renderBenchmarkResultHTML(
  res: BenchmarkResponse | null | undefined,
  error?: string,
): string {
  if (error) {
    return `<div class="callout err">${icon('i-alert', 'icon-16')}<div class="mono" dir="ltr">${esc(error)}</div></div>`;
  }
  if (!res || !Array.isArray(res.paths) || !res.paths.length) {
    return `<div class="empty">${esc(t('wt.diag.bench_empty'))}</div>`;
  }
  const timeStr = res.measured_at ? dateTime(res.measured_at * 1000) : '—';
  const metaText = t('wt.diag.bench_meta', { node: res.edge_node_name || `#${res.edge_node_id}`, time: timeStr });
  const tunTag = res.tunnel_name
    ? `<span class="tag" dir="ltr">${esc(res.tunnel_name)}</span>`
    : '';

  const rows = res.paths.map(p => {
    const statusPill = p.available
      ? `<span class="pill pill--ok"><span class="dot dot--ok"></span>${esc(t('wt.diag.bench_available'))}</span>`
      : `<span class="pill ${p.error ? 'pill--error' : 'pill--off'}"><span class="dot ${p.error ? 'dot--error' : 'dot--off'}"></span>${esc(t('wt.diag.bench_unavailable'))}</span>`;
    const rtt = p.available ? formatLatencyMs(p.latency_ms, true) : '—';
    const hasTp = p.available && typeof p.throughput_mbps === 'number' && Number.isFinite(p.throughput_mbps) && p.throughput_mbps > 0;
    const rawScope = (p.throughput_scope || '').trim().toLowerCase();
    let tpScopeAttr = '';
    let tpHtml: string;
    if (hasTp && rawScope !== 'latency_only') {
      const mbpsStr = `${p.throughput_mbps! >= 100 ? p.throughput_mbps!.toFixed(0) : p.throughput_mbps!.toFixed(1)} Mbps`;
      if (rawScope === 'wattunnel_engine') {
        tpScopeAttr = ' data-throughput-scope="wattunnel_engine"';
        tpHtml = `${esc(mbpsStr)} <span class="wt-bench-scope">(${esc(t('wt.diag.bench_scope_engine'))})</span>`;
      } else {
        if (rawScope) tpScopeAttr = ` data-throughput-scope="${esc(rawScope)}"`;
        tpHtml = esc(mbpsStr);
      }
    } else if (p.available) {
      tpScopeAttr = ' data-throughput-scope="latency_only"';
      tpHtml = `<span class="wt-unavail">— (${esc(t('wt.diag.bench_latency_only'))})</span>`;
    } else {
      tpHtml = `<span class="wt-unavail">—</span>`;
    }
    const ip = p.available && (p.exit_ip || '').trim()
      ? `<bdi class="mono" dir="ltr">${esc(p.exit_ip!.trim())}</bdi>`
      : `<span class="wt-unavail">—</span>`;
    const note = (p.error || p.reason || '').trim();
    const noteHtml = note
      ? `<span class="mono${p.error ? ' wt-err-line' : ' muted'}" dir="ltr" style="font-size:calc(11.5px*var(--fs));white-space:normal">${esc(note)}</span>`
      : `<span class="wt-unavail">—</span>`;

    return `<tr>`
      + `<td data-label="${esc(t('wt.diag.bench_col_transport'))}"><b>${esc(p.label || p.transport)}</b></td>`
      + `<td data-label="${esc(t('wt.diag.bench_col_status'))}">${statusPill}</td>`
      + `<td class="mono" dir="ltr" data-label="${esc(t('wt.diag.bench_col_rtt'))}">${rtt === '—' ? '<span class="wt-unavail">—</span>' : esc(rtt)}</td>`
      + `<td class="mono" dir="ltr" data-label="${esc(t('wt.diag.bench_col_throughput'))}"${tpScopeAttr}>${tpHtml}</td>`
      + `<td data-label="${esc(t('wt.diag.bench_col_exit_ip'))}">${ip}</td>`
      + `<td data-label="${esc(t('wt.diag.bench_col_notes'))}">${noteHtml}</td>`
      + `</tr>`;
  }).join('');

  return `<div class="wt-bench-meta"><span>${esc(metaText)}</span>${tunTag}</div>`
    + `<div class="wt-table-wrap"><table class="lt">`
    + `<thead><tr>`
    + `<th>${esc(t('wt.diag.bench_col_transport'))}</th>`
    + `<th>${esc(t('wt.diag.bench_col_status'))}</th>`
    + `<th>${esc(t('wt.diag.bench_col_rtt'))}</th>`
    + `<th>${esc(t('wt.diag.bench_col_throughput'))}</th>`
    + `<th>${esc(t('wt.diag.bench_col_exit_ip'))}</th>`
    + `<th>${esc(t('wt.diag.bench_col_notes'))}</th>`
    + `</tr></thead>`
    + `<tbody>${rows}</tbody>`
    + `</table></div>`;
}
