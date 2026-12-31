import { bytes, clock, dateTime, duration, esc, icon } from '../common';
import { t } from '../i18n';
import type { LogLine, SysStats, WGPreflightResult, WTStageResult, WatTunnelEvent } from './types';

export function unavailableText(): string {
  return t('wt.unavailable');
}

export function formatLatencyMs(ms: number | null | undefined, active = true): string {
  if (!active || typeof ms !== 'number' || !Number.isFinite(ms) || ms <= 0) return '—';
  return (ms < 10 ? ms.toFixed(1) : Math.round(ms)) + ' ms';
}

export function formatPacketLoss(lossPct: number | null | undefined, measured: boolean): string {
  if (!measured || typeof lossPct !== 'number' || !Number.isFinite(lossPct) || lossPct < 0) return '—';
  return (lossPct > 0 && lossPct < 0.1 ? lossPct.toFixed(2) : lossPct.toFixed(1)) + '%';
}

export function formatThroughputBps(rateBps: number | null | undefined, active: boolean): string {
  if (!active || typeof rateBps !== 'number' || !Number.isFinite(rateBps) || rateBps < 0) return '—';
  return bytes(rateBps) + '/s';
}

export function formatTrafficPair(bytesOut: number | null | undefined, bytesIn: number | null | undefined, hasData = true): string {
  if (!hasData || (bytesOut == null && bytesIn == null)) return '—';
  const up = typeof bytesOut === 'number' && Number.isFinite(bytesOut) && bytesOut >= 0 ? bytes(bytesOut) : '—';
  const down = typeof bytesIn === 'number' && Number.isFinite(bytesIn) && bytesIn >= 0 ? bytes(bytesIn) : '—';
  return `↑ ${up} / ↓ ${down}`;
}

export function formatExitIP(ip: string | null | undefined): { value: string; available: boolean } {
  const trimmed = (ip || '').trim();
  if (!trimmed) return { value: unavailableText(), available: false };
  return { value: trimmed, available: true };
}

export function formatCpuRam(sys: SysStats | null | undefined): string {
  if (!sys || typeof sys.mem_total !== 'number' || sys.mem_total <= 0) return '—';
  const cpu = typeof sys.cpu_pct === 'number' && Number.isFinite(sys.cpu_pct) ? `${sys.cpu_pct.toFixed(0)}%` : '—';
  const memPct = Math.min(100, Math.max(0, ((sys.mem_used || 0) / sys.mem_total) * 100));
  return `${cpu} / ${memPct.toFixed(0)}%`;
}

export function formatHandshakeAge(ageSec: number | null | undefined, latestUnix?: number | null): string {
  if (latestUnix !== undefined && latestUnix !== null && latestUnix <= 0) {
    return t('wt.inspect.wg_handshake_never');
  }
  if (typeof ageSec !== 'number' || !Number.isFinite(ageSec) || ageSec < 0) {
    return t('wt.inspect.wg_handshake_never');
  }
  return t('wt.inspect.wg_handshake_ago', { age: duration(ageSec) });
}

export function needsPreflightFix(pf: WGPreflightResult | null | undefined): boolean {
  if (!pf) return false;
  if (pf.has_wg === false || pf.has_ip === false || pf.has_nft === false) return true;
  if (!pf.ok && Array.isArray(pf.errors) && pf.errors.some(e => /\b(wg|wireguard|ip|nft|ethtool|unavailable|missing)\b/i.test(e))) {
    return true;
  }
  return false;
}

export interface ParsedSpeedtest {
  ok: boolean;
  mbps: number | null;
  durationMs: number | null;
  bytesTotal: number | null;
  dir: string;
  error: string;
}

export function parseSpeedtestResult(data: Record<string, any> | null | undefined, fallbackDir = 'down'): ParsedSpeedtest {
  if (!data || typeof data !== 'object') {
    return { ok: false, mbps: null, durationMs: null, bytesTotal: null, dir: fallbackDir, error: unavailableText() };
  }
  const err = typeof data.error === 'string' ? data.error.trim() : '';
  const num = (...keys: string[]): number | null => {
    for (const k of keys) {
      const v = data[k];
      if (typeof v === 'number' && Number.isFinite(v) && v >= 0) return v;
    }
    return null;
  };
  const bytesTotal = num('bytes', 'bytes_transferred', 'total_bytes', 'transferred_bytes');
  let durationMs = num('duration_ms', 'elapsed_ms');
  if (durationMs === null) {
    const sec = num('duration_s', 'elapsed_s', 'seconds', 'duration_sec');
    if (sec !== null) durationMs = Math.round(sec * 1000);
  }
  let mbps = num('mbps', 'throughput_mbps', 'speed_mbps');
  if (mbps === null) {
    const bps = num('bps', 'rate_bps', 'bytes_per_sec');
    if (bps !== null && bps > 0) mbps = (bps * 8) / 1e6;
    else if (bytesTotal !== null && bytesTotal > 0 && durationMs !== null && durationMs > 0) {
      mbps = (bytesTotal * 8) / (durationMs * 1000);
    }
  }
  const dir = String(data.dir || data.direction || fallbackDir);
  const ok = !err && (data.ok !== false) && (mbps !== null || bytesTotal !== null);
  return { ok, mbps, durationMs, bytesTotal, dir, error: err };
}

export function formatCheckDetail(detail: unknown): string {
  if (detail === null || detail === undefined || detail === '') return '';
  if (typeof detail === 'string') return detail.trim();
  if (typeof detail === 'number' || typeof detail === 'boolean') return String(detail);
  if (typeof detail === 'object') {
    const entries = Object.entries(detail as Record<string, unknown>).filter(([, v]) => v !== null && v !== undefined && v !== '');
    if (!entries.length) return '';
    const simple = entries.every(([, v]) => typeof v !== 'object');
    if (simple) {
      return entries.map(([k, v]) => `${k}=${v}`).join(' · ');
    }
    try { return JSON.stringify(detail); } catch { return ''; }
  }
  return '';
}

export function filterLogLines(lines: LogLine[] | null | undefined, query: string): LogLine[] {
  if (!lines || !lines.length) return [];
  const q = (query || '').trim().toLowerCase();
  if (!q) return lines;
  return lines.filter(l =>
    (l.line || '').toLowerCase().includes(q) || (l.tunnel || '').toLowerCase().includes(q),
  );
}

export function recoveryHintForStages(stages: WTStageResult[] | undefined, fallbackErr = ''): string {
  const failed = (stages || []).find(s => s.status === 'failed' && s.stage !== 'rollback') || (stages || []).find(s => s.status === 'failed');
  const stage = failed?.stage || '';
  const msg = ((failed?.message || '') + ' ' + fallbackErr).toLowerCase();
  if (stage === 'preflight' || (msg.includes('wireguard') && msg.includes('net_admin'))) return t('wt.hint.preflight');
  if (stage === 'entry_core' || stage === 'exit_core' || msg.includes('core') || msg.includes('download')) return t('wt.hint.core');
  if (stage === 'connectivity' || msg.includes('sessions') || msg.includes('refused')) return t('wt.hint.connectivity');
  if (stage === 'wg_handshake' || msg.includes('handshake')) return t('wt.hint.handshake');
  if (stage === 'routing_firewall' || msg.includes('nftables') || msg.includes('routing') || msg.includes('firewall')) return t('wt.hint.routing');
  if (stage === 'exit_ip' || msg.includes('exit ip')) return t('wt.hint.exit_ip');
  return t('wt.hint.generic');
}

export function stageLabel(stage: string): string {
  const key = 'wt.stage.' + stage;
  const translated = t(key);
  return translated === key ? stage : translated;
}

export function renderDeployStagesHTML(stages: WTStageResult[], failedError?: string): string {
  const hasFail = !!failedError || stages.some(s => s.status === 'failed');
  const summaryTone = hasFail ? 'err' : 'ok';
  const summaryText = hasFail ? t('wt.modal.deploy_failed') : t('wt.modal.deploy_ok');
  const rows = stages.map(s => {
    const ok = s.status === 'ok';
    const cls = ok ? 'ok' : 'failed';
    const ic = icon(ok ? 'i-check' : 'i-alert', 'icon-14');
    const dur = typeof s.duration_ms === 'number' ? `${s.duration_ms} ms` : '—';
    const msg = s.message ? `<div class="wt-st-msg" dir="ltr">${esc(s.message)}</div>` : '';
    return `<div class="wt-stage ${cls}">`
      + `<span class="wt-st-ic">${ic}</span>`
      + `<div><div><b>${esc(stageLabel(s.stage))}</b></div>${msg}</div>`
      + `<span class="wt-st-dur" dir="ltr">${esc(dur)}</span>`
      + `</div>`;
  }).join('');

  const errBanner = failedError
    ? `<div class="callout err" style="margin-top:8px">${icon('i-alert', 'icon-16')}<div><div><b dir="ltr">${esc(failedError)}</b></div><div style="margin-top:4px;font-size:calc(12px*var(--fs))"><b>${esc(t('wt.modal.recovery_hint_label'))}:</b> ${esc(recoveryHintForStages(stages, failedError))}</div></div></div>`
    : '';

  return `<div class="wt-stages">`
    + `<div class="wt-stages-head"><span>${esc(t('wt.modal.deploy_title'))}</span><span class="pill ${summaryTone === 'ok' ? 'pill--ok' : 'pill--error'}">${esc(summaryText)}</span></div>`
    + `<div class="wt-stage-list">${rows}</div>`
    + errBanner
    + `</div>`;
}

export function formatLogLines(lines: LogLine[] | null | undefined): string {
  if (!lines || !lines.length) return t('wt.logs.empty');
  return lines.map(l => `${clock(l.ts)} [${l.tunnel}] ${l.line}`).join('\n');
}

export function formatEventLines(events: WatTunnelEvent[] | null | undefined): string {
  if (!events || !events.length) return t('wt.overview.events_empty');
  return events.map(ev => {
    const ts = ev.ts ? dateTime(Date.parse(ev.ts)) : '—';
    return `${ts} [${(ev.level || 'info').toUpperCase()}] ${ev.action}: ${ev.message}`;
  }).join('\n');
}

export function diagnosticHintForType(type: string, errMsg = ''): string[] {
  const hints: string[] = [];
  const lower = errMsg.toLowerCase();
  if (type === 'connectivity' || type === 'carrier' || lower.includes('session')) hints.push(t('wt.hint.connectivity'));
  if (type === 'wg_handshake' || lower.includes('handshake')) hints.push(t('wt.hint.handshake'));
  if (type === 'routing' || type === 'firewall' || lower.includes('firewall') || lower.includes('routing')) hints.push(t('wt.hint.routing'));
  if (type === 'exit_ip' || lower.includes('exit ip')) hints.push(t('wt.hint.exit_ip'));
  if (type === 'mtu' || lower.includes('mtu')) hints.push(t('wt.hint.handshake'));
  if (!hints.length) hints.push(t('wt.hint.generic'));
  return hints;
}
