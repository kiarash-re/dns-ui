import { $, bytes, esc } from '../common';
import { t } from '../i18n';
import type { GREStageResult, NodeGREConfig, Port, SysStats } from './types';

export const mg = (key: string) => t('nodes.management.' + key);
export function managementError(error: string): string {
  const keys: Record<string, string> = {
    'timeout': 'timeout', 'request timed out': 'timeout', 'context deadline exceeded': 'timeout',
    'authentication failed': 'auth_failed', 'connection failed': 'connection_failed', 'node request failed': 'failed',
    'client certificate not requested': 'unverified', 'missing node version': 'missing_version',
    'diagnostics already running or capacity reached': 'busy',
  };
  return Object.prototype.hasOwnProperty.call(keys, error) ? mg(keys[error]) : error;
}

export const wtText = (en: string, fa: string) => document.documentElement.lang === 'fa' ? fa : en;

const PNAME: Record<string, string> = { tcp: 'TCP', udp: 'UDP', both: 'TCP+UDP' };
export const portText = (p: Port) => PNAME[p.proto] + ' ' + p.from + (p.to && p.to !== p.from ? '-' + p.to : '');

export function tr(key: string, fallback: string, vars?: Record<string, string | number>): string {
  const v = t(key, vars);
  return v && v !== key ? v : fallback;
}

export function fmtMem(used: number, total: number): string {
  if (total >= 1073741824) return (used / 1073741824).toFixed(1) + '/' + (total / 1073741824).toFixed(1) + ' GB';
  return bytes(used) + '/' + bytes(total);
}

export function sysHtml(s?: SysStats): string {
  if (!s) return '';
  const parts: string[] = [];
  parts.push('CPU <b>' + Math.round(s.cpu_pct) + '%</b>');
  if (s.mem_total > 0) parts.push('RAM <b>' + fmtMem(s.mem_used, s.mem_total) + '</b>');
  if (s.disk_total > 0) parts.push('Disk <b>' + Math.round((s.disk_used / s.disk_total) * 100) + '%</b>');
  if (!parts.length) return '';
  const tip = s.load1 > 0 ? ' title="Load average (1m): ' + s.load1.toFixed(2) + '"' : '';
  return '<div class="n-sys"' + tip + '>' + parts.join(' · ') + '</div>';
}

export function isGREMode(m?: string): m is 'gre4' | 'gre6' {
  return m === 'gre4' || m === 'gre6';
}

export function isGREConfigured(cfg?: NodeGREConfig | null): boolean {
  if (!cfg) return false;
  return !!(
    (cfg.mode && cfg.mode.trim())
    || (cfg.panel_outer_ip && cfg.panel_outer_ip.trim())
    || (cfg.node_outer_ip && cfg.node_outer_ip.trim())
    || (cfg.panel_inner_ip && cfg.panel_inner_ip.trim())
    || (cfg.node_inner_ip && cfg.node_inner_ip.trim())
  );
}

export function managementModeLabel(mode?: string): string {
  if (mode === 'wattunnel') return 'WatTunnel';
  if (mode === 'gre4') return 'GRE4';
  if (mode === 'gre6') return 'GRE6';
  if (mode === 'xray') return tr('nodes.mgmt_xray', 'Via Panel Xray');
  return tr('nodes.mgmt_direct', 'Direct');
}

export function greStatusLabel(st?: string): string {
  const s = st || 'unconfigured';
  return tr('nodes.gre_status_' + s, s);
}

export function greStatusTone(st?: string): string {
  switch (st) {
    case 'active': return 'ok';
    case 'provisioning': return 'info';
    case 'degraded':
    case 'rolled_back': return 'warn';
    case 'failed': return 'err';
    default: return '';
  }
}

export function meterClass(pct: number): string {
  if (pct >= 90) return 'err';
  if (pct >= 75) return 'warn';
  return '';
}

export const inp = (id: string) => $<HTMLInputElement>(id);
export const sel = (id: string) => $<HTMLSelectElement>(id);

export function tunnelStageRows(stages: GREStageResult[]) {
  const badgeFor = (st: string) => {
    const cls = st === 'ok' ? 'ok' : st === 'failed' ? 'err' : st === 'rolled_back' ? 'warn' : st === 'running' ? 'info' : '';
    const lbl = st === 'pending' ? wtText('Pending', 'در انتظار') : tr('nodes.gre_stage_status_' + st, st);
    return '<span class="badge' + (cls ? ' ' + cls : '') + '">' + esc(lbl) + '</span>';
  };
  return stages.map(s => {
    const lbl = s.label || s.stage;
    const ms = typeof s.duration_ms === 'number' && s.status !== 'running' ? s.duration_ms + ' ms' : '';
    return '<div class="ng-stage">'
      + badgeFor(s.status)
      + '<div><div class="ng-stage-lbl">' + esc(lbl) + '</div>'
      + (s.message ? '<div class="ng-stage-msg">' + esc(s.message) + '</div>' : '')
      + (s.error ? '<div class="ng-stage-err" dir="ltr">' + esc(s.error) + '</div>' : '')
      + '</div>'
      + '<span class="ng-stage-ms" dir="ltr">' + esc(ms) + '</span>'
      + '</div>';
  }).join('');
}
