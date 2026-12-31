import { esc } from '../common';
import { t } from '../i18n';
import type { TunnelHistoryResponse, WatTunnel } from './types';

export const SPARKLINE_WINDOW_SEC = 300;
export const MAX_SPARK_SAMPLES = 60;

export interface SparklineSample {
  ts: number;
  rtt: number;
}

export function normalizeSampleTs(ts: number | string | null | undefined): number | null {
  if (typeof ts === 'number') {
    if (!Number.isFinite(ts) || ts <= 0) return null;
    return ts >= 1e11 ? Math.floor(ts / 1000) : Math.floor(ts);
  }
  if (typeof ts === 'string') {
    const trimmed = ts.trim();
    if (!trimmed) return null;
    const ms = Date.parse(trimmed);
    if (!Number.isFinite(ms) || ms <= 0) return null;
    return Math.floor(ms / 1000);
  }
  return null;
}

/**
 * Deduplicates by timestamp, enforces the rolling 5-minute window (300s), and caps sample count.
 */
export function pruneSparklineSamples(
  samples: readonly SparklineSample[] | null | undefined,
  opts: { nowSec?: number; windowSec?: number; maxSamples?: number } = {},
): SparklineSample[] {
  if (!samples || !samples.length) return [];
  const windowSec = typeof opts.windowSec === 'number' && opts.windowSec > 0 ? opts.windowSec : SPARKLINE_WINDOW_SEC;
  const maxSamples = typeof opts.maxSamples === 'number' && opts.maxSamples > 0 ? opts.maxSamples : MAX_SPARK_SAMPLES;

  const byTs = new Map<number, number>();
  for (const s of samples) {
    if (!s) continue;
    const ts = normalizeSampleTs(s.ts);
    const rtt = s.rtt;
    if (ts === null || typeof rtt !== 'number' || !Number.isFinite(rtt) || rtt <= 0) continue;
    byTs.set(ts, rtt);
  }
  if (!byTs.size) return [];

  const sorted = Array.from(byTs.entries())
    .sort((a, b) => a[0] - b[0])
    .map(([ts, rtt]) => ({ ts, rtt }));

  const latestTs = sorted[sorted.length - 1].ts;
  const normNow = normalizeSampleTs(opts.nowSec);
  const anchor = normNow !== null ? Math.max(normNow, latestTs) : latestTs;
  const cutoff = anchor - windowSec;

  const windowed = sorted.filter(s => s.ts >= cutoff);
  if (windowed.length > maxSamples) return windowed.slice(windowed.length - maxSamples);
  return windowed;
}

/**
 * Extracts timestamped, deduplicated, 5-minute-windowed srtt_ms samples from /history.
 * Never fabricates placeholder points when empty, invalid, or alive===false.
 */
export function extractHistorySparklineSamples(
  res: TunnelHistoryResponse | null | undefined,
  opts: { nowSec?: number; windowSec?: number; maxSamples?: number } = {},
): SparklineSample[] {
  if (!res || !Array.isArray(res.samples) || !res.samples.length) return [];
  const raw: SparklineSample[] = [];
  for (const s of res.samples) {
    if (!s || s.alive === false) continue;
    const ts = normalizeSampleTs(s.ts);
    const rtt = s.srtt_ms;
    if (ts !== null && typeof rtt === 'number' && Number.isFinite(rtt) && rtt > 0) {
      raw.push({ ts, rtt });
    }
  }
  return pruneSparklineSamples(raw, opts);
}

/**
 * Extracts real finite positive srtt_ms samples from GET /api/v1/wattunnel/tunnels/{id}/history.
 * Never fabricates placeholder points when empty, invalid, or alive===false.
 */
export function extractHistoryRttSamples(
  res: TunnelHistoryResponse | null | undefined,
  maxSamples = 60,
): number[] {
  if (!res || !Array.isArray(res.samples) || !res.samples.length) return [];
  const pts: number[] = [];
  for (const s of res.samples) {
    if (!s || s.alive === false) continue;
    const rtt = s.srtt_ms;
    if (typeof rtt === 'number' && Number.isFinite(rtt) && rtt > 0) {
      pts.push(rtt);
    }
  }
  if (pts.length > maxSamples) return pts.slice(pts.length - maxSamples);
  return pts;
}

/**
 * Combines real /history points with observed live points without ever fabricating synthetic values.
 */
export function mergeHistorySamples(
  historyPoints: number[],
  livePoints: number[],
  maxSamples = 60,
): number[] {
  const valid = [...(historyPoints || []), ...(livePoints || [])].filter(
    v => typeof v === 'number' && Number.isFinite(v) && v > 0,
  );
  if (valid.length > maxSamples) return valid.slice(valid.length - maxSamples);
  return valid;
}

export interface SparklineStore {
  getSamples(tunnelId: number, nowSec?: number): SparklineSample[];
  getRttValues(tunnelId: number, nowSec?: number): number[];
  needsHistorySeed(tunnelId: number, force?: boolean): boolean;
  hasHistoryFailed(tunnelId: number): boolean;
  applyHistorySuccess(
    tunnelId: number,
    res: TunnelHistoryResponse | null | undefined,
    opts?: { force?: boolean; nowSec?: number },
  ): boolean;
  applyHistoryFailure(tunnelId: number): void;
  recordSnapshot(tun: Pick<WatTunnel, 'id' | 'enabled' | 'updated_at' | 'health_state' | 'stats_snapshot' | 'stats'>, nowSec?: number): boolean;
  clear(tunnelId: number): void;
}

/**
 * Manages timestamped per-tunnel RTT sparkline buffers with:
 * - 5-minute (300s) rolling window enforcement
 * - snapshot deduplication (unchanged updated_at never appends duplicate points)
 * - retryable failed /history fetches (never marked seeded on failure)
 * - stale-point clearing when /history succeeds with empty samples
 */
export function createSparklineStore(opts: {
  windowSec?: number;
  maxSamples?: number;
  nowSec?: () => number;
} = {}): SparklineStore {
  const windowSec = typeof opts.windowSec === 'number' && opts.windowSec > 0 ? opts.windowSec : SPARKLINE_WINDOW_SEC;
  const maxSamples = typeof opts.maxSamples === 'number' && opts.maxSamples > 0 ? opts.maxSamples : MAX_SPARK_SAMPLES;
  const clockSec = opts.nowSec || (() => Math.floor(Date.now() / 1000));

  const buffers = new Map<number, SparklineSample[]>();
  const seeded = new Set<number>();
  const failed = new Set<number>();
  const lastSnapshotTs = new Map<number, number>();

  const getSamples = (tunnelId: number, nowSec?: number): SparklineSample[] => {
    const cur = buffers.get(tunnelId);
    if (!cur || !cur.length) return [];
    const pruned = pruneSparklineSamples(cur, { nowSec: nowSec ?? clockSec(), windowSec, maxSamples });
    if (pruned.length !== cur.length) {
      if (pruned.length) buffers.set(tunnelId, pruned);
      else buffers.delete(tunnelId);
    }
    return pruned;
  };

  return {
    getSamples,
    getRttValues(tunnelId: number, nowSec?: number): number[] {
      return getSamples(tunnelId, nowSec).map(s => s.rtt);
    },
    needsHistorySeed(tunnelId: number, force = false): boolean {
      return force || !seeded.has(tunnelId);
    },
    hasHistoryFailed(tunnelId: number): boolean {
      return failed.has(tunnelId);
    },
    applyHistorySuccess(
      tunnelId: number,
      res: TunnelHistoryResponse | null | undefined,
      applyOpts: { force?: boolean; nowSec?: number } = {},
    ): boolean {
      const hadFailure = failed.delete(tunnelId);
      seeded.add(tunnelId);
      const now = applyOpts.nowSec ?? clockSec();
      const prev = buffers.get(tunnelId) || [];
      const pts = extractHistorySparklineSamples(res, { nowSec: now, windowSec, maxSamples });
      if (!pts.length) {
        buffers.delete(tunnelId);
        return hadFailure || prev.length > 0;
      }
      const existing = applyOpts.force ? [] : prev;
      const merged = pruneSparklineSamples([...existing, ...pts], { nowSec: now, windowSec, maxSamples });
      buffers.set(tunnelId, merged);
      return true;
    },
    applyHistoryFailure(tunnelId: number): void {
      seeded.delete(tunnelId);
      failed.add(tunnelId);
    },
    recordSnapshot(
      tun: Pick<WatTunnel, 'id' | 'enabled' | 'updated_at' | 'health_state' | 'stats_snapshot' | 'stats'>,
      nowSec?: number,
    ): boolean {
      const snapTs = normalizeSampleTs(tun.updated_at);
      if (!tun.enabled || !tun.health_state?.connected) {
        if (snapTs !== null) lastSnapshotTs.set(tun.id, snapTs);
        return false;
      }
      // Do not manufacture trend points when /history has failed or has not yet seeded.
      if (failed.has(tun.id) || !seeded.has(tun.id)) {
        if (snapTs !== null) lastSnapshotTs.set(tun.id, snapTs);
        return false;
      }
      // Require an explicit, strictly newer observation timestamp so repeated polls never append duplicates.
      if (snapTs === null) return false;
      const prevSnap = lastSnapshotTs.get(tun.id);
      if (prevSnap !== undefined && snapTs <= prevSnap) return false;
      lastSnapshotTs.set(tun.id, snapTs);

      // Use live stats srtt_ms only (never repeatedly append stale cached health_state.latency_ms).
      const st = tun.stats ?? tun.stats_snapshot;
      if (!st || st.alive === false) return false;
      const rtt = st.srtt_ms;
      if (typeof rtt !== 'number' || !Number.isFinite(rtt) || rtt <= 0) return false;

      const now = nowSec ?? clockSec();
      const existing = getSamples(tun.id, now);
      if (existing.length && snapTs <= existing[existing.length - 1].ts) return false;

      const next = pruneSparklineSamples([...existing, { ts: snapTs, rtt }], { nowSec: now, windowSec, maxSamples });
      const appended = next.some(s => s.ts === snapTs && s.rtt === rtt);
      if (next.length) buffers.set(tun.id, next);
      else buffers.delete(tun.id);
      return appended;
    },
    clear(tunnelId: number): void {
      buffers.delete(tunnelId);
      seeded.delete(tunnelId);
      failed.delete(tunnelId);
      lastSnapshotTs.delete(tunnelId);
    },
  };
}

/**
 * Renders an inline SVG sparkline ONLY from real live samples (>= 2 finite positive points).
 * Never fabricates data points when insufficient or unavailable.
 */
export function renderSparklineSVG(
  samples: number[] | null | undefined,
  opts: { color?: string; emptyLabel?: string } = {},
): string {
  const valid = (samples || []).filter(v => typeof v === 'number' && Number.isFinite(v) && v > 0);
  const w = 180;
  const h = 26;
  const col = opts.color || 'var(--accent)';
  if (valid.length < 2) {
    const lbl = opts.emptyLabel || t('wt.card.spark_inactive');
    return `<svg class="wt-spark-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-label="${esc(lbl)}" data-spark-empty="1">`
      + `<line x1="0" y1="${h - 4}" x2="${w}" y2="${h - 4}" stroke="var(--border-strong)" stroke-width="1.2" stroke-dasharray="3 3" opacity=".75"/>`
      + `</svg>`;
  }
  const min = Math.min(...valid);
  const max = Math.max(...valid);
  const span = max - min;
  const padTop = 3;
  const padBot = 3;
  const usableH = h - padTop - padBot;
  const step = w / (valid.length - 1);
  const pts = valid.map((v, i) => {
    const x = +(i * step).toFixed(1);
    const norm = span > 0.001 ? (v - min) / span : 0.5;
    const y = +(padTop + (1 - norm) * usableH).toFixed(1);
    return [x, y] as const;
  });
  const lineD = pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x} ${y}`).join(' ');
  const areaD = `${lineD} L${w} ${h} L0 ${h} Z`;
  const [lastX, lastY] = pts[pts.length - 1];
  return `<svg class="wt-spark-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" data-spark-points="${valid.length}">`
    + `<path d="${areaD}" fill="${col}" opacity=".14"/>`
    + `<path d="${lineD}" fill="none" stroke="${col}" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>`
    + `<circle cx="${lastX}" cy="${lastY}" r="2.3" fill="${col}"/>`
    + `</svg>`;
}
