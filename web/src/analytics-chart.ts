import { esc } from './common';

export const chartColors = ['#4378dd', '#955ccc', '#168f93', '#cf6f31', '#d34d86', '#4b9b5b', '#a0792b', '#6074af'];
export interface ChartSeries { label: string; color: string; ltr?: boolean }
const seriesLabel = (s: ChartSeries) => s.ltr ? `<bdi dir="ltr">${esc(s.label)}</bdi>` : esc(s.label);
interface ChartPoint { ts: number; values: (number | null)[] }
interface ChartData {
  title: string;
  series: ChartSeries[];
  points: ChartPoint[];
  mode: 'bar' | 'area' | 'pie';
  format: (value: number) => string;
  time: (value: number) => string;
  empty: string;
  stack?: boolean;
  brush?: (from: number, to: number) => void;
  onSeriesClick?: (index: number) => void;
}

export class AnalyticsChart {
  private canvas = document.createElement('canvas');
  private tooltip = document.createElement('div');
  private legend = document.createElement('div');
  private empty = document.createElement('div');
  private data?: ChartData;
  private position = -1;
  private drag?: number;
  private width = 0;
  private plot = { left: 62, top: 9, width: 0, height: 0 };

  constructor(private parent: HTMLElement) {
    this.canvas.tabIndex = 0;
    this.canvas.setAttribute('role', 'img');
    this.tooltip.className = 'analytics-tooltip';
    this.tooltip.hidden = true;
    this.legend.className = 'analytics-legend';
    this.empty.className = 'analytics-empty';
    this.parent.replaceChildren(this.canvas, this.tooltip, this.legend, this.empty);
    new ResizeObserver(() => this.draw()).observe(parent);
    this.canvas.addEventListener('pointermove', e => {
      this.position = this.indexAt(e.clientX);
      this.draw();
    });
    this.canvas.addEventListener('pointerleave', () => {
      if (this.drag === undefined) this.clearFocus();
    });
    this.canvas.addEventListener('pointerdown', e => {
      if (!this.data?.brush || this.data.mode === 'pie' || this.data.points.length < 2) return;
      this.drag = this.indexAt(e.clientX);
      this.position = this.drag;
      this.canvas.setPointerCapture(e.pointerId);
    });
    this.canvas.addEventListener('pointerup', e => {
      const start = this.drag;
      this.drag = undefined;
      this.position = this.indexAt(e.clientX);
      if (start !== undefined && start !== this.position && this.data?.brush) {
        const from = this.data.points[Math.min(start, this.position)].ts;
        const to = this.data.points[Math.max(start, this.position)].ts;
        this.data.brush(from, to);
      }
      this.draw();
    });
    this.canvas.addEventListener('pointercancel', () => this.clearFocus());
    this.canvas.addEventListener('blur', () => this.clearFocus());
    this.canvas.addEventListener('keydown', e => {
      if (!this.data || this.data.mode === 'pie') return;
      if (e.key === 'Escape') { this.clearFocus(); return; }
      if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
      e.preventDefault();
      const shift = e.key === 'ArrowLeft' ? -1 : 1;
      this.position = Math.max(0, Math.min(this.data.points.length - 1, this.position + shift));
      this.draw();
    });
    this.legend.addEventListener('click', e => {
      const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-series-idx]');
      if (!btn || !this.data?.onSeriesClick) return;
      const idx = Number(btn.dataset.seriesIdx);
      if (Number.isInteger(idx)) this.data.onSeriesClick(idx);
    });
  }

  render(data: ChartData) {
    this.data = data;
    this.position = Math.min(this.position, data.points.length - 1);
    this.canvas.toggleAttribute('data-brush', Boolean(data.brush && data.mode !== 'pie'));
    this.canvas.setAttribute('aria-label', data.title);
    this.canvas.hidden = !data.points.length;
    this.empty.hidden = Boolean(data.points.length);
    this.empty.textContent = data.empty;
    const totals = data.series.map((_, i) => data.points.reduce((sum, p) => sum + (p.values[i] || 0), 0));
    const clickable = Boolean(data.onSeriesClick);
    this.legend.innerHTML = data.points.length ? data.series.map((s, i) => {
      const inner = `<i style="background:${s.color}"></i>${seriesLabel(s)}${data.mode === 'pie' ? ` · <bdi dir="ltr">${esc(data.format(totals[i]))}</bdi>` : ''}`;
      return clickable
        ? `<button type="button" class="analytics-legend-btn" data-series-idx="${i}">${inner}</button>`
        : `<span>${inner}</span>`;
    }).join('') : '';
    this.draw();
  }

  private clearFocus() {
    this.drag = undefined;
    this.position = -1;
    this.draw();
  }

  private indexAt(clientX: number) {
    if (!this.data?.points.length) return -1;
    const offset = clientX - this.canvas.getBoundingClientRect().left - this.plot.left;
    const fraction = Math.max(0, Math.min(1, offset / this.plot.width));
    const points = this.data.points;
    const value = points[0].ts + fraction * (points[points.length - 1].ts - points[0].ts);
    let nearest = 0;
    for (let i = 1; i < points.length; i++) {
      if (Math.abs(points[i].ts - value) < Math.abs(points[nearest].ts - value)) nearest = i;
    }
    return nearest;
  }

  private draw() {
    const data = this.data;
    if (!data || !data.points.length) { this.tooltip.hidden = true; return; }
    const width = this.canvas.clientWidth, height = this.canvas.clientHeight;
    if (!width || !height) return;
    this.width = width;
    const ratio = window.devicePixelRatio || 1;
    this.canvas.width = Math.round(width * ratio);
    this.canvas.height = Math.round(height * ratio);
    const ctx = this.canvas.getContext('2d');
    if (!ctx) return;
    ctx.scale(ratio, ratio);
    if (data.mode === 'pie') { this.drawPie(ctx, width, height, data); this.tooltip.hidden = true; return; }

    const style = getComputedStyle(this.parent);
    const plot = this.plot = { left: Math.min(65, width * .21), top: 11, width: Math.max(1, width - Math.min(65, width * .21) - 12), height: height - 35 };
    const bottom = plot.top + plot.height;
    const first = data.points[0].ts, last = data.points[data.points.length - 1].ts;
    const bar = Math.max(1, Math.min(42, plot.width / data.points.length * .75));
    const pad = data.mode === 'bar' ? bar / 2 : 0;
    const x = (ts: number) => first === last ? plot.left + plot.width / 2 : plot.left + pad + (plot.width - 2 * pad) * (ts - first) / (last - first);
    let max = 0;
    for (const p of data.points) {
      const known = p.values.filter((value): value is number => value !== null);
      max = Math.max(max, data.stack ? known.reduce((a, b) => a + b, 0) : Math.max(0, ...known));
    }
    max = max > 0 ? max : 1;
    const y = (v: number) => bottom - v * plot.height / max;
    ctx.font = '11px ' + style.getPropertyValue('--font-sans');
    ctx.textAlign = 'right';
    ctx.fillStyle = style.getPropertyValue('--text-2');
    ctx.strokeStyle = style.getPropertyValue('--border-strong');
    for (let i = 0; i <= 4; i++) {
      const v = max * i / 4;
      const g = Math.round(y(v)) + .5;
      ctx.beginPath(); ctx.moveTo(plot.left, g); ctx.lineTo(plot.left + plot.width, g); ctx.stroke();
      ctx.fillText(data.format(v), plot.left - 5, g + 4, plot.left - 5);
    }
    const labels = width > 580 ? 5 : 3;
    for (let i = 0; i < labels; i++) {
      if (first === last && i !== 0) break;
      const fraction = i / (labels - 1);
      ctx.textAlign = i === 0 ? 'left' : i === labels - 1 ? 'right' : 'center';
      ctx.fillText(data.time(first + fraction * (last - first)), plot.left + plot.width * fraction, height - 5, plot.width / labels + 12);
    }

    const bases = data.points.map(() => 0);
    for (const [j, s] of data.series.entries()) {
      ctx.fillStyle = s.color;
      ctx.strokeStyle = s.color;
      const upper = data.points.map((p, i) => (data.stack ? bases[i] : 0) + (p.values[j] ?? 0));
      if (data.mode === 'bar') {
        for (const [i, p] of data.points.entries()) {
          if (p.values[j] === null) continue;
          const base = y(data.stack ? bases[i] : 0);
          ctx.fillRect(x(p.ts) - bar / 2, y(upper[i]), bar, base - y(upper[i]));
        }
      } else {
        // Each contiguous run gets its own polygon so gaps stay empty.
        for (let i = 0; i < data.points.length;) {
          if (data.points[i].values[j] === null) { i++; continue; }
          const start = i;
          ctx.beginPath();
          ctx.moveTo(x(data.points[i].ts), y(upper[i]));
          i++;
          while (i < data.points.length && data.points[i].values[j] !== null) {
            ctx.lineTo(x(data.points[i].ts), y(upper[i]));
            i++;
          }
          ctx.lineWidth = 2;
          ctx.stroke();
          for (let k = i - 1; k >= start; k--) ctx.lineTo(x(data.points[k].ts), y(data.stack ? bases[k] : 0));
          ctx.closePath();
          ctx.globalAlpha = data.stack ? .45 : .16;
          ctx.fill();
          ctx.globalAlpha = 1;
        }
      }
      if (data.stack) for (let i = 0; i < bases.length; i++) bases[i] = upper[i];
    }

    const active = data.points[this.position];
    this.tooltip.hidden = !active;
    if (!active) return;
    const cursor = x(active.ts);
    if (this.drag !== undefined && data.points[this.drag]) {
      const start = x(data.points[this.drag].ts);
      ctx.fillStyle = style.getPropertyValue('--accent-weak');
      ctx.fillRect(Math.min(start, cursor), plot.top, Math.abs(start - cursor), plot.height);
    }
    ctx.strokeStyle = style.getPropertyValue('--text-3');
    ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(cursor, plot.top); ctx.lineTo(cursor, bottom); ctx.stroke();
    const series = data.series.map((s, i) => ({ ...s, value: active.values[i] })).sort((a, b) => (b.value ?? -1) - (a.value ?? -1));
    this.tooltip.innerHTML = `<strong><bdi dir="ltr">${esc(data.time(active.ts))}</bdi></strong>` + series.map(s =>
      `<span><i style="background:${s.color}"></i>${seriesLabel(s)} · <bdi dir="ltr">${s.value === null ? '—' : esc(data.format(s.value))}</bdi></span>`).join('');
    this.tooltip.style.left = Math.max(0, Math.min(cursor + 10, this.width - this.tooltip.offsetWidth)) + 'px';
  }

  private drawPie(ctx: CanvasRenderingContext2D, width: number, height: number, data: ChartData) {
    const totals = data.series.map((_, i) => data.points.reduce((sum, p) => sum + (p.values[i] || 0), 0));
    const total = totals.reduce((a, b) => a + b, 0);
    const x = width / 2, y = height / 2, radius = Math.max(6, Math.min(x, y) * .79);
    const style = getComputedStyle(this.parent);
    let angle = -Math.PI / 2;
    ctx.lineWidth = Math.max(4, radius * .4);
    if (total > 0) {
      for (const [i, value] of totals.entries()) {
        if (!value) continue;
        const next = angle + value / total * Math.PI * 2;
        ctx.strokeStyle = data.series[i].color;
        ctx.beginPath(); ctx.arc(x, y, radius * .72, angle, next); ctx.stroke();
        angle = next;
      }
    } else {
      ctx.strokeStyle = style.getPropertyValue('--surface-2') || '#8883';
      ctx.beginPath(); ctx.arc(x, y, radius * .72, 0, Math.PI * 2); ctx.stroke();
    }
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillStyle = style.getPropertyValue('--text');
    ctx.font = '600 16px ' + style.getPropertyValue('--font-sans');
    ctx.fillText(data.format(total), x, y, radius * .8);
  }
}
