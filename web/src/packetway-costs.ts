// PacketWay B3 · Daily usage and monthly cost forecast dashboard module.
import { busy, bytes, esc, fail, toast } from './common';
import { applyPacketWayI18n, pwReason, pwt } from './i18n/packetway';
import { packetwayApi, PacketWayApiError, type CostDailyRow, type CostForecast, type CostsState } from './packetway-api';

function formatByteAmount(raw: string | number | undefined): string {
  if (raw === undefined || raw === null || raw === '') return pwt('pw.unavailable');
  const n = typeof raw === 'number' ? raw : Number(raw);
  if (!Number.isFinite(n) || n < 0) return String(raw);
  return bytes(n);
}

function deriveDailyRows(state: CostsState): CostDailyRow[] {
  if (state.daily.length > 0) {
    return [...state.daily].sort((a, b) => b.day.localeCompare(a.day));
  }
  const rows: CostDailyRow[] = [];
  const todayIso = new Date().toISOString().slice(0, 10);
  for (const f of state.forecasts) {
    if (!f.daily) continue;
    for (const [day, val] of Object.entries(f.daily)) {
      rows.push({
        day,
        provider: f.provider,
        path: f.path,
        bytes: val,
        currency: f.currency,
        partial: day === todayIso,
      });
    }
  }
  return rows.sort((a, b) => b.day.localeCompare(a.day));
}

function renderForecastCard(f: CostForecast): string {
  const unavailable = f.available === false || !f.projected_bytes || !f.charge || Boolean(f.reason);
  const statusPill = unavailable
    ? `<span class="pill pill--warn">${esc(pwt('pw.costs.tariff_unavailable'))}</span>`
    : `<span class="pill pill--ok">${esc(pwt('pw.available'))}</span>`;
  const alertPill = f.budget_alert
    ? ` <span class="pill pill--error">${esc(pwt('pw.costs.budget_alert_title'))}</span>`
    : '';
  const chargeText = f.charge
    ? `<span class="pw-ltr mono">${esc(f.charge)} ${esc(f.currency || '')}</span>`
    : esc(pwt('pw.unavailable'));
  const projectedText = f.projected_bytes !== undefined && f.projected_bytes !== ''
    ? `<span class="pw-ltr mono">${esc(formatByteAmount(f.projected_bytes))}</span>`
    : esc(pwt('pw.unavailable'));
  const reasonLine = f.reason
    ? `<div class="help">${esc(pwReason(f.reason))}</div>`
    : '';
  return `<article class="pw-tile" aria-label="${esc(f.provider + ' ' + f.currency)}">
    <div class="pw-tile-head">
      <div class="pw-tile-title">${esc(f.provider || pwt('pw.unknown'))}${f.path ? ` <span class="tag pw-ltr">${esc(f.path)}</span>` : ''}</div>
      <div><span class="badge pw-ltr">${esc(f.currency || '—')}</span> ${statusPill}${alertPill}</div>
    </div>
    <div class="pw-kv-grid">
      <div class="pw-kv"><small>${esc(pwt('pw.costs.cycle_start'))}</small><b class="mono pw-ltr">${esc(f.cycle_start || '—')}</b></div>
      <div class="pw-kv"><small>${esc(pwt('pw.costs.mtd_actual'))}</small><b class="mono pw-ltr">${esc(formatByteAmount(f.actual_bytes))}</b></div>
      <div class="pw-kv"><small>${esc(pwt('pw.costs.today_partial'))}</small><b class="mono pw-ltr">${esc(formatByteAmount(f.today_bytes))}</b></div>
      <div class="pw-kv"><small>${esc(pwt('pw.costs.remaining_allowance'))}</small><b class="mono pw-ltr">${esc(formatByteAmount(f.remaining_bytes))}</b></div>
      <div class="pw-kv"><small>${esc(pwt('pw.costs.projected_total'))}</small><b>${projectedText}</b></div>
      <div class="pw-kv"><small>${esc(pwt('pw.costs.projected_charge'))}</small><b>${chargeText}</b></div>
    </div>
    ${reasonLine}
  </article>`;
}

export function mountPacketWayCosts(containerId = 'packetway-costs'): void {
  const root = document.getElementById(containerId);
  if (!root) return;

  let state: CostsState | null = null;
  let loadError = '';
  let statusText = '';
  let isStatusError = false;

  function draw() {
    if (!root) return;
    const availPill = state
      ? (state.available
        ? `<span class="pill pill--ok">${esc(pwt('pw.available'))}</span>`
        : `<span class="pill pill--warn">${esc(pwt('pw.unavailable'))}</span>`)
      : `<span class="pill pill--off">${esc(pwt('pw.loading'))}</span>`;

    const byCurrency = new Map<string, CostForecast[]>();
    for (const f of state?.forecasts || []) {
      const cur = (f.currency || pwt('pw.unknown')).toUpperCase();
      const list = byCurrency.get(cur) || [];
      list.push(f);
      byCurrency.set(cur, list);
    }

    const alertSeen = new Set<string>();
    const alertHtml = (state?.forecasts || [])
      .filter(f => f.budget_alert && f.charge)
      .filter(f => {
        const key = `${f.provider}|${f.path}|${f.currency}`;
        if (alertSeen.has(key)) return false;
        alertSeen.add(key);
        return true;
      })
      .map(f => `<div class="pw-banner pw-banner--err" role="alert"><div><b>${esc(pwt('pw.costs.budget_alert_title'))}</b>${esc(pwt('pw.costs.budget_alert_body', {
        provider: f.provider,
        path: f.path || 'default',
        charge: f.charge || '—',
        currency: f.currency || '',
      }))}</div></div>`)
      .join('');

    const unavailableHtml = state && (!state.available || !state.enabled)
      ? `<div class="pw-banner pw-banner--warn" role="status"><div><b>${esc(pwt('pw.unavailable'))}</b>${esc(state.reason ? pwReason(state.reason) : pwt('pw.costs.unavailable_banner'))}</div></div>`
      : '';

    let forecastsHtml = '';
    if (byCurrency.size > 0) {
      forecastsHtml = `<p class="pw-currency-note">${esc(pwt('pw.costs.currency_note'))}</p>`;
      for (const [currency, list] of byCurrency.entries()) {
        forecastsHtml += `<div class="pw-currency-group" data-currency="${esc(currency)}">`
          + `<h3 style="margin:8px 0 8px"><span class="badge pw-ltr">${esc(currency)}</span></h3>`
          + `<div class="pw-grid">${list.map(renderForecastCard).join('')}</div>`
          + `</div>`;
      }
    } else if (state && state.available) {
      forecastsHtml = `<p class="pw-empty">${esc(pwt('pw.costs.forecasts_empty'))}</p>`;
    }

    const dailyRows = state ? deriveDailyRows(state) : [];
    const dailyHtml = dailyRows.length
      ? `<div class="pw-table-wrap"><table class="pw-table">
          <thead><tr>
            <th>${esc(pwt('pw.costs.col_day'))}</th>
            <th>${esc(pwt('pw.costs.col_provider'))}</th>
            <th>${esc(pwt('pw.costs.col_bytes'))}</th>
            <th>${esc(pwt('pw.costs.col_status'))}</th>
          </tr></thead>
          <tbody>${dailyRows.map(r => `<tr>
            <td class="mono pw-ltr">${esc(r.day)}</td>
            <td>${esc(r.provider || '—')}${r.path ? ` <span class="tag pw-ltr">${esc(r.path)}</span>` : ''}</td>
            <td class="mono pw-ltr">${esc(formatByteAmount(r.bytes))}</td>
            <td><span class="pill ${r.partial ? 'pill--info' : 'pill--off'}">${esc(pwt(r.partial ? 'pw.costs.day_partial' : 'pw.costs.day_complete'))}</span></td>
          </tr>`).join('')}</tbody>
        </table></div>`
      : `<p class="pw-empty">${esc(pwt('pw.costs.daily_empty'))}</p>`;

    const errorBanner = loadError
      ? `<div class="pw-banner pw-banner--err" role="alert"><div><b>${esc(pwt('pw.error_prefix'))}</b>${esc(loadError)}</div></div>`
      : '';

    root.innerHTML = `
      <header class="pw-head">
        <div>
          <h2 id="pw-costs-title">${esc(pwt('pw.costs.title'))}</h2>
          <p class="pw-sub">${esc(pwt('pw.costs.subtitle'))}</p>
        </div>
        <div class="pw-head-actions">
          ${availPill}
          <label class="pw-check-row" for="pw-costs-enabled">
            <input type="checkbox" id="pw-costs-enabled" ${state?.enabled ? 'checked' : ''} ${!state ? 'disabled' : ''}>
            <span>${esc(pwt('pw.costs.enable'))}</span>
          </label>
          <button type="button" class="btn" id="pw-costs-refresh">${esc(pwt('pw.refresh'))}</button>
        </div>
      </header>
      <p class="pw-status-msg${isStatusError ? ' is-err' : ''}" id="pw-costs-status" role="${isStatusError ? 'alert' : 'status'}" aria-live="polite">${esc(statusText)}</p>
      ${errorBanner}
      ${unavailableHtml}
      ${alertHtml}
      ${forecastsHtml}
      <h3 style="margin-top:14px">${esc(pwt('pw.costs.daily_title'))}</h3>
      ${dailyHtml}
    `;
    applyPacketWayI18n(root);
  }

  async function load() {
    loadError = '';
    statusText = pwt('pw.loading');
    isStatusError = false;
    draw();
    try {
      state = await packetwayApi.getCosts();
      statusText = '';
    } catch (err) {
      loadError = err instanceof Error ? err.message : String(err);
      statusText = '';
    }
    draw();
  }

  root.addEventListener('change', async e => {
    const target = e.target as HTMLInputElement;
    if (target.id !== 'pw-costs-enabled') return;
    const desired = target.checked;
    target.disabled = true;
    statusText = pwt('pw.saving');
    isStatusError = false;
    try {
      await packetwayApi.putCosts({ enabled: desired });
      await load();
      statusText = pwt('pw.saved');
      toast(pwt('pw.saved'));
      draw();
    } catch (err) {
      target.checked = !desired;
      statusText = err instanceof PacketWayApiError ? err.message : pwt('pw.error_prefix');
      isStatusError = true;
      fail(err);
      draw();
    }
  });

  root.addEventListener('click', e => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('#pw-costs-refresh');
    if (btn) {
      void busy(btn, load);
    }
  });

  window.addEventListener('dns-ui:lang', () => draw());
  void load();
}
