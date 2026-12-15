// PacketWay Phase B (B1–B5) settings panel for Settings > PacketWay (superadmin-only).
import { busy, esc, fail, toast } from './common';
import { getLang } from './i18n';
import { applyPacketWayI18n, pwReason, pwt } from './i18n/packetway';
import { packetwayApi, PacketWayApiError, type CostsState, type ReportsResponse, type RoutingState } from './packetway-api';

function healthPillClass(state?: string): string {
  switch (state) {
    case 'healthy': return 'pill--ok';
    case 'degraded': return 'pill--warn';
    case 'down': return 'pill--error';
    default: return 'pill--off';
  }
}

export function mountPacketWaySettings(containerId = 'packetway-settings'): void {
  const root = document.getElementById(containerId);
  if (!root) return;

  let routing: RoutingState | null = null;
  let routingMsg = '';
  let routingErr = false;

  let costs: CostsState | null = null;
  let costsMsg = '';
  let costsErr = false;

  let reports: ReportsResponse | null = null;
  let reportsMsg = '';
  let reportsErr = false;

  function changedJson(id: string) {
    const field = root?.querySelector<HTMLTextAreaElement>('#pws-' + id);
    if (!field || field.value === field.defaultValue) return {};
    return { [id]: JSON.parse(field.value) };
  }

  function draw() {
    if (!root) return;
    const rAvail = routing?.availability === 'available';
    const rBadge = routing
      ? `<span class="pill ${rAvail ? 'pill--ok' : 'pill--warn'}">${esc(pwt(rAvail ? 'pw.available' : 'pw.unavailable'))}</span>`
      : `<span class="pill pill--off">${esc(pwt('pw.loading'))}</span>`;

    const cBadge = costs
      ? `<span class="pill ${costs.available ? 'pill--ok' : 'pill--warn'}">${esc(pwt(costs.available ? 'pw.available' : 'pw.unavailable'))}</span>`
      : `<span class="pill pill--off">${esc(pwt('pw.loading'))}</span>`;

    const s = reports?.settings;
    const preview = reports?.public_status_preview;
    const isFa = getLang() === 'fa';
    const editor = (id: string, value: unknown, example: string) =>
      `<details class="pw-editor"><summary>${esc(pwt('pw.config.' + id))}</summary>
       <label for="pws-${id}">${esc(pwt('pw.config.' + id))} (JSON)</label>
       <textarea class="input mono" rows="6" spellcheck="false" dir="ltr" id="pws-${id}">${esc(JSON.stringify(value, null, 2))}</textarea>
       <code dir="ltr">${esc(example)}</code></details>`;
    const previewHtml = preview
      ? `<div class="pw-banner pw-banner--info" style="margin-top:10px">
          <div>
            <b>${esc(pwt('pw.reports.preview_title'))}: ${esc(isFa ? preview.title_fa : preview.title_en)}</b>
            <span>${esc(pwt('pw.reports.overall_state'))}: <span class="pill ${healthPillClass(preview.overall_state)}">${esc(pwt('pw.reports.health_' + preview.overall_state))}</span> · ${esc(pwt('pw.reports.services_count', { n: preview.services?.length || 0 }))} · ${esc(pwt('pw.reports.maint_count', { n: preview.maintenance?.length || 0 }))}</span>
          </div>
        </div>`
      : '';

    root.innerHTML = `
      <div class="set-card">
        <div class="set-title" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <span>${esc(pwt('pw.routing.title'))}</span>
          <span>${rBadge}</span>
        </div>
        ${routing && !rAvail ? `<div class="pw-banner pw-banner--warn" role="status"><div>${esc(routing.reason ? pwReason(routing.reason) : pwt('pw.routing.unavailable_banner'))}</div></div>` : ''}
        <p class="pw-status-msg${routingErr ? ' is-err' : ''}" id="pws-routing-msg" role="${routingErr ? 'alert' : 'status'}" aria-live="polite">${esc(routingMsg)}</p>
        <div class="set-row">
          <div>
            <b>${esc(pwt('pw.routing.enable'))}</b>
            <small>${esc(pwt('pw.routing.enable_hint'))}</small>
          </div>
          <div class="ctl">
            <label class="switch"><input type="checkbox" id="pws-routing-on" ${routing?.enabled ? 'checked' : ''} aria-label="${esc(pwt('pw.routing.enable'))}"><i></i></label>
          </div>
        </div>
        <div class="set-row">
          <div>
            <b>${esc(pwt('pw.routing.mode'))}</b>
            <small>${esc(pwt('pw.routing.limitations_body'))}</small>
          </div>
          <div class="ctl">
            <select class="select" id="pws-routing-mode" aria-label="${esc(pwt('pw.routing.mode'))}">
              <option value="shadow"${(routing?.mode || 'shadow') === 'shadow' ? ' selected' : ''}>${esc(pwt('pw.routing.mode_shadow'))}</option>
              <option value="active"${routing?.mode === 'active' ? ' selected' : ''}${!rAvail ? ' disabled' : ''}>${esc(pwt('pw.routing.mode_active'))}</option>
            </select>
          </div>
        </div>
        ${editor('hosts', routing?.hosts || {}, '{"3":{"login.example.com":"game","play.example.com":"game"}}')}
        <div class="set-row"><label for="pws-endpoint">${esc(pwt('pw.config.endpoint'))}</label>
        <input class="input" type="url" dir="ltr" id="pws-endpoint" value="${esc(routing?.endpoint || '')}"></div>
        <div class="set-row"><label><input id="pws-affinity" type="checkbox" ${routing?.affinity ? 'checked' : ''}> ${esc(pwt('pw.config.affinity'))}</label>
        <label><input id="pws-strict" type="checkbox" ${routing?.strict ? 'checked' : ''}> ${esc(pwt('pw.config.strict'))}</label></div>
        <div class="set-foot">
          <a class="btn" href="dns#monitoring" style="margin-inline-end:auto;text-decoration:none">${esc(pwt('pw.open_monitoring'))}</a>
          <button type="button" class="btn btn--primary" id="pws-routing-save"${!routing ? ' disabled' : ''}>${esc(pwt('pw.save'))}</button>
        </div>
      </div>

      <div class="set-card">
        <div class="set-title" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <span>${esc(pwt('pw.costs.title'))}</span>
          <span>${cBadge}</span>
        </div>
        ${costs && (!costs.available || !costs.enabled) ? `<div class="pw-banner pw-banner--warn" role="status"><div>${esc(costs.reason ? pwReason(costs.reason) : pwt('pw.costs.unavailable_banner'))}</div></div>` : ''}
        <p class="pw-status-msg${costsErr ? ' is-err' : ''}" id="pws-costs-msg" role="${costsErr ? 'alert' : 'status'}" aria-live="polite">${esc(costsMsg)}</p>
        <div class="set-row">
          <div>
            <b>${esc(pwt('pw.costs.enable'))}</b>
            <small>${esc(pwt('pw.costs.enable_hint'))}</small>
          </div>
          <div class="ctl">
            <label class="switch"><input type="checkbox" id="pws-costs-on" ${costs?.enabled ? 'checked' : ''} aria-label="${esc(pwt('pw.costs.enable'))}"><i></i></label>
          </div>
        </div>
        ${editor('tariffs', costs?.tariffs || [], '[{"provider":"Example","edge_id":2,"path":"","effective":"2026-04-01","currency":"USD","timezone":"UTC","cycle_day":1,"unit":"GB","included":200,"fixed":"0","direction":"both","tiers":[{"until":0,"price":"0.10"}],"samples":{"2026-04-01":10000000000}}]')}
        <div class="set-foot">
          <a class="btn" href="analytics#packetway-costs" style="margin-inline-end:auto;text-decoration:none">${esc(pwt('pw.open_costs'))}</a>
          <button type="button" class="btn btn--primary" id="pws-costs-save"${!costs ? ' disabled' : ''}>${esc(pwt('pw.save'))}</button>
        </div>
      </div>

      <div class="set-card">
        <div class="set-title">${esc(pwt('pw.reports.settings_title'))}</div>
        <p class="pw-sub" style="margin-bottom:10px">${esc(pwt('pw.reports.settings_subtitle'))}</p>
        ${previewHtml}
        <p class="pw-status-msg${reportsErr ? ' is-err' : ''}" id="pws-reports-msg" role="${reportsErr ? 'alert' : 'status'}" aria-live="polite">${esc(reportsMsg)}</p>
        <div class="set-row">
          <div>
            <b>${esc(pwt('pw.reports.status_enable'))}</b>
            <small>${esc(pwt('pw.reports.status_enable_hint'))}</small>
          </div>
          <div class="ctl">
            <label class="switch"><input type="checkbox" id="pws-status-on" ${s?.publish_enabled ? 'checked' : ''} aria-label="${esc(pwt('pw.reports.status_enable'))}"><i></i></label>
          </div>
        </div>
        <div class="set-row">
          <div>
            <b>${esc(pwt('pw.reports.status_url'))}</b>
          </div>
          <div class="ctl">
            <input class="input mono" dir="ltr" readonly value="/public/ · /public/status" aria-label="${esc(pwt('pw.reports.status_url'))}">
          </div>
        </div>
        <div class="set-row">
          <div>
            <b><label for="pws-title-en">${esc(pwt('pw.reports.title_en'))}</label></b>
          </div>
          <div class="ctl">
            <input class="input" dir="ltr" id="pws-title-en" value="${esc(s?.title_en || 'Service Status')}">
          </div>
        </div>
        <div class="set-row">
          <div>
            <b><label for="pws-title-fa">${esc(pwt('pw.reports.title_fa'))}</label></b>
          </div>
          <div class="ctl">
            <input class="input" dir="rtl" id="pws-title-fa" value="${esc(s?.title_fa || 'وضعیت سرویس‌ها')}">
          </div>
        </div>
        <div class="set-row">
          <div>
            <b><label for="pws-ttl">${esc(pwt('pw.reports.snapshot_ttl'))}</label></b>
            <small>${esc(pwt('pw.reports.snapshot_ttl_hint'))}</small>
          </div>
          <div class="ctl">
            <input class="input mono" dir="ltr" type="number" min="10" max="600" id="pws-ttl" value="${esc(s?.snapshot_ttl_seconds ?? 60)}">
          </div>
        </div>
        <div class="set-row">
          <div>
            <b>${esc(pwt('pw.reports.intake_enable'))}</b>
            <small>${esc(pwt('pw.reports.intake_enable_hint'))}</small>
          </div>
          <div class="ctl">
            <label class="switch"><input type="checkbox" id="pws-intake-on" ${s?.intake_enabled ? 'checked' : ''} aria-label="${esc(pwt('pw.reports.intake_enable'))}"><i></i></label>
          </div>
        </div>
        <div class="set-row">
          <div>
            <b><label for="pws-retention">${esc(pwt('pw.reports.retention_days'))}</label></b>
            <small>${esc(pwt('pw.reports.retention_hint'))}</small>
          </div>
          <div class="ctl">
            <input class="input mono" dir="ltr" type="number" min="1" max="90" id="pws-retention" value="${esc(s?.retention_days ?? 14)}">
          </div>
        </div>
        <div class="set-row">
          <div>
            <b><label for="pws-dedup">${esc(pwt('pw.reports.dedup_window'))}</label></b>
            <small>${esc(pwt('pw.reports.dedup_window_hint'))}</small>
          </div>
          <div class="ctl">
            <input class="input mono" dir="ltr" type="number" min="5" max="180" id="pws-dedup" value="${esc(s?.dedup_window_minutes ?? 30)}">
          </div>
        </div>
        ${editor('services', s?.services || [], '[{"id":"game","label_en":"Game","label_fa":"بازی","hostnames":["play.example.com"]}]')}
        ${editor('maintenance', s?.maintenance || [], '[{"id":"upgrade","title_en":"Upgrade","title_fa":"ارتقا","starts_at":"2027-01-01T10:00:00Z","ends_at":"2027-01-01T11:00:00Z","approved":false}]')}
        <div class="set-foot">
          <a class="btn" href="dns#monitoring" style="margin-inline-end:auto;text-decoration:none">${esc(pwt('pw.open_monitoring'))}</a>
          <button type="button" class="btn btn--primary" id="pws-reports-save"${!reports?.available ? ' disabled' : ''}>${esc(pwt('pw.save'))}</button>
        </div>
      </div>
    `;
    applyPacketWayI18n(root);
  }

  async function loadAll() {
    draw();
    const [rRes, cRes, repRes] = await Promise.allSettled([
      packetwayApi.getRouting(),
      packetwayApi.getCosts(),
      packetwayApi.getReports(),
    ]);
    if (rRes.status === 'fulfilled') { routing = rRes.value; routingMsg = ''; routingErr = false; }
    else { routingMsg = rRes.reason instanceof Error ? rRes.reason.message : String(rRes.reason); routingErr = true; }

    if (cRes.status === 'fulfilled') { costs = cRes.value; costsMsg = ''; costsErr = false; }
    else { costsMsg = cRes.reason instanceof Error ? cRes.reason.message : String(cRes.reason); costsErr = true; }

    if (repRes.status === 'fulfilled') { reports = repRes.value; reportsMsg = ''; reportsErr = false; }
    else { reportsMsg = repRes.reason instanceof Error ? repRes.reason.message : String(repRes.reason); reportsErr = true; }

    draw();
  }

  root.addEventListener('click', async e => {
    const target = e.target as HTMLElement;
    if (target.closest('#pws-routing-save')) {
      const btn = root.querySelector<HTMLButtonElement>('#pws-routing-save');
      const on = root.querySelector<HTMLInputElement>('#pws-routing-on')?.checked ?? false;
      const mode = root.querySelector<HTMLSelectElement>('#pws-routing-mode')?.value || 'shadow';
      await busy(btn, async () => {
        try {
          const endpoint = root.querySelector<HTMLInputElement>('#pws-endpoint')!.value.trim();
          const affinity = root.querySelector<HTMLInputElement>('#pws-affinity')!.checked;
          const strict = root.querySelector<HTMLInputElement>('#pws-strict')!.checked;
          const updated = endpoint !== (routing?.endpoint || '') || affinity !== !!routing?.affinity || strict !== !!routing?.strict;
          routing = await packetwayApi.putRouting({ enabled: on, mode, ...changedJson('hosts'), ...(updated ? {endpoint, affinity, strict} : {}) });
          routingMsg = pwt('pw.saved');
          routingErr = false;
          toast(pwt('pw.saved'));
        } catch (err) {
          routingMsg = err instanceof PacketWayApiError ? err.message : pwt('pw.error_prefix');
          routingErr = true;
          fail(err);
        }
        draw();
      });
      return;
    }

    if (target.closest('#pws-costs-save')) {
      const btn = root.querySelector<HTMLButtonElement>('#pws-costs-save');
      const on = root.querySelector<HTMLInputElement>('#pws-costs-on')?.checked ?? false;
      await busy(btn, async () => {
        try {
          await packetwayApi.putCosts({ enabled: on, ...changedJson('tariffs') });
          costs = await packetwayApi.getCosts();
          costsMsg = pwt('pw.saved');
          costsErr = false;
          toast(pwt('pw.saved'));
        } catch (err) {
          costsMsg = err instanceof PacketWayApiError ? err.message : pwt('pw.error_prefix');
          costsErr = true;
          fail(err);
        }
        draw();
      });
      return;
    }

    if (target.closest('#pws-reports-save')) {
      const btn = root.querySelector<HTMLButtonElement>('#pws-reports-save');
      const publishEnabled = root.querySelector<HTMLInputElement>('#pws-status-on')?.checked ?? false;
      const intakeEnabled = root.querySelector<HTMLInputElement>('#pws-intake-on')?.checked ?? false;
      const titleEn = (root.querySelector<HTMLInputElement>('#pws-title-en')?.value || '').trim() || 'Service Status';
      const titleFa = (root.querySelector<HTMLInputElement>('#pws-title-fa')?.value || '').trim() || 'وضعیت سرویس‌ها';
      const ttlRaw = Number(root.querySelector<HTMLInputElement>('#pws-ttl')?.value || 60);
      const retRaw = Number(root.querySelector<HTMLInputElement>('#pws-retention')?.value || 14);
      const dedupRaw = Number(root.querySelector<HTMLInputElement>('#pws-dedup')?.value || 30);
      await busy(btn, async () => {
        try {
          await packetwayApi.putReportsSettings({
            ...changedJson('services'), ...changedJson('maintenance'),
            publish_enabled: publishEnabled,
            intake_enabled: intakeEnabled,
            title_en: titleEn,
            title_fa: titleFa,
            snapshot_ttl_seconds: Number.isFinite(ttlRaw) && ttlRaw >= 10 ? Math.min(600, Math.floor(ttlRaw)) : 60,
            retention_days: Number.isFinite(retRaw) && retRaw >= 1 ? Math.min(90, Math.floor(retRaw)) : 14,
            dedup_window_minutes: Number.isFinite(dedupRaw) && dedupRaw >= 5 ? Math.min(180, Math.floor(dedupRaw)) : 30,
          });
          reports = await packetwayApi.getReports();
          reportsMsg = pwt('pw.saved');
          reportsErr = false;
          toast(pwt('pw.saved'));
        } catch (err) {
          reportsMsg = err instanceof PacketWayApiError ? err.message : pwt('pw.error_prefix');
          reportsErr = true;
          fail(err);
        }
        draw();
      });
    }
  });

  window.addEventListener('dns-ui:lang', () => draw());
  void loadAll();
}
