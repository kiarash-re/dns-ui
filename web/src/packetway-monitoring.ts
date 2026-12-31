// PacketWay B1/B2 Service Routing & Country Affinity + B5 Authenticated Reports Queue & Private Incidents.
import { busy, currentUser, esc, fail, toast } from './common';
import { exactDomain, openDomainDetail } from './domain-detail';
import { applyPacketWayI18n, pwDeviceLabel, pwEvidenceAge, pwFormatTime, pwReason, pwSymptomLabel, pwt } from './i18n/packetway';
import { packetwayApi, PacketWayApiError, REPORT_STATUSES, type ReportIncident, type ReportItem, type ReportsResponse, type ReportStatus, type RoutingChoice, type RoutingState } from './packetway-api';
import { runPolicyReviewFlow } from './policy-review';

function statusPillClass(status: string): string {
  switch (status) {
    case 'new':
    case 'open': return 'pill--info';
    case 'investigating': return 'pill--warn';
    case 'resolved': return 'pill--ok';
    default: return 'pill--off';
  }
}

function renderRoutingChoiceRow(c: RoutingChoice): string {
  const curLabel = c.current_edge_name || (c.current_edge_id ? '#' + c.current_edge_id : '—');
  const propLabel = c.proposed_edge_name || (c.proposed_edge_id ? '#' + c.proposed_edge_id : '—');
  const switching = c.proposed_edge_id > 0 && c.proposed_edge_id !== c.current_edge_id;
  const ms = typeof c.evidence_at === 'string' ? Date.parse(c.evidence_at)
    : c.evidence_at < 1e12 ? c.evidence_at * 1000 : c.evidence_at;
  const measured = c.sample_size > 0 && ms > 0 && Number.isFinite(new Date(ms).getTime());
  const age = measured
    ? `<time datetime="${new Date(ms).toISOString()}" title="${esc(pwFormatTime(c.evidence_at))}">${esc(pwEvidenceAge(c.evidence_at))}</time>` : '—';
  const coverage = c.degraded ? 'pw.routing.degraded' : measured ? 'pw.routing.normal' : 'pw.unknown';
  return `<tr>
    <td><bdi class="mono" dir="ltr">${esc(c.service_id || '—')}</bdi></td>
    <td><bdi class="mono" dir="ltr">#${esc(c.group_id)}</bdi></td>
    <td><bdi class="mono" dir="ltr">#${esc(c.resolver_id)}</bdi></td>
    <td><bdi class="mono" dir="ltr">${esc(curLabel)}</bdi>${c.country ? ` <bdi class="badge" dir="ltr">${esc(c.country)}</bdi>` : ''}</td>
    <td><bdi class="mono" dir="ltr">${esc(propLabel)}</bdi> <span class="pill ${switching ? 'pill--info' : 'pill--off'}">${esc(pwt(switching ? 'pw.routing.switch_proposed' : 'pw.routing.keep_current'))}</span></td>
    <td><bdi class="mono" dir="ltr">${esc(c.sample_size)}</bdi></td>
    <td>${age}</td>
    <td><span class="pill ${c.degraded ? 'pill--error' : measured ? 'pill--ok' : 'pill--off'}">${esc(pwt(coverage))}</span></td>
    <td>${esc(pwReason(c.reason) || pwt('pw.none'))}</td>
  </tr>`;
}

function renderReportCard(item: ReportItem, incidents: ReportIncident[]): string {
  const host = (item.links?.domain || item.hostname || '').trim();
  const hasExactHost = Boolean(host) && exactDomain(host);
  const titleText = host || item.service_id || pwt('pw.unknown');
  const countBadge = item.report_count > 1
    ? `<span class="badge">${esc(pwt('pw.queue.reports_count', { n: item.report_count }))}</span>`
    : '';
  const linkedInc = item.incident_id ? incidents.find(i => i.id === item.incident_id) : undefined;
  const incidentBadge = item.incident_id
    ? `<span class="tag">${esc(pwt('pw.queue.incident'))} #${esc(item.incident_id)}${linkedInc?.title ? ` · ${esc(linkedInc.title)}` : ''}</span>`
    : '';
  const serviceBadge = item.service_id && host && item.service_id !== host
    ? `<span class="tag">${esc(item.service_id)}</span>`
    : '';

  const metaParts: string[] = [];
  if (item.receipt) metaParts.push(`<span><b>${esc(pwt('pw.queue.receipt'))}:</b> <span class="mono pw-ltr">${esc(item.receipt)}</span></span>`);
  if (item.occurred_at) metaParts.push(`<span><b>${esc(pwt('pw.queue.approx_time'))}:</b> ${esc(pwFormatTime(item.occurred_at))}</span>`);
  if (item.isp) metaParts.push(`<span><b>${esc(pwt('pw.queue.isp'))}:</b> ${esc(item.isp)}</span>`);
  if (item.device_class) metaParts.push(`<span><b>${esc(pwt('pw.queue.device'))}:</b> ${esc(pwDeviceLabel(item.device_class))}</span>`);
  if (item.created_at) metaParts.push(`<span><b>${esc(pwt('pw.queue.submitted_at'))}:</b> ${esc(pwFormatTime(item.created_at))}</span>`);
  if (item.expires_at) metaParts.push(`<span><b>${esc(pwt('pw.queue.expires_at'))}:</b> ${esc(pwFormatTime(item.expires_at))}</span>`);

  const statusOptions = REPORT_STATUSES.map(st =>
    `<option value="${st}"${item.status === st ? ' selected' : ''}>${esc(pwt('pw.queue.state_' + st))}</option>`
  ).join('');

  const incidentOptions = `<option value="0"${!item.incident_id ? ' selected' : ''}>${esc(pwt('pw.queue.incident_none'))}</option>`
    + incidents.map(inc =>
      `<option value="${inc.id}"${item.incident_id === inc.id ? ' selected' : ''}>#${inc.id} · ${esc(inc.title)}</option>`
    ).join('');

  const mLinks = hasExactHost
    ? `<button type="button" class="btn" data-pw-m6="${esc(host)}">${esc(pwt('pw.queue.m6_evidence'))}</button>`
      + `<button type="button" class="btn" data-pw-m5="${esc(host)}">${esc(pwt('pw.queue.m5_preview'))}</button>`
    : `<span class="help">${esc(pwt('pw.queue.no_hostname'))}</span>`;

  return `<article class="pw-report-card" data-report-id="${esc(item.id)}">
    <div class="pw-report-top">
      <div class="pw-report-title">
        <bdi class="pw-report-host pw-ltr">${esc(titleText)}</bdi>
        ${serviceBadge}
        ${countBadge}
        ${incidentBadge}
      </div>
      <span class="pill ${statusPillClass(item.status)}">${esc(pwt('pw.queue.state_' + item.status))}</span>
    </div>
    <p class="pw-report-symptom"><b>${esc(pwt('pw.queue.symptom'))}:</b> ${esc(pwSymptomLabel(item.symptom))}${item.notes ? ` — ${esc(item.notes)}` : ''}</p>
    ${metaParts.length ? `<div class="pw-report-meta">${metaParts.join('')}</div>` : ''}
    <div class="pw-report-actions">
      <label class="pw-field-label" for="pw-rep-st-${esc(item.id)}">${esc(pwt('pw.queue.set_state'))}</label>
      <select class="select" id="pw-rep-st-${esc(item.id)}" data-pw-state-select="${esc(item.id)}">${statusOptions}</select>
      <label class="pw-field-label" for="pw-rep-inc-${esc(item.id)}">${esc(pwt('pw.queue.link_incident'))}</label>
      <select class="select" id="pw-rep-inc-${esc(item.id)}" data-pw-inc-select="${esc(item.id)}">${incidentOptions}</select>
      <input type="text" class="input" style="max-width:200px;min-height:30px;padding:4px 8px" data-pw-note-input="${esc(item.id)}" value="${esc(item.review_note || '')}" placeholder="${esc(pwt('pw.queue.review_note_placeholder'))}" aria-label="${esc(pwt('pw.queue.review_note'))}">
      <button type="button" class="btn btn--primary" data-pw-state-save="${esc(item.id)}">${esc(pwt('pw.save'))}</button>
      <span class="pw-toolbar-spacer"></span>
      ${mLinks}
    </div>
  </article>`;
}

export function mountPacketWayMonitoring(containerId = 'packetway-monitoring'): { reload: () => Promise<void> } {
  const root = document.getElementById(containerId);
  if (!root) return { reload: async () => {} };

  let routing: RoutingState | null = null;
  let routingError = '';
  let routingMsg = '';
  let routingMsgErr = false;

  let reports: ReportsResponse | null = null;
  let reportsError = '';
  let reportsMsg = '';
  let reportsMsgErr = false;

  let filterStatus = '';
  let filterQuery = '';
  let loaded = false;

  function filteredItems(): ReportItem[] {
    const items = reports?.reports || [];
    const q = filterQuery.trim().toLowerCase();
    return items.filter(it => {
      if (filterStatus && it.status !== filterStatus) return false;
      if (!q) return true;
      const hay = [it.hostname, it.service_id, it.symptom, it.notes, it.receipt, it.isp, it.device_class, it.review_note]
        .filter(Boolean).join(' ').toLowerCase();
      return hay.includes(q);
    });
  }

  function draw() {
    if (!root) return;
    if (currentUser()?.role && currentUser()?.role !== 'superadmin') {
      root.innerHTML = `<section class="c-card pw-card"><p role="alert">${esc(pwt('pw.superadmin_only'))}</p></section>`;
      return;
    }

    const rAvail = routing?.availability === 'available';
    const rAvailPill = routing
      ? `<span class="pill ${rAvail ? 'pill--ok' : 'pill--warn'}">${esc(pwt(rAvail ? 'pw.available' : 'pw.unavailable'))}</span>`
      : `<span class="pill pill--off">${esc(pwt('pw.loading'))}</span>`;
    const rModePill = routing
      ? `<span class="pill pill--info">${esc(pwt(routing.mode === 'active' ? 'pw.routing.mode_active' : 'pw.routing.mode_shadow'))}</span>`
      : '';

    const rUnavailableBanner = routing && !rAvail
      ? `<div class="pw-banner pw-banner--warn" role="status"><div><b>${esc(pwt('pw.unavailable'))}</b>${esc(routing.reason ? pwReason(routing.reason) : pwt('pw.routing.unavailable_banner'))}</div></div>`
      : '';
    const rErrBanner = routingError
      ? `<div class="pw-banner pw-banner--err" role="alert"><div><b>${esc(pwt('pw.error_prefix'))}</b>${esc(routingError)}</div></div>`
      : '';

    const choices = routing?.choices || [];
    const choicesHtml = choices.length
      ? `<div class="pw-table-wrap"><table class="pw-table">
          <thead><tr>
            <th>${esc(pwt('pw.routing.col_service'))}</th>
            <th>${esc(pwt('pw.routing.col_group'))}</th>
            <th>${esc(pwt('pw.routing.col_resolver'))}</th>
            <th>${esc(pwt('pw.routing.col_current'))}</th>
            <th>${esc(pwt('pw.routing.col_proposed'))}</th>
            <th>${esc(pwt('pw.routing.col_samples'))}</th>
            <th>${esc(pwt('pw.routing.col_evidence_age'))}</th>
            <th>${esc(pwt('pw.routing.col_coverage'))}</th>
            <th>${esc(pwt('pw.routing.col_reason'))}</th>
          </tr></thead>
          <tbody>${choices.map(renderRoutingChoiceRow).join('')}</tbody>
        </table></div>`
      : `<p class="pw-empty">${esc(pwt('pw.routing.choices_empty'))}</p>`;

    const intakeOpen = Boolean(reports?.settings.intake_enabled);
    const intakePill = reports
      ? `<span class="pill ${intakeOpen ? 'pill--ok' : 'pill--off'}">${esc(pwt(intakeOpen ? 'pw.queue.intake_open' : 'pw.queue.intake_closed'))}</span>`
      : `<span class="pill pill--off">${esc(pwt('pw.loading'))}</span>`;
    const qErrBanner = reportsError
      ? `<div class="pw-banner pw-banner--err" role="alert"><div><b>${esc(pwt('pw.error_prefix'))}</b>${esc(reportsError)}</div></div>`
      : '';
    const qUnavailableBanner = reports && !reports.available
      ? `<div class="pw-banner pw-banner--warn" role="status"><div><b>${esc(pwt('pw.unavailable'))}</b>${esc(pwt('pw.queue.unavailable'))}</div></div>`
      : '';

    const counts = reports?.counts;
    const countsHtml = counts
      ? `<div class="pw-toolbar" aria-label="${esc(pwt('pw.queue.filter_state'))}">
          <span class="pill pill--info">${esc(pwt('pw.queue.state_new'))}: ${counts.new}</span>
          <span class="pill pill--warn">${esc(pwt('pw.queue.state_investigating'))}: ${counts.investigating}</span>
          <span class="pill pill--ok">${esc(pwt('pw.queue.state_resolved'))}: ${counts.resolved}</span>
          <span class="pill pill--off">${esc(pwt('pw.queue.state_dismissed'))}: ${counts.dismissed}</span>
        </div>`
      : '';

    const incidents = reports?.incidents || [];
    const incidentsHtml = incidents.length
      ? `<div class="pw-grid">${incidents.map(inc => `<article class="pw-tile" data-incident-id="${inc.id}">
          <div class="pw-tile-head">
            <div class="pw-tile-title">#${inc.id} · ${esc(inc.title)}</div>
            <span class="pill ${statusPillClass(inc.status)}">${esc(pwt('pw.queue.state_' + inc.status))}</span>
          </div>
          ${inc.summary ? `<p class="pw-sub" style="margin:0">${esc(inc.summary)}</p>` : ''}
          <div class="pw-report-meta">
            <span>${esc(pwt('pw.queue.reports_count', { n: inc.report_count }))}</span>
            <span>${esc(pwt('pw.queue.submissions_count', { n: inc.total_submissions }))}</span>
            ${inc.service_id ? `<span class="tag">${esc(inc.service_id)}</span>` : ''}
          </div>
        </article>`).join('')}</div>`
      : `<p class="pw-empty">${esc(pwt('pw.queue.incidents_empty'))}</p>`;

    const visibleReports = filteredItems();
    const queueHtml = visibleReports.length
      ? `<div class="pw-report-list">${visibleReports.map(r => renderReportCard(r, incidents)).join('')}</div>`
      : `<p class="pw-empty">${esc(pwt('pw.queue.empty'))}</p>`;

    root.innerHTML = `<div class="pw-stack">
      <section class="c-card pw-card" aria-labelledby="pw-routing-title">
        <header class="pw-head">
          <div>
            <h2 id="pw-routing-title">${esc(pwt('pw.routing.title'))}</h2>
            <p class="pw-sub">${esc(pwt('pw.routing.subtitle'))}</p>
          </div>
          <div class="pw-head-actions">
            ${rAvailPill}
            ${rModePill}
            <button type="button" class="btn" id="pw-routing-refresh">${esc(pwt('pw.refresh'))}</button>
          </div>
        </header>
        <p class="pw-status-msg${routingMsgErr ? ' is-err' : ''}" id="pw-routing-status" role="${routingMsgErr ? 'alert' : 'status'}" aria-live="polite">${esc(routingMsg)}</p>
        ${rErrBanner}
        ${rUnavailableBanner}
        <form id="pw-routing-form" class="pw-form-grid">
          <div class="pw-field">
            <label class="pw-check-row" for="pw-routing-enabled">
              <input type="checkbox" id="pw-routing-enabled" ${routing?.enabled ? 'checked' : ''} ${!routing ? 'disabled' : ''}>
              <span>${esc(pwt('pw.routing.enable'))}</span>
            </label>
            <span class="help">${esc(pwt('pw.routing.enable_hint'))}</span>
          </div>
          <div class="pw-field">
            <label for="pw-routing-mode">${esc(pwt('pw.routing.mode'))}</label>
            <select class="select" id="pw-routing-mode" ${!routing ? 'disabled' : ''}>
              <option value="shadow"${(routing?.mode || 'shadow') === 'shadow' ? ' selected' : ''}>${esc(pwt('pw.routing.mode_shadow'))}</option>
              <option value="active"${routing?.mode === 'active' ? ' selected' : ''}${!rAvail ? ' disabled' : ''}>${esc(pwt('pw.routing.mode_active'))}</option>
            </select>
          </div>
          <div class="pw-field">
            <label for="pw-routing-endpoint">${esc(pwt('pw.config.endpoint'))}</label>
            <input type="url" class="input mono" id="pw-routing-endpoint" dir="ltr" pattern="https://.*"
              value="${esc(routing?.endpoint || '')}" ${routing?.affinity ? 'required' : ''} ${!routing ? 'disabled' : ''}>
          </div>
          <div class="pw-field">
            <label class="pw-check-row" for="pw-routing-affinity">
              <input type="checkbox" id="pw-routing-affinity" ${routing?.affinity ? 'checked' : ''} ${!routing ? 'disabled' : ''}>
              <span>${esc(pwt('pw.config.affinity'))}</span>
            </label>
            <label class="pw-check-row" for="pw-routing-strict">
              <input type="checkbox" id="pw-routing-strict" ${routing?.strict ? 'checked' : ''} ${!routing?.affinity ? 'disabled' : ''}>
              <span>${esc(pwt('pw.config.strict'))}</span>
            </label>
          </div>
          <div class="pw-field">
            <button type="submit" class="btn btn--primary" id="pw-routing-save" ${!routing ? 'disabled' : ''}>${esc(pwt('pw.save'))}</button>
          </div>
        </form>
        <h3>${esc(pwt('pw.routing.choices_title'))}</h3>
        ${choicesHtml}
        <div class="pw-info-grid" aria-label="${esc(pwt('pw.routing.affinity_title'))}">
          <div class="pw-info-box">
            <h4>${esc(pwt('pw.routing.precedence_title'))}</h4>
            <p>${esc(pwt('pw.routing.precedence_body'))}</p>
          </div>
          <div class="pw-info-box">
            <h4>${esc(pwt('pw.routing.limitations_title'))}</h4>
            <p>${esc(pwt('pw.routing.limitations_body'))}</p>
          </div>
          <div class="pw-info-box">
            <h4>${esc(pwt('pw.routing.failover_title'))}</h4>
            <p>${esc(pwt('pw.routing.failover_body'))}</p>
          </div>
        </div>
      </section>

      <section class="c-card pw-card" aria-labelledby="pw-queue-title">
        <header class="pw-head">
          <div>
            <h2 id="pw-queue-title">${esc(pwt('pw.queue.title'))}</h2>
            <p class="pw-sub">${esc(pwt('pw.queue.subtitle'))}</p>
          </div>
          <div class="pw-head-actions">
            ${intakePill}
            <button type="button" class="btn" id="pw-queue-purge">${esc(pwt('pw.queue.purge_expired'))}</button>
            <button type="button" class="btn" id="pw-queue-refresh">${esc(pwt('pw.refresh'))}</button>
          </div>
        </header>
        <div class="pw-banner pw-banner--info"><div>${esc(pwt('pw.queue.safety_note'))}</div></div>
        <p class="pw-status-msg${reportsMsgErr ? ' is-err' : ''}" id="pw-queue-status" role="${reportsMsgErr ? 'alert' : 'status'}" aria-live="polite">${esc(reportsMsg)}</p>
        ${qErrBanner}
        ${qUnavailableBanner}
        ${countsHtml}
        <div class="pw-toolbar" role="search">
          <label class="pw-field-label" for="pw-queue-filter">${esc(pwt('pw.queue.filter_state'))}</label>
          <select class="select" id="pw-queue-filter">
            <option value=""${filterStatus === '' ? ' selected' : ''}>${esc(pwt('pw.queue.filter_all'))}</option>
            ${REPORT_STATUSES.map(st => `<option value="${st}"${filterStatus === st ? ' selected' : ''}>${esc(pwt('pw.queue.state_' + st))}</option>`).join('')}
          </select>
          <input type="search" class="input" id="pw-queue-search" value="${esc(filterQuery)}" placeholder="${esc(pwt('pw.queue.search'))}" aria-label="${esc(pwt('pw.queue.search_aria'))}">
        </div>
        ${queueHtml}
        <h3 style="margin-top:16px;margin-bottom:8px">${esc(pwt('pw.queue.incidents_title'))}</h3>
        <form id="pw-incident-form" class="pw-toolbar">
          <label class="pw-field-label" for="pw-inc-title">${esc(pwt('pw.queue.incident_title_label'))}</label>
          <input type="text" class="input" id="pw-inc-title" placeholder="${esc(pwt('pw.queue.incident_title_placeholder'))}" required>
          <button type="submit" class="btn" id="pw-inc-create">${esc(pwt('pw.queue.create_incident'))}</button>
        </form>
        ${incidentsHtml}
      </section>
    </div>`;
    applyPacketWayI18n(root);
  }

  async function loadRouting() {
    routingError = '';
    try {
      routing = await packetwayApi.getRouting();
    } catch (err) {
      routingError = err instanceof Error ? err.message : String(err);
    }
  }

  async function loadReports() {
    reportsError = '';
    try {
      reports = await packetwayApi.getReports();
    } catch (err) {
      reportsError = err instanceof Error ? err.message : String(err);
    }
  }

  async function reload() {
    loaded = true;
    routingMsg = pwt('pw.loading');
    routingMsgErr = false;
    reportsMsg = pwt('pw.loading');
    reportsMsgErr = false;
    draw();
    await Promise.all([loadRouting(), loadReports()]);
    routingMsg = '';
    reportsMsg = '';
    draw();
  }

  root.addEventListener('submit', async e => {
    const routingForm = (e.target as HTMLElement).closest<HTMLFormElement>('#pw-routing-form');
    if (routingForm) {
      e.preventDefault();
      const enabledEl = root.querySelector<HTMLInputElement>('#pw-routing-enabled');
      const modeEl = root.querySelector<HTMLSelectElement>('#pw-routing-mode');
      const saveBtn = root.querySelector<HTMLButtonElement>('#pw-routing-save');
      if (!routing || !enabledEl || !modeEl) return;
      const affinity = root.querySelector<HTMLInputElement>('#pw-routing-affinity')!.checked;
      const strict = root.querySelector<HTMLInputElement>('#pw-routing-strict')!.checked;
      const endpoint = root.querySelector<HTMLInputElement>('#pw-routing-endpoint')!.value.trim();
      const changed = affinity !== !!routing.affinity || strict !== !!routing.strict || endpoint !== (routing.endpoint || '');
      await busy(saveBtn, async () => {
        try {
          routing = await packetwayApi.putRouting({
            enabled: enabledEl.checked, mode: modeEl.value || 'shadow',
            ...(changed ? { affinity, strict, endpoint } : {}),
          });
          routingMsg = pwt('pw.saved');
          routingMsgErr = false;
          toast(pwt('pw.saved'));
        } catch (err) {
          routingMsg = err instanceof PacketWayApiError ? err.message : pwt('pw.error_prefix');
          routingMsgErr = true;
          fail(err);
        }
        draw();
      });
      return;
    }

    const incForm = (e.target as HTMLElement).closest<HTMLFormElement>('#pw-incident-form');
    if (incForm) {
      e.preventDefault();
      const titleInput = root.querySelector<HTMLInputElement>('#pw-inc-title');
      const createBtn = root.querySelector<HTMLButtonElement>('#pw-inc-create');
      const title = titleInput?.value.trim() || '';
      if (!title) return;
      await busy(createBtn, async () => {
        try {
          await packetwayApi.postCreateIncident({ action: 'create_incident', title, status: 'investigating' });
          reportsMsg = pwt('pw.queue.incident_created');
          reportsMsgErr = false;
          toast(pwt('pw.queue.incident_created'));
          await loadReports();
        } catch (err) {
          reportsMsg = err instanceof PacketWayApiError ? err.message : pwt('pw.error_prefix');
          reportsMsgErr = true;
          fail(err);
        }
        draw();
      });
    }
  });

  root.addEventListener('change', e => {
    const target = e.target as HTMLElement;
    if (target.id === 'pw-routing-affinity') {
      const enabled = (target as HTMLInputElement).checked;
      root.querySelector<HTMLInputElement>('#pw-routing-strict')!.disabled = !enabled;
      root.querySelector<HTMLInputElement>('#pw-routing-endpoint')!.required = enabled;
    }
    if (target.id === 'pw-queue-filter') {
      filterStatus = (target as HTMLSelectElement).value;
      draw();
      root.querySelector<HTMLElement>('#pw-queue-filter')?.focus();
    }
  });

  root.addEventListener('input', e => {
    const target = e.target as HTMLInputElement;
    if (target.id === 'pw-queue-search') {
      const pos = target.selectionStart;
      filterQuery = target.value;
      draw();
      const restored = root.querySelector<HTMLInputElement>('#pw-queue-search');
      if (restored) {
        restored.focus();
        if (pos !== null) restored.setSelectionRange(pos, pos);
      }
    }
  });

  root.addEventListener('click', async e => {
    const target = e.target as HTMLElement;
    const routingRefresh = target.closest<HTMLButtonElement>('#pw-routing-refresh');
    if (routingRefresh) {
      await busy(routingRefresh, async () => { await loadRouting(); draw(); });
      return;
    }
    const queueRefresh = target.closest<HTMLButtonElement>('#pw-queue-refresh');
    if (queueRefresh) {
      await busy(queueRefresh, async () => { await loadReports(); draw(); });
      return;
    }
    const purgeBtn = target.closest<HTMLButtonElement>('#pw-queue-purge');
    if (purgeBtn) {
      await busy(purgeBtn, async () => {
        try {
          const res = await packetwayApi.postPurgeExpired();
          reportsMsg = pwt('pw.queue.purged', { n: res.purged ?? 0 });
          reportsMsgErr = false;
          toast(reportsMsg);
          await loadReports();
        } catch (err) {
          reportsMsg = err instanceof PacketWayApiError ? err.message : pwt('pw.error_prefix');
          reportsMsgErr = true;
          fail(err);
        }
        draw();
      });
      return;
    }
    const saveStateBtn = target.closest<HTMLButtonElement>('[data-pw-state-save]');
    if (saveStateBtn) {
      const id = Number(saveStateBtn.dataset.pwStateSave || 0);
      const sel = root.querySelector<HTMLSelectElement>(`[data-pw-state-select="${id}"]`);
      const incSel = root.querySelector<HTMLSelectElement>(`[data-pw-inc-select="${id}"]`);
      const noteInput = root.querySelector<HTMLInputElement>(`[data-pw-note-input="${id}"]`);
      if (!id || !sel) return;
      const nextStatus = sel.value as ReportStatus;
      const incId = incSel ? Number(incSel.value) : undefined;
      const reviewNote = noteInput ? noteInput.value.trim() : undefined;
      await busy(saveStateBtn, async () => {
        try {
          await packetwayApi.postReportUpdate({
            action: 'update_report',
            report_id: id,
            status: nextStatus,
            review_note: reviewNote,
            incident_id: incId,
          });
          reportsMsg = pwt('pw.queue.state_updated');
          reportsMsgErr = false;
          toast(pwt('pw.queue.state_updated'));
          await loadReports();
        } catch (err) {
          reportsMsg = err instanceof PacketWayApiError ? err.message : pwt('pw.error_prefix');
          reportsMsgErr = true;
          fail(err);
        }
        draw();
      });
      return;
    }
    const m6Btn = target.closest<HTMLButtonElement>('[data-pw-m6]');
    if (m6Btn && m6Btn.dataset.pwM6) {
      openDomainDetail(m6Btn.dataset.pwM6);
      return;
    }
    const m5Btn = target.closest<HTMLButtonElement>('[data-pw-m5]');
    if (m5Btn && m5Btn.dataset.pwM5) {
      const domain = m5Btn.dataset.pwM5;
      await busy(m5Btn, async () => {
        await runPolicyReviewFlow({ domain, action: 'global_bypass', pattern: domain });
      }).catch(fail);
    }
  });

  window.addEventListener('dns-ui:lang', () => { if (loaded) draw(); });

  return { reload };
}
