import { $, busy, bytes, closeModals, confirmBox, copyText, del, esc, fail, flag, get, icon, isSuperadmin, openModal, patch, post, put, start, toast } from '../common';
import { t } from '../i18n';

interface Group { id: number; name: string }
interface Template {
  id: number; name: string; limit_gb: number; speed_mbps: number; duration_days: number;
  reset: string; all_groups: boolean; group_ids: number[]; max_devices: number; on_hold_default: boolean;
}
interface NextPlan {
  template_id?: number; limit_gb: number; speed_mbps: number; duration_days: number;
  reset: string; all_groups: boolean; group_ids: number[]; max_devices: number;
}
interface Client {
  id: number; name: string; enabled: boolean; status?: string; effective_status?: string;
  on_hold_days?: number; next_plan?: NextPlan | null;
  ips: string[]; ccs: string[]; all_groups: boolean; groups: number[];
  limit_gb: number; speed_mbps: number; reset: string; expires: string; used_bytes: number;
  blocked: boolean; throttled: boolean; max_devices?: number; active_devices?: number;
}
interface ClientPage { items: Client[]; total: number }

start(async st => {
  const publicMode = !!st && !st.whitelist;
  $('public-banner').hidden = !publicMode;
  $('public-switch').hidden = !isSuperadmin();
  let groups: Group[] = [], clients: Client[] = [], templates: Template[] = [];
  const selected = new Set<number>();
  const limit = 50;
  const search = $<HTMLInputElement>('q');
  const status = $<HTMLSelectElement>('client-status');
  const sort = $<HTMLSelectElement>('client-sort');
  const prev = $<HTMLButtonElement>('client-prev');
  const next = $<HTMLButtonElement>('client-next');
  const selectAll = $<HTMLInputElement>('c-select-all');
  let page = 1, total = 0, request = 0, debounce: number | undefined;
  const gname = (id: number) => (groups.find(g => g.id === id) || { name: '#' + id }).name;
  const findClient = (id: number) => clients.find(c => c.id === id) || null;

  function statusBadge(c: Client): string {
    const st = c.effective_status || c.status || (c.enabled ? 'active' : 'disabled');
    if (st === 'on_hold') return ' <span class="badge" style="background:var(--info-weak);color:var(--info)">' + esc(t('clients.on_hold')) + (c.on_hold_days ? ' (' + c.on_hold_days + 'd)' : '') + '</span>';
    if (c.blocked && c.enabled) return ' <span class="badge" style="background:var(--error-weak);color:var(--error)">' + esc(t('clients.stopped')) + '</span>';
    if (c.throttled) return ' <span class="badge" style="background:var(--warn-weak);color:var(--warn)">' + esc(t('clients.throttled')) + '</span>';
    return '';
  }

  function updateBulkBar() {
    const bar = $('bulk-bar');
    bar.hidden = selected.size === 0;
    $('bulk-count').textContent = t('clients.bulk_selected', { n: selected.size });
    selectAll.checked = clients.length > 0 && clients.every(c => selected.has(c.id));
  }

  function row(c: Client): string {
    const lim = c.limit_gb * 1e9, over = c.limit_gb > 0 && c.used_bytes >= lim;
    const pct = c.limit_gb > 0 ? Math.min(100, c.used_bytes / lim * 100) : 0;
    const exp = c.expires ? c.expires : t('common.never');
    const expired = !!c.expires && c.expires.slice(0, 10) < new Date().toISOString().slice(0, 10);
    const activeDev = c.active_devices ?? 0;
    const maxDev = c.max_devices ?? 0;
    const devBadge = (activeDev > 0 || maxDev > 0)
      ? '<span class="badge" style="width:max-content;margin-top:2px">' + esc(t('clients.devices_badge', { active: activeDev, max: maxDev || 3 })) + '</span>'
      : '';
    return '<tr class="' + (c.enabled ? '' : 'off') + '">'
      + '<td><input type="checkbox" data-sel="' + c.id + '"' + (selected.has(c.id) ? ' checked' : '') + ' aria-label="Select ' + esc(c.name) + '"></td>'
      + '<td><label class="switch"><input type="checkbox" data-toggle="' + c.id + '" ' + (c.enabled ? 'checked' : '') + ' aria-label="Enable ' + esc(c.name) + '"><i></i></label></td>'
      + '<td><b style="font-weight:600">' + esc(c.name) + '</b>' + statusBadge(c) + (c.next_plan ? ' <span class="badge">↻</span>' : '') + '</td>'
      + '<td><div class="ips" dir="ltr">' + c.ips.map((ip, j) => '<span class="ip">' + flag(c.ccs[j]) + esc(ip) + '</span>').join('') + devBadge + '</div></td>'
      + '<td><div class="grp">' + (c.all_groups ? '<span class="tag tag--dns">' + esc(t('common.all')) + '</span>' : c.groups.map(g => '<span class="tag">' + esc(gname(g)) + '</span>').join('')) + '</div></td>'
      + '<td><div class="use" dir="ltr"><span' + (over ? ' style="color:var(--warn)"' : '') + '>' + bytes(c.used_bytes) + ' / ' + (c.limit_gb ? c.limit_gb + ' GB' : '∞') + '</span>' + (c.limit_gb ? '<div class="meter' + (over ? ' meter--warn' : '') + '"><i style="width:' + pct + '%"></i></div>' : '') + '</div></td>'
      + '<td class="mono muted" dir="ltr">' + (c.limit_gb ? (c.speed_mbps ? c.speed_mbps + ' Mbps' : esc(t('clients.stopped'))) : '') + '</td>'
      + '<td class="mono muted" dir="ltr"' + (expired ? ' style="color:var(--error)"' : '') + '>' + esc(exp) + '</td>'
      + '<td class="r"><button class="icon-btn" data-key="' + c.id + '" title="' + esc(t('clients.copy_link')) + '" aria-label="' + esc(t('clients.copy_link')) + '">' + icon('i-key', 'icon-16') + '</button><button class="icon-btn" data-edit="' + c.id + '" aria-label="' + esc(t('common.edit')) + '">' + icon('i-edit', 'icon-16') + '</button><button class="icon-btn danger" data-del="' + c.id + '" aria-label="' + esc(t('common.delete')) + '">' + icon('i-trash', 'icon-16') + '</button></td></tr>';
  }

  function draw() {
    const filtered = search.value.trim() || status.value !== 'all';
    $('rows').innerHTML = clients.length ? clients.map(row).join('')
      : '<tr><td colspan="9" class="empty">' + esc(t(filtered ? 'clients.no_match' : 'clients.empty')) + '</td></tr>';
    prev.disabled = page === 1;
    next.disabled = page * limit >= total;
    $('client-page').textContent = t('clients.page', { first: total ? (page - 1) * limit + 1 : 0, last: Math.min(page * limit, total), total });
    updateBulkBar();
  }

  function fillTemplateSelects() {
    const opts = '<option value="0">' + esc(t('clients.template_none')) + '</option>'
      + templates.map(tp => '<option value="' + tp.id + '">' + esc(tp.name) + ' (' + tp.limit_gb + ' GB / ' + tp.duration_days + 'd)</option>').join('');
    $('c-tpl').innerHTML = opts;
    $('c-next-tpl').innerHTML = opts;
    $('imp-tpl').innerHTML = opts;
  }

  function drawTemplatesModal() {
    const superAdmin = isSuperadmin();
    $('tpl-form').hidden = !superAdmin;
    $('tpl-save').hidden = !superAdmin;
    $('tpl-rows').innerHTML = templates.length ? templates.map(tp =>
      '<tr><td><b>' + esc(tp.name) + '</b></td><td class="mono" dir="ltr">' + tp.limit_gb + ' GB</td><td class="mono" dir="ltr">' + tp.duration_days + '</td><td>' + (tp.on_hold_default ? '✓' : '—') + '</td>'
      + '<td class="r">' + (superAdmin ? '<button class="icon-btn danger" data-tpl-del="' + tp.id + '" aria-label="' + esc(t('common.delete')) + '">' + icon('i-trash', 'icon-16') + '</button>' : '') + '</td></tr>'
    ).join('') : '<tr><td colspan="5" class="empty">' + esc(t('templates.empty')) + '</td></tr>';
  }

  async function loadTemplates() {
    try {
      templates = await get<Template[]>('templates');
      fillTemplateSelects();
      drawTemplatesModal();
    } catch { templates = []; }
  }

  async function load(): Promise<void> {
    const id = ++request;
    const query = new URLSearchParams({ page: String(page), limit: String(limit), q: search.value.trim(), status: status.value, sort: sort.value });
    const result = await get<ClientPage>('clients?' + query);
    if (id !== request) return;
    const lastPage = Math.max(1, Math.ceil(result.total / limit));
    if (page > lastPage) {
      page = lastPage;
      return load();
    }
    clients = result.items;
    total = result.total;
    draw();
  }

  groups = await get<Group[]>('groups');
  await Promise.all([load(), loadTemplates()]);
  const filteredLoad = () => {
    clearTimeout(debounce);
    page = 1;
    void load().catch(fail);
  };
  search.addEventListener('input', () => {
    ++request;
    clearTimeout(debounce);
    debounce = window.setTimeout(filteredLoad, 250);
  });
  status.addEventListener('change', filteredLoad);
  sort.addEventListener('change', filteredLoad);
  prev.addEventListener('click', () => { if (page > 1) { --page; void load().catch(fail); } });
  next.addEventListener('click', () => { if (page * limit < total) { ++page; void load().catch(fail); } });
  selectAll.addEventListener('change', () => {
    for (const c of clients) {
      if (selectAll.checked) selected.add(c.id);
      else selected.delete(c.id);
    }
    draw();
  });
  $('bulk-clear').addEventListener('click', () => { selected.clear(); draw(); });
  window.addEventListener('dns-ui:lang', () => { draw(); fillTemplateSelects(); drawTemplatesModal(); });

  // export
  $('btn-export-csv').addEventListener('click', () => {
    const q = new URLSearchParams({ format: 'csv', q: search.value.trim(), status: status.value, sort: sort.value });
    location.href = 'api/v1/clients/export?' + q;
  });
  $('btn-export-json').addEventListener('click', () => {
    const q = new URLSearchParams({ format: 'json', q: search.value.trim(), status: status.value, sort: sort.value });
    location.href = 'api/v1/clients/export?' + q;
  });

  // import
  async function runImport(dryRun: boolean) {
    const body = {
      format: $<HTMLSelectElement>('imp-fmt').value,
      data: $<HTMLTextAreaElement>('imp-data').value,
      dry_run: dryRun,
      template_id: +$<HTMLSelectElement>('imp-tpl').value || 0,
    };
    const res = await post<{ valid?: number; created?: number; conflicts?: { row: number; name: string; error: string }[]; errors?: { row: number; name: string; error: string }[] }>('clients/import', body);
    const prevEl = $('imp-preview');
    const cLen = (res.conflicts || []).length, eLen = (res.errors || []).length;
    if (dryRun) {
      prevEl.hidden = false;
      prevEl.innerHTML = '<div><b>' + esc(t('clients.import_summary', { valid: res.valid ?? 0, conflicts: cLen, errors: eLen })) + '</b>'
        + (cLen + eLen ? '<div style="margin-top:6px;font-size:12px">' + [...(res.conflicts || []), ...(res.errors || [])].slice(0, 8).map(x => 'Row ' + x.row + ' (' + esc(x.name) + '): ' + esc(x.error)).join('<br>') + '</div>' : '')
        + '</div>';
    } else {
      closeModals();
      toast('Imported ' + (res.created ?? 0) + ' client(s)');
      await load();
    }
  }
  $('imp-dry').addEventListener('click', () => busy($('imp-dry'), () => runImport(true).catch(fail)));
  $('imp-go').addEventListener('click', () => busy($('imp-go'), () => runImport(false).catch(fail)));

  // templates CRUD
  $('tpl-save').addEventListener('click', () => busy($('tpl-save'), async () => {
    const body = {
      name: $<HTMLInputElement>('tpl-name').value.trim(),
      limit_gb: +$<HTMLInputElement>('tpl-limit').value || 0,
      speed_mbps: +$<HTMLInputElement>('tpl-speed').value || 0,
      duration_days: +$<HTMLInputElement>('tpl-days').value || 0,
      max_devices: +$<HTMLInputElement>('tpl-dev').value || 3,
      on_hold_default: $<HTMLInputElement>('tpl-hold').checked,
      all_groups: true,
      reset: 'month',
    };
    try {
      await post('templates', body);
      $<HTMLInputElement>('tpl-name').value = '';
      toast('Template saved');
      await loadTemplates();
    } catch (er) { fail(er); }
  }));

  // editor
  let self: Client | null = null, grp: number[] = [], scope = 'all';
  function drawScope() { $('c-scope').querySelectorAll('button').forEach(b => b.classList.toggle('on', b.getAttribute('data-v') === scope)); $('picker').hidden = scope !== 'sel'; }
  function drawGrp() { $('c-grp').innerHTML = grp.map(g => '<span class="ptag" style="font-family:inherit">' + esc(gname(g)) + '<button type="button" data-rm="' + g + '" aria-label="Remove">' + icon('i-x', 'icon-14') + '</button></span>').join(''); }
  function drawList() {
    const q = $<HTMLInputElement>('c-grp-q').value.trim().toLowerCase();
    const hits = groups.filter(g => grp.indexOf(g.id) < 0 && (!q || g.name.toLowerCase().includes(q)));
    $('c-grp-list').innerHTML = hits.length ? hits.map(g => '<div data-add="' + g.id + '" style="font-family:inherit">' + esc(g.name) + '</div>').join('') : '<div><small>' + (groups.length ? 'No group matches' : 'No DNS groups yet') + '</small></div>';
  }
  const v = (id: string) => $<HTMLInputElement>(id);
  const syncHoldVisibility = () => { $('c-hold-row').hidden = $<HTMLSelectElement>('c-status').value !== 'on_hold'; };
  $<HTMLSelectElement>('c-status').addEventListener('change', syncHoldVisibility);
  $<HTMLSelectElement>('c-tpl').addEventListener('change', () => {
    const tid = +$<HTMLSelectElement>('c-tpl').value;
    const tp = templates.find(x => x.id === tid);
    if (!tp) return;
    v('c-limit').value = String(tp.limit_gb);
    v('c-speed').value = String(tp.speed_mbps);
    v('c-max-dev').value = String(tp.max_devices || 3);
    $<HTMLSelectElement>('c-reset').value = tp.reset || 'month';
    if (tp.all_groups && isSuperadmin()) { scope = 'all'; grp = []; }
    else { scope = 'sel'; grp = (tp.group_ids || []).slice(); }
    if (tp.on_hold_default) {
      v('c-on').checked = true;
      $<HTMLSelectElement>('c-status').value = 'on_hold';
      v('c-hold-days').value = String(tp.duration_days || 30);
      v('c-exp').value = '';
    } else {
      $<HTMLSelectElement>('c-status').value = 'active';
      v('c-hold-days').value = '0';
      if (tp.duration_days > 0) {
        const d = new Date(Date.now() + tp.duration_days * 86400_000);
        v('c-exp').value = d.toISOString().slice(0, 10);
      }
    }
    syncHoldVisibility(); drawScope(); drawGrp();
  });

  function fill(c: Client | null) {
    self = c;
    $('c-title').textContent = c ? t('clients.edit_client') : t('clients.add_client');
    $<HTMLSelectElement>('c-tpl').value = '0';
    v('c-on').checked = c ? c.enabled : true;
    $<HTMLSelectElement>('c-status').value = c ? (c.status === 'on_hold' ? 'on_hold' : (c.enabled ? 'active' : 'disabled')) : 'active';
    v('c-hold-days').value = String(c && c.on_hold_days ? c.on_hold_days : 30);
    v('c-name').value = c ? c.name : '';
    $<HTMLTextAreaElement>('c-ips').value = c ? c.ips.join('\n') : '';
    v('c-max-dev').value = String(c && c.max_devices ? c.max_devices : 3);
    grp = c ? c.groups.slice() : (isSuperadmin() ? [] : groups.map(g => g.id));
    scope = (c && !c.all_groups) || !isSuperadmin() ? 'sel' : 'all';
    v('c-limit').value = String(c ? c.limit_gb : 50); v('c-speed').value = String(c ? c.speed_mbps : 2);
    $<HTMLSelectElement>('c-reset').value = c ? c.reset : 'month';
    v('c-exp').value = c ? c.expires : '';
    const nextSel = $<HTMLSelectElement>('c-next-tpl');
    const customOpt = nextSel.querySelector<HTMLOptionElement>('option[value="-1"]');
    if (customOpt) customOpt.remove();
    if (c && c.next_plan && !c.next_plan.template_id) {
      const opt = document.createElement('option');
      opt.value = '-1';
      opt.textContent = 'Custom queued plan (' + c.next_plan.limit_gb + ' GB / ' + c.next_plan.duration_days + 'd)';
      nextSel.appendChild(opt);
      nextSel.value = '-1';
    } else {
      nextSel.value = String(c && c.next_plan && c.next_plan.template_id ? c.next_plan.template_id : 0);
    }
    $('c-reset-use').hidden = !c;
    $('c-rotate-key').hidden = !c;
    syncHoldVisibility(); drawScope(); drawGrp();
  }

  document.addEventListener('click', async e => {
    const el = e.target as HTMLElement;
    const bulkBtn = el.closest<HTMLElement>('[data-bulk]');
    if (bulkBtn) {
      const action = bulkBtn.getAttribute('data-bulk')!;
      const ids = Array.from(selected);
      if (!ids.length) return;
      const body: Record<string, unknown> = { ids, action };
      if (action === 'delete' && !await confirmBox('Delete ' + ids.length + ' clients?', 'Their IPs will no longer be able to use the resolver.', 'Delete', true)) return;
      if (action === 'extenddays') {
        const raw = window.prompt('Extend expiry by how many days?', '30');
        if (!raw) return;
        body.days = +raw || 30;
      } else if (action === 'applytemplate') {
        if (!templates.length) { toast('No templates available', 'err'); return; }
        const list = templates.map(tp => tp.id + ': ' + tp.name).join('\n');
        const raw = window.prompt('Enter template ID:\n' + list, String(templates[0].id));
        if (!raw) return;
        body.template_id = +raw;
      } else if (action === 'setgroups') {
        const list = groups.map(g => g.id + ': ' + g.name).join('\n');
        const hint = isSuperadmin() ? 'Enter comma-separated group IDs (empty = all):\n' : 'Enter comma-separated group IDs:\n';
        const raw = window.prompt(hint + list, '');
        if (raw === null) return;
        const gids = raw.split(',').map(x => +x.trim()).filter(Boolean);
        if (!isSuperadmin() && gids.length === 0) { toast('Pick at least one allowed DNS group ID', 'err'); return; }
        body.all_groups = gids.length === 0;
        body.groups = gids;
      }
      try {
        const res = await post<{ affected: number }>('clients/bulk', body);
        selected.clear();
        toast('Updated ' + res.affected + ' client(s)');
        await load();
      } catch (er) { fail(er); }
      return;
    }
    const tplDel = el.closest('[data-tpl-del]');
    if (tplDel) {
      const id = +tplDel.getAttribute('data-tpl-del')!;
      try { await del('templates/' + id); toast('Template deleted'); await loadTemplates(); } catch (er) { fail(er); }
      return;
    }
    const ed = el.closest('[data-edit]'); if (ed) { fill(findClient(+ed.getAttribute('data-edit')!)); openModal('m-client'); return; }
    const ky = el.closest('[data-key]');
    if (ky) {
      const c = findClient(+ky.getAttribute('data-key')!);
      if (!c) return;
      try {
        const r = await post<{ portal_url: string }>('clients/' + c.id + '/key', { rotate: false });
        await copyText(r.portal_url);
        toast('Connect link copied for ' + c.name);
      } catch (er) { fail(er); }
      return;
    }
    const dl = el.closest('[data-del]');
    if (dl) {
      const c = findClient(+dl.getAttribute('data-del')!);
      if (!c) return;
      if (await confirmBox('Delete ' + c.name + '?', 'Its IPs can no longer use the resolver.')) {
        try { await del('clients/' + c.id); selected.delete(c.id); toast(c.name + ' deleted'); await load(); } catch (er) { fail(er); }
      }
      return;
    }
    if (el.closest('[data-new]')) fill(null);
    const sb = el.closest('#c-scope button'); if (sb) { scope = sb.getAttribute('data-v')!; drawScope(); return; }
    const add = el.closest('[data-add]'); if (add) { grp.push(+add.getAttribute('data-add')!); v('c-grp-q').value = ''; drawGrp(); drawList(); return; }
    const rm = el.closest('[data-rm]'); if (rm) { grp.splice(grp.indexOf(+rm.getAttribute('data-rm')!), 1); drawGrp(); return; }
    if (!el.closest('#picker')) $('c-grp-list').hidden = true;
  });

  document.addEventListener('change', async e => {
    const inp = e.target as HTMLInputElement;
    const selID = inp.getAttribute('data-sel');
    if (selID) {
      if (inp.checked) selected.add(+selID);
      else selected.delete(+selID);
      updateBulkBar();
      return;
    }
    const id = inp.getAttribute('data-toggle'); if (!id) return;
    try { await patch('clients/' + id, { enabled: inp.checked }); await load(); } catch (er) { fail(er); inp.checked = !inp.checked; }
  });
  v('c-grp-q').addEventListener('focus', () => { drawList(); $('c-grp-list').hidden = false; });
  v('c-grp-q').addEventListener('input', () => { drawList(); $('c-grp-list').hidden = false; });

  $('c-save').addEventListener('click', () => busy($('c-save'), async () => {
    const maxDev = Math.max(1, Math.min(100, +v('c-max-dev').value || 3));
    const stVal = $<HTMLSelectElement>('c-status').value;
    const nextTid = +$<HTMLSelectElement>('c-next-tpl').value;
    const nextTpl = templates.find(x => x.id === nextTid);
    const nextPlan: NextPlan | null = nextTid === -1 && self && self.next_plan
      ? self.next_plan
      : nextTpl ? {
        template_id: nextTpl.id,
        limit_gb: nextTpl.limit_gb,
        speed_mbps: nextTpl.speed_mbps,
        duration_days: nextTpl.duration_days,
        reset: nextTpl.reset,
        all_groups: nextTpl.all_groups,
        group_ids: nextTpl.group_ids || [],
        max_devices: nextTpl.max_devices || 3,
      } : null;
    const body = {
      name: v('c-name').value,
      enabled: stVal === 'disabled' ? false : v('c-on').checked,
      status: stVal,
      on_hold_days: stVal === 'on_hold' ? (+v('c-hold-days').value || 0) : 0,
      next_plan: nextPlan,
      ips: $<HTMLTextAreaElement>('c-ips').value.split(/[\s,]+/).filter(Boolean),
      max_devices: maxDev,
      all_groups: scope === 'all', groups: scope === 'all' ? [] : grp,
      limit_gb: +v('c-limit').value || 0, speed_mbps: +v('c-speed').value || 0,
      reset: $<HTMLSelectElement>('c-reset').value, expires: v('c-exp').value,
    };
    if (scope === 'sel' && !grp.length) { toast('Pick at least one DNS group, or choose All.', 'err'); return; }
    try {
      await (self ? put('clients/' + self.id, body) : post('clients', body));
      closeModals(); toast(body.name + ' saved'); await load();
    } catch (er) { fail(er); }
  }));

  $('c-reset-use').addEventListener('click', async () => {
    if (!self) return;
    if (!await confirmBox('Reset usage for ' + self.name + '?', 'The recorded traffic counter for this client will be set back to 0.', 'Reset usage', true)) {
      openModal('m-client');
      return;
    }
    await busy($('c-reset-use'), async () => {
      try { await post('clients/' + self!.id + '/reset'); closeModals(); toast('Usage of ' + self!.name + ' reset'); await load(); } catch (er) { fail(er); }
    });
  });

  $('c-rotate-key').addEventListener('click', () => busy($('c-rotate-key'), async () => {
    if (!self) return;
    try {
      const r = await post<{ portal_url: string }>('clients/' + self.id + '/key', { rotate: true });
      await copyText(r.portal_url);
      toast('Portal key rotated and new link copied for ' + self.name);
    } catch (er) { fail(er); }
  }));
});
