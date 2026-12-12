import { $, busy, bytes, closeModals, confirmBox, copyText, del, esc, fail, flag, get, icon, openModal, patch, post, put, start, toast } from '../common';
import { t } from '../i18n';

interface Group { id: number; name: string }
interface Client {
  id: number; name: string; enabled: boolean; ips: string[]; ccs: string[]; all_groups: boolean; groups: number[];
  limit_gb: number; speed_mbps: number; reset: string; expires: string; used_bytes: number; blocked: boolean; throttled: boolean;
  max_devices?: number; active_devices?: number;
}
interface ClientPage { items: Client[]; total: number }

start(async st => {
  if (st && !st.whitelist) { $('on').hidden = true; $('gate').hidden = false; return; }
  let groups: Group[] = [], clients: Client[] = [];
  const limit = 50;
  const search = $<HTMLInputElement>('q');
  const status = $<HTMLSelectElement>('client-status');
  const sort = $<HTMLSelectElement>('client-sort');
  const prev = $<HTMLButtonElement>('client-prev');
  const next = $<HTMLButtonElement>('client-next');
  let page = 1, total = 0, request = 0, debounce: number | undefined;
  const gname = (id: number) => (groups.find(g => g.id === id) || { name: '#' + id }).name;

  function row(c: Client, i: number): string {
    const lim = c.limit_gb * 1e9, over = c.limit_gb > 0 && c.used_bytes >= lim;
    const pct = c.limit_gb > 0 ? Math.min(100, c.used_bytes / lim * 100) : 0;
    const exp = c.expires ? c.expires : t('common.never');
    const expired = c.expires && new Date(c.expires + 'T23:59:59') < new Date();
    const activeDev = c.active_devices ?? 0;
    const maxDev = c.max_devices ?? 0;
    const devBadge = (activeDev > 0 || maxDev > 0)
      ? '<span class="badge" style="width:max-content;margin-top:2px">' + esc(t('clients.devices_badge', { active: activeDev, max: maxDev || 3 })) + '</span>'
      : '';
    return '<tr class="' + (c.enabled ? '' : 'off') + '"><td><label class="switch"><input type="checkbox" data-toggle="' + c.id + '" ' + (c.enabled ? 'checked' : '') + ' aria-label="Enable ' + esc(c.name) + '"><i></i></label></td>'
      + '<td><b style="font-weight:600">' + esc(c.name) + '</b>' + (c.blocked && c.enabled ? ' <span class="badge" style="background:var(--error-weak);color:var(--error)">' + esc(t('clients.stopped')) + '</span>' : c.throttled ? ' <span class="badge" style="background:var(--warn-weak);color:var(--warn)">' + esc(t('clients.throttled')) + '</span>' : '') + '</td>'
      + '<td><div class="ips">' + c.ips.map((ip, j) => '<span class="ip">' + flag(c.ccs[j]) + esc(ip) + '</span>').join('') + devBadge + '</div></td>'
      + '<td><div class="grp">' + (c.all_groups ? '<span class="tag tag--dns">' + esc(t('common.all')) + '</span>' : c.groups.map(g => '<span class="tag">' + esc(gname(g)) + '</span>').join('')) + '</div></td>'
      + '<td><div class="use"><span' + (over ? ' style="color:var(--warn)"' : '') + '>' + bytes(c.used_bytes) + ' / ' + (c.limit_gb ? c.limit_gb + ' GB' : '∞') + '</span>' + (c.limit_gb ? '<div class="meter' + (over ? ' meter--warn' : '') + '"><i style="width:' + pct + '%"></i></div>' : '') + '</div></td>'
      + '<td class="mono muted">' + (c.limit_gb ? (c.speed_mbps ? c.speed_mbps + ' Mbps' : esc(t('clients.stopped'))) : '') + '</td>'
      + '<td class="mono muted"' + (expired ? ' style="color:var(--error)"' : '') + '>' + esc(exp) + '</td>'
      + '<td class="r"><button class="icon-btn" data-key="' + i + '" title="' + esc(t('clients.copy_link')) + '" aria-label="' + esc(t('clients.copy_link')) + '">' + icon('i-key', 'icon-16') + '</button><button class="icon-btn" data-edit="' + i + '" aria-label="' + esc(t('common.edit')) + '">' + icon('i-edit', 'icon-16') + '</button><button class="icon-btn danger" data-del="' + i + '" aria-label="' + esc(t('common.delete')) + '">' + icon('i-trash', 'icon-16') + '</button></td></tr>';
  }
  function draw() {
    const filtered = search.value.trim() || status.value !== 'all';
    $('rows').innerHTML = clients.length ? clients.map(row).join('')
      : '<tr><td colspan="8" class="empty">' + esc(t(filtered ? 'clients.no_match' : 'clients.empty')) + '</td></tr>';
    prev.disabled = page === 1;
    next.disabled = page * limit >= total;
    $('client-page').textContent = t('clients.page', { first: total ? (page - 1) * limit + 1 : 0, last: Math.min(page * limit, total), total });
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
  await load();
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
  window.addEventListener('dns-ui:lang', draw);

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
  function fill(c: Client | null) {
    self = c;
    $('c-title').textContent = c ? t('clients.edit_client') : t('clients.add_client');
    v('c-on').checked = c ? c.enabled : true; v('c-name').value = c ? c.name : '';
    $<HTMLTextAreaElement>('c-ips').value = c ? c.ips.join('\n') : '';
    v('c-max-dev').value = String(c && c.max_devices ? c.max_devices : 3);
    grp = c ? c.groups.slice() : []; scope = c && !c.all_groups ? 'sel' : 'all';
    v('c-limit').value = String(c ? c.limit_gb : 50); v('c-speed').value = String(c ? c.speed_mbps : 2);
    $<HTMLSelectElement>('c-reset').value = c ? c.reset : 'month';
    v('c-exp').value = c ? c.expires : '';
    $('c-reset-use').hidden = !c;
    $('c-rotate-key').hidden = !c;
    drawScope(); drawGrp();
  }
  document.addEventListener('click', async e => {
    const t = e.target as HTMLElement;
    const ed = t.closest('[data-edit]'); if (ed) { fill(clients[+ed.getAttribute('data-edit')!]); openModal('m-client'); return; }
    const ky = t.closest('[data-key]');
    if (ky) {
      const c = clients[+ky.getAttribute('data-key')!];
      try {
        const r = await post<{ portal_url: string }>('clients/' + c.id + '/key', { rotate: false });
        await copyText(r.portal_url);
        toast('Connect link copied for ' + c.name);
      } catch (er) { fail(er); }
      return;
    }
    const dl = t.closest('[data-del]');
    if (dl) {
      const c = clients[+dl.getAttribute('data-del')!];
      if (await confirmBox('Delete ' + c.name + '?', 'Its IPs can no longer use the resolver.')) {
        try { await del('clients/' + c.id); toast(c.name + ' deleted'); await load(); } catch (er) { fail(er); }
      }
      return;
    }
    if (t.closest('[data-new]')) fill(null);
    const sb = t.closest('#c-scope button'); if (sb) { scope = sb.getAttribute('data-v')!; drawScope(); return; }
    const add = t.closest('[data-add]'); if (add) { grp.push(+add.getAttribute('data-add')!); v('c-grp-q').value = ''; drawGrp(); drawList(); return; }
    const rm = t.closest('[data-rm]'); if (rm) { grp.splice(grp.indexOf(+rm.getAttribute('data-rm')!), 1); drawGrp(); return; }
    if (!t.closest('#picker')) $('c-grp-list').hidden = true;
  });
  document.addEventListener('change', async e => {
    const t = e.target as HTMLInputElement, id = t.getAttribute('data-toggle'); if (!id) return;
    try { await patch('clients/' + id, { enabled: t.checked }); await load(); } catch (er) { fail(er); t.checked = !t.checked; }
  });
  v('c-grp-q').addEventListener('focus', () => { drawList(); $('c-grp-list').hidden = false; });
  v('c-grp-q').addEventListener('input', () => { drawList(); $('c-grp-list').hidden = false; });
  $('c-save').addEventListener('click', () => busy($('c-save'), async () => {
    const maxDev = Math.max(1, Math.min(100, +v('c-max-dev').value || 3));
    const body = {
      name: v('c-name').value, enabled: v('c-on').checked,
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
