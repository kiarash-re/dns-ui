import { domainDetailButton, exactDomain } from './domain-detail';
import { $, busy, esc, fail, get, post, put, toast } from './common';
import { getLang, t } from './i18n';
import { runPolicyReviewFlow } from './policy-review';

interface GroupConfig { group_id: number; url?: string; auto_exclude?: boolean; subscription?: string; auto_apply?: boolean }
interface PathConfig { source_id: number; target_id: number; failover?: boolean }
interface Settings { enabled: boolean; interval_minutes: number; cdn_gb_per_hour: number; groups: GroupConfig[]; paths: PathConfig[]; revision: number }
interface Group { id: number; name: string; default_url?: string }
interface Node { id: number; name: string; country: string; source: boolean; target: boolean; dns: boolean }
interface Suggestion { group_id: number; domain: string; clients: number; hits: number }
interface Result {
  group_id?: number; source_id?: number; target_id: number; status: string; at: string; excluded: boolean;
  service?: { code?: number; ms: number }; path?: { sent: number; received: number; tcp_ms: number; tls_ms: number };
}
interface Monitor { settings: Settings; groups: Group[]; nodes: Node[]; suggestions: Suggestion[]; results: Result[] }
interface Diff { group_id: number; add: string[]; remove: string[]; filtered: number; revision: string }

const input = (id: string) => $<HTMLInputElement>('probe-' + id);
const select = (id: string) => $<HTMLSelectElement>('probe-' + id);
const button = (id: string) => $<HTMLButtonElement>('probe-' + id);
const list = (id: string) => $('probe-' + id);
const option = (item: Group | Node) => '<option value="' + esc(item.id) + '">' + esc(item.name) + '</option>';
const empty = (key: string) => '<li class="probe-empty">' + esc(t('probes.' + key)) + '</li>';

interface EvidenceFinding {
  category: string; tcp_unreachable?: boolean; domain: string; l7_active_conns?: number;
  group_id: number; group_name?: string; node_id?: number; node_name?: string;
  suggested_wildcard?: string; fallthrough_groups?: string[]; recommended_actions?: string[];
}
interface EvidenceReport { findings: EvidenceFinding[]; stale?: boolean }
interface RoutingGroup extends Group { enabled: boolean; layer: string }

export function mountL7Evidence(root: HTMLElement, reloadGroups: () => Promise<void>) {
  let findings: EvidenceFinding[] = [];
  let targets: RoutingGroup[] | undefined;
  let stale = false, unavailable = false, generation = 0;
  const allowed = (row: EvidenceFinding, action: string, isStale = stale) => !isStale && exactDomain(row.domain)
    && (action === 'dismiss' || row.group_id > 0)
    && Array.isArray(row.recommended_actions) && row.recommended_actions.includes(action);

  function renderFinding(row: EvidenceFinding, index: number) {
    const wildcard = row.suggested_wildcard
      ? `<span>${esc(t('blackhole.wildcard'))} <bdi class="pill mono" dir="ltr">${esc(row.suggested_wildcard)}</bdi></span>` : '';
    const groups = row.fallthrough_groups?.map(name => `<bdi>${esc(name)}</bdi>`).join(' · ');
    const warning = groups
      ? `<span class="pill pill--warn" style="height:auto;white-space:normal;padding-block:4px"><span>${esc(t('blackhole.fallthrough'))} — ${groups}</span></span>` : '';
    const action = (name: string, key: string, disabled = false) => allowed(row, name)
      ? `<button type="button" class="btn" data-l7-action="${name}" data-l7-index="${index}"${disabled ? ' disabled' : ''}>${esc(t(key))}</button>` : '';
    const picker = !allowed(row, 'move_l4') ? '' : targets?.length
      ? `<select class="select" aria-label="${esc(t('blackhole.target'))}">${targets.length > 1 ? `<option value="">${esc(t('blackhole.target'))}</option>` : ''}${targets.map(option).join('')}</select>`
      : `<small>${esc(t(targets ? 'blackhole.no_target' : 'blackhole.groups_unavailable'))}</small>`;
    return `<li style="border-radius:var(--radius-xl);padding:14px">
      <bdi class="mono" dir="ltr">${domainDetailButton(row.domain, Number(row.group_id), Number(row.node_id))}</bdi>
      <bdi>${esc(row.group_name || '#' + row.group_id)}</bdi>${row.node_name ? `<bdi>${esc(row.node_name)}</bdi>` : ''}
      ${wildcard}${warning}
      <div class="btn-row">${action('exclude_l7', 'blackhole.exclude')}${picker}${action('move_l4', 'policy.btn_move_l4', !targets?.length)}${action('dismiss', 'probes.dismiss')}</div>
    </li>`;
  }
  function draw() {
    root.hidden = !findings.length && !unavailable;
    const notice = unavailable ? 'blackhole.unavailable' : stale ? 'blackhole.stale' : '';
    root.innerHTML = `<h3>${esc(t('blackhole.title'))}</h3>
      ${notice ? `<p class="help" role="status">${esc(t(notice))}</p>` : ''}
      <ul class="probe-list">${findings.map(renderFinding).join('')}</ul>`;
  }
  async function loadEvidence() {
    const stamp = ++generation;
    try {
      const report = await get<EvidenceReport>('probes/evidence');
      const rows = report.findings.filter(row => row.category === 'l7_no_conn' && row.tcp_unreachable === true
        && (row.l7_active_conns ?? 0) === 0);
      const needsTargets = rows.some(row => allowed(row, 'move_l4', !!report.stale));
      const groups = needsTargets ? await get<RoutingGroup[]>('groups').catch(() => undefined) : [];
      if (stamp !== generation) return;
      targets = groups?.filter(group => group.enabled && group.layer === 'L4');
      findings = rows;
      stale = !!report.stale;
      unavailable = false;
    } catch {
      if (stamp !== generation) return;
      findings = [];
      unavailable = true;
    }
    draw();
  }
  root.addEventListener('click', async event => {
    const btn = (event.target as HTMLElement).closest<HTMLButtonElement>('[data-l7-action]');
    if (!btn || btn.disabled) return;
    const action = btn.dataset.l7Action;
    const row = findings[Number(btn.dataset.l7Index)];
    if (!row || !action || !allowed(row, action)) return;
    const { domain, group_id } = row;
    await busy(btn, async () => {
      // The wildcard is advisory. Preview only the exact domain the operator selected.
      let review;
      if (action === 'dismiss') {
        review = await runPolicyReviewFlow({ action: 'ignore', domain });
      } else if (action === 'exclude_l7') {
        review = await runPolicyReviewFlow({ action: 'exclude_from_group', domain, group_id, pattern: domain });
      } else if (action === 'move_l4') {
        const picker = btn.closest('li')?.querySelector('select');
        const target = targets?.find(group => group.id === Number(picker?.value));
        if (!target || target.id === group_id) {
          picker?.focus();
          fail(t('blackhole.target'));
          return;
        }
        review = await runPolicyReviewFlow({ action: 'move_to_l4', domain, group_id, target_group_id: target.id, pattern: domain });
      }
      if (review) await Promise.all([loadEvidence(), reloadGroups()]);
    }).catch(fail);
  });
  window.addEventListener('dns-ui:lang', draw);
  return loadEvidence;
}

export function mountProbes(reloadGroups: () => Promise<void>): void {
  const panel = $<HTMLDetailsElement>('probe-settings');
  const evidence = document.createElement('section');
  evidence.hidden = true;
  list('suggestions').after(evidence);
  const loadEvidence = mountL7Evidence(evidence, reloadGroups);
  let data: Monitor;
  let draft: Settings;
  let preview: Diff | undefined;
  let loaded = false;
  const pathName = (id: number) => data.nodes.find(n => n.id === id)?.name ?? String(id);
  const groupName = (id: number) => data.groups.find(g => g.id === id)?.name ?? String(id);
  const groupID = () => +select('group').value;
  const groupConfig = () => draft.groups.find(g => g.group_id === groupID());

  function renderDiff() {
    const diff = preview;
    button('apply').hidden = !diff || !diff.add.length && !diff.remove.length;
    list('diff').innerHTML = diff ? '<p>' + esc(t('probes.filtered', { n: diff.filtered })) + '</p>' + (
      diff.add.length || diff.remove.length ? (
        showDomains('added', diff.add) + showDomains('removed', diff.remove)
      ) : '<p>' + esc(t('probes.nochange')) + '</p>'
    ) : '';
  }
  function showDomains(key: string, domains: string[]): string {
    return domains.length ? '<details open><summary>' + esc(t('probes.' + key, { n: domains.length })) +
      '</summary><div class="mono" dir="ltr">' + domains.map(domain => domainDetailButton(domain)).join('<br>') + '</div></details>' : '';
  }
  function updatePreviewButton() {
    const savedURL = data.settings.groups.find(g => g.group_id === groupID())?.subscription;
    button('preview').disabled = !savedURL || input('subscription').value.trim() !== savedURL;
  }
  function showGroup() {
    const group = data.groups.find(g => g.id === groupID());
    const cfg = groupConfig();
    input('url').value = cfg?.url ?? '';
    input('url').placeholder = group?.default_url ?? 'https://';
    input('subscription').value = cfg?.subscription ?? '';
    input('exclude').checked = !!cfg?.auto_exclude;
    input('autoapply').checked = !!cfg?.auto_apply;
    for (const id of ['url', 'subscription', 'exclude', 'autoapply']) input(id).disabled = !group;
    updatePreviewButton();
    preview = undefined;
    renderDiff();
  }
  function captureGroup() {
    const id = groupID();
    if (!id) return;
    const cfg = {
      group_id: id, url: input('url').value.trim(), subscription: input('subscription').value.trim(),
      auto_exclude: input('exclude').checked, auto_apply: input('autoapply').checked,
    };
    draft.groups = draft.groups.filter(g => g.group_id !== id);
    if (cfg.url || cfg.subscription || cfg.auto_exclude || cfg.auto_apply) draft.groups.push(cfg);
    preview = undefined;
    updatePreviewButton();
    renderDiff();
  }
  function showPaths() {
    button('add-path').disabled = !select('source').value || !select('target').value;
    list('paths').innerHTML = draft.paths.map((path, i) => {
      const source = data.nodes.find(n => n.id === path.source_id);
      return '<li><b>' + esc(pathName(path.source_id)) + ' → ' + esc(pathName(path.target_id)) + '</b>' +
        '<label class="probe-check"><input type="checkbox" data-probe-failover="' + i + '"' +
        (path.failover ? ' checked' : '') + (source?.dns ? '' : ' disabled') + '>' + esc(t('probes.failover')) + '</label>' +
        '<button type="button" class="btn" data-probe-remove="' + i + '">' + esc(t('probes.removepath')) + '</button></li>';
    }).join('');
  }
  function showResults() {
    list('suggestions').innerHTML = data.suggestions.map((row, i) =>
      '<li><b class="mono">' + domainDetailButton(row.domain, row.group_id) + '</b><span>' + esc(groupName(row.group_id)) + '</span><small>' +
      esc(t('probes.observed', { n: row.clients, hits: row.hits })) + '</small>' +
      '<button class="btn" data-probe-action="add" data-probe-index="' + i + '">' + esc(t('probes.add')) + '</button>' +
      '<button class="btn" data-probe-action="dismiss" data-probe-index="' + i + '">' + esc(t('probes.dismiss')) + '</button></li>'
    ).join('') || empty('none');
    const locale = getLang() === 'fa' ? 'fa-IR-u-ca-persian' : 'en';
    list('results').innerHTML = data.results.map(row => {
      const from = row.group_id ? groupName(row.group_id) : pathName(row.source_id ?? 0);
      const details = row.service ? [row.service.code, row.service.ms + ' ms'].filter(Boolean).join(' · ') : row.path ?
        t('probes.samples', { n: row.path.received, total: row.path.sent }) + ' · ' + (row.path.tcp_ms + row.path.tls_ms) + ' ms' : '';
      return '<li><b>' + esc(from) + ' → ' + esc(pathName(row.target_id)) + '</b><span>' + esc(t('probes.' + row.status)) +
        '</span><small>' + esc(details) + '</small><time datetime="' + esc(row.at) + '">' + esc(new Date(row.at).toLocaleString(locale)) +
        '</time>' + (row.excluded ? '<small>' + esc(t('probes.excluded')) + '</small>' : '') + '</li>';
    }).join('') || empty('noresults');
  }
  async function load(reset: boolean) {
    void loadEvidence();
    const next = await get<Monitor>('probes');
    if (reset) {
      const prev = groupID();
      draft = structuredClone(next.settings);
      data = next;
      select('group').innerHTML = data.groups.map(option).join('');
      if (data.groups.some(g => g.id === prev)) select('group').value = String(prev);
      select('source').innerHTML = data.nodes.filter(n => n.source).map(option).join('');
      select('target').innerHTML = data.nodes.filter(n => n.target).map(option).join('');
      input('enabled').checked = draft.enabled;
      input('interval').value = String(draft.interval_minutes);
      input('threshold').value = String(draft.cdn_gb_per_hour);
      showGroup();
      showPaths();
    } else {
      data.results = next.results;
      data.suggestions = next.suggestions;
    }
    showResults();
  }

  panel.addEventListener('toggle', () => {
    if (panel.open && !loaded) {
      loaded = true;
      load(true).catch(error => { loaded = false; fail(error); });
    }
  });
  select('group').addEventListener('change', showGroup);
  for (const id of ['url', 'subscription', 'exclude', 'autoapply']) input(id).addEventListener('input', captureGroup);
  button('add-path').addEventListener('click', () => {
    const source = +select('source').value, target = +select('target').value;
    if (!source || !target || draft.paths.some(p => p.source_id === source && p.target_id === target)) return;
    draft.paths.push({ source_id: source, target_id: target });
    showPaths();
  });
  list('paths').addEventListener('change', e => {
    const input = e.target as HTMLInputElement;
    if (input.dataset.probeFailover !== undefined) draft.paths[+input.dataset.probeFailover].failover = input.checked;
  });
  list('paths').addEventListener('click', e => {
    const row = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-probe-remove]');
    if (row) { draft.paths.splice(+row.dataset.probeRemove!, 1); showPaths(); }
  });
  button('save').addEventListener('click', () => busy(button('save'), async () => {
    if (!loaded || !draft) return;
    if (!input('interval').reportValidity() || !input('threshold').reportValidity()) return;
    draft.enabled = input('enabled').checked;
    draft.interval_minutes = +input('interval').value;
    draft.cdn_gb_per_hour = +input('threshold').value;
    await put<Settings>('probes', draft);
    await load(true);
    toast(t('probes.saved'));
  }).catch(fail));
  button('refresh').addEventListener('click', () => busy(button('refresh'), () => load(!draft)).catch(fail));
  button('preview').addEventListener('click', () => busy(button('preview'), async () => {
    const id = groupID();
    const diff = await post<Diff>('probes/preview', { group_id: id });
    if (groupID() === id) { preview = diff; renderDiff(); }
  }).catch(fail));
  button('apply').addEventListener('click', () => busy(button('apply'), async () => {
    if (!preview) return;
    await post<Diff>('probes/apply', { group_id: preview.group_id, revision: preview.revision });
    preview = undefined;
    renderDiff();
    await Promise.all([load(false), reloadGroups()]);
  }).catch(fail));
  list('suggestions').addEventListener('click', e => {
    const action = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-probe-action]');
    const row = action && data.suggestions[+action.dataset.probeIndex!];
    if (!action || !row) return;
    busy(action, async () => {
      await post('probes/suggestions', { group_id: row.group_id, domain: row.domain, action: action.dataset.probeAction });
      await Promise.all([load(false), reloadGroups()]);
    }).catch(fail);
  });
  window.addEventListener('dns-ui:lang', () => {
    if (draft) { renderDiff(); showPaths(); showResults(); }
  });
}
