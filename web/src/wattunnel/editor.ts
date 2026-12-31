import { $, ApiError, busy, esc, fail, icon, openModal, post, put, toast } from '../common';
import { t } from '../i18n';
import { loadAll, parseWatURI } from './api';
import { renderTunnelCards } from './cards';
import { QUICK_SWITCH_CARRIERS, QUICK_SWITCH_PRESETS } from './constants';
import { renderDeployStagesHTML } from './format';
import { buildQuickSwitchPayload, buildTunnelPayload } from './payload';
import type { TunnelState } from './state';
import type { NodeSummary, WatTunnel } from './types';

export function closeQuickSwitch(state: TunnelState) {
  state.qsTunnelId = 0;
  $('wt-qs-pop').hidden = true;
}

// ---------- Quick Switch Popover ----------

export function openQuickSwitch(state: TunnelState, tunnelId: number, anchor: HTMLElement) {
  const pop = $('wt-qs-pop');
  if (!pop.hidden && state.qsTunnelId === tunnelId) {
    closeQuickSwitch(state);
    return;
  }
  const tun = state.tunnels.find(x => x.id === tunnelId);
  if (!tun) return;
  state.qsTunnelId = tunnelId;

  const curPreset = String(tun.advanced?.preset || '');
  const curCarrier = (tun.carrier || 'auto').toLowerCase();

  const presetList = state.capabilities?.presets?.length ? state.capabilities.presets : [...QUICK_SWITCH_PRESETS];
  const presetsToShow = Array.from(new Set([...QUICK_SWITCH_PRESETS, ...presetList]));

  $('wt-qs-presets').innerHTML =
    `<button type="button" class="wt-qs-opt${curPreset === '' ? ' on' : ''}" data-qs-preset="">none</button>`
    + presetsToShow.map(p =>
      `<button type="button" class="wt-qs-opt${curPreset === p ? ' on' : ''}" data-qs-preset="${esc(p)}">${esc(p)}</button>`,
    ).join('');

  $('wt-qs-carriers').innerHTML = QUICK_SWITCH_CARRIERS.map(c =>
    `<button type="button" class="wt-qs-opt${curCarrier === c ? ' on' : ''}" data-qs-carrier="${esc(c)}">${esc(c)}</button>`,
  ).join('');

  pop.hidden = false;
  const rect = anchor.getBoundingClientRect();
  const popRect = pop.getBoundingClientRect();
  const top = (rect.bottom + 6 + popRect.height > window.innerHeight)
    ? Math.max(12, rect.top - popRect.height - 6)
    : rect.bottom + 6;
  let left = rect.left;
  if (left + popRect.width > window.innerWidth - 12) {
    left = Math.max(12, window.innerWidth - popRect.width - 12);
  }
  pop.style.top = `${Math.round(top)}px`;
  pop.style.left = `${Math.round(left)}px`;
}

async function applyQuickSwitch(state: TunnelState, patch: { carrier?: string; preset?: string }) {
  const id = state.qsTunnelId;
  const tun = state.tunnels.find(x => x.id === id);
  closeQuickSwitch(state);
  if (!tun) return;
  const changeLabel = patch.carrier !== undefined
    ? `carrier:${patch.carrier}`
    : `preset:${patch.preset || 'none'}`;
  state.cardBusyStage.set(id, t('wt.card.qs_applying', { change: changeLabel, name: tun.name }));
  renderTunnelCards(state);
  try {
    const payload = buildQuickSwitchPayload(tun, patch);
    await put<WatTunnel>(`wattunnel/tunnels/${id}`, payload);
    toast(t('wt.card.qs_applied', { name: tun.name, change: changeLabel }));
    state.cardBusyStage.delete(id);
    await loadAll(state);
  } catch (err) {
    state.cardBusyStage.delete(id);
    renderTunnelCards(state);
    fail(err);
    await loadAll(state).catch(() => {});
  }
}

// ---------- Create / Edit Modal Helpers ----------

function populateCarrierAndPresetOptions(state: TunnelState) {
  const carrierSel = $<HTMLSelectElement>('t-carrier');
  const prevCarrier = carrierSel.value;
  const carriers = state.capabilities?.carriers || [];
  carrierSel.innerHTML = `<option value="auto">${esc(t('wt.modal.carrier_auto'))}</option>`
    + carriers.map(c => `<option value="${esc(c.name)}">${esc(c.name)} — ${esc(c.category)} (${esc(c.stability)})</option>`).join('');
  if (prevCarrier && Array.from(carrierSel.options).some(o => o.value === prevCarrier)) carrierSel.value = prevCarrier;

  const presetSel = $<HTMLSelectElement>('t-preset');
  const prevPreset = presetSel.value;
  const presets = state.capabilities?.presets || ['rst-fast', 'cf', 'mci', 'irancell', 'blackout', 'low-churn', 'stealth', 'plain'];
  presetSel.innerHTML = `<option value="">${esc(t('wt.modal.preset_none'))}</option>`
    + presets.map(p => `<option value="${esc(p)}">${esc(p)}</option>`).join('');
  if (prevPreset && Array.from(presetSel.options).some(o => o.value === prevPreset)) presetSel.value = prevPreset;
}

function updateCarrierHints(state: TunnelState) {
  const carrierName = $<HTMLSelectElement>('t-carrier').value;
  const cap = state.capabilities?.carriers?.find(c => c.name === carrierName);
  const hint = $('t-carrier-hint');
  const revInput = $<HTMLInputElement>('t-reverse');
  const revHint = $('t-reverse-hint');
  if (cap) {
    hint.textContent = t('wt.modal.carrier_meta', { category: cap.category, stability: cap.stability, mtu: cap.default_mtu }) + ' · ' + cap.description;
    if (!cap.supports_reverse) {
      revInput.checked = false;
      revInput.disabled = true;
      revHint.textContent = t('wt.modal.reverse_unsupported');
    } else {
      revInput.disabled = false;
      revHint.textContent = t('wt.modal.reverse_hint');
    }
  } else {
    hint.textContent = '';
    revInput.disabled = false;
    revHint.textContent = t('wt.modal.reverse_hint');
  }
}

function populateNodeDropdowns(state: TunnelState, purpose: 'edge_traffic' | 'mgmt', presetEntry?: number, presetExit?: number) {
  const entrySel = $<HTMLSelectElement>('t-entry');
  const exitSel = $<HTMLSelectElement>('t-exit');
  const isMgmt = purpose === 'mgmt';
  const enabledNodes = state.nodes.filter(n =>
    (n.enabled && (n.local || n.joined)) ||
    (presetEntry !== undefined && n.id === presetEntry) ||
    (presetExit !== undefined && n.id === presetExit),
  );

  $('t-mgmt-entry-hint').hidden = !isMgmt;
  $('t-bond-row').hidden = isMgmt;
  $('t-mtu-field').hidden = isMgmt;

  if (isMgmt) {
    entrySel.innerHTML = `<option value="0">${esc(t('wt.panel_host'))}</option>`;
    entrySel.value = '0';
    entrySel.disabled = true;

    const remoteNodes = enabledNodes.filter(n => !n.local);
    exitSel.innerHTML = remoteNodes.length
      ? remoteNodes.map(n => `<option value="${n.id}">${esc(n.name)} (${esc(n.addr)})</option>`).join('')
      : `<option value="">${esc(t('wt.modal.no_nodes'))}</option>`;
    exitSel.disabled = !!state.editingTunnel;
    if (presetExit && Array.from(exitSel.options).some(o => o.value === String(presetExit))) {
      exitSel.value = String(presetExit);
    }
    return;
  }

  entrySel.disabled = !!state.editingTunnel;
  exitSel.disabled = !!state.editingTunnel;

  const buildGrouped = (primary: NodeSummary[], secondary: NodeSummary[]) => {
    if (!primary.length && !secondary.length) {
      return `<option value="">${esc(t('wt.modal.no_nodes'))}</option>`;
    }
    const opt = (n: NodeSummary) => `<option value="${n.id}">${esc(n.local ? `${n.name} (${t('wt.panel_host')})` : `${n.name} (${n.addr})`)}</option>`;
    let html = '';
    if (primary.length) html += `<optgroup label="${esc(t('wt.modal.group_eligible'))}">${primary.map(opt).join('')}</optgroup>`;
    if (secondary.length) html += `<optgroup label="${esc(t('wt.modal.group_other'))}">${secondary.map(opt).join('')}</optgroup>`;
    return html;
  };

  const entryPrimary = enabledNodes.filter(n => n.wt_entry || n.local);
  const entryOther = enabledNodes.filter(n => !n.wt_entry && !n.local);
  entrySel.innerHTML = buildGrouped(entryPrimary, entryOther);

  const exitPrimary = enabledNodes.filter(n => n.wt_exit);
  const exitOther = enabledNodes.filter(n => !n.wt_exit);
  exitSel.innerHTML = buildGrouped(exitPrimary, exitOther);

  if (presetEntry && Array.from(entrySel.options).some(o => o.value === String(presetEntry))) {
    entrySel.value = String(presetEntry);
  }
  if (presetExit && Array.from(exitSel.options).some(o => o.value === String(presetExit))) {
    exitSel.value = String(presetExit);
  } else if (exitSel.value === entrySel.value) {
    const diff = Array.from(exitSel.options).find(o => o.value && o.value !== entrySel.value);
    if (diff) exitSel.value = diff.value;
  }
}

const field = (id: string) => $<HTMLInputElement>(id);

function updateExitFields() {
  const edge = $<HTMLSelectElement>('t-purpose').value === 'edge_traffic';
  const external = edge && field('t-external').checked;
  $('t-mode-row').hidden = !edge;
  $('t-exit-row').hidden = external;
  $('t-external-fields').hidden = !external;
  $('t-ipv6-row').hidden = !edge;
  $('t-subnet-row').hidden = !edge || !field('t-ipv6').checked;
}

function clearCredentials() {
  field('t-uri').value = '';
  delete field('t-uri').dataset.parsed;
  field('t-psk').value = '';
}

async function parseImport(state: TunnelState) {
  const uri = field('t-uri').value.trim();
  if (!/^wat1:/i.test(uri)) throw new Error(t('wt.modal.invalid_uri'));
  // An import error may contain a credential. Never echo the server response.
  const parsed = await parseWatURI(uri).catch(() => { throw new Error(t('wt.modal.invalid_uri')); });
  if (field('t-uri').value.trim() !== uri || $('t-external-fields').hidden) return;
  const endpoint = parsed.external_endpoint || parsed.endpoint;
  if (!endpoint) throw new Error(t('wt.modal.invalid_uri'));
  field('t-endpoint').value = endpoint;
  field('t-wg-pub').value = parsed.external_wg_pub || parsed.wg_pub || '';
  field('t-sni').value = parsed.sni || '';
  field('t-host').value = parsed.host || '';
  field('t-path').value = parsed.path || '';
  field('t-fp').value = parsed.fingerprint || '';
  field('t-fakesni').value = parsed.fake_sni || '';
  if (parsed.carrier) {
    const select = $<HTMLSelectElement>('t-carrier');
    if (!Array.from(select.options).some(o => o.value === parsed.carrier)) {
      select.add(new Option(parsed.carrier, parsed.carrier));
    }
    select.value = parsed.carrier;
  }
  field('t-reverse').checked = !!(parsed.reverse_mode ?? parsed.reverse);
  field('t-port').value = parsed.transport_port ? String(parsed.transport_port) : '';
  updateCarrierHints(state);
  $<HTMLDetailsElement>('t-adv-details').open = true;
  field('t-uri').dataset.parsed = 'true';
  toast(t('wt.modal.parsed'));
}

function setEditorMode(editing: boolean) {
  for (const [id, key] of [
    ['t-modal-title', editing ? 'wt.modal.edit_title' : 'wt.modal.create_title'],
    ['t-save', editing ? 'wt.modal.save_edit' : 'wt.modal.save_create'],
  ]) {
    $(id).dataset.i18n = key;
    $(id).textContent = t(key);
  }
  $('t-purpose-lock').hidden = !editing;
  $<HTMLSelectElement>('t-purpose').disabled = editing;
  field('t-external').disabled = editing;
  field('t-managed').disabled = editing;
  if (editing) {
    $<HTMLSelectElement>('t-entry').disabled = true;
    $<HTMLSelectElement>('t-exit').disabled = true;
  }
}

export function openTunnelModal(state: TunnelState, tun: WatTunnel | null) {
  closeQuickSwitch(state);
  state.editingTunnel = tun;
  populateCarrierAndPresetOptions(state);

  setEditorMode(!!tun);
  $<HTMLInputElement>('t-enabled').checked = tun ? tun.enabled : true;
  $<HTMLInputElement>('t-name').value = tun ? tun.name : '';

  const purpose: 'edge_traffic' | 'mgmt' = tun ? tun.purpose : 'edge_traffic';
  const purposeSel = $<HTMLSelectElement>('t-purpose');
  purposeSel.value = purpose;

  populateNodeDropdowns(state, purpose, tun?.entry_node_id, tun?.exit_node_id);
  field('t-external').checked = tun?.exit_mode === 'external';
  field('t-managed').checked = !field('t-external').checked;
  field('t-endpoint').value = tun?.external_endpoint || '';
  field('t-wg-pub').value = tun?.external_wg_pub || (tun?.exit_mode === 'external' && tun.wg_exit_pub) || '';
  field('t-ipv6').checked = !!tun?.ipv6_enabled;
  field('t-subnet').value = tun?.ipv6_subnet || '';
  clearCredentials();
  updateExitFields();

  const carrierSel = $<HTMLSelectElement>('t-carrier');
  const cVal = tun?.carrier || 'auto';
  if (!Array.from(carrierSel.options).some(o => o.value === cVal)) {
    carrierSel.insertAdjacentHTML('beforeend', `<option value="${esc(cVal)}">${esc(cVal)}</option>`);
  }
  carrierSel.value = cVal;
  updateCarrierHints(state);

  const adv = (tun?.advanced && typeof tun.advanced === 'object') ? tun.advanced : {};
  $<HTMLInputElement>('t-reverse').checked = !!tun?.reverse_mode;
  $<HTMLSelectElement>('t-bond').value = tun?.bond_mode || '';
  $<HTMLSelectElement>('t-preset').value = String(adv.preset || '');
  $<HTMLInputElement>('t-port').value = tun && tun.transport_port ? String(tun.transport_port) : '';
  $<HTMLInputElement>('t-mtu').value = String(tun?.wg_mtu || state.settings?.default_mtu || 1360);
  $<HTMLInputElement>('t-sni').value = String(adv.sni || '');
  $<HTMLInputElement>('t-host').value = String(adv.host || '');
  $<HTMLInputElement>('t-path').value = String(adv.path || '');
  $<HTMLInputElement>('t-fp').value = String(adv.fingerprint || '');
  $<HTMLInputElement>('t-fakesni').value = String(adv.fake_sni || '');

  const hasAdvanced = !!(tun && (tun.reverse_mode || tun.bond_mode || tun.transport_port || adv.preset || adv.sni || adv.host || adv.path || adv.fingerprint || adv.fake_sni));
  $<HTMLDetailsElement>('t-adv-details').open = hasAdvanced;

  const deployBox = $('t-deploy-box');
  if (tun && tun.deploy_stages && tun.deploy_stages.length > 0) {
    deployBox.innerHTML = renderDeployStagesHTML(tun.deploy_stages, tun.last_error || undefined);
    deployBox.hidden = false;
  } else {
    deployBox.innerHTML = '';
    deployBox.hidden = true;
  }

  openModal('m-tunnel');
}

export function bindQuickSwitch(state: TunnelState) {
  // Quick Switch Popover interactions
  $('wt-qs-pop').addEventListener('click', e => {
    const el = e.target as HTMLElement;
    const presetBtn = el.closest<HTMLElement>('[data-qs-preset]');
    if (presetBtn) {
      void applyQuickSwitch(state, { preset: presetBtn.getAttribute('data-qs-preset') || '' });
      return;
    }
    const carrierBtn = el.closest<HTMLElement>('[data-qs-carrier]');
    if (carrierBtn) {
      void applyQuickSwitch(state, { carrier: carrierBtn.getAttribute('data-qs-carrier') || 'auto' });
    }
  });
  document.addEventListener('click', e => {
    const pop = $('wt-qs-pop');
    if (pop.hidden) return;
    const el = e.target as HTMLElement;
    if (!pop.contains(el) && !el.closest('[data-wt-qswitch]')) closeQuickSwitch(state);
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && !$('wt-qs-pop').hidden) closeQuickSwitch(state);
  });
}

export function bindEditor(state: TunnelState) {
  const modal = $('m-tunnel');
  new MutationObserver(() => {
    if (modal.hidden) clearCredentials();
  }).observe(modal, { attributes: true, attributeFilter: ['hidden'] });
  $<HTMLSelectElement>('t-purpose').addEventListener('change', e => {
    const p = (e.currentTarget as HTMLSelectElement).value as 'edge_traffic' | 'mgmt';
    populateNodeDropdowns(state, p);
    updateExitFields();
  });
  for (const id of ['t-managed', 't-external', 't-ipv6']) {
    $(id).addEventListener('change', updateExitFields);
  }
  $('t-uri').addEventListener('input', () => {
    delete field('t-uri').dataset.parsed;
    field('t-psk').value = '';
  });
  $('t-psk').addEventListener('input', () => { field('t-uri').value = ''; });
  $('t-parse').addEventListener('click', e => {
    void busy(e.currentTarget as HTMLElement, () => parseImport(state)).catch(fail);
  });

  $<HTMLSelectElement>('t-carrier').addEventListener('change', () => updateCarrierHints(state));

  $('t-save').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const name = $<HTMLInputElement>('t-name').value.trim();
    if (!name) throw new Error(t('wt.modal.err_name_required'));

    const purpose = $<HTMLSelectElement>('t-purpose').value as 'edge_traffic' | 'mgmt';
    const entryId = purpose === 'mgmt' ? 0 : Number($<HTMLSelectElement>('t-entry').value);
    const external = purpose === 'edge_traffic' && field('t-external').checked;
    const exitId = external ? 0 : Number($<HTMLSelectElement>('t-exit').value);
    if (external && field('t-uri').value.trim() && !field('t-uri').dataset.parsed) {
      // Let the operator review imported overrides before provisioning.
      await parseImport(state);
      return;
    }
    if (external && !field('t-endpoint').value.trim()) throw new Error(t('wt.modal.endpoint_required'));
    if (external && field('t-enabled').checked && !field('t-wg-pub').value.trim()) {
      throw new Error(t('wt.modal.peer_required'));
    }

    if (purpose === 'mgmt') {
      if (!exitId || exitId < 1) throw new Error(t('wt.modal.err_nodes_required'));
    } else {
      if (!entryId || (!external && (!exitId || entryId === exitId))) throw new Error(t('wt.modal.err_nodes_required'));
    }

    const mtu = Number($<HTMLInputElement>('t-mtu').value || 1360);
    if (purpose === 'edge_traffic' && (mtu < 1280 || mtu > 1420)) {
      throw new Error(t('wt.modal.err_mtu_range'));
    }

    const nm = state.nodeMap();
    const entryNode = nm.get(entryId);
    const exitNode = external ? undefined : nm.get(exitId);
    const needsAutoRole = purpose === 'edge_traffic' && !!(
      (entryNode && !entryNode.local && !entryNode.wt_entry) ||
      (exitNode && !exitNode.local && !exitNode.wt_exit)
    );

    const payload = buildTunnelPayload({
      name,
      enabled: $<HTMLInputElement>('t-enabled').checked,
      purpose,
      entry_node_id: entryId,
      exit_node_id: exitId,
      exit_mode: external ? 'external' : 'managed',
      external_endpoint: field('t-endpoint').value,
      external_wg_pub: field('t-wg-pub').value,
      wat1_uri: field('t-uri').value,
      psk: field('t-psk').value,
      ipv6_enabled: field('t-ipv6').checked,
      ipv6_subnet: field('t-subnet').value,
      carrier: $<HTMLSelectElement>('t-carrier').value || 'auto',
      reverse_mode: $<HTMLInputElement>('t-reverse').checked,
      bond_mode: $<HTMLSelectElement>('t-bond').value,
      transport_port: Number($<HTMLInputElement>('t-port').value || 0),
      wg_mtu: mtu,
      preset: $<HTMLSelectElement>('t-preset').value,
      sni: $<HTMLInputElement>('t-sni').value,
      host: $<HTMLInputElement>('t-host').value,
      path: $<HTMLInputElement>('t-path').value,
      fingerprint: $<HTMLInputElement>('t-fp').value,
      fake_sni: $<HTMLInputElement>('t-fakesni').value,
      auto_enable_roles: needsAutoRole,
    }, state.editingTunnel?.advanced ?? undefined);

    const deployBox = $('t-deploy-box');
    deployBox.hidden = false;
    deployBox.innerHTML = `<div class="callout">${icon('i-refresh', 'icon-16')}<div>${esc(t('wt.modal.provisioning'))}</div></div>`;

    try {
      const res = state.editingTunnel
        ? await put<WatTunnel>(`wattunnel/tunnels/${state.editingTunnel.id}`, payload)
        : await post<WatTunnel>('wattunnel/tunnels', payload);
      if (res.deploy_stages && res.deploy_stages.length > 0) {
        deployBox.innerHTML = renderDeployStagesHTML(res.deploy_stages);
      } else {
        deployBox.hidden = true;
      }
      toast(t(state.editingTunnel ? 'wt.modal.toast_updated' : 'wt.modal.toast_created', { name: res.name }));
      state.editingTunnel = res;
      setEditorMode(true);
      clearCredentials();
      field('t-subnet').value = res.ipv6_subnet || '';
      await loadAll(state);
    } catch (err) {
      if (payload.wat1_uri) err = new Error(t('wt.modal.import_failed'));
      if (err instanceof ApiError && Array.isArray(err.data?.deploy_stages) && err.data.deploy_stages.length > 0) {
        deployBox.innerHTML = renderDeployStagesHTML(err.data.deploy_stages, err.message);
      } else {
        deployBox.innerHTML = `<div class="callout err">${icon('i-alert', 'icon-16')}<div><div class="mono" dir="ltr">${esc(err instanceof Error ? err.message : String(err))}</div></div></div>`;
      }
      fail(err);
      await loadAll(state).catch(() => {});
    }
  }).catch(fail));
}
