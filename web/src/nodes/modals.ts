import { $, busy, closeModals, copyText, esc, fail, icon, openModal, post, put, toast } from '../common';
import type { NodeCards } from './cards';
import { inp, isGREConfigured, isGREMode, portText, sel, tr, wtText } from './format';
import type { Node } from './types';

export function mountEditor(cards: NodeCards, openWTModal: (node: Node) => void, openGREModal: (node: Node, mode?: 'gre4' | 'gre6') => void) {
  const { load, nodeById, isOnline } = cards;

  // ---- editor (#m-node) ----
  let self: Node | null = null, pool: string[] = [], joinDone = false;
  function poolVis() { $('n-pool-row').hidden = !inp('n-l4').checked; }
  function dnsVis() { $('n-preferred-edge-row').hidden = !inp('n-dns').checked; }
  function populatePreferredEdge(selectedId: number) {
    const select = sel('n-preferred-edge');
    const edges = cards.nodes.filter(x => x.l7 || x.l4);
    const opts = ['<option value="0">' + esc(tr('nodes.preferred_edge_default', 'Default (Group routing / Round-Robin)')) + '</option>'];
    let hasSelected = selectedId === 0;
    for (const edge of edges) {
      if (edge.id === selectedId) hasSelected = true;
      let statusNote = '';
      if (!edge.enabled) statusNote = tr('common.disabled', 'Disabled');
      else if (edge.drain) statusNote = tr('nodes.filter_drain', 'Draining');
      else if (!isOnline(edge)) statusNote = tr('common.offline', 'Offline');
      const label = edge.name + ' (' + edge.addr + ')' + (statusNote ? ' — ' + statusNote : '');
      opts.push('<option value="' + edge.id + '">' + esc(label) + '</option>');
    }
    if (!hasSelected && selectedId > 0) {
      opts.push('<option value="' + selectedId + '">' + esc(tr('nodes.preferred_edge_not_found', '#{id} (not found)', { id: selectedId })) + '</option>');
    }
    select.innerHTML = opts.join('');
    select.value = String(selectedId || 0);
  }
  function labelWT() {
    document.querySelectorAll<HTMLElement>('[data-wt-fa]').forEach(el => {
      el.dataset.wtEn ??= el.textContent || '';
      el.textContent = wtText(el.dataset.wtEn, el.dataset.wtFa!);
    });
  }
  labelWT();
  window.addEventListener('dns-ui:lang', () => {
    labelWT();
    if (!$('m-node').hidden) mgmtVis();
  });

  function mgmtVis() {
    const isLocal = !!(self && self.local);
    const mode = sel('n-mgmt-mode').value;
    const isGRE = !isLocal && isGREMode(mode);
    $('n-advanced').hidden = isLocal;
    $('n-mgmt-mode-row').hidden = isLocal;
    $('n-mgmt-addr-row').hidden = isLocal;
    $('n-mgmt-xray-row').hidden = isLocal || mode !== 'xray';
    $('n-mgmt-gre-row').hidden = !isGRE;
    const activeWT = self?.mgmt_mode === 'wattunnel';
    sel('n-mgmt-mode').disabled = activeWT;
    inp('n-addr').disabled = isLocal || activeWT;
    $('n-mgmt-wt-row').hidden = isLocal || mode !== 'wattunnel';
    $('n-open-wt').hidden = !self;
    $('n-mgmt-wt-text').textContent = activeWT
      ? wtText('Disconnect in the wizard to verify fallback before changing the management path or address.', 'پیش از تغییر مسیر مدیریت یا آدرس، تونل را در راهنما قطع کنید تا مسیر جایگزین بررسی شود.')
      : self?.enabled && self.joined
        ? wtText('Verify and switch management in six stages. The wizard uses the saved node settings.', 'مسیر مدیریت در شش مرحله با تنظیمات ذخیره‌شده نود بررسی و تغییر می‌کند.')
        : wtText('Save, enable and join the node via Direct or Xray first.', 'ابتدا نود را با مسیر مستقیم یا Xray ذخیره، فعال و متصل کنید.');
    if (isGRE) {
      const openBtn = $<HTMLButtonElement>('n-open-gre');
      if (self) {
        $('n-mgmt-gre-text').textContent = tr('nodes.mgmt_gre_callout', "GRE tunnels are provisioned via a safe 6-stage verification & cutover wizard with automatic dead-man's-switch rollback so you never lose management access.");
        openBtn.hidden = false;
      } else {
        $('n-mgmt-gre-text').textContent = tr('nodes.mgmt_gre_callout_new', 'Save and join this node using Direct or Xray first, then open the GRE Tunnel wizard to safely verify and cut over.');
        openBtn.hidden = true;
      }
    }
  }
  function drawPool() {
    $('n-pool').innerHTML = pool.filter(p => !self || self.detected.indexOf(p) < 0).map(p => '<span class="dtag" style="background:color-mix(in srgb,var(--s3) 14%,transparent);color:var(--s3)">' + esc(p) + '<button type="button" data-rmp="' + esc(p) + '" aria-label="Remove">' + icon('i-x', 'icon-14') + '</button></span>').join('');
  }
  function drawDetected() {
    const n = self;
    if (!n || !n.detected.length) { $('n-detected').innerHTML = ''; return; }
    $('n-detected').innerHTML = '<div class="det-h">Addresses found on ' + (n.local ? 'this server' : esc(n.name)) + '. Tick the ones to use as pool IPs.</div><div class="det">'
      + n.detected.map(ip => {
        const isMain = ip === n.addr, use = n.pool_use[ip] || [], on = pool.indexOf(ip) > -1, locked = use.length > 0;
        const note = locked ? icon('i-lock', 'icon-14') + ' used by ' + use.length + ' group' + (use.length > 1 ? 's' : '') : on ? (isMain ? 'main address, pool IP' : 'pool IP, no groups yet') : (isMain ? 'main address' : 'unused');
        return '<div class="det-ip"><label' + (locked ? ' title="Move or delete the groups using it first"' : '') + '><input type="checkbox" data-pip="' + esc(ip) + '"' + (on ? ' checked' : '') + (locked ? ' disabled' : '') + '>' + esc(ip) + '<small>' + note + '</small></label>'
          + (use.length ? '<div class="det-use">' + use.map(u => '<div><b>' + esc(u.group) + '</b><span>' + u.ports.map(p => '<i>' + portText(p) + '</i>').join('') + '</span></div>').join('') + '</div>' : '')
          + '</div>';
      }).join('') + '</div>';
  }
  function isValidIPv4(s: string): boolean {
    const parts = s.split('.');
    if (parts.length !== 4) return false;
    return parts.every(p => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
  }
  function isValidPoolEntry(s: string): boolean {
    const slash = s.indexOf('/');
    if (slash < 0) return isValidIPv4(s);
    const ip = s.slice(0, slash);
    const prefixStr = s.slice(slash + 1);
    if (!isValidIPv4(ip) || !/^\d{1,2}$/.test(prefixStr)) return false;
    const prefix = Number(prefixStr);
    return prefix >= 26 && prefix <= 32;
  }
  function commitPool(txt: string): boolean {
    const tokens = txt.split(/[\s,]+/).filter(Boolean);
    for (const tok of tokens) {
      if (!isValidPoolEntry(tok)) {
        toast(tr('nodes.pool_invalid_entry', 'Invalid IPv4 address or CIDR (/26–/32): {value}', { value: tok }), 'err');
        return false;
      }
    }
    tokens.forEach(ip => { if (pool.indexOf(ip) < 0) pool.push(ip); });
    drawPool();
    return true;
  }
  inp('n-pool-q').addEventListener('keydown', e => {
    const el = e.target as HTMLInputElement;
    if (e.key === ' ' || e.key === 'Enter' || e.key === ',') { e.preventDefault(); if (commitPool(el.value)) el.value = ''; }
    else if (e.key === 'Backspace' && !el.value) {
      for (let i = pool.length - 1; i >= 0; i--) {
        const ip = pool[i];
        const isDetected = !!(self && self.detected.indexOf(ip) > -1);
        const isLocked = !!(self && self.pool_use[ip] && self.pool_use[ip].length > 0);
        if (!isDetected && !isLocked) { pool.splice(i, 1); drawPool(); break; }
      }
    }
  });
  inp('n-pool-q').addEventListener('blur', e => { const el = e.target as HTMLInputElement; if (el.value.trim() && commitPool(el.value)) { el.value = ''; } });
  $('poolbox').addEventListener('click', e => { if (!(e.target as HTMLElement).closest('button')) inp('n-pool-q').focus(); });
  $('n-detected').addEventListener('change', e => {
    const el = e.target as HTMLInputElement, ip = el.getAttribute('data-pip'); if (!ip) return;
    const i = pool.indexOf(ip);
    if (el.checked && i < 0) pool.push(ip);
    if (!el.checked && i > -1) pool.splice(i, 1);
    drawDetected();
  });
  function showCmd(cmd: string, hint?: string, docker?: string) {
    $('n-cmd-t').textContent = cmd; $('n-cmd-row').hidden = !cmd;
    $('n-cmd-h').textContent = hint || 'Run on the node as root. The token is valid for 30 minutes.';
    $('n-dcmd-t').textContent = docker || ''; $('n-dcmd-row').hidden = !docker;
  }
  const advanced = $<HTMLDetailsElement>('n-advanced');
  const settings = Array.from(advanced.querySelectorAll('input'));
  function fill(n: Node | null) {
    advanced.open = false;
    sel('n-protocol').value = n?.mgmt_settings?.protocol || 'auto';
    settings.forEach(el => { el.value = String(n?.mgmt_settings?.[el.id.slice(2)] || el.defaultValue); });
    self = n;
    joinDone = false;
    $('n-title').textContent = n ? 'Edit ' + n.name : tr('nodes.add_node', 'Add node');
    inp('n-on').checked = n ? n.enabled : true;
    inp('n-drain').checked = n ? !!n.drain : false;
    inp('n-name').value = n ? n.name : ''; inp('n-addr').value = n ? n.addr : '';
    inp('n-port').value = String(n && n.api_port ? n.api_port : 2097);
    sel('n-mgmt-mode').value = n?.mgmt_mode || 'direct';
    inp('n-mgmt-xray-tag').value = n && n.mgmt_xray_tag ? n.mgmt_xray_tag : '';
    inp('n-mgmt-addr').value = n && n.mgmt_addr ? n.mgmt_addr : '';
    inp('n-mgmt-port').value = n && n.mgmt_port ? String(n.mgmt_port) : '';
    inp('n-l7').checked = n ? n.l7 : true; inp('n-l4').checked = n ? n.l4 : false;
    inp('n-dns').checked = n ? !!n.dns : false; inp('n-xray').checked = n ? !!n.xray : false;
    inp('n-wt-entry').checked = !!n?.wt_entry;
    inp('n-wt-exit').checked = !!n?.wt_exit;
    // Always show #n-dns-row (including for n.local) so admins can toggle Pure Control Plane mode.
    $('n-dns-row').hidden = false;
    $('n-dns-hint').textContent = n && n.local
      ? wtText('Runs the Panel DNS server here. Uncheck all roles for Pure Control Plane mode.', 'سرویس DNS پنل را اینجا اجرا می‌کند. برای حالت فقط مدیریت، همه نقش‌ها را غیرفعال کنید.')
      : 'Runs an independent Secondary DNS server on port 53 (UDP/TCP) synced from this panel. Survives panel restarts and sends query logs back.';
    pool = n ? n.pool.slice() : [];
    inp('n-name').disabled = !!n?.local;
    $('n-port-row').hidden = !!(n && (n.local || n.joined));
    inp('n-on').closest('.frow')!.toggleAttribute('hidden', !!(n && n.local));
    $('n-token').hidden = !(n && !n.local);
    $('n-save').textContent = n ? tr('common.save', 'Save') : 'Save and show install command';
    showCmd('');
    populatePreferredEdge(n?.preferred_edge_id || 0);
    drawPool(); drawDetected(); poolVis(); dnsVis(); mgmtVis();
  }
  inp('n-l4').addEventListener('change', poolVis);
  inp('n-dns').addEventListener('change', dnsVis);
  sel('n-mgmt-mode').addEventListener('change', mgmtVis);
  $('n-open-wt').addEventListener('click', () => { if (self) openWTModal(self); });
  $('n-open-gre').addEventListener('click', () => {
    if (!self) return;
    const target = self;
    const want = sel('n-mgmt-mode').value;
    const pref: 'gre4' | 'gre6' = want === 'gre6' ? 'gre6' : 'gre4';
    $('m-node').hidden = true;
    openGREModal(target, pref);
  });
  $('n-copy').addEventListener('click', () => {
    copyText($('n-cmd-t').textContent || '').then(() => toast('Install command copied'), () => toast('Select the command and copy it', 'err'));
  });
  $('n-dcopy').addEventListener('click', () => {
    copyText($('n-dcmd-t').textContent || '').then(() => toast('Docker command copied'), () => toast('Select the command and copy it', 'err'));
  });
  $('n-save').addEventListener('click', e => {
    if (joinDone) { joinDone = false; closeModals(); return; }
    busy(e.currentTarget as HTMLElement, async () => {
      const pending = inp('n-pool-q').value.trim(); if (pending) { if (!commitPool(pending)) return; inp('n-pool-q').value = ''; }
      const invalid = settings.find(el => !el.validity.valid);
      if (invalid && !self?.local) { advanced.open = true; invalid.reportValidity(); return; }
      const mgmtMode = sel('n-mgmt-mode').value || 'direct';
      if (mgmtMode === 'wattunnel' && self?.mgmt_mode !== 'wattunnel') {
        if (self?.enabled && self.joined) openWTModal(self);
        else toast($('n-mgmt-wt-text').textContent!, 'err');
        return;
      }
      if (!self?.local && isGREMode(mgmtMode)) {
        const hasMatchingGRE = !!(self && isGREConfigured(self.mgmt_gre) && (self.mgmt_gre?.mode || '').toLowerCase() === mgmtMode);
        if (!hasMatchingGRE) {
          if (self) {
            const target = self;
            toast(tr('nodes.mgmt_gre_save_guide', 'Use the GRE Tunnel wizard to verify and activate {mode} safely.', { mode: mgmtMode.toUpperCase() }));
            $('m-node').hidden = true;
            openGREModal(target, mgmtMode);
          } else {
            toast(tr('nodes.mgmt_gre_callout_new', 'Save and join this node using Direct or Xray first, then open the GRE Tunnel wizard to safely verify and cut over.'), 'err');
          }
          return;
        }
      }
      const mgmtPortVal = parseInt(inp('n-mgmt-port').value.trim(), 10);
      const prefEdgeVal = inp('n-dns').checked ? (parseInt(sel('n-preferred-edge').value, 10) || 0) : 0;
      const body = {
        name: inp('n-name').value,
        addr: inp('n-addr').value,
        enabled: inp('n-on').checked,
        drain: inp('n-drain').checked,
        l7: inp('n-l7').checked,
        l4: inp('n-l4').checked,
        dns: inp('n-dns').checked,
        xray: inp('n-xray').checked,
        wt_entry: inp('n-wt-entry').checked,
        wt_exit: inp('n-wt-exit').checked,
        pool,
        preferred_edge_id: prefEdgeVal,
        ...(self?.edge_overrides ? { edge_overrides: self.edge_overrides } : {}),
        api_port: +inp('n-port').value || 2097,
        mgmt_addr: inp('n-mgmt-addr').value.trim(),
        mgmt_port: Number.isFinite(mgmtPortVal) && mgmtPortVal > 0 ? mgmtPortVal : 0,
        mgmt_settings: { protocol: sel('n-protocol').value, ...Object.fromEntries(settings.map(el => [el.id.slice(2), el.valueAsNumber])) },
        mgmt_mode: mgmtMode,
        mgmt_xray_tag: mgmtMode === 'xray' ? inp('n-mgmt-xray-tag').value.trim() : '',
        ...(self?.mgmt_gre && isGREConfigured(self.mgmt_gre) ? { mgmt_gre: self.mgmt_gre } : {}),
      };
      if (self) {
        await put('nodes/' + self.id, body);
        closeModals(); toast((body.name || self.name) + ' saved'); await load();
      } else {
        const n = await post<Node>('nodes', body);
        await load();
        self = nodeById(n.id) || n;
        $('n-title').textContent = 'Install ' + n.name;
        showCmd(n.install || '', undefined, n.install_docker);
        $('n-save').textContent = 'Done';
        $('n-token').hidden = false;
        joinDone = true;
      }
    }).catch(fail);
  });
  $('n-token').addEventListener('click', e => {
    if (!self) return;
    const cur = self;
    busy(e.currentTarget as HTMLElement, async () => {
      const r = await post<{ install: string; install_docker: string }>('nodes/' + cur.id + '/token');
      showCmd(r.install, cur.joined ? 'Running this on another server replaces ' + cur.name + '. The token is valid for 30 minutes.' : undefined, r.install_docker);
    }).catch(fail);
  });

  function removePoolEntry(ip: string) {
    pool.splice(pool.indexOf(ip), 1);
    drawPool();
  }

  function returnFromTunnel(node: Node, mode?: string) {
    self = mode === undefined ? node : { ...node, mgmt_mode: mode };
    sel('n-mgmt-mode').value = self.mgmt_mode || 'direct';
    mgmtVis();
    openModal('m-node');
  }

  return { fill, removePoolEntry, mgmtVis, returnFromTunnel };
}
