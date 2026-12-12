import { $, ago, busy, clock, closeModals, confirmBox, del, duration, esc, fail, flag, get, icon, openModal, post, put, start, toast } from '../common';

interface XrayStatus {
  installed: boolean; version: string; running: boolean; pid: number; started: number;
  error?: string; active_tag: string; tun_name: string; tun_up: boolean; socks_addr: string; restarts: number;
}
interface XrayNode {
  id: number; name: string; local: boolean; addr: string; cc: string; online: boolean;
  status?: XrayStatus;
}
interface NodeDelay {
  id: string; tag: string; ok: boolean; delay_ms: number; error?: string;
}
interface Outbound {
  id: string; tag: string; name: string; enabled: boolean; priority: number; source: string;
  uri?: string; raw_json: any; protocol: string; address: string; port: number;
  delay_ms: number; last_check: number; last_error?: string;
}
interface Subscription {
  id: string; name: string; url: string; enabled: boolean; interval_h: number;
  last_sync: number; last_count: number; last_error?: string;
}
interface XraySettings {
  enabled: boolean; mirror_url: string; tun_name: string; tun_addr: string; tun_mtu: number;
  socks_port: number; active_tag: string; failover: boolean; failover_interval_sec: number;
  failover_test_url: string; kill_switch: boolean; log_level: string;
  outbounds: Outbound[]; subscriptions: Subscription[];
}
interface XrayState {
  status: XrayStatus;
  settings: XraySettings;
  nodes?: XrayNode[];
  node_delays?: Record<string, Record<string, NodeDelay>>;
}
interface Release { tag: string; name: string; published_at: string; prerelease: boolean; asset_name: string; size: number }

const SETTINGS_IDS = ['v-mirror', 's-tun', 's-addr', 's-mtu', 's-socks', 's-testurl', 's-fi', 's-log', 's-failover', 's-kill'];

start(async () => {
  let state: XrayState | null = null;
  let editOb: Outbound | null = null;
  let obTab: 'uri' | 'json' = 'uri';
  let settingsDirty = false;
  let settingsLoaded = false;

  for (const id of SETTINGS_IDS) {
    const el = $(id);
    if (el) {
      el.addEventListener('input', () => { settingsDirty = true; });
      el.addEventListener('change', () => { settingsDirty = true; });
    }
  }

  const nodeLabel = (n: XrayNode) => n.local ? 'This server' : n.name;
  function nodeLabelById(idStr: string): string {
    const found = (state?.nodes || []).find(n => String(n.id) === idStr);
    return found ? nodeLabel(found) : ('Node #' + idStr);
  }

  function delayBadge(o: Outbound): string {
    const nd = state?.node_delays;
    if (nd && Object.keys(nd).length > 0) {
      const seen = new Set<string>();
      const orderedIds: string[] = [];
      for (const n of (state?.nodes || [])) {
        const key = String(n.id);
        if (nd[key]) { orderedIds.push(key); seen.add(key); }
      }
      for (const key of Object.keys(nd)) {
        if (!seen.has(key)) orderedIds.push(key);
      }
      const chips: string[] = [];
      for (const nid of orderedIds) {
        const res = nd[nid]?.[o.tag];
        if (!res) continue;
        const lbl = esc(nodeLabelById(nid));
        if (res.ok && res.delay_ms > 0) {
          chips.push('<span class="x-delay ok">' + lbl + ': ' + res.delay_ms + 'ms</span>');
        } else if (!res.ok || res.delay_ms < 0) {
          chips.push('<span class="x-delay bad" title="' + esc(res.error || 'Failed') + '">' + lbl + ': Fail</span>');
        } else {
          chips.push('<span class="x-delay none">' + lbl + ': -</span>');
        }
      }
      if (chips.length > 0) return '<div class="x-delays">' + chips.join('') + '</div>';
    }
    if (o.delay_ms > 0) return '<span class="x-delay ok">' + o.delay_ms + ' ms</span>';
    if (o.delay_ms < 0) return '<span class="x-delay bad" title="' + esc(o.last_error || 'Failed') + '">Fail</span>';
    return '<span class="x-delay none">-</span>';
  }

  function renderFleet(nodes: XrayNode[]) {
    $('x-nodes-rows').innerHTML = nodes.length ? nodes.map(n => {
      const nst = n.status;
      let stBadge: string;
      if (!n.online) {
        stBadge = '<span class="pill pill--error"><span class="dot dot--error"></span>Offline</span>';
      } else if (nst && nst.running) {
        stBadge = '<span class="pill pill--ok"><span class="dot dot--ok dot--live"></span>Running</span>'
          + (nst.tun_up ? ' <span class="badge ok">TUN</span>' : '');
      } else {
        stBadge = '<span class="pill pill--off"><span class="dot dot--off"></span>Stopped</span>';
      }
      const ver = !n.online ? '-' : (nst && nst.installed ? (nst.version || 'installed') : 'Not installed');
      const actTag = (nst && nst.active_tag) ? esc(nst.active_tag) : '-';
      const errText = (nst && nst.error) ? nst.error : '';
      return '<tr>'
        + '<td><div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">'
        + (!n.local && n.cc ? flag(n.cc) : '')
        + '<b>' + esc(nodeLabel(n)) + '</b>'
        + (n.local ? '<span class="badge">panel</span>' : '')
        + (!n.local && n.addr ? '<span class="mono" style="font-size:11.5px;color:var(--text-3)">' + esc(n.addr) + '</span>' : '')
        + '</div></td>'
        + '<td>' + stBadge + '</td>'
        + '<td class="mono">' + esc(ver) + '</td>'
        + '<td class="mono">' + actTag + '</td>'
        + '<td>' + (errText ? '<div class="x-node-err" title="' + esc(errText) + '">' + esc(errText) + '</div>' : '<span class="muted">-</span>') + '</td>'
        + '<td class="r">'
        + '<button class="icon-btn" data-xnode-restart="' + n.id + '" title="Restart Xray on ' + esc(nodeLabel(n)) + '"' + (n.online ? '' : ' disabled') + '>' + icon('i-refresh', 'icon-15') + '</button>'
        + '<button class="icon-btn" data-xnode-logs="' + n.id + '" title="View logs from ' + esc(nodeLabel(n)) + '"' + (n.online ? '' : ' disabled') + '>' + icon('i-terminal', 'icon-15') + '</button>'
        + '</td></tr>';
    }).join('') : '<tr><td colspan="6" class="empty">No Xray-enabled nodes. Enable Xray-core on a node in the Nodes page.</td></tr>';

    const testSel = $<HTMLSelectElement>('x-test-node');
    const prevTest = testSel.value || 'all';
    testSel.innerHTML = '<option value="all">All Xray nodes</option>'
      + nodes.map(n => '<option value="' + (n.local ? 'local' : String(n.id)) + '">' + esc(nodeLabel(n)) + '</option>').join('');
    if (Array.from(testSel.options).some(o => o.value === prevTest)) testSel.value = prevTest;
    else testSel.value = 'all';

    const verNodeSel = $<HTMLSelectElement>('v-node');
    const prevVerNode = verNodeSel.value;
    const verOpts: string[] = [];
    if (!nodes.some(n => n.local)) {
      verOpts.push('<option value="local">This server</option>');
    }
    for (const n of nodes) {
      verOpts.push('<option value="' + (n.local ? 'local' : String(n.id)) + '">' + esc(nodeLabel(n)) + (!n.online && !n.local ? ' (offline)' : '') + '</option>');
    }
    verNodeSel.innerHTML = verOpts.join('');
    if (prevVerNode && Array.from(verNodeSel.options).some(o => o.value === prevVerNode)) {
      verNodeSel.value = prevVerNode;
    } else {
      verNodeSel.value = verNodeSel.options[0]?.value || 'local';
    }

    const logSel = $<HTMLSelectElement>('l-node');
    const prevLog = logSel.value;
    if (nodes.length > 0) {
      logSel.innerHTML = nodes.map(n => '<option value="' + n.id + '">' + esc(nodeLabel(n)) + '</option>').join('');
      if (prevLog && Array.from(logSel.options).some(o => o.value === prevLog)) {
        logSel.value = prevLog;
      } else {
        const localNode = nodes.find(n => n.local);
        logSel.value = String(localNode ? localNode.id : nodes[0].id);
      }
    } else {
      logSel.innerHTML = '<option value="local">This server</option>';
      logSel.value = 'local';
    }
  }

  function render() {
    if (!state) return;
    const { status: st, settings: s } = state;
    const up = st.running && st.started ? ' · ' + duration(Date.now() / 1000 - st.started) : '';
    $('st-run').innerHTML = st.running
      ? '<span class="dot dot--ok dot--live"></span>Running' + esc(up)
      : '<span class="dot dot--off"></span>Stopped';
    $('st-ver').textContent = st.installed ? (st.version || 'installed') : 'Not installed';
    $('st-act').textContent = st.active_tag || s.active_tag || '-';
    $('st-tun').innerHTML = (st.tun_up ? '<span class="dot dot--ok"></span>' : '<span class="dot dot--off"></span>') + esc(st.tun_name || s.tun_name);

    const errEl = $('st-err');
    if (st.error) { errEl.textContent = st.error; errEl.hidden = false; } else { errEl.hidden = true; }

    renderFleet(state.nodes || []);

    if (!settingsDirty || !settingsLoaded) {
      $<HTMLInputElement>('v-mirror').value = s.mirror_url || '';
      $<HTMLInputElement>('s-tun').value = s.tun_name || 'xray0';
      $<HTMLInputElement>('s-addr').value = s.tun_addr || '172.19.0.1/30';
      $<HTMLInputElement>('s-mtu').value = String(s.tun_mtu || 1500);
      $<HTMLInputElement>('s-socks').value = String(s.socks_port || 10808);
      $<HTMLInputElement>('s-testurl').value = s.failover_test_url || '';
      $<HTMLInputElement>('s-fi').value = String(s.failover_interval_sec || 60);
      $<HTMLSelectElement>('s-log').value = s.log_level || 'warning';
      $<HTMLInputElement>('s-failover').checked = !!s.failover;
      $<HTMLInputElement>('s-kill').checked = !!s.kill_switch;
      settingsLoaded = true;
    }

    const obs = s.outbounds || [];
    $('ob-rows').innerHTML = obs.length ? obs.map(o => {
      const isActive = st.active_tag === o.tag;
      return '<tr class="' + (o.enabled ? '' : 'off') + '">'
        + '<td><label class="switch"><input type="checkbox" data-ob-toggle="' + esc(o.id) + '" ' + (o.enabled ? 'checked' : '') + '><i></i></label></td>'
        + '<td><b>' + esc(o.name) + '</b>' + (isActive ? ' <span class="pill pill--ok" style="padding:1px 6px;font-size:11px">Active</span>' : '')
        + '<div class="mono" style="font-size:11.5px;color:var(--text-3)">' + esc(o.tag) + (o.source.startsWith('sub:') ? ' · sub' : '') + '</div></td>'
        + '<td><span class="tag">' + esc(o.protocol) + '</span></td>'
        + '<td class="mono">' + esc(o.address ? o.address + (o.port ? ':' + o.port : '') : '-') + '</td>'
        + '<td>' + delayBadge(o) + '</td>'
        + '<td class="mono">' + o.priority + '</td>'
        + '<td class="r">'
        + '<button class="icon-btn" data-ob-act="' + esc(o.id) + '" title="Set active">' + icon('i-zap', 'icon-15') + '</button>'
        + '<button class="icon-btn" data-ob-test="' + esc(o.id) + '" title="Test delay">' + icon('i-activity', 'icon-15') + '</button>'
        + '<button class="icon-btn" data-ob-edit="' + esc(o.id) + '" title="Edit">' + icon('i-edit', 'icon-15') + '</button>'
        + '<button class="icon-btn danger" data-ob-del="' + esc(o.id) + '" title="Delete">' + icon('i-trash', 'icon-15') + '</button>'
        + '</td></tr>';
    }).join('') : '<tr><td colspan="7" class="empty">No outbounds yet. Add a VLESS/VMess/Trojan/SS/WireGuard share link, raw JSON, or subscription.</td></tr>';

    const subs = s.subscriptions || [];
    $('sub-rows').innerHTML = subs.length ? subs.map(sub => '<tr>'
      + '<td><b>' + esc(sub.name) + '</b></td>'
      + '<td class="mono" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="' + esc(sub.url) + '">' + esc(sub.url) + '</td>'
      + '<td class="mono">' + (sub.interval_h > 0 ? sub.interval_h + ' h' : 'Manual') + '</td>'
      + '<td class="mono">' + sub.last_count + '</td>'
      + '<td>' + (sub.last_error ? '<span style="color:var(--error)" title="' + esc(sub.last_error) + '">Error</span>' : ago(sub.last_sync)) + '</td>'
      + '<td class="r">'
      + '<button class="icon-btn" data-sub-sync="' + esc(sub.id) + '" title="Sync now">' + icon('i-refresh', 'icon-15') + '</button>'
      + '<button class="icon-btn danger" data-sub-del="' + esc(sub.id) + '" title="Delete">' + icon('i-trash', 'icon-15') + '</button>'
      + '</td></tr>').join('') : '<tr><td colspan="6" class="empty">No subscriptions configured.</td></tr>';
  }

  async function load() {
    state = await get<XrayState>('xray');
    render();
  }

  async function loadLogs(forceScroll = false) {
    try {
      const nodeVal = $<HTMLSelectElement>('l-node').value;
      const path = nodeVal && nodeVal !== 'local'
        ? 'xray/nodes/' + encodeURIComponent(nodeVal) + '/logs?lines=200'
        : 'xray/logs';
      const r = await get<{ lines: { ts: number; line: string }[] }>(path);
      const el = $('x-logs');
      const atBottom = forceScroll || (el.scrollHeight - el.scrollTop - el.clientHeight < 30);
      el.textContent = r.lines && r.lines.length ? r.lines.map(l => clock(l.ts) + ' ' + l.line).join('\n') : 'No logs yet.';
      if (atBottom) el.scrollTop = el.scrollHeight;
    } catch { /* ignore */ }
  }

  function testNodeQuery(): string {
    const val = $<HTMLSelectElement>('x-test-node').value || 'all';
    return '?node_id=' + encodeURIComponent(val);
  }

  await load();
  await loadLogs(true);

  setInterval(() => {
    if ($<HTMLInputElement>('l-auto').checked) loadLogs();
  }, 4000);

  $('x-start').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    await post('xray/start'); toast('Xray started'); await load(); await loadLogs();
  }).catch(fail));
  $('x-restart').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    await post('xray/restart'); toast('Xray restarted'); await load(); await loadLogs();
  }).catch(fail));
  $('x-stop').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    await post('xray/stop'); toast('Xray stopped'); await load(); await loadLogs();
  }).catch(fail));

  $('v-refresh').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const mirror = $<HTMLInputElement>('v-mirror').value.trim();
    if (mirror !== (state?.settings.mirror_url || '')) {
      await put('xray/settings', { mirror_url: mirror });
    }
    const r = await get<{ current: string; releases: Release[] }>('xray/versions');
    const sel = $<HTMLSelectElement>('v-select');
    sel.innerHTML = '<option value="latest">latest</option>' + (r.releases || []).map(x =>
      '<option value="' + esc(x.tag) + '">' + esc(x.tag) + (x.tag === r.current ? ' (installed)' : '') + (x.prerelease ? ' [pre]' : '') + '</option>'
    ).join('');
    toast('Loaded ' + (r.releases?.length || 0) + ' Xray-core releases');
  }).catch(fail));

  $('v-install').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const version = $<HTMLSelectElement>('v-select').value || 'latest';
    const mirror = $<HTMLInputElement>('v-mirror').value.trim();
    const node_id = $<HTMLSelectElement>('v-node').value || 'local';
    const r = await post<{ version: string; node?: string }>('xray/versions/install', { version, mirror, node_id });
    toast('Installed Xray-core ' + r.version + (r.node ? ' on ' + r.node : ''));
    await load();
  }).catch(fail));

  $('v-upload').addEventListener('change', async e => {
    const inp = e.currentTarget as HTMLInputElement;
    const f = inp.files && inp.files[0];
    if (!f) return;
    const node_id = $<HTMLSelectElement>('v-node').value || 'local';
    const fd = new FormData();
    fd.append('file', f);
    fd.append('node_id', node_id);
    try {
      const r = await post<{ version: string; node?: string }>('xray/versions/upload', fd);
      toast('Uploaded Xray-core ' + r.version + (r.node ? ' to ' + r.node : ''));
      await load();
    } catch (er) { fail(er); }
    inp.value = '';
  });

  function setObTab(tab: 'uri' | 'json') {
    obTab = tab;
    $('ob-tabs').querySelectorAll('button').forEach(b => b.classList.toggle('on', b.getAttribute('data-tab') === tab));
    $('ob-uri-row').hidden = tab !== 'uri';
    $('ob-json-row').hidden = tab !== 'json';
  }

  function openObModal(o: Outbound | null) {
    editOb = o;
    $('ob-title').textContent = o ? 'Edit outbound' : 'Add outbound';
    $<HTMLInputElement>('ob-on').checked = o ? o.enabled : true;
    $<HTMLInputElement>('ob-name').value = o ? o.name : '';
    $<HTMLInputElement>('ob-tag').value = o ? o.tag : '';
    $<HTMLInputElement>('ob-prio').value = String(o ? o.priority : ((state?.settings.outbounds.length || 0) + 1));
    $<HTMLTextAreaElement>('ob-uri').value = o ? (o.uri || '') : '';
    $<HTMLTextAreaElement>('ob-json').value = o && o.raw_json ? JSON.stringify(o.raw_json, null, 2) : '';
    setObTab(o && !o.uri ? 'json' : 'uri');
    openModal('m-ob');
  }

  $('ob-add').addEventListener('click', () => openObModal(null));
  $('ob-tabs').addEventListener('click', e => {
    const b = (e.target as HTMLElement).closest<HTMLElement>('[data-tab]');
    if (b) setObTab(b.getAttribute('data-tab') as 'uri' | 'json');
  });

  $('ob-save').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const body: any = {
      name: $<HTMLInputElement>('ob-name').value.trim(),
      tag: $<HTMLInputElement>('ob-tag').value.trim(),
      enabled: $<HTMLInputElement>('ob-on').checked,
      priority: +$<HTMLInputElement>('ob-prio').value || 1,
    };
    if (obTab === 'uri') {
      body.uri = $<HTMLTextAreaElement>('ob-uri').value.trim();
    } else {
      try { body.raw_json = JSON.parse($<HTMLTextAreaElement>('ob-json').value); }
      catch { throw new Error('Outbound JSON is not valid JSON'); }
    }
    if (editOb) {
      await put('xray/outbounds/' + editOb.id, body);
      closeModals();
      toast('Outbound saved');
    } else {
      const res = await post<{ count?: number; imported?: number }>('xray/outbounds', body);
      const lines = obTab === 'uri' ? String(body.uri || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean) : [];
      const count = res?.count || res?.imported || (lines.length > 1 ? lines.length : 1);
      closeModals();
      toast(count > 1 ? 'Imported ' + count + ' outbounds' : 'Outbound saved');
    }
    await load();
  }).catch(fail));

  $('ob-test-all').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    const nid = $<HTMLSelectElement>('x-test-node').value || 'all';
    await post('xray/outbounds/test?node_id=' + encodeURIComponent(nid));
    toast('Delay tests completed');
    await load();
  }).catch(fail));

  $('sub-add').addEventListener('click', () => {
    $<HTMLInputElement>('sub-name').value = '';
    $<HTMLInputElement>('sub-url').value = '';
    $<HTMLInputElement>('sub-int').value = '24';
    openModal('m-sub');
  });
  $('sub-save').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    await post('xray/subscriptions', {
      name: $<HTMLInputElement>('sub-name').value.trim(),
      url: $<HTMLInputElement>('sub-url').value.trim(),
      interval_h: +$<HTMLInputElement>('sub-int').value || 0,
      sync_now: true,
    });
    closeModals();
    toast('Subscription added and synced');
    await load();
  }).catch(fail));

  $('s-save').addEventListener('click', e => busy(e.currentTarget as HTMLElement, async () => {
    await put('xray/settings', {
      mirror_url: $<HTMLInputElement>('v-mirror').value.trim(),
      tun_name: $<HTMLInputElement>('s-tun').value.trim(),
      tun_addr: $<HTMLInputElement>('s-addr').value.trim(),
      tun_mtu: +$<HTMLInputElement>('s-mtu').value || 1500,
      socks_port: +$<HTMLInputElement>('s-socks').value || 10808,
      failover_test_url: $<HTMLInputElement>('s-testurl').value.trim(),
      failover_interval_sec: +$<HTMLInputElement>('s-fi').value || 60,
      log_level: $<HTMLSelectElement>('s-log').value,
      failover: $<HTMLInputElement>('s-failover').checked,
      kill_switch: $<HTMLInputElement>('s-kill').checked,
    });
    settingsDirty = false;
    toast('Xray settings saved');
    await load();
  }).catch(fail));

  $('l-refresh').addEventListener('click', () => loadLogs(false));
  $('l-node').addEventListener('change', () => loadLogs(true));

  document.addEventListener('click', async e => {
    const t = e.target as HTMLElement;
    const xnr = t.closest<HTMLElement>('[data-xnode-restart]');
    if (xnr) {
      const id = xnr.getAttribute('data-xnode-restart')!;
      busy(xnr, async () => {
        await post('xray/nodes/' + encodeURIComponent(id) + '/restart');
        toast('Xray restarted on ' + nodeLabelById(id));
        await load();
        if ($<HTMLSelectElement>('l-node').value === id) await loadLogs(false);
      }).catch(fail);
      return;
    }
    const xnl = t.closest<HTMLElement>('[data-xnode-logs]');
    if (xnl) {
      const id = xnl.getAttribute('data-xnode-logs')!;
      $<HTMLSelectElement>('l-node').value = id;
      $('x-logs-sec').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      loadLogs(true);
      return;
    }
    const act = t.closest<HTMLElement>('[data-ob-act]');
    if (act) {
      const id = act.getAttribute('data-ob-act')!;
      busy(act, async () => { await post('xray/outbounds/' + id + '/activate'); toast('Active outbound updated'); await load(); }).catch(fail);
      return;
    }
    const tst = t.closest<HTMLElement>('[data-ob-test]');
    if (tst) {
      const id = tst.getAttribute('data-ob-test')!;
      busy(tst, async () => {
        const nid = $<HTMLSelectElement>('x-test-node').value || 'all';
        const r = await post<{ ok: boolean; delay_ms?: number; error?: string; results?: NodeDelay[]; by_node?: Record<string, NodeDelay | NodeDelay[]> }>('xray/outbounds/' + id + '/test?node_id=' + encodeURIComponent(nid));
        if (r.by_node && Object.keys(r.by_node).length > 0) {
          const parts: string[] = [];
          let anyOk = false;
          for (const nid of Object.keys(r.by_node)) {
            const raw = r.by_node[nid];
            const first = Array.isArray(raw) ? raw[0] : raw;
            if (!first) continue;
            if (first.ok) anyOk = true;
            parts.push(nodeLabelById(nid) + ': ' + (first.ok ? first.delay_ms + 'ms' : 'Fail'));
          }
          toast(parts.length ? parts.join(' · ') : (r.ok ? 'Delay test completed' : 'Delay test failed'), anyOk || r.ok ? 'ok' : 'err');
        } else if (typeof r.delay_ms === 'number') {
          toast(r.ok ? 'Delay: ' + r.delay_ms + ' ms' : ('Test failed: ' + (r.error || 'error')), r.ok ? 'ok' : 'err');
        } else {
          toast(r.ok ? 'Delay test completed' : ('Test failed: ' + (r.error || 'error')), r.ok ? 'ok' : 'err');
        }
        await load();
      }).catch(fail);
      return;
    }
    const ed = t.closest<HTMLElement>('[data-ob-edit]');
    if (ed && state) {
      const o = state.settings.outbounds.find(x => x.id === ed.getAttribute('data-ob-edit'));
      if (o) openObModal(o);
      return;
    }
    const dl = t.closest<HTMLElement>('[data-ob-del]');
    if (dl && state) {
      const id = dl.getAttribute('data-ob-del')!;
      const o = state.settings.outbounds.find(x => x.id === id);
      if (o && await confirmBox('Delete ' + o.name + '?', 'Groups pinned to this tag will need another outbound.')) {
        try { await del('xray/outbounds/' + id); toast('Outbound deleted'); await load(); } catch (er) { fail(er); }
      }
      return;
    }
    const ss = t.closest<HTMLElement>('[data-sub-sync]');
    if (ss) {
      const id = ss.getAttribute('data-sub-sync')!;
      busy(ss, async () => { await post('xray/subscriptions/' + id + '/sync'); toast('Subscription synced'); await load(); }).catch(fail);
      return;
    }
    const sd = t.closest<HTMLElement>('[data-sub-del]');
    if (sd) {
      const id = sd.getAttribute('data-sub-del')!;
      if (await confirmBox('Delete subscription?', 'Outbounds imported from this subscription will also be removed.')) {
        try { await del('xray/subscriptions/' + id); toast('Subscription deleted'); await load(); } catch (er) { fail(er); }
      }
    }
  });

  document.addEventListener('change', async e => {
    const t = e.target as HTMLInputElement;
    const id = t.getAttribute('data-ob-toggle');
    if (!id) return;
    try { await put('xray/outbounds/' + id, { enabled: t.checked }); await load(); } catch (er) { fail(er); t.checked = !t.checked; }
  });
});
