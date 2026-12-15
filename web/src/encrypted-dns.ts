// C2 · Encrypted DNS (DoH / DoT) per-node observability & verified client setup instructions.
// Fetches GET /api/v1/encrypted-dns and renders requested vs bound listeners, errors, and setup guides.
import { normalizeStatus } from './encrypted-dns-status';
import { busy, copyText, esc, get, icon, toast } from './common';
import {
  EncryptedDnsNode,
  EncryptedDnsStatusResponse,
  ensurePacketWayCStyles,
  pwT,
  redactDoHUrl,
} from './packetway-c';

export interface EncryptedDnsController {
  refresh: () => Promise<void>;
}

function renderListenerChips(list: string[], compare?: Set<string>, isBound = false): string {
  const items = Array.isArray(list) ? list.filter(Boolean) : [];
  if (!items.length) return `<span class="dim">${esc(pwT('packetway_c.c2.none'))}</span>`;
  return '<div class="pw-c2-chips">' + items.map(item => {
    let cls = 'dtag sm';
    if (isBound) cls += ' pw-c2-chip-ok';
    else if (compare && !compare.has(item)) cls += ' pw-c2-chip-miss';
    return `<span class="${cls}" dir="ltr"><bdi>${esc(item)}</bdi></span>`;
  }).join('') + '</div>';
}

export function mountEncryptedDns(opts: { isRemoteOnly?: () => boolean } = {}): EncryptedDnsController {
  ensurePacketWayCStyles();
  const dnsPane = document.querySelector<HTMLElement>('.spane[data-pane="dns"]');
  if (!dnsPane) {
    return { refresh: async () => {} };
  }

  let card = document.getElementById('encrypted-dns-card');
  if (!card) {
    card = document.createElement('div');
    card.className = 'set-card';
    card.id = 'encrypted-dns-card';
    const lsnTable = dnsPane.querySelector('#lsn')?.closest('.set-card');
    if (lsnTable && lsnTable.parentNode) {
      lsnTable.parentNode.insertBefore(card, lsnTable.nextSibling);
    } else {
      dnsPane.appendChild(card);
    }
  }

  let nodes: EncryptedDnsNode[] = [];
  let loading = true;
  let fetchError = '';
  let selectedNodeId = 0;

  function render() {
    if (!card) return;
    const remoteOnly = !!opts.isRemoteOnly?.();
    const verifiedNodes = nodes.filter(n => normalizeStatus(n).verified);
    if (verifiedNodes.length > 0 && !verifiedNodes.some(n => n.node_id === selectedNodeId)) {
      selectedNodeId = verifiedNodes[0].node_id;
    }
    const summaryPill = !loading && !fetchError && nodes.length > 0
      ? `<span class="pill ${verifiedNodes.length === nodes.length ? 'pill--ok' : verifiedNodes.length > 0 ? 'pill--warn' : 'pill--off'}">${esc(pwT('packetway_c.c2.nodes_ready', { ok: verifiedNodes.length, total: nodes.length }))}</span>`
      : '';
    const remotePill = remoteOnly
      ? `<span class="pill pill--info">${esc(pwT('packetway_c.c2.remote_only'))}</span>`
      : '';

    let bodyHtml = '';
    if (loading && !nodes.length && !fetchError) {
      bodyHtml = `<p class="help" style="padding:8px 0">${esc(pwT('packetway_c.c2.loading'))}</p>`;
    } else if (fetchError) {
      bodyHtml = `<div class="check err" role="alert" style="margin:4px 0 8px">${icon('i-alert', 'icon-16')}<div><b>${esc(pwT('packetway_c.c2.unavailable'))}</b><div class="mono" style="margin-top:4px">${esc(fetchError)}</div></div></div>`;
    } else if (!nodes.length) {
      bodyHtml = `<p class="help" style="padding:8px 0">${esc(pwT('packetway_c.c2.empty'))}</p>`;
    } else {
      const rowsHtml = nodes.map(n => {
        const st = normalizeStatus(n);
        const reqList = Array.isArray(n.requested) ? n.requested.filter(Boolean) : [];
        const boundList = Array.isArray(n.bound) ? n.bound.filter(Boolean) : [];
        const boundSet = new Set(boundList);
        const hasMismatch = reqList.some(r => !boundSet.has(r));
        const nodeLabel = n.name || ('#' + n.node_id);
        const doh = redactDoHUrl(n.doh_url || '');
        const dot = (n.dot_hostname || '').trim();
        const epParts: string[] = [];
        if (doh) {
          epParts.push(`<div class="pw-c2-ep-row"><span class="tag">DoH</span><code dir="ltr" title="${esc(doh)}">${esc(doh)}</code><button type="button" class="icon-btn" data-c2-copy="${esc(doh)}" data-c2-label="DoH URL" aria-label="${esc(pwT('packetway_c.c2.copy'))}">${icon('i-copy', 'icon-14')}</button></div>`);
        }
        if (dot) {
          epParts.push(`<div class="pw-c2-ep-row"><span class="tag">DoT</span><code dir="ltr" title="${esc(dot)}">${esc(dot)}</code><button type="button" class="icon-btn" data-c2-copy="${esc(dot)}" data-c2-label="DoT hostname" aria-label="${esc(pwT('packetway_c.c2.copy'))}">${icon('i-copy', 'icon-14')}</button></div>`);
        }
        const errHtml = n.error
          ? `<div class="pw-c2-err"><b>${esc(pwT('packetway_c.c2.node_error_prefix', { name: nodeLabel }))}</b> ${esc(n.error)}</div>`
          : '';
        const mismatchHtml = hasMismatch && !n.error
          ? `<div class="pw-c2-err" style="color:var(--warn)">${esc(pwT('packetway_c.c2.mismatch'))}</div>`
          : '';
        return `<tr>
          <td><b>${esc(nodeLabel)}</b>${errHtml}${mismatchHtml}</td>
          <td><span class="pill ${st.cls}">${esc(pwT(st.key))}</span></td>
          <td>${renderListenerChips(reqList, boundSet, false)}</td>
          <td>${renderListenerChips(boundList, undefined, true)}</td>
          <td>${epParts.length ? `<div class="pw-c2-ep">${epParts.join('')}</div>` : `<span class="dim">${esc(pwT('packetway_c.c2.none'))}</span>`}</td>
        </tr>`;
      }).join('');

      bodyHtml = `<div class="tscroll"><table class="lt inset">
        <thead><tr>
          <th>${esc(pwT('packetway_c.c2.col_node'))}</th>
          <th>${esc(pwT('packetway_c.c2.col_status'))}</th>
          <th>${esc(pwT('packetway_c.c2.col_requested'))}</th>
          <th>${esc(pwT('packetway_c.c2.col_bound'))}</th>
          <th>${esc(pwT('packetway_c.c2.col_endpoints'))}</th>
        </tr></thead>
        <tbody>${rowsHtml}</tbody>
      </table></div>`;

      // Verified client setup instructions
      const chosen = verifiedNodes.find(n => n.node_id === selectedNodeId) || verifiedNodes[0];
      if (chosen) {
        const doh = redactDoHUrl(chosen.doh_url || '');
        const dot = (chosen.dot_hostname || '').trim();
        const selectorHtml = verifiedNodes.length > 1
          ? `<label style="display:inline-flex;align-items:center;gap:6px;font-size:calc(12px*var(--fs))"><span>${esc(pwT('packetway_c.c2.setup_node'))}</span><select class="select" id="pw-c2-node-pick" style="width:auto;min-height:30px;padding:4px 8px">${verifiedNodes.map(n => `<option value="${n.node_id}"${n.node_id === chosen.node_id ? ' selected' : ''}>${esc(n.name || '#' + n.node_id)}</option>`).join('')}</select></label>`
          : `<span class="pill pill--ok">${esc(chosen.name || '#' + chosen.node_id)}</span>`;
        const boxes: string[] = [];
        if (doh) {
          boxes.push(`<div class="pw-c2-setup-box">
            <b>${esc(pwT('packetway_c.c2.doh_label'))}</b>
            <div class="ro"><input class="input mono" dir="ltr" readonly value="${esc(doh)}"><button type="button" class="icon-btn" data-c2-copy="${esc(doh)}" data-c2-label="${esc(pwT('packetway_c.c2.doh_label'))}" aria-label="${esc(pwT('packetway_c.c2.copy'))}">${icon('i-copy', 'icon-16')}</button></div>
            <small>${esc(pwT('packetway_c.c2.doh_hint', { url: doh.replace(/\/+$/, '') }))}</small>
          </div>`);
        }
        if (dot) {
          boxes.push(`<div class="pw-c2-setup-box">
            <b>${esc(pwT('packetway_c.c2.dot_label'))}</b>
            <div class="ro"><input class="input mono" dir="ltr" readonly value="${esc(dot)}"><button type="button" class="icon-btn" data-c2-copy="${esc(dot)}" data-c2-label="${esc(pwT('packetway_c.c2.dot_label'))}" aria-label="${esc(pwT('packetway_c.c2.copy'))}">${icon('i-copy', 'icon-16')}</button></div>
            <small>${esc(pwT('packetway_c.c2.dot_hint', { host: dot }))}</small>
          </div>`);
        }
        bodyHtml += `<div class="pw-c2-setup">
          <div class="pw-c2-setup-head"><h3>${esc(pwT('packetway_c.c2.setup_title'))}</h3>${selectorHtml}</div>
          <div class="pw-c2-setup-grid">${boxes.join('')}</div>
          <small style="color:var(--text-3)">${esc(pwT('packetway_c.c2.migration_note'))}</small>
        </div>`;
      } else {
        bodyHtml += `<div class="pw-c2-setup">
          <div class="pw-c2-setup-head"><h3>${esc(pwT('packetway_c.c2.setup_title'))}</h3></div>
          <small style="color:var(--text-2)">${esc(pwT('packetway_c.c2.setup_unverified'))}</small>
          <small style="color:var(--text-3)">${esc(pwT('packetway_c.c2.migration_note'))}</small>
        </div>`;
      }
    }

    card.innerHTML = `<div class="pw-c2-head">
      <div class="pw-c2-head-l">
        <div class="set-title" style="padding:0">${esc(pwT('packetway_c.c2.title'))}</div>
        ${summaryPill}
        ${remotePill}
      </div>
      <button type="button" class="btn" id="pw-c2-refresh">${icon('i-refresh', 'icon-14')}<span>${esc(pwT('packetway_c.c2.refresh'))}</span></button>
    </div>${bodyHtml}`;
  }

  async function refresh() {
    loading = true;
    if (!nodes.length) render();
    try {
      const res = await get<EncryptedDnsStatusResponse>('encrypted-dns');
      nodes = Array.isArray(res?.nodes) ? res.nodes : [];
      fetchError = '';
    } catch (e) {
      nodes = [];
      fetchError = e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
      render();
    }
  }

  card.addEventListener('click', e => {
    const target = e.target as HTMLElement;
    const refreshBtn = target.closest<HTMLElement>('#pw-c2-refresh');
    if (refreshBtn) {
      void busy(refreshBtn, refresh);
      return;
    }
    const copyBtn = target.closest<HTMLElement>('[data-c2-copy]');
    if (copyBtn) {
      const val = copyBtn.getAttribute('data-c2-copy') || '';
      const lbl = copyBtn.getAttribute('data-c2-label') || 'Value';
      if (val) {
        void copyText(val).then(() => toast(pwT('packetway_c.c2.copied', { label: lbl })));
      }
    }
  });
  card.addEventListener('change', e => {
    const target = e.target as HTMLSelectElement;
    if (target && target.id === 'pw-c2-node-pick') {
      selectedNodeId = +target.value || 0;
      render();
    }
  });
  window.addEventListener('dns-ui:lang', () => { render(); });

  void refresh();
  return { refresh };
}
