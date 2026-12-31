import { $, esc } from '../common';
import { t } from '../i18n';
import type { TunnelState } from './state';

// ---------- Diagnostics Renderers ----------

export function populateDiagnosticTunnels(state: TunnelState) {
  const sel = $<HTMLSelectElement>('d-tunnel');
  const prev = sel.value;
  const enabled = state.tunnels.filter(x => x.enabled);
  const dis = !enabled.length;
  $<HTMLButtonElement>('d-run').disabled = dis;
  $<HTMLButtonElement>('d-full-run').disabled = dis;
  $<HTMLButtonElement>('d-speed-run').disabled = dis;
  if (dis) {
    sel.innerHTML = `<option value="">${esc(t('wt.diag.no_tunnels'))}</option>`;
    return;
  }
  sel.innerHTML = enabled.map(tun =>
    `<option value="${tun.id}">${esc(tun.name)} (${esc(t('wt.purpose.' + tun.purpose))} · ${esc(tun.carrier || 'auto')})</option>`,
  ).join('');
  if (prev && Array.from(sel.options).some(o => o.value === prev)) sel.value = prev;
}

export function populateBenchmarkTunnels(state: TunnelState, edgeNodeId: number) {
  const sel = $<HTMLSelectElement>('d-bench-tunnel');
  const prev = sel.value;
  const edgeTunnels = state.tunnels.filter(
    x => x.enabled && x.purpose === 'edge_traffic' && (edgeNodeId <= 0 || x.entry_node_id === edgeNodeId),
  );
  sel.innerHTML = `<option value="">${esc(t('wt.diag.bench_tunnel_auto'))}</option>`
    + edgeTunnels.map(tun => `<option value="${tun.id}">${esc(tun.name)} (${esc(tun.carrier || 'auto')})</option>`).join('');
  if (prev && Array.from(sel.options).some(o => o.value === prev)) sel.value = prev;
}

export function populateBenchmarkSelectors(state: TunnelState) {
  const nodeSel = $<HTMLSelectElement>('d-bench-node');
  const prev = nodeSel.value;
  const eligible = state.nodes.filter(n => n.enabled && (n.local || n.joined));
  const runBtn = $<HTMLButtonElement>('d-bench-run');
  if (!eligible.length) {
    nodeSel.innerHTML = `<option value="">${esc(t('wt.diag.bench_no_nodes'))}</option>`;
    runBtn.disabled = true;
    populateBenchmarkTunnels(state, 0);
    return;
  }
  runBtn.disabled = false;
  nodeSel.innerHTML = eligible.map(n =>
    `<option value="${n.id}">${esc(n.local ? `${n.name} (${t('wt.panel_host')})` : `${n.name} (${n.addr})`)}</option>`,
  ).join('');
  if (prev && Array.from(nodeSel.options).some(o => o.value === prev)) nodeSel.value = prev;
  populateBenchmarkTunnels(state, Number(nodeSel.value) || 0);
}
