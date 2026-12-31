import type { TunnelFormInput, WatTunnel } from './types';

export function buildTunnelPayload(input: TunnelFormInput, existingAdvanced?: Record<string, any>): Record<string, any> {
  const advanced: Record<string, any> = {};
  if (existingAdvanced && typeof existingAdvanced === 'object') {
    for (const [k, v] of Object.entries(existingAdvanced)) {
      if (v !== undefined && v !== null && v !== '') advanced[k] = v;
    }
  }
  const setOpt = (k: string, v: string) => {
    const s = (v || '').trim();
    if (s) advanced[k] = s;
    else delete advanced[k];
  };
  setOpt('preset', input.preset);
  setOpt('sni', input.sni);
  setOpt('host', input.host);
  setOpt('path', input.path);
  setOpt('fingerprint', input.fingerprint);
  setOpt('fake_sni', input.fake_sni);

  const isMgmt = input.purpose === 'mgmt';
  const payload: Record<string, any> = {
    name: input.name.trim(),
    enabled: !!input.enabled,
    purpose: input.purpose,
    entry_node_id: isMgmt ? 0 : input.entry_node_id,
    exit_node_id: input.exit_node_id,
    carrier: (input.carrier || 'auto').trim() || 'auto',
    reverse_mode: !!input.reverse_mode,
    bond_mode: isMgmt ? '' : (input.bond_mode || ''),
    transport_port: Math.max(0, Math.min(65535, Math.floor(Number(input.transport_port) || 0))),
    advanced,
  };
  if (!isMgmt) {
    payload.wg_mtu = Math.floor(Number(input.wg_mtu) || 1360);
    if (input.auto_enable_roles) payload.auto_enable_roles = true;
  }
  return payload;
}

/**
 * Builds a PUT /api/v1/wattunnel/tunnels/{id} payload for instant Preset or Carrier switching,
 * strictly preserving all existing tunnel fields and advanced options.
 */
export function buildQuickSwitchPayload(
  tun: WatTunnel,
  patch: { carrier?: string; preset?: string },
): Record<string, any> {
  const advanced: Record<string, any> = {};
  if (tun.advanced && typeof tun.advanced === 'object') {
    for (const [k, v] of Object.entries(tun.advanced)) {
      if (v !== undefined && v !== null && v !== '') advanced[k] = v;
    }
  }
  if (patch.preset !== undefined) {
    const p = patch.preset.trim();
    if (p) advanced.preset = p;
    else delete advanced.preset;
  }
  const isMgmt = tun.purpose === 'mgmt';
  const payload: Record<string, any> = {
    name: tun.name,
    enabled: tun.enabled,
    purpose: tun.purpose,
    entry_node_id: isMgmt ? 0 : tun.entry_node_id,
    exit_node_id: tun.exit_node_id,
    carrier: patch.carrier !== undefined ? (patch.carrier.trim() || 'auto') : (tun.carrier || 'auto'),
    reverse_mode: !!tun.reverse_mode,
    bond_mode: isMgmt ? '' : (tun.bond_mode || ''),
    transport_port: tun.transport_port || 0,
    local_bind_port: tun.local_bind_port || 0,
    metrics_port: tun.metrics_port || 0,
    advanced,
  };
  if (!isMgmt) {
    payload.wg_mtu = tun.wg_mtu || 1360;
    if (tun.wg_listen_port) payload.wg_listen_port = tun.wg_listen_port;
  }
  return payload;
}
