import type { TunnelFormInput, WatTunnel } from './types';

// Only the editor supplies secrets. Preserve the existing key on a blank edit or quick switch.
function edgeOptions(input: TunnelFormInput | WatTunnel) {
  const options: Record<string, unknown> = {};
  if (input.exit_mode) options.exit_mode = input.exit_mode;
  if (input.exit_mode === 'external') {
    options.exit_node_id = 0;
    options.external_endpoint = input.external_endpoint?.trim() || '';
    options.external_wg_pub = input.external_wg_pub?.trim() || '';
  }
  if (input.ipv6_enabled !== undefined) {
    options.ipv6_enabled = input.ipv6_enabled;
    if (input.ipv6_enabled) options.ipv6_subnet = input.ipv6_subnet?.trim() || '';
  }
  return options;
}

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
    Object.assign(payload, edgeOptions(input));
    if (input.exit_mode === 'external') {
      if (input.wat1_uri?.trim()) payload.wat1_uri = input.wat1_uri.trim();
      else if (input.psk?.trim()) {
        // wtEdit accepts credentials only through its validated wat1_uri parser.
        const params = new URLSearchParams({ endpoint: payload.external_endpoint, psk: input.psk.trim() });
        payload.wat1_uri = 'wat1:' + params.toString();
      }
    }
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
    Object.assign(payload, edgeOptions(tun));
    payload.wg_mtu = tun.wg_mtu || 1360;
    if (tun.wg_listen_port) payload.wg_listen_port = tun.wg_listen_port;
  }
  return payload;
}
