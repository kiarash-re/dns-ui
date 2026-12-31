// ---------- Constants & Pure Helpers (Exported for Unit Tests) ----------

export const QUICK_SWITCH_PRESETS = ['mci', 'irancell', 'blackout', 'cf', 'rst-fast', 'stealth', 'plain'] as const;
export const QUICK_SWITCH_CARRIERS = ['tls', 'tcp', 'udp', 'wss', 'grpc', 'icmp'] as const;
export const FORTRESS_LEGS = ['icmp', 'tcp', 'tls', 'wss', 'udp'] as const;
export const WG_PREFLIGHT_FIX_CMD = 'apt-get update && apt-get install -y wireguard-tools iproute2 nftables ethtool';
