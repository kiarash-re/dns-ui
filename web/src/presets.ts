// Shared bypass & exclusion presets for DNS groups and global DNS settings.
// Separated into Download CDNs (save proxy bandwidth) and Non-HTTP Game Protocols
// (protocols that use non-80/443 ports and are incompatible with L7 SNI proxying).
import { esc } from './common';

export type PresetCategory = 'cdn' | 'non_http';

export interface BypassPreset {
  key: string;
  label: string;
  category: PresetCategory;
  description: string;
  domains: string[];
}

export const PRESET_CATEGORIES: Record<PresetCategory, { label: string; badge: string; description: string }> = {
  cdn: {
    label: 'Download CDNs',
    badge: 'Bandwidth',
    description: 'Large game & OS download servers — bypass to save proxy bandwidth.',
  },
  non_http: {
    label: 'Non-HTTP Game Protocols',
    badge: 'Non-HTTP',
    description: 'Custom TCP/UDP protocols (non-80/443) incompatible with L7 SNI proxy.',
  },
};

export const BYPASS_PRESETS: BypassPreset[] = [
  // ---- Download CDNs ----
  {
    key: 'steam',
    label: 'Steam',
    category: 'cdn',
    description: 'Steam game content and patch download CDNs',
    domains: ['*.steamcontent.com', '*.akamai.steamstatic.com', '*.cdn.steampipe.steamcontent.com'],
  },
  {
    key: 'ea',
    label: 'EA / Origin',
    category: 'cdn',
    description: 'EA App and Origin game download CDNs',
    domains: ['akamai.cdn.ea.com', 'lvlt.cdn.ea.com', 'eaassets-a.akamaihd.net', 'origin-a.akamaihd.net'],
  },
  {
    key: 'epic',
    label: 'Epic / Unreal',
    category: 'cdn',
    description: 'Epic Games Launcher and Unreal Engine download CDNs',
    domains: ['fastly-download.epicgames.com', 'cloudflare.epicgamescdn.com', 'download.epicgames.com', 'download2.epicgames.com', 'download3.epicgames.com', 'download4.epicgames.com'],
  },
  {
    key: 'battlenet',
    label: 'Battle.net',
    category: 'cdn',
    description: 'Blizzard / Battle.net game patch & download CDNs',
    domains: ['level3.blizzard.com', 'blzddist1-a.akamaihd.net', 'blzddist2-a.akamaihd.net', '*.cdn.blizzard.com'],
  },
  {
    key: 'riot',
    label: 'Riot',
    category: 'cdn',
    description: 'Riot Games patcher and asset download CDNs',
    domains: ['l3cdn.riotgames.com', 'riotgamespatcher-a.akamaihd.net', '*.dyn.riotcdn.net'],
  },
  {
    key: 'playstation',
    label: 'PlayStation',
    category: 'cdn',
    description: 'PlayStation Store and firmware download CDNs',
    domains: ['gst.prod.dl.playstation.net', 'gs2.ww.prod.dl.playstation.net', '*.dl.playstation.net'],
  },
  {
    key: 'xbox',
    label: 'Xbox',
    category: 'cdn',
    description: 'Xbox Live and Microsoft Store game download CDNs',
    domains: ['assets1.xboxlive.com', 'assets2.xboxlive.com', 'dlassets.xboxlive.com', 'xvcf1.xboxlive.com', 'xvcf2.xboxlive.com'],
  },
  {
    key: 'nintendo',
    label: 'Nintendo',
    category: 'cdn',
    description: 'Nintendo eShop and Switch update download CDNs',
    domains: ['atum.hac.lp1.d4c.nintendo.net', '*.cdn.nintendo.net', '*.d4c.nintendo.net'],
  },
  {
    key: 'apple',
    label: 'Apple Updates',
    category: 'cdn',
    description: 'macOS, iOS, and App Store update download CDNs',
    domains: ['updates-http.cdn-apple.com', 'updates.cdn-apple.com', 'swcdn.apple.com', 'iosapps.itunes.apple.com', 'osxapps.itunes.apple.com'],
  },
  {
    key: 'windows',
    label: 'Windows Update',
    category: 'cdn',
    description: 'Windows Update and Delivery Optimization CDNs',
    domains: ['*.dl.delivery.mp.microsoft.com', '*.windowsupdate.com', '*.download.windowsupdate.com'],
  },

  // ---- Non-HTTP Game Protocols ----
  {
    key: 'ea_blaze',
    label: 'EA Blaze & QoS',
    category: 'non_http',
    description: 'EA matchmaking, Blaze binary protocol & QoS beacons (non-80/443)',
    domains: ['blaze.ea.com', '*.blaze.ea.com', 'qoscoordinator.gameservices.ea.com'],
  },
  {
    key: 'riot_chat',
    label: 'Riot Chat / Voice',
    category: 'non_http',
    description: 'Riot XMPP chat and RMS edge messaging (non-HTTP ports)',
    domains: ['*.chat.si.riotgames.com', '*.edge.rms.si.riotgames.com'],
  },
  {
    key: 'battlenet_game',
    label: 'Battle.net Logon / Game',
    category: 'non_http',
    description: 'Battle.net Aurora logon and non-HTTP game server ports',
    domains: ['*.actual.battle.net', '*.logon.battle.net', '*.battle.net'],
  },
  {
    key: 'cod_demonware',
    label: 'Call of Duty / Demonware',
    category: 'non_http',
    description: 'Activision / Demonware lobby & STUN game protocols',
    domains: ['*.prod.demonware.net', 'stun.us.demonware.net', 'stun.eu.demonware.net'],
  },
];

export const PRESETS_BY_KEY: Record<string, BypassPreset> = Object.fromEntries(
  BYPASS_PRESETS.map(p => [p.key, p]),
);

const CATEGORY_ORDER: PresetCategory[] = ['cdn', 'non_http'];

export function isPresetActive(preset: BypassPreset, currentLower: Set<string>): boolean {
  return preset.domains.length > 0 && preset.domains.every(d => currentLower.has(d.toLowerCase()));
}

export function togglePresetDomains(current: string[], key: string): string[] {
  const preset = PRESETS_BY_KEY[key];
  if (!preset || !preset.domains.length) return current;
  const curLower = new Set(current.map(x => x.toLowerCase()));
  const domLower = new Set(preset.domains.map(d => d.toLowerCase()));
  if (isPresetActive(preset, curLower)) {
    return current.filter(x => !domLower.has(x.toLowerCase()));
  }
  return current.concat(preset.domains.filter(d => !curLower.has(d.toLowerCase())));
}

/**
 * Renders grouped preset buttons with category headers, badges, and tooltips.
 * Uses inline-friendly styling so it works cleanly in both dns.html and settings.html.
 */
export function renderPresetGroups(attrName: string, current: string[]): string {
  const curLower = new Set(current.map(x => x.toLowerCase()));
  return CATEGORY_ORDER.map(cat => {
    const meta = PRESET_CATEGORIES[cat];
    const items = BYPASS_PRESETS.filter(p => p.category === cat);
    const badgeStyle = cat === 'non_http'
      ? 'background:var(--warn-weak);color:var(--warn)'
      : 'background:var(--ok-weak);color:var(--text-2)';
    return '<div class="preset-group" style="display:flex;flex-direction:column;gap:5px;width:100%">'
      + '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">'
      + '<span style="font-size:calc(11px*var(--fs));font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:var(--text-2)">' + esc(meta.label) + '</span>'
      + '<span class="dtag sm" style="' + badgeStyle + ';font-size:calc(10px*var(--fs));padding:1px 6px">' + esc(meta.badge) + '</span>'
      + '<span style="font-size:calc(11px*var(--fs));color:var(--text-3)">' + esc(meta.description) + '</span>'
      + '</div>'
      + '<div style="display:flex;gap:5px;flex-wrap:wrap">'
      + items.map(p => {
        const on = isPresetActive(p, curLower);
        const tip = p.description + '\n' + p.domains.join(', ');
        return '<button type="button" class="chip-f' + (on ? ' on' : '') + '" data-' + attrName + '="' + esc(p.key) + '" title="' + esc(tip) + '">' + esc(p.label) + '</button>';
      }).join('')
      + '</div></div>';
  }).join('');
}
