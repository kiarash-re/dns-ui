import { get } from './common';
import { getLang } from './i18n';
import type { PublicServiceConfig, PublicStatusPreview, PublicStatusPreviewService } from './packetway-api';

export interface CatalogEntry extends PublicServiceConfig {
  observation?: PublicStatusPreviewService;
}

export function serviceName(s: PublicServiceConfig): string {
  return (getLang() === 'fa' ? s.label_fa : s.label_en) || s.label_en || s.label_fa || s.id;
}

// The existing reports endpoint also carries the service catalog. Keep only the
// mapping and public observations in memory, never the incoming reports.
async function readCatalog(): Promise<CatalogEntry[]> {
  const response = await get<{ settings: { services: PublicServiceConfig[] | null }; public_status_preview?: PublicStatusPreview }>('packetway/reports?limit=1');
  const services = response.settings.services;
  if (services === null) return [];
  if (!Array.isArray(services)) throw new Error('Invalid service catalog');
  const observations = new Map((response.public_status_preview?.services || []).map(o => [o.id, o]));
  return services.filter(s => s && typeof s.id === 'string').map(s => ({
    id: s.id, label_en: s.label_en, label_fa: s.label_fa,
    hostnames: Array.isArray(s.hostnames) ? s.hostnames.filter(h => typeof h === 'string') : [],
    group_ids: Array.isArray(s.group_ids) ? s.group_ids.filter(Number.isSafeInteger) : [],
    observation: observations.get(s.id),
  }));
}

let pending: Promise<CatalogEntry[]> | undefined;
let cache: CatalogEntry[] | undefined;
let expires = 0;
export function loadCatalog(refresh = false): Promise<CatalogEntry[]> {
  if (pending) return pending;
  if (!refresh && cache && Date.now() < expires) return Promise.resolve(cache);
  pending = readCatalog().then(services => {
    expires = Date.now() + 60000;
    cache = services;
    return services;
  }).finally(() => { pending = undefined; });
  return pending;
}
