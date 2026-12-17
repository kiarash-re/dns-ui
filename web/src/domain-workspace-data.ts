import { get } from './common';

export interface DomainRow {
  host: string; groups: string[];
  nodes: { id: number; down: number | null; up: number | null; connections: number | null; l4Samples: number | null }[];
  down: number | null; up: number | null; connections: number | null; l4Samples: number | null;
  status: string; likelyDownload: boolean; bypassed: boolean;
}
const pageSize = 500, maxPages = 10;
const record = (v: unknown): Record<string, unknown> | null => v !== null && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : null;
const metric = (v: unknown): number | null => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null;
const add = (a: number | null, b: number | null): number | null => a === null || b === null || !Number.isSafeInteger(a + b) ? null : a + b;

// The query returns measured rollups for both Xray and non-Xray traffic.
// A CDN signal is a filter hint only. It never authorizes a route change.
export async function loadDomainRows(range: '24h' | '6h', query: string): Promise<{ rows: DomainRow[]; partial: boolean }> {
  const now = Date.now();
  const params = new URLSearchParams({ from: new Date(now - (range === '6h' ? 6 : 24) * 3600000).toISOString(), to: new Date(now).toISOString(), q: query.trim(), limit: String(pageSize) });
  const domains = new Map<string, DomainRow>(), seen = new Set<string>();
  let partial = false, expected: number | undefined;
  for (let page = 0; page < maxPages; page++) {
    params.set('offset', String(page * pageSize));
    let data: Record<string, unknown> | null;
    try { data = record(await get<unknown>('analytics/domains?' + params)); }
    catch (error) { if (page === 0) throw error; partial = true; break; }
    if (!data || !Array.isArray(data.items) || metric(data.total) === null || data.offset !== page * pageSize || data.limit !== pageSize || data.items.length > pageSize) {
      if (page === 0) throw new Error('Invalid domain analytics response');
      partial = true; break;
    }
    const total = data.total as number;
    if (expected !== undefined && expected !== total) partial = true;
    expected = total;
    for (const raw of data.items) {
      const item = record(raw);
      const host = typeof item?.dest === 'string' ? item.dest.trim().toLowerCase().replace(/\.+$/, '') : '';
      const id = metric(item?.node_id), group = metric(item?.group_id);
      if (!item || !host || id === null || id === 0 || group === null || typeof item.via_xray !== 'boolean') { partial = true; continue; }
      const key = JSON.stringify([host, id, group, item.via_xray]);
      if (seen.has(key)) { partial = true; continue; }
      seen.add(key);
      const status = typeof item.probe_status === 'string' && item.probe_status.trim() ? item.probe_status.trim().toLowerCase() : 'unknown';
      const down = metric(item.down), up = metric(item.up), connections = metric(item.conns), l4 = metric(item.l4_samples);
      let row = domains.get(host);
      if (!row) { row = { host, groups: [], nodes: [], down: 0, up: 0, connections: 0, l4Samples: 0, status, likelyDownload: false, bypassed: false }; domains.set(host, row); }
      else if (row.status !== status) row.status = 'unknown';
      if (typeof item.group_name === 'string' && item.group_name && !row.groups.includes(item.group_name)) row.groups.push(item.group_name);
      row.likelyDownload ||= item.cdn_suspect === true;
      row.bypassed ||= item.bypassed === true;
      let node = row.nodes.find(n => n.id === id);
      if (!node) { node = { id, down: 0, up: 0, connections: 0, l4Samples: 0 }; row.nodes.push(node); }
      node.down = add(node.down, down); node.up = add(node.up, up); node.connections = add(node.connections, connections); node.l4Samples = add(node.l4Samples, l4);
      row.down = add(row.down, down); row.up = add(row.up, up); row.connections = add(row.connections, connections); row.l4Samples = add(row.l4Samples, l4);
    }
    if (page * pageSize + data.items.length >= total) break;
    if (data.items.length < pageSize || page === maxPages - 1) { partial = true; break; }
  }
  return { rows: [...domains.values()], partial };
}

// This is an ordinary suggestion only; manual policy review remains separate.
export function maySuggestDirect(host: string, status: string, download: boolean, down: number | null): boolean {
  const name = host.trim().toLowerCase().replace(/\.$/, '');
  if (status.trim().toLowerCase() !== 'open' || download !== true || down === null || !Number.isSafeInteger(down) || down <= 0) return false;
  if (name.length > 253 || !name.includes('.') || /^\d+(?:\.\d+){3}$/.test(name) || !name.split('.').every(label => /^(?!-)[a-z0-9-]{1,63}(?<!-)$/.test(label))) return false;
  return !name.split(/[.\-_]/).some(part => /^(store|shop|login|signin|signon|auth|oauth|account|accounts|api|identity|id|payment|payments|checkout|bank|secure)$/.test(part));
}

export function averageBytes(row: Pick<DomainRow, 'down'|'up'|'l4Samples'|'connections'>): number | null {
  if (row.l4Samples !== 0 || !row.connections || row.down == null || row.up == null) return null;
  const total = add(row.down, row.up);
  return total == null ? null : total / row.connections;
}
