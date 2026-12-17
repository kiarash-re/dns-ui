import { loadCatalog, serviceName } from './service-catalog';
import { get } from './common';

export interface WorkspaceItem {
  kind: 'domain' | 'service' | 'node' | 'client';
  label: string;
  detail: string;
  id?: number;
}

const limit = 10;
const record = (value: unknown): Record<string, unknown> | null =>
  value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null;
const str = (value: unknown): string => typeof value === 'string' ? value : '';
const number = (value: unknown): number | null => typeof value === 'number' && Number.isFinite(value) ? value : null;
const itemId = (value: unknown): { id?: number } => {
  const id = number(value);
  return id !== null && Number.isInteger(id) && id > 0 ? { id } : {};
};

export async function searchWorkspace(query: string, superadmin: boolean): Promise<{ items: WorkspaceItem[]; partial: boolean }> {
  const q = query.trim();
  if (q.length < 2) return { items: [], partial: false };
  const params = new URLSearchParams({ q, page: '1', limit: String(limit) });
  const sources: { kind: 'client' | 'domain' | 'node'; path: string }[] = [
    { kind: 'client', path: 'clients?' + params },
  ];
  if (superadmin === true) sources.push(
    { kind: 'domain', path: 'analytics/domains?' + params },
    { kind: 'node', path: 'nodes' },
  );
  const services = superadmin === true ? loadCatalog().catch(() => null) : Promise.resolve([]);
  const results = await Promise.allSettled(sources.map(source => get<unknown>(source.path)));
  const items: WorkspaceItem[] = [];
  let partial = false;
  results.forEach((result, index) => {
    if (result.status === 'rejected') { partial = true; return; }
    const kind = sources[index].kind;
    const data = record(result.value);
    const rows = kind === 'node' ? result.value : kind === 'client' ? data?.items : data?.rows ?? data?.domains ?? data?.items;
    if (!Array.isArray(rows)) { partial = true; return; }
    let count = 0;
    for (const raw of rows) {
      const row = record(raw);
      if (!row) { partial = true; continue; }
      let label = '', detail = '';
      if (kind === 'client') {
        label = str(row.name);
        detail = Array.isArray(row.ips) ? row.ips.filter((ip): ip is string => typeof ip === 'string').join(', ') : '';
      } else if (kind === 'domain') {
        label = str(row.dest) || str(row.domain);
        detail = str(row.node_name) || str(row.group_name);
      } else {
        label = str(row.name);
        detail = [str(row.addr), str(row.addr6)].filter(Boolean).join(', ');
        if (![label, str(row.addr), str(row.addr6)].some(value => value.toLowerCase().includes(q.toLowerCase()))) continue;
      }
      if (!label) { partial = true; continue; }
      items.push({ kind, label, detail, ...(kind === 'domain' ? {} : itemId(row.id)) });
      if (++count === limit) break;
    }
  });
  const catalog = await services;
  if (!catalog) partial = true;
  else for (const service of catalog.filter(s => [s.id, s.label_en, s.label_fa, ...s.hostnames || []]
    .some(field => field?.toLowerCase().includes(q.toLowerCase()))).slice(0, limit)) {
    items.push({ kind: 'service', label: serviceName(service), detail: service.id });
  }
  return { items, partial };
}

type WorkspaceHealthPath = { resolver: string; edge: string; resolverId: number; edgeId: number; reason: string; cooldownUntil: number; p95: number | null; jitter: number | null; error: number | null; samples: number; state: string; preferred: boolean; proposed: boolean };

export async function loadWorkspaceHealth(): Promise<{ observedAt: number; mode: string; paths: WorkspaceHealthPath[] }> {
  const data = record(await get<unknown>('packetway/edge-quality'));
  if (!data || number(data.observed_at) === null || !Array.isArray(data.resolvers)) throw new Error('Invalid edge quality response');
  const paths: WorkspaceHealthPath[] = [];
  for (const rawResolver of data.resolvers) {
    const resolver = record(rawResolver);
    if (!resolver || !Array.isArray(resolver.edges)) continue;
    const resolverName = str(resolver.resolver_name) || (number(resolver.resolver_id) ? '#' + resolver.resolver_id : '');
    for (const rawEdge of resolver.edges) {
      const edge = record(rawEdge);
      if (!edge) continue;
      const edgeId = number(edge.edge_id);
      const edgeName = str(edge.edge_name) || (edgeId ? '#' + edgeId : '');
      if (!resolverName || !edgeName) continue;
      const samples = Math.max(0, number(edge.samples) ?? 0);
      const error = samples > 0 ? number(edge.error_percent) : null;
      const hasTiming = samples > 0 && error !== null && error < 100;
      paths.push({ resolver: resolverName, edge: edgeName, resolverId: number(resolver.resolver_id) ?? 0, edgeId: edgeId ?? 0,
        reason: str(resolver.reason), cooldownUntil: number(resolver.cooldown_until) ?? 0, p95: hasTiming ? number(edge.p95_ms) : null,
        jitter: hasTiming ? number(edge.jitter_ms) : null, error, samples, state: str(edge.state) || 'unknown',
        preferred: edgeId !== null && edgeId > 0 && edgeId === number(resolver.preferred_edge_id),
        proposed: edgeId !== null && edgeId > 0 && edgeId === number(resolver.proposed_edge_id) });
    }
  }
  return { observedAt: number(data.observed_at)!, mode: str(record(data.config)?.mode), paths };
}
