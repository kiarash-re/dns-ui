export async function tunnelRequest<T>(method: string, path: string, body?: unknown): Promise<{ ok: boolean; status: number; data: T | null; errorText: string }> {
  const init: RequestInit = { method, headers: { 'X-DNS-UI': '1' }, credentials: 'same-origin' };
  if (body !== undefined) {
    (init.headers as Record<string, string>)['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const r = await fetch('api/v1/' + path, init);
  if (r.status === 401 && !location.pathname.endsWith('/login')) {
    location.href = 'login';
    throw new Error('sign in first');
  }
  const text = await r.text();
  let data: T | null = null;
  try { data = text ? JSON.parse(text) as T : null; } catch { /* not JSON */ }
  const errMsg = (data && typeof data === 'object' && 'error' in data && typeof (data as { error?: unknown }).error === 'string')
    ? String((data as { error?: string }).error)
    : (text || r.statusText);
  return { ok: r.ok, status: r.status, data, errorText: errMsg };
}
