/** Interpret one DomainProbeResult without treating zero values as measurements. */
export function probeStages(input: unknown): { dns: string; tcp443: string; tcp80: string; tls: string; http: string } {
  const stages = { dns: 'unknown', tcp443: 'unknown', tcp80: 'unknown', tls: 'unknown', http: 'unknown' };
  if (!input || typeof input !== 'object' || Array.isArray(input)) return stages;
  const probe = input as Record<string, unknown>;

  if ((typeof probe.dns_err === 'string' && probe.dns_err.trim()) || probe.dns_poisoned === true) {
    stages.dns = 'fail';
  } else if (Array.isArray(probe.dns_ips) && probe.dns_ips.some(ip => typeof ip === 'string' && ip.trim())) {
    stages.dns = 'pass';
  }
  // Boolean fields are serialized on early return and TCP-only runs. Even
  // after DNS, a shared deadline can prevent a dial from being attempted.
  if (probe.tcp_443_ok === true) stages.tcp443 = 'pass';
  if (probe.tcp_80_ok === true) stages.tcp80 = 'pass';
  if (typeof probe.tls_err === 'string' && probe.tls_err.trim()) stages.tls = 'fail';
  else if (probe.tls_ok === true) stages.tls = 'pass';
  if (typeof probe.http_status === 'number' && Number.isInteger(probe.http_status) && probe.http_status >= 100 && probe.http_status <= 999) {
    stages.http = String(probe.http_status);
  }
  return stages;
}
