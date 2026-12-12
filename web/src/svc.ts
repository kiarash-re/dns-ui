// DNS server controls (Overview card and Settings > DNS Server): restart, stop with a confirm, start.
import { duration, fail, get, openModal, post, toast } from './common';

export interface DnsNodeStatus {
  id: number; name: string; addr: string; online: boolean; dns_running: boolean; dns_total: number;
}

export interface DnsStatus {
  running: boolean; since: number; stopped: boolean;
  panel_dns?: boolean;
  dns_nodes?: DnsNodeStatus[];
  listeners: { proto: string; ip: string; port: number; path?: string; enabled: boolean; up: boolean; error?: string }[];
}

let state: 'running' | 'stopped' | 'restarting' | 'remote_ok' | 'remote_down' | 'control_plane' = 'running';
let since = 0;
let remoteUp = 0;
let remoteTotal = 0;
const subs: ((s: DnsStatus) => void)[] = [];

function draw() {
  const isRemoteOnly = state === 'remote_ok' || state === 'remote_down' || state === 'control_plane';
  document.querySelectorAll<HTMLElement>('[data-svc]').forEach(el => {
    const dot = el.querySelector('.svc-st .dot')!, txt = el.querySelector('[data-svc-text]')!;
    const stop = el.querySelector<HTMLButtonElement>('[data-svc-stop]')!, rs = el.querySelector<HTMLButtonElement>('[data-svc-restart]')!;
    if (state === 'remote_ok') {
      dot.className = 'dot dot--ok dot--live';
      txt.textContent = 'Remote DNS · ' + remoteUp + '/' + remoteTotal + ' node' + (remoteTotal === 1 ? '' : 's') + ' up';
    } else if (state === 'remote_down') {
      dot.className = 'dot dot--error';
      txt.textContent = 'Remote DNS · 0/' + remoteTotal + ' online';
    } else if (state === 'control_plane') {
      dot.className = 'dot';
      txt.textContent = 'Control Plane (local DNS off)';
    } else {
      dot.className = 'dot ' + (state === 'running' ? 'dot--ok dot--live' : state === 'stopped' ? 'dot--error' : 'dot--warn');
      txt.textContent = state === 'running' ? 'Running · up ' + duration(Date.now() / 1000 - since) : state === 'stopped' ? 'Stopped' : 'Restarting…';
    }
    stop.hidden = isRemoteOnly;
    rs.hidden = isRemoteOnly;
    if (!isRemoteOnly) {
      stop.querySelector('span')!.textContent = state === 'stopped' ? 'Start' : 'Stop';
      stop.classList.toggle('btn--danger', state !== 'stopped'); stop.classList.toggle('btn--primary', state === 'stopped');
      stop.querySelector('use')!.setAttribute('href', state === 'stopped' ? '#i-zap' : '#i-stop');
      stop.disabled = rs.disabled = state === 'restarting';
      rs.classList.toggle('spin', state === 'restarting');
    }
    el.classList.toggle('is-stopped', state === 'stopped' || state === 'remote_down');
  });
}

export function setDnsStatus(s: DnsStatus) {
  since = s.since;
  const nodes = s.dns_nodes || [];
  remoteTotal = nodes.length;
  remoteUp = nodes.filter(n => n.online && n.dns_running).length;
  if (s.panel_dns === false) {
    state = remoteUp > 0 ? 'remote_ok' : remoteTotal > 0 ? 'remote_down' : 'control_plane';
  } else {
    state = s.running ? 'running' : 'stopped';
  }
  draw();
  subs.forEach(f => f(s));
}

export function onDnsStatus(f: (s: DnsStatus) => void) { subs.push(f); }

async function act(a: string) {
  try {
    const s = await post<DnsStatus>('dns/' + a);
    setDnsStatus(s);
    toast(a === 'stop' ? 'DNS server stopped' : a === 'start' ? 'DNS server started' : 'DNS server restarted');
  } catch (e) { fail(e); refresh(); }
}

export async function refresh() {
  try { setDnsStatus(await get<DnsStatus>('dns')); } catch { /* keep */ }
}

export function bindSvc() {
  document.addEventListener('click', e => {
    const t = e.target as HTMLElement;
    if (t.closest('[data-svc-restart]')) { state = 'restarting'; draw(); setTimeout(() => act('restart'), 400); return; }
    if (t.closest('[data-svc-stop]')) { if (state === 'stopped') act('start'); else openModal('m-stop'); return; }
    if (t.closest('[data-svc-confirm]')) act('stop');
  });
  setInterval(draw, 30000);
}
