import { confirmBox, del, fail, openModal, patch, post, status, toast } from '../common';
import { openNodeDNS } from '../node-dns-upstreams';
import type { NodeCards } from './cards';
import type { createDiagnostics } from './diagnostics';
import type { mountGRE } from './gre';
import type { mountEditor } from './modals';
import type { mountMonitoring } from './monitoring';
import type { createWatTunnel } from './wattunnel';

export function bindActions(
  cards: NodeCards,
  { fill, removePoolEntry }: ReturnType<typeof mountEditor>,
  { openStatsModal, openLogsModal, openXrayModal }: ReturnType<typeof mountMonitoring>,
  { openDiagnostics }: ReturnType<typeof createDiagnostics>,
  { openGREModal }: ReturnType<typeof mountGRE>,
  { openWTModal }: ReturnType<typeof createWatTunnel>,
) {
  const { load, nodeById, restartingIds, draw } = cards;

  // ---- Global Click Actions (all indexed by data-id) ----
  document.addEventListener('click', async e => {
    const el = e.target as HTMLElement;
    if (el.closest('[data-new]')) { fill(null); openModal('m-node'); return; }
    const rp = el.closest('[data-rmp]'); if (rp) { removePoolEntry(rp.getAttribute('data-rmp')!); return; }

    const dnsButton = el.closest<HTMLElement>('[data-ndns]');
    if (dnsButton) {
      await openNodeDNS(Number(dnsButton.dataset.ndns), dnsButton.dataset.action === 'test_dns', load);
      return;
    }
    const diagBtn = el.closest<HTMLElement>('[data-diag]');
    if (diagBtn) {
      const n = nodeById(Number(diagBtn.dataset.diag));
      if (n) openDiagnostics(n);
      return;
    }
    const wtBtn = el.closest<HTMLElement>('[data-wt]');
    if (wtBtn) {
      const n = nodeById(Number(wtBtn.dataset.wt));
      if (n) { fill(n); openWTModal(n); }
      return;
    }
    const greBtn = el.closest<HTMLElement>('[data-gre]');
    if (greBtn) {
      const n = nodeById(+(greBtn.getAttribute('data-id') || greBtn.getAttribute('data-gre')!));
      if (n) openGREModal(n);
      return;
    }
    const statsBtn = el.closest<HTMLElement>('[data-stats]');
    if (statsBtn) {
      const n = nodeById(+(statsBtn.getAttribute('data-id') || statsBtn.getAttribute('data-stats')!));
      if (n) openStatsModal(n);
      return;
    }
    const logsBtn = el.closest<HTMLElement>('[data-logs]');
    if (logsBtn) {
      const n = nodeById(+(logsBtn.getAttribute('data-id') || logsBtn.getAttribute('data-logs')!));
      if (n) openLogsModal(n);
      return;
    }
    const syncBtn = el.closest<HTMLElement>('[data-sync]');
    if (syncBtn) {
      const n = nodeById(+(syncBtn.getAttribute('data-id') || syncBtn.getAttribute('data-sync')!));
      if (!n) return;
      syncBtn.classList.add('spin');
      try {
        await post('nodes/' + n.id + '/sync');
        toast(n.name + ': config synced');
        await load();
      } catch (er) { fail(er); }
      finally { syncBtn.classList.remove('spin'); }
      return;
    }
    const geoBtn = el.closest<HTMLElement>('[data-geo]');
    if (geoBtn) {
      const n = nodeById(+(geoBtn.getAttribute('data-id') || geoBtn.getAttribute('data-geo')!));
      if (!n) return;
      geoBtn.classList.add('spin');
      try {
        const r = await post<{ ok: boolean; version?: string; changed?: boolean }>('nodes/' + n.id + '/geo');
        toast(n.name + ': geofiles ' + (r && r.changed ? 'updated' : 'up to date') + (r && r.version ? ' (' + r.version + ')' : ''));
        await load();
      } catch (er) { fail(er); }
      finally { geoBtn.classList.remove('spin'); }
      return;
    }
    const xrayBtn = el.closest<HTMLElement>('[data-xray]');
    if (xrayBtn) {
      const n = nodeById(+(xrayBtn.getAttribute('data-id') || xrayBtn.getAttribute('data-xray')!));
      if (n) openXrayModal(n);
      return;
    }
    const drainBtn = el.closest<HTMLElement>('[data-drain]');
    if (drainBtn) {
      const n = nodeById(+(drainBtn.getAttribute('data-id') || drainBtn.getAttribute('data-drain')!));
      if (!n) return;
      try {
        await patch('nodes/' + n.id, { drain: !n.drain });
        toast(n.name + (n.drain ? ': drain mode disabled' : ': drain mode enabled'));
        await load();
      } catch (er) { fail(er); }
      return;
    }
    const enableBtn = el.closest<HTMLElement>('[data-enable]');
    if (enableBtn) {
      const n = nodeById(+(enableBtn.getAttribute('data-id') || enableBtn.getAttribute('data-enable')!));
      if (!n || n.local) return;
      try {
        await patch('nodes/' + n.id, { enabled: !n.enabled });
        toast(n.name + (n.enabled ? ' disabled' : ' enabled'));
        await load();
      } catch (er) { fail(er); }
      return;
    }
    const ed = el.closest<HTMLElement>('[data-edit]');
    if (ed) {
      const n = nodeById(+(ed.getAttribute('data-id') || ed.getAttribute('data-edit')!));
      if (n) { fill(n); openModal('m-node'); }
      return;
    }
    const up = el.closest<HTMLButtonElement>('[data-update]');
    if (up) {
      const n = nodeById(+(up.getAttribute('data-id') || up.getAttribute('data-update')!));
      if (!n) return;
      up.disabled = true;
      try {
        await post('nodes/' + n.id + '/update');
        toast(n.name + ' is updating to ' + (status ? status.version : 'the panel\'s version'));
        await load();
      } catch (er) { fail(er); up.disabled = false; }
      return;
    }
    const rs = el.closest<HTMLElement>('[data-restart]');
    if (rs) {
      const n = nodeById(+(rs.getAttribute('data-id') || rs.getAttribute('data-restart')!));
      if (!n) return;
      restartingIds.add(n.id);
      rs.classList.add('spin');
      try {
        await post('nodes/' + n.id + '/restart');
        toast(n.local ? 'Forwarding restarted on this server' : n.name + ' is restarting');
      } catch (er) {
        restartingIds.delete(n.id);
        rs.classList.remove('spin');
        fail(er);
        return;
      }
      // Poll briefly until reconnected (max 5 attempts)
      let tries = 0;
      const poll = () => {
        tries++;
        load().then(() => {
          if (restartingIds.has(n.id) && tries < 5) setTimeout(poll, 2000);
          else { restartingIds.delete(n.id); draw(); }
        }).catch(() => {
          if (tries < 5) setTimeout(poll, 2000);
          else { restartingIds.delete(n.id); draw(); }
        });
      };
      setTimeout(poll, 2500);
      return;
    }
    const dl = el.closest<HTMLElement>('[data-del]');
    if (dl) {
      const n = nodeById(+(dl.getAttribute('data-id') || dl.getAttribute('data-del')!));
      if (!n) return;
      const how = n.live.docker ? 'Remove its container on the server: <span class="kbd">docker rm -f dns-ui</span>.' : 'Uninstall it on the server with <span class="kbd">dns-ui</span>, option 9.';
      if (await confirmBox('Delete ' + n.name + '?', 'The panel stops using it. ' + how)) {
        try { await del('nodes/' + n.id); toast(n.name + ' deleted'); await load(); } catch (er) { fail(er); }
      }
    }
  });
}
