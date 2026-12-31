import { $, confirmBox, dateTime, esc, fail, get, openModal, toast } from '../common';
import { t } from '../i18n';
import { tunnelRequest } from './api';
import type { NodeCards } from './cards';
import { inp, managementModeLabel, sel, tunnelStageRows, wtText } from './format';
import type { mountEditor } from './modals';
import type { Node, WTManagement, WTRuntime, WTStage } from './types';

export function createWatTunnel(cards: NodeCards, editor: ReturnType<typeof mountEditor>) {
  const { load, nodeById, wtPill } = cards;

  // ---- WatTunnel management ----
  function renderWTStages(stages: WTStage[] = [], staged = false) {
    const labels: Record<string, string> = {
      preflight: wtText('Check the current path, cores and ports', 'بررسی مسیر فعلی، هسته‌ها و درگاه‌ها'),
      stage_node: wtText('Stage the node listener and arm rollback', 'آماده‌سازی نود و فعال‌سازی بازگشت خودکار'),
      start_client: wtText('Start the panel client', 'راه‌اندازی کلاینت پنل'),
      verify: wtText('Verify mTLS and 4 KB echo', 'بررسی mTLS و بازگشت ۴ کیلوبایت داده'),
      commit: wtText('Commit on the node', 'تثبیت تنظیمات در نود'),
      cutover: wtText('Switch panel management to WatTunnel', 'تغییر مسیر مدیریت پنل به WatTunnel'),
    };
    if (stages.some(s => s.stage === 'rollback')) labels.rollback = wtText('Restore the previous configuration', 'بازیابی تنظیمات قبلی');
    const failed = stages.some(s => s.status === 'failed');
    $('nw-stages').innerHTML = tunnelStageRows(Object.entries(labels).map(([stage, label], index) => {
      const result = stages.find(s => s.stage === stage);
      // The GET endpoint exposes the staging deadline, not a stream of individual stage results.
      const status = failed ? 'skipped' : staged && index < 2 ? 'ok' : 'pending';
      return { stage, label, status, ...result };
    }));
  }

  let wtSession = 0;
  function openWTModal(n: Node) {
    if (inp('n-addr').value.trim() !== n.addr) {
      sel('n-mgmt-mode').value = n.mgmt_mode || 'direct';
      editor.mgmtVis();
      toast(wtText('Save the new address before configuring WatTunnel.', 'پیش از تنظیم WatTunnel آدرس جدید را ذخیره کنید.'), 'err');
      return;
    }
    const session = ++wtSession;
    const modal = $('m-node-wt');
    const visible = () => session === wtSession && !modal.hidden;
    const path = 'nodes/' + n.id + '/wattunnel';
    const carrier = sel('nw-carrier'), port = inp('nw-port'), reverse = inp('nw-reverse'), fallback = sel('nw-fallback');
    const button = (action: string) => $<HTMLButtonElement>('nw-' + action);
    let data: WTManagement | undefined, results: WTStage[] | undefined;
    let timer = 0, request = 0, working = false, populate = true, failedTunnel = false;
    const eligible = n.enabled && n.joined;
    $('m-node').hidden = true;
    $('nw-name').textContent = n.name;
    $('nw-status').textContent = t('common.loading');
    $('nw-error').hidden = $('nw-live-error').hidden = true;
    $('nw-progress').textContent = '';
    $('nw-fields').hidden = true;
    renderWTStages();
    openModal(modal.id);

    function controls() {
      const configured = !!data?.mgmt_wt.tunnel_id;
      const active = data?.mgmt_mode === 'wattunnel';
      button('delete').hidden = !configured && !failedTunnel;
      button('reconnect').hidden = !configured;
      button('disconnect').hidden = !active && data?.mgmt_wt_state.status !== 'cleanup_failed';
      const locked = working || !data || populate || !!data.remote?.staged_expires_at;
      button('apply').disabled = button('reconnect').disabled = locked || !eligible;
      button('disconnect').disabled = button('delete').disabled = locked;
      button('back').disabled = working;
      carrier.disabled = reverse.disabled = port.disabled = fallback.disabled = locked;
    }

    function showStatus(d: WTManagement) {
      const cfg = d.mgmt_wt, state = d.mgmt_wt_state;
      const remote = d.remote?.runtime_status, deadline = d.remote?.staged_expires_at;
      if (populate) {
        carrier.querySelector('[data-saved]')?.remove();
        if (cfg.carrier && !Array.from(carrier.options).some(o => o.value === cfg.carrier)) {
          const saved = new Option(cfg.carrier, cfg.carrier);
          saved.dataset.saved = 'true';
          carrier.add(saved);
        }
        carrier.value = cfg.carrier || 'auto';
        reverse.checked = !!cfg.reverse;
        port.value = String(cfg.transport_port || 0);
        fallback.value = cfg.fallback_mode || (d.mgmt_mode === 'xray' ? 'xray' : 'direct');
        populate = false;
        $('nw-fields').hidden = false;
      }
      const runtime = (r?: WTRuntime) => r?.state || (r?.running ? wtText('Running', 'فعال') : wtText('Stopped', 'متوقف'));
      const parts = [t('nodes.gre_active_mode') + ' · ' + managementModeLabel(d.mgmt_mode),
        wtText('Panel', 'پنل') + ' · ' + runtime(d.local),
        wtText('Node', 'نود') + ' · ' + (d.remote ? runtime(remote) : wtText('Unavailable', 'در دسترس نیست'))];
      if (state.last_verified_at) parts.push(wtText('Verified', 'تأیید شد') + ' · ' + dateTime(state.last_verified_at * 1000));
      if (deadline) parts.push(wtText('Automatic rollback at ', 'زمان بازگشت خودکار ') + dateTime(deadline * 1000));
      $('nw-status').innerHTML = wtPill(state, d.mgmt_mode === 'wattunnel' && (!!d.error || !d.local?.running || !remote?.running))
        + parts.map(part => '<span>' + esc(part) + '</span>').join('');
      const warning = [!eligible && wtText('Enable and join this node before activation.', 'پیش از فعال‌سازی، نود را فعال و متصل کنید.'),
        d.error, d.remote?.error, state.last_error, d.local?.last_error, remote?.last_error].filter(Boolean).join(' · ');
      $('nw-live-error').textContent = warning;
      $('nw-live-error').hidden = !warning;
      renderWTStages(results ?? state.stages, !!deadline);
      controls();
    }

    function schedule() {
      clearTimeout(timer);
      timer = window.setTimeout(() => { if (visible()) void refresh(); }, working ? 2000 : 10000);
    }
    async function refresh() {
      const seq = ++request;
      clearTimeout(timer);
      button('refresh').disabled = true;
      try {
        const d = await get<WTManagement>(path);
        if (!visible() || seq !== request) return;
        data = d;
        showStatus(d);
      } catch (e) {
        if (!visible() || seq !== request) return;
        $('nw-live-error').textContent = String(e);
        $('nw-live-error').hidden = false;
        if (!data) $('nw-status').textContent = wtText('Status unavailable', 'وضعیت در دسترس نیست');
      } finally {
        if (visible() && seq === request) {
          button('refresh').disabled = false;
          schedule();
        }
      }
    }

    async function change(action: 'apply' | 'reconnect' | 'disconnect' | 'delete') {
      if (working || !data || !visible()) return;
      if (action === 'apply' && !port.reportValidity()) return;
      if (action === 'delete') {
        const ok = await confirmBox(wtText('Delete management WatTunnel?', 'تونل مدیریت WatTunnel حذف شود؟'),
          wtText('Remove the saved tunnel on both hosts. Fallback path', 'تونل ذخیره‌شده در دو میزبان حذف می‌شود. مسیر جایگزین') + ' · ' + esc(managementModeLabel(fallback.value)), t('nodes.gre_delete'));
        if (session !== wtSession) return;
        openModal(modal.id);
        if (!ok) return;
      }
      const cutover = action === 'apply' || action === 'reconnect';
      working = true;
      controls();
      $('nw-error').hidden = true;
      $('nw-progress').textContent = cutover ? t('nodes.gre_applying') : wtText('Checking fallback…', 'بررسی مسیر جایگزین…');
      if (cutover) {
        results = [];
        renderWTStages(results);
      }
      schedule();
      try {
        const body = action === 'apply' ? {
          carrier: carrier.value, reverse: reverse.checked, transport_port: port.valueAsNumber,
          fallback_mode: fallback.value, advanced: data.mgmt_wt.advanced,
        } : action === 'reconnect' ? {} : { fallback_mode: fallback.value };
        const remove = action === 'delete';
        const res = await tunnelRequest<{ id?: number; deploy_stages?: WTStage[] }>(remove ? 'DELETE' : 'POST',
          remove ? path + '?fallback_mode=' + encodeURIComponent(fallback.value) : path + '/' + action, remove ? undefined : body);
        if (!visible()) return;
        results = res.data?.deploy_stages ?? (res.ok ? undefined : results);
        if (results) renderWTStages(results);
        if (!res.ok) {
          // A failed first deployment can leave a disabled row without a committed node config.
          if (res.data?.id) failedTunnel = true;
          throw new Error(res.errorText);
        }
        failedTunnel = false;
        populate = true;
        toast(n.name + ' · ' + wtText('WatTunnel updated', 'WatTunnel به‌روز شد'));
      } catch (e) {
        if (!visible()) return;
        $('nw-error').textContent = e instanceof Error ? e.message : String(e);
        $('nw-error').hidden = false;
      } finally {
        void load().catch(fail);
        if (visible()) {
          $('nw-progress').textContent = '';
          await refresh();
          if (visible()) {
            working = false;
            controls();
            schedule();
          }
        }
      }
    }
    for (const action of ['apply', 'reconnect', 'disconnect', 'delete'] as const) {
      button(action).onclick = () => void change(action);
    }
    button('refresh').onclick = () => void refresh();
    button('back').onclick = () => {
      modal.hidden = true;
      clearTimeout(timer);
      editor.returnFromTunnel(nodeById(n.id) || n, data && !populate ? data.mgmt_mode : undefined);
    };
    controls();
    void refresh();
  }

  return { openWTModal };
}
