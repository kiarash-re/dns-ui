import { $, bytes, copyText, dateTime, esc, fail, get, openModal, post, toast } from '../common';
import { t } from '../i18n';
import { managementError, managementModeLabel, mg, sel } from './format';
import type { Diagnostics, HistoryReport, Node, Series, TestResult, Trace } from './types';

export function createDiagnostics() {
  function diagnosticsHtml(d: Diagnostics): string {
    const viaXray = d.mode === 'xray';
    const connect = t(viaXray ? 'nodes.diag_proxy' : 'nodes.diag_connect');
    const stage = d.stage === 'connect' ? connect : t('nodes.diag_' + d.stage);
    const ms = (n?: number) => n == null ? '—' : n.toFixed(1) + ' ms';
    const row = (key: string, value: string) => '<dt>' + esc(key) + '</dt><dd><bdi>' + esc(value) + '</bdi></dd>';
    return '<div class="ns-xray"><strong style="color:var(' + (d.ok ? '--ok' : '--error') + ')">'
      + esc(d.ok ? t('nodes.diag_done') : t('nodes.diag_failed') + ' ' + stage) + '</strong>'
      + '<bdi dir="ltr" class="mono">' + esc(d.address) + '</bdi>'
      + (d.error && d.error !== d.stage + ' failed' ? '<div class="ns-err" dir="auto">' + esc(managementError(d.error)) + '</div>' : '')
      + '<dl>' + row(t('nodes.mgmt_mode'), managementModeLabel(d.mode))
      + row(connect, ms(d.connect_ms)) + row(t('nodes.diag_tls'), ms(d.tls_ms))
      + row('mTLS', t(d.mtls ? 'nodes.diag_verified' : 'nodes.diag_unknown'))
      + row(t('nodes.diag_protocol'), [d.tls_version, d.protocol].filter(Boolean).join(' · ') || '—')
      + row('HTTP', d.status_code ? String(d.status_code) : '—')
      + row(t('nodes.diag_ttfb'), ms(d.ttfb_ms)) + row(t('nodes.diag_total'), ms(d.total_ms))
      + '</dl></div>';
  }

  const detail = (label: string, value: string) => '<dt>' + esc(label) + '</dt><dd><bdi>' + esc(value) + '</bdi></dd>';
  const durationMS = (ms?: number) => ms == null ? '—' : ms.toFixed(1) + ' ms';

  function traceHtml(d: Trace): string {
    const title = d.direction
      ? [mg(d.direction), bytes(d.size), mg(d.compressed ? 'compressed' : 'plain')].join(' · ')
      : dateTime(Date.parse(d.timestamp)) + ' · ' + d.method + ' ' + d.path;
    const stage = d.failure_stage ? t('nodes.diag_' + d.failure_stage) : '';
    const timings = Object.entries(d.server_timings || {}).map(([key, ms]) => detail(mg(key), ms.toFixed(2))).join('');
    return '<details><summary><bdi>' + esc(title) + '</bdi> · ' + esc(d.protocol || '—') + ' · '
      + (d.status_code || '—') + ' · ' + durationMS(d.total_ms)
      + (stage ? ' · <span style="color:var(--error)">' + esc(stage) + '</span>' : '')
      + (d.direction ? ' · ' + esc(mg('wire')) + ' ' + bytes(d.direction === 'download' ? d.resp_wire_bytes : d.req_wire_bytes) : '')
      + '</summary><dl>' + detail(mg('id'), d.correlation_id)
      + detail(t('nodes.diag_protocol'), [d.protocol, d.tls_version, mg(d.conn_reused ? 'reused' : 'fresh')].join(' · '))
      + detail(t('nodes.diag_connect'), durationMS(d.connect_ms)) + detail(t('nodes.diag_tls'), durationMS(d.tls_ms))
      + detail(t('nodes.diag_ttfb'), durationMS(d.ttfb_ms)) + detail(mg('upload'), bytes(d.req_wire_bytes))
      + detail(mg('download'), bytes(d.resp_wire_bytes)) + '</dl>'
      + (timings ? '<strong>' + esc(mg('server')) + '</strong><dl>' + timings + '</dl>' : '') + '</details>';
  }

  function seriesHtml(s: Series): string {
    return '<dl>' + detail(mg('success'), s.success_rate.toFixed(1) + '%')
      + detail(mg('latency'), [s.min_ms, s.avg_ms, s.max_ms].map(v => v.toFixed(1)).join(' / '))
      + detail(mg('reused'), s.reused_count + ' / ' + s.attempts.length) + '</dl>'
      + s.attempts.map((d, i) => '<details><summary>' + (i + 1) + ' · ' + esc(mg(d.conn_reused ? 'reused' : 'fresh'))
        + ' · ' + esc(d.protocol || '—') + ' · ' + durationMS(d.total_ms)
        + ' · ' + esc(t('nodes.diag_' + d.stage)) + '</summary>' + diagnosticsHtml(d) + '</details>').join('');
  }

  function testHtml(result: TestResult): string {
    if ('address' in result) return diagnosticsHtml(result);
    if ('unsupported' in result) return result.unsupported ? esc(mg('unsupported')) : result.attempts.map(traceHtml).join('');
    if ('success_rate' in result) return seriesHtml(result);
    return (['http1', 'h2'] as const).map(p => (['repeated', 'persistent'] as const).map(k =>
      '<h3><bdi>' + (p === 'http1' ? 'HTTP/1.1' : 'HTTP/2') + '</bdi> · ' + esc(mg(k)) + '</h3>' + seriesHtml(result[p][k])).join('')).join('');
  }

  function overviewHtml(l: HistoryReport): string {
    const stamp = (s: number) => s ? dateTime(s * 1000) : '—';
    return '<dl>' + detail(mg('state'), mg(l.health_state)) + detail(mg('traffic'), mg(l.traffic_eligible ? 'eligible' : 'excluded'))
      + detail(mg('last_health_ok'), stamp(l.last_health_ok)) + detail(mg('last_sync_ok'), stamp(l.last_sync_ok))
      + detail(mg('last_poll_ok'), stamp(l.last_poll_ok)) + detail(mg('retry'), String(l.sync_retry_count))
      + detail(mg('next'), stamp(l.next_sync_retry_at)) + '</dl>';
  }

  let diagSession = 0;
  function openDiagnostics(n: Node) {
    const session = ++diagSession;
    const run = $<HTMLButtonElement>('nd-run');
    const mode = sel('nd-mode'), protocol = sel('nd-protocol'), test = sel('nd-test');
    const out = $('nd-result'), summary = $('nd-summary'), tabs = $('nd-tabs');
    const path = 'nodes/' + n.id + '/diagnostics';
    const nonDirect = !!n.mgmt_mode && n.mgmt_mode !== 'direct';
    const report: Record<string, HistoryReport | TestResult> = {};
    const choices: Record<string, string[]> = {
      overview: ['single'], connection: ['single', 'repeated', 'protocol_compare'],
      payloads: ['payload', 'config_dryrun'], persistent: ['persistent'], recent: [],
    };
    let tab = 'overview';
    $('nd-name').textContent = n.name;
    $('nd-current').textContent = t('nodes.diag_current') + ' · ' + managementModeLabel(n.mgmt_mode);
    mode.value = 'current';
    mode.options[1].hidden = !nonDirect;
    protocol.value = n.mgmt_settings?.protocol || 'auto';
    tabs.innerHTML = Object.keys(choices).map(k => '<button type="button" class="btn" data-tab="' + k + '">' + esc(mg(k)) + '</button>').join('');
    function lock(pending: boolean) {
      run.disabled = test.disabled = pending;
      mode.disabled = pending || !nonDirect;
      protocol.disabled = pending || test.value === 'protocol_compare';
      tabs.querySelectorAll('button').forEach(button => { button.disabled = pending; });
    }
    async function execute(history: boolean) {
      lock(true);
      out.textContent = t('nodes.diag_running');
      try {
        if (history) {
          const h = await get<HistoryReport>(path + '/history');
          if (session !== diagSession) return;
          report.history = h;
          if (tab === 'overview') summary.innerHTML = overviewHtml(h);
          out.innerHTML = tab === 'recent' ? h.recent_traces.slice().reverse().map(traceHtml).join('') || esc(mg('empty')) : '';
        } else {
          const d = await post<TestResult>(path, { mode: mode.value, protocol: protocol.value, test: test.value });
          if (session !== diagSession) return;
          report[[mode.value, protocol.value, test.value].join('/')] = d;
          out.innerHTML = testHtml(d);
        }
      } catch (e) {
        if (session === diagSession) out.textContent = managementError(e instanceof Error ? e.message : String(e));
      } finally {
        if (session === diagSession) lock(false);
      }
    }
    function selectTab(key: string) {
      tab = key;
      tabs.querySelectorAll('button').forEach(button => button.setAttribute('aria-pressed', String(button.dataset.tab === tab)));
      out.textContent = summary.textContent = '';
      $('nd-settings').hidden = tab === 'recent';
      $('nd-test-row').hidden = choices[tab].length < 2;
      test.replaceChildren(...choices[tab].map(k => new Option(mg(k), k)));
      run.textContent = tab === 'recent' ? mg('refresh') : t('nodes.diag_run');
      lock(false);
      if (tab === 'overview' || tab === 'recent') void execute(true);
    }
    tabs.onclick = e => {
      const key = (e.target as HTMLElement).closest('button')?.dataset.tab;
      if (key) selectTab(key);
    };
    mode.onchange = protocol.onchange = test.onchange = () => { out.textContent = ''; lock(false); };
    run.onclick = () => execute(tab === 'recent');
    $('nd-copy').onclick = () => copyText(JSON.stringify(report, null, 2)).then(() => toast(mg('copied')), fail);
    selectTab('overview');
    openModal('m-node-diag');
  }

  return { openDiagnostics };
}
