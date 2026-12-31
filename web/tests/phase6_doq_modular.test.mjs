import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import ts from 'typescript';

const src = fileURLToPath(new URL('../src/', import.meta.url));
const bundle = await build({
  absWorkingDir: src, stdin: { resolveDir: src, contents: `
    export * as settings from './pages/settings';
    export * as wattunnel from './pages/wattunnel';
    export * as nodes from './pages/nodes';
    export { en } from './i18n/en';
    export { fa } from './i18n/fa';
    export { setLang } from './i18n';
  ` },
  bundle: true, write: false, metafile: true, format: 'esm', platform: 'neutral',
});
Object.defineProperty(globalThis, 'localStorage', { value: { getItem: () => null, setItem() {} }, configurable: true });
globalThis.document = {
  readyState: 'loading', addEventListener() {}, querySelectorAll: () => [], getElementById: () => null,
  documentElement: { style: { removeProperty() {}, setProperty() {} }, setAttribute() {} },
};
globalThis.window = { matchMedia: () => ({ addEventListener() {} }), addEventListener() {}, dispatchEvent() {} };
globalThis.CustomEvent ??= class extends Event {};
const ui = await import('data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].text).toString('base64'));
const { settings, en, fa } = ui;

// Snapshot of the public imports before the split, including erased TS declarations.
const wtTypes = `CoreStatus CarrierStateEntry LiveStats TunnelRuntimeStatus WGPeerStatus WGStatus WtHealth WTStageResult
  WatTunnelEvent LinkedGroupRef CarrierInfo CapabilityEntry CapabilitiesResponse OverviewResponse WatTunnel HistorySample
  TunnelHistoryResponse CarrierToggleResponse BenchmarkPathResult BenchmarkResponse BenchmarkRequest NodeSummary
  TunnelInspectResponse FullCheckItem FullCheckResponse ExitEntryConn SysStats ExitServer WGPreflightResult CoreNodeRow
  CoreStatusResponse ReleaseItem CoreSettings LogLine TunnelLogsResponse TunnelFormInput SparklineSample LegMuteState
  SparklineStore ParsedSpeedtest`.split(/\s+/);
const wtValues = `QUICK_SWITCH_PRESETS QUICK_SWITCH_CARRIERS FORTRESS_LEGS WG_PREFLIGHT_FIX_CMD SPARKLINE_WINDOW_SEC
  MAX_SPARK_SAMPLES normalizeSampleTs pruneSparklineSamples extractHistorySparklineSamples extractHistoryRttSamples
  mergeHistorySamples createSparklineStore extractBondedLegs formatPerLegPorts hasLiveCarrierMuteState resolveLegMuteState
  renderBondedLegsHTML buildBenchmarkRequest renderBenchmarkResultHTML unavailableText formatLatencyMs formatPacketLoss
  formatThroughputBps formatTrafficPair formatExitIP formatCpuRam formatHandshakeAge needsPreflightFix renderSparklineSVG
  buildTunnelPayload buildQuickSwitchPayload parseSpeedtestResult formatCheckDetail filterLogLines recoveryHintForStages
  stageLabel renderDeployStagesHTML formatLogLines formatEventLines diagnosticHintForType`.split(/\s+/);

test('page imports retain every runtime and TypeScript export', () => {
  const program = ts.createProgram(['wattunnel', 'nodes'].map(name => src + 'pages/' + name + '.ts'), {
    module: ts.ModuleKind.ESNext, moduleResolution: ts.ModuleResolutionKind.Bundler, noLib: true,
  });
  const checker = program.getTypeChecker();
  for (const [page, values, types] of [
    ['wattunnel', wtValues, wtTypes], ['nodes', ['mountRollingUpdate', 'renderRollingUpdate'], []],
  ]) {
    assert.deepEqual(Object.keys(ui[page]).sort(), [...values].sort());
    const symbol = checker.getSymbolAtLocation(program.getSourceFile(src + 'pages/' + page + '.ts'));
    assert.deepEqual(checker.getExportsOfModule(symbol).map(s => s.name).sort(), [...types, ...values].sort());
  }
});

for (const [page, modules] of [['wattunnel', ['cards', 'inspect', 'core', 'diagnostics']], ['nodes', ['cards', 'modals', 'rolling_update']]]) {
  test(page + ' entry bundles its feature modules', () => {
    for (const mod of modules) assert.ok(bundle.metafile.inputs[page + '/' + mod + '.ts'], 'missing module ' + mod);
  });
}

const doq = { proto: 'doq', ip: '0.0.0.0', enabled: true, port: 853 };
const doh = { proto: 'doh', ip: '0.0.0.0', enabled: true, port: 0, path: '/dns-query', http3: true };

test('legacy configurations gain a disabled DoQ row and existing rows keep their settings', () => {
  assert.equal(typeof settings.normalizeListeners, 'function');
  assert.deepEqual(settings.normalizeListeners([doh]), [doh, { ...doq, enabled: false }]);
  assert.deepEqual(settings.normalizeListeners([{ ...doq, port: 8853 }, doh]), [{ ...doq, port: 8853 }, doh]);
  assert.deepEqual(settings.normalizeListeners([{ ...doq, port: 0 }]), [doq]);
  assert.deepEqual(settings.normalizeListeners([{ proto: 'doq', enabled: true }]), [doq]);
});

test('save serializes DoQ defaults and DoH HTTP/3 independently, preserving panel port zero', () => {
  assert.equal(typeof settings.serializeListener, 'function');
  assert.deepEqual(settings.serializeListener({ ...doq, port: '', ip: ' 0.0.0.0 ', http3: true, path: '/bad' }), doq);
  assert.deepEqual(settings.serializeListener({ ...doh, port: '0', path: ' /dns-query ' }), doh);
  assert.deepEqual(settings.serializeListener({ ...doh, port: '443', http3: false }), { ...doh, port: 443, http3: false });
  assert.deepEqual(settings.serializeListener({ ...doq, proto: 'dot', http3: true }), { ...doq, proto: 'dot' });
});

test('listener controls allow DoQ and expose a checked HTTP/3 toggle only for DoH', () => {
  assert.equal(typeof settings.renderListenerRows, 'function');
  const html = settings.renderListenerRows([doq, doh]);
  assert.doesNotMatch(html, /disabled/);
  assert.match(html, /data-l="0" data-k="enabled" checked/);
  assert.match(html, /data-l="1" data-k="http3" checked/);
  assert.equal(html.match(/data-k="http3"/g).length, 1);
});

test('requested and bound endpoints remain distinct on address mismatch and status errors are escaped', () => {
  assert.equal(typeof settings.renderListenerStatus, 'function');
  const html = settings.renderListenerStatus([doq], [
    { proto: 'doq', addr: '0.0.0.0:8853', up: true },
    { proto: 'doq', addr: '0.0.0.0:853', up: false, error: '<busy>' },
  ], 443);
  assert.match(html, /pill--warn[^>]*dir="ltr"[^>]*>DoQ .*:853</);
  assert.match(html, /pill--ok[^>]*dir="ltr"[^>]*>DoQ .*:8853</);
  assert.match(html, /&lt;busy&gt;/);
  assert.doesNotMatch(html, /<busy>/);
  const legacy = settings.renderListenerStatus([doh], [{ ...doh, port: 443, up: true }], 443);
  assert.match(legacy, /pill--ok[^>]*>DoH .*:443</);
  assert.doesNotMatch(legacy, /pill--ok[^>]*>HTTP\/3/);
});

test('preflight accounts for UDP wildcard overlaps, DoH shared port, disabled rows and TCP separation', () => {
  assert.equal(typeof settings.listenerConflicts, 'function');
  assert.match(settings.listenerConflicts([{ ...doq, port: 53 }], 443)[0], /53/);
  const udp = { ...doq, proto: 'udp', ip: '192.0.2.1' };
  assert.equal(settings.listenerConflicts([doq, udp], 443).length, 1);
  assert.equal(settings.listenerConflicts([doq, { ...doh, port: 853 }], 443).length, 1);
  assert.deepEqual(settings.listenerConflicts([doq, { ...doh, http3: false }], 853), []);
  assert.deepEqual(settings.listenerConflicts([doq, { ...doq, proto: 'dot' }, { ...udp, enabled: false }], 443), []);
  assert.deepEqual(settings.listenerConflicts([{ ...doq, ip: '192.0.2.2' }, udp], 443), []);
});

test('port zero uses panel TCP for DoH and edge UDP 443 for HTTP/3, with separate binding evidence', () => {
  const panel = settings.renderListenerStatus([doh], [
    { proto: 'doh', up: true, addr: '0.0.0.0:8443' },
    { proto: 'h3', up: true, addr: '0.0.0.0:443' },
  ], 8443);
  assert.match(panel, /pill--info[^>]*>DoH 0.0.0.0:8443</);
  assert.match(panel, /pill--info[^>]*>HTTP\/3 0.0.0.0:443</);
  assert.match(panel, /pill--ok[^>]*>HTTP\/3 0.0.0.0:443</);
  assert.equal(settings.listenerConflicts([{ ...doq, port: 443 }, doh], 8443).length, 1);
  assert.deepEqual(settings.listenerConflicts([{ ...doq, port: 8443 }, doh], 8443), []);
});

test('DoQ setup copies the configured endpoint and escapes HTML in both text and attributes', () => {
  assert.equal(typeof settings.renderDoqSetup, 'function');
  const html = settings.renderDoqSetup([doq], 'dns.example.org');
  assert.match(html, /<code[^>]*dir="ltr">quic:\/\/dns.example.org:853<\/code>/);
  assert.match(html, /data-doq-copy="quic:\/\/dns.example.org:853"/);
  assert.match(settings.renderDoqSetup([{ ...doq, port: 8853 }], '2001:db8::1'), /quic:\/\/\[2001:db8::1\]:8853/);
  assert.equal(settings.renderDoqSetup([{ ...doq, enabled: false }], 'dns.example.org'), '');
  const unsafe = settings.renderDoqSetup([doq], 'a"><img src=x>');
  assert.doesNotMatch(unsafe, /<img/);
  assert.match(unsafe, /&quot;&gt;&lt;img/);
});

test('all listener translations have matching keys and placeholders in EN and FA, with LTR endpoints in RTL', () => {
  const keys = dict => Object.keys(dict).filter(k => k.startsWith('settings.listener.')).sort();
  assert.ok(keys(en).includes('settings.listener.conflict'));
  assert.deepEqual(keys(en), keys(fa));
  for (const key of keys(en)) {
    assert.ok(en[key].trim() && fa[key].trim(), key);
    assert.deepEqual((en[key].match(/\{\w+\}/g) || []).sort(), (fa[key].match(/\{\w+\}/g) || []).sort(), key);
  }
  ui.setLang('fa');
  try {
    assert.ok(settings.renderListenerRows([doq, doh]).includes(fa['settings.listener.http3']));
    assert.match(settings.renderDoqSetup([doq], 'example.org'), /dir="ltr">quic:\/\/example.org:853/);
  } finally { ui.setLang('en'); }
});
