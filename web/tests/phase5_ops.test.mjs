import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

function workflow(name) {
  const input = readFileSync(new URL('../../.github/workflows/' + name + '.yml', import.meta.url), 'utf8');
  // macOS ships Ruby/Psych even when its Python lacks PyYAML.
  const python = spawnSync('python3', ['-c', 'import sys,json,yaml; print(json.dumps(yaml.safe_load(sys.stdin)))'], { input, encoding: 'utf8' });
  if (python.error?.code === 'ENOENT' || python.stderr?.includes("No module named 'yaml'")) {
    return JSON.parse(execFileSync('ruby', ['-ryaml', '-rjson', '-e', 'puts JSON.generate(YAML.safe_load(STDIN.read))'], { input }));
  }
  assert.equal(python.status, 0, python.stderr);
  return JSON.parse(python.stdout);
}

test('published releases, dispatch and reusable Docker builds retain scoped permissions', () => {
  const docker = workflow('docker'), release = workflow('release');
  const triggers = docker.on ?? docker.true;
  assert.deepEqual(triggers.release.types, ['published']);
  assert.ok(triggers.workflow_dispatch.inputs.tag.required);
  assert.deepEqual(triggers.workflow_call?.inputs, {
    tag: { type: 'string', required: true },
    latest: { type: 'boolean', required: false, default: false },
  });
  const imagePerms = { contents: 'read', packages: 'write' };
  assert.deepEqual(docker.permissions, imagePerms);
  assert.deepEqual(release.jobs.release.permissions, { contents: 'write' });
  const job = release.jobs.docker;
  assert.equal(job.needs, 'release');
  assert.equal(job.uses, './.github/workflows/docker.yml');
  assert.deepEqual(job.permissions, imagePerms);
  assert.equal(job.secrets, undefined);
  assert.equal(job.with.tag, '${{ needs.release.outputs.tag }}');
  assert.equal(job.with.latest, '${{ fromJSON(needs.release.outputs.latest) }}');
});

for (const action of ['create', 'edit']) {
  test('release ' + action + ' marks only prerelease tags, including draft publication', () => {
    const publish = workflow('release').jobs.release.steps.find(step => step.name === 'Publish GitHub Release');
    const script = `
      gh() {
        case "$2" in
          view) [[ "$ACTION" == edit ]] || return 1; echo true ;;
          upload) ;;
          create|edit) echo "$@" ;;
          *) exit 1 ;;
        esac
      }
      ${publish.run}`;
    for (const [TAG, prerelease] of [['v1.16.0', false], ['v1.16.0-rc.1', true]]) {
      const args = execFileSync('bash', ['-ec', script], {
        env: { TAG, ACTION: action, GITHUB_STEP_SUMMARY: '/dev/null' }, encoding: 'utf8',
      }).trim().split(/\s+/);
      assert.deepEqual(args.slice(0, 3), ['release', action, TAG]);
      if (action === 'edit') assert.ok(args.includes('--draft=false'));
      assert.equal(args.includes('--prerelease'), prerelease, args.join(' '));
    }
  });
}

test('Docker suppresses latest on prereleases even when explicitly requested', () => {
  const tags = workflow('docker').jobs.image.steps.find(step => step.id === 'tags');
  for (const [TAG, LATEST, expected] of [
    ['v1.16.0', 'true', 'panel:v1.16.0,panel:latest'],
    ['v1.16.0', 'false', 'panel:v1.16.0'],
    ['v1.16.0-rc.1', 'true', 'panel:v1.16.0-rc.1'],
  ]) {
    const output = execFileSync('bash', ['-ec', tags.run], {
      env: { TAG, LATEST, IMAGE: 'panel', GITHUB_OUTPUT: '/dev/stdout' }, encoding: 'utf8',
    });
    assert.equal(output.trim(), 'tags=' + expected);
  }
});

for (const [file, name] of [['release', 'release'], ['docker', 'image']]) {
  test(file + ' validates env tags before checkout and every shell step parses', () => {
    const job = workflow(file).jobs[name];
    assert.match(job.env.TAG, /inputs\.tag/);
    for (const { run } of job.steps) {
      if (!run) continue;
      assert.doesNotMatch(run, /\$\{\{[^}]*inputs\.tag/);
      execFileSync('bash', ['-n'], { input: run });
    }
    const validate = job.steps[0];
    assert.ok(validate.run, 'validate before using the ref');
    const run = TAG => spawnSync('bash', ['-ec', validate.run], {
      env: { TAG, GITHUB_OUTPUT: '/dev/stdout' }, encoding: 'utf8',
    });
    for (const bad of ['', '1.2.3', 'v1.2', 'v1.2.3-', 'v1x2x3', 'v1.2.3;exit', 'v1.2.3\nlatest=true']) {
      assert.equal(run(bad).status, 1, bad);
    }
    for (const [tag, latest] of [['v10.11.12', true], ['v1.2.3-rc.2', false]]) {
      const result = run(tag);
      assert.equal(result.status, 0, result.stderr);
      if (name === 'release') {
        for (const [key, value] of Object.entries({ tag, latest })) {
          assert.equal(job.outputs?.[key], '${{ steps.' + validate.id + '.outputs.' + key + ' }}');
          assert.ok(result.stdout.split('\n').includes(key + '=' + value), result.stdout);
        }
      }
    }
  });
}

const bundle = await build({
  stdin: { resolveDir: fileURLToPath(new URL('../src/', import.meta.url)), contents: `
    export * from './pages/settings';
    export * from './pages/nodes';
    export { en } from './i18n/en';
    export { fa } from './i18n/fa';
    export { setLang } from './i18n';` },
  bundle: true, write: false, format: 'esm', platform: 'neutral',
});
Object.defineProperty(globalThis, 'localStorage', { value: { getItem: () => null, setItem() {} }, configurable: true });
globalThis.document = {
  readyState: 'loading', addEventListener() {}, querySelectorAll: () => [], getElementById: () => null,
  documentElement: { style: { removeProperty() {}, setProperty() {} }, setAttribute() {} },
};
globalThis.window = { matchMedia: () => ({ addEventListener() {} }), addEventListener() {}, dispatchEvent() {} };
globalThis.CustomEvent ??= class extends Event {};
const ui = await import('data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].text).toString('base64'));

const settings = readFileSync(new URL('../pages/settings.html', import.meta.url), 'utf8');
test('scheduled backup passphrase stays LTR on RTL pages', () => {
  const input = settings.match(/<input\b[^>]*id="schedule-passphrase"[^>]*>/)?.[0];
  assert.match(input, /\bdir="ltr"/);
});

test('retention label identifies S3 as the destination in both languages', () => {
  const key = settings.match(/<label>\s*<span data-i18n="([^"]+)">[^<]*<\/span>\s*<input[^>]*id="schedule-retention"/)?.[1];
  assert.equal(ui.en[key], 'S3 Retention (keep last N)');
  assert.equal(ui.fa[key], 'نگهداری S3 (آخرین N بکاپ)');
});

const draft = {
  enabled: true, cadence: 'weekly', retention: 90, passphrase: '',
  s3: { enabled: true, endpoint: 'https://storage.example', region: 'us-east-1', bucket: 'vault',
    prefix: 'panel/', path_style: true, access_key: '', secret_key: '' },
  telegram: { enabled: true, chat_id: '-10023' },
};
test('blank secrets are omitted on edits and replacements retain significant whitespace', () => {
  assert.ok(ui.buildBackupSchedule);
  const payload = ui.buildBackupSchedule(draft, true);
  assert.deepEqual(payload, {
    enabled: true, cadence: 'weekly', retention: 90,
    s3: { enabled: true, endpoint: 'https://storage.example', region: 'us-east-1', bucket: 'vault', prefix: 'panel/', path_style: true },
    telegram: { enabled: true, chat_id: '-10023' },
  });
  const replacement = { ...draft, passphrase: ' new passphrase ', s3: { ...draft.s3, access_key: 'key', secret_key: 'secret' } };
  assert.deepEqual(ui.buildBackupSchedule(replacement, true), replacement);
});

test('enabling requires a new or previously saved passphrase and retention is 1–90', () => {
  assert.ok(ui.buildBackupSchedule);
  for (const passphrase of ['', '   ']) assert.throws(() => ui.buildBackupSchedule({ ...draft, passphrase }, false), /passphrase/i);
  assert.doesNotThrow(() => ui.buildBackupSchedule({ ...draft, enabled: false, retention: 1 }, false));
  for (const retention of [NaN, 0, 3.5, 91]) assert.throws(() => ui.buildBackupSchedule({ ...draft, retention }, true), /90/);
});

test('last run distinguishes never, success and failure and treats archive and error as text', () => {
  assert.ok(ui.renderBackupLastRun);
  assert.match(ui.renderBackupLastRun({}), /Never/);
  assert.match(ui.renderBackupLastRun({ last_status: 'ok' }), /OK/);
  assert.match(ui.renderBackupLastRun({ last_status: 'error' }), /Failed/);
  const html = ui.renderBackupLastRun({ last_status: 'failed', last_run_at: 1700000000,
    last_archive_name: '<img>.enc', last_size_bytes: 1500, last_error: '<script>bad & worse</script>' });
  for (const expected of ['Failed', '2023-', 'dir="ltr"', '&lt;img&gt;.enc', '1.5 KB', '&lt;script&gt;bad &amp; worse']) assert.ok(html.includes(expected), html);
  assert.doesNotMatch(html, /<img|<script/);
});

test('rolling status renders every phase and escapes alert, names, versions and reasons', () => {
  assert.ok(ui.renderRollingUpdate);
  const nodes = ['queued', 'updating', 'verifying', 'completed', 'rolled_back', 'failed', 'halted'].map((status, node_id) =>
    ({ status, node_id, name: '<img>', from_version: '<old>', to_version: '<next>', reason: '<failure>' }));
  const html = ui.renderRollingUpdate({ halted: true, halt_reason: '<script>', target_version: '<target>', nodes });
  for (const expected of ['Queued', 'Updating', 'Verifying', 'Completed', 'Rolled back', 'Failed', 'Halted',
    'role="alert"', '&lt;img&gt;', '&lt;script&gt;', '&lt;failure&gt;', 'dir="ltr"', '&lt;target&gt;', '&lt;old&gt;', '&lt;next&gt;']) {
    assert.ok(html.includes(expected), expected);
  }
  assert.doesNotMatch(html, /<(img|script|failure|target|old|next)>/);
  assert.match(ui.renderRollingUpdate({ active: true, nodes: [{ ...nodes[0], status: 'updated' }] }), /Completed/);
  assert.match(ui.renderRollingUpdate({ nodes: [{ ...nodes[5], rolled_back: true }] }), /role="alert"/);
  assert.equal(ui.renderRollingUpdate({ active: false, nodes: null }), '');
});

for (const lang of ['en', 'fa']) {
  test('rolling update localizes skip and halt reasons and escapes unknown details in ' + lang, t => {
    t.after(() => ui.setLang('en'));
    ui.setLang(lang);
    for (const [reason_code, reason, en, fa] of [
      ['local_panel', 'local panel', 'Local panel', 'پنل محلی'],
      ['disabled', 'disabled', 'Disabled', 'غیرفعال'],
      ['unjoined', 'unjoined', 'Not joined', 'به پنل متصل نشده'],
      ['docker_image', 'Docker image', 'Running in Docker', 'در حال اجرا در داکر'],
      ['already_current', 'already current', 'Already up to date', 'از قبل به‌روز است'],
      ['not_ready', 'not ready', 'Not ready', 'آماده نیست'],
    ]) {
      for (const details of [{ reason }, { reason_code, reason: 'new wording' }, { reason_code }]) {
        const html = ui.renderRollingUpdate({ nodes: [{ name: 'edge', status: 'skipped', ...details }] });
        assert.ok(html.includes('>' + (lang === 'fa' ? fa : en) + '</div>'), JSON.stringify(details));
      }
    }
    const reason = 'node disconnected while updating';
    const halt_reason = '<edge>: ' + reason;
    const html = ui.renderRollingUpdate({ halted: true, halt_reason, nodes: [
      { name: '<edge>', status: 'failed', reason },
      { name: 'next', status: 'halted', reason: halt_reason },
      { name: 'other', status: 'failed', reason_code: 'unknown_error', reason: 'RPC: <offline> & busy' },
    ] });
    const message = lang === 'fa' ? 'ارتباط با نود هنگام به‌روزرسانی قطع شد' : 'Node disconnected during update';
    assert.equal(html.split(message).length - 1, 3);
    assert.ok(html.includes('&lt;edge&gt;: ' + message));
    assert.ok(html.includes('RPC: &lt;offline&gt; &amp; busy'));
    assert.doesNotMatch(html, /<edge>|<offline>/);
    const rollback = ui.renderRollingUpdate({ nodes: [
      { name: 'edge', status: 'rolled_back', reason: 'startup_attempts_exhausted' },
    ] });
    assert.match(rollback, lang === 'fa' ? /تعداد تلاش‌های راه‌اندازی/ : /Startup attempt limit/);
    assert.doesNotMatch(rollback, /startup_attempts_exhausted/);
  });
}

test('all schedule and rolling labels have Persian translations with matching placeholders and RTL', t => {
  t.after(() => ui.setLang('en'));
  const keys = dict => Object.keys(dict).filter(k => /^(settings\.schedule|nodes\.rolling)\./.test(k)).sort();
  const placeholders = s => (s.match(/\{\w+\}/g) || []).sort();
  assert.ok(keys(ui.en).includes('settings.schedule.title'));
  assert.ok(keys(ui.en).includes('nodes.rolling.title'));
  assert.deepEqual(keys(ui.en), keys(ui.fa));
  for (const key of keys(ui.en)) {
    assert.ok(ui.fa[key].trim(), key);
    assert.deepEqual(placeholders(ui.en[key]), placeholders(ui.fa[key]), key);
  }
  ui.setLang('fa');
  assert.equal(document.documentElement.dir, 'rtl');
  assert.match(ui.renderBackupLastRun({ last_status: 'failed' }), /[\u0600-\u06ff]/);
  assert.match(ui.renderRollingUpdate({ active: true, nodes: [{ name: 'n', status: 'queued' }] }), /در صف/);
});

test('schedule controls load redacted flags, lock during requests and refresh after run', async t => {
  assert.ok(ui.mountBackupSchedule);
  const controls = new Map(Array.from(settings.matchAll(/id="(schedule-[\w-]+)"/g), ([, id]) => [id, {
    value: '', hidden: false, disabled: false, classList: { toggle() {} },
    addEventListener(type, fn) { this[type] = fn; },
  }]));
  const control = key => controls.get('schedule-' + key);
  t.mock.method(document, 'getElementById', id => controls.get(id));
  document.querySelector = () => ({ appendChild() {} });
  document.createElement = () => ({ setAttribute() {} });
  t.mock.method(globalThis, 'setTimeout', () => 0);
  const requests = [];
  let ran = false;
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    requests.push([init.method, path, init.body]);
    if (path.endsWith('/run')) ran = true;
    return Response.json(init.method === 'GET' ? {
      ...draft, has_passphrase: true, s3: { ...draft.s3, has_access_key: true, has_secret_key: false },
      last_status: ran ? 'ok' : 'never',
    } : { ok: true });
  });
  const mounting = ui.mountBackupSchedule();
  assert.ok(control('fields').disabled);
  await mounting;
  assert.equal(control('fields').disabled, false);
  assert.equal(control('passphrase-set').hidden, false);
  assert.equal(control('access-set').hidden, false);
  assert.equal(control('secret-set').hidden, true);
  control('passphrase').value = 'replacement';
  control('retention').valueAsNumber = 12;
  const saving = control('save').click();
  assert.ok(control('fields').disabled);
  await saving;
  const saved = requests.find(([method]) => method === 'PUT');
  assert.equal(saved[1], 'api/v1/backup/schedule');
  assert.equal(JSON.parse(saved[2]).passphrase, 'replacement');
  assert.equal(control('passphrase').value, '');
  control('bucket').value = 'candidate';
  control('passphrase').value = 'private';
  await control('test').click();
  const candidate = JSON.parse(requests.find(([, path]) => path.endsWith('/test'))[2]);
  assert.equal(candidate.s3?.bucket, 'candidate');
  assert.equal('passphrase' in candidate, false);
  await control('run').click();
  assert.deepEqual(requests.filter(([method]) => method === 'POST').map(([, path]) => path),
    ['api/v1/backup/schedule/test', 'api/v1/backup/schedule/run']);
  assert.match(control('last').innerHTML, /OK/);
  assert.equal(control('bucket').value, 'candidate');
  assert.equal(control('fields').disabled, false);
});

test('rolling control confirms, starts once, follows active status and recovers after a poll error', async t => {
  assert.ok(ui.mountRollingUpdate);
  const html = readFileSync(new URL('../pages/nodes.html', import.meta.url), 'utf8');
  const yes = {};
  const elements = {
    'm-confirm': { classList: { remove() {} }, dispatchEvent() {}, querySelector: s => s === '[data-yes]' ? yes : null },
    'btn-rolling': { addEventListener(type, fn) { this[type] = fn; } },
    'rolling-status': {},
  };
  for (const id of ['btn-rolling', 'rolling-status']) assert.ok(html.includes('id="' + id + '"'));
  t.mock.method(document, 'getElementById', id => elements[id]);
  document.body = { style: {} };
  document.removeEventListener = () => {};
  document.querySelector = () => ({ appendChild() {} });
  document.createElement = () => ({ setAttribute() {} });
  t.mock.method(globalThis, 'setTimeout', () => 0);
  let state = { active: false, nodes: [] }, starts = 0, pending;
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    if (path !== 'api/v1/nodes/rolling-update') return new Response('', { status: 404 });
    if (init.method === 'POST') {
      starts++;
      state = { active: true, nodes: [{ name: 'edge', status: 'verifying' }] };
    } else if (pending) {
      return pending;
    }
    return state ? Response.json(state) : new Response('', { status: 503 });
  });
  const button = elements['btn-rolling'], panel = elements['rolling-status'];
  const refresh = ui.mountRollingUpdate();
  await refresh();
  assert.equal(panel.hidden, true);
  let finish;
  pending = new Promise(resolve => { finish = resolve; });
  const stalePoll = refresh();
  const starting = button.click();
  assert.equal(starts, 0);
  yes.onclick();
  await starting;
  finish(Response.json({ active: false, nodes: [] }));
  pending = undefined;
  await stalePoll;
  assert.equal(starts, 1);
  assert.equal(button.disabled, true);
  assert.match(panel.innerHTML, /Verifying/);
  state = null;
  await refresh();
  assert.match(panel.innerHTML, /unavailable/i);
  assert.equal(button.disabled, true);
  state = { active: false, nodes: [{ name: 'edge', status: 'skipped' }] };
  await refresh();
  assert.match(panel.innerHTML, /Skipped/);
  assert.equal(button.disabled, false);
});
