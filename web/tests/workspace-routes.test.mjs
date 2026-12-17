import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const server = read('../../internal/panel/web.go');
const common = read('../src/common.ts');
const apiRoutes = read('../../internal/panel/routes.go');
const routeBlock = server.match(/var pages = map\[string\]string\{([^}]+)\}/)?.[1];
assert.ok(routeBlock, 'admin page map exists');
const routes = new Map([...routeBlock.matchAll(/"([^"]+)"\s*:\s*"([^"]+)"/g)].map(m => [m[1], m[2]]));
const pages = new Map([...routes].map(([route, file]) => [route, read('../pages/' + file)]));
const navBlock = common.match(/const NAV = \[([\s\S]*?)\] as const;/)?.[1];
assert.ok(navBlock, 'workspace navigation exists');
const nav = [...navBlock.matchAll(/\['[^']+',\s*'[^']+',\s*'([^']+)'\]/g)].map(m => m[1]);

function checkRelative(target, source) {
  for (const base of ['/', '/panel/']) {
    const url = new URL(target, 'https://example.test' + base + source.slice(1));
    assert.ok(url.pathname.startsWith(base), `${source}: ${target} escapes ${base}`);
    const route = '/' + url.pathname.slice(base.length);
    if (route.startsWith('/api/v1/')) {
      const apiPath = route.slice('/api/v1'.length);
      assert.ok([...apiRoutes.matchAll(/Method:\s*"GET",\s*Path:\s*"([^"]+)"/g)].some(m => m[1] === apiPath), `${source}: ${target} resolves to unknown GET API route`);
    } else assert.ok(routes.has(route), `${source}: ${target} resolves to unknown admin route ${route}`);
  }
}

test('admin entry points are the server page map, isolated from login and portal', () => {
  assert.equal(routes.get('/'), 'index.html');
  assert.ok(nav.length > 0);
  for (const [route, html] of pages) {
    assert.match(html, /data-rail=/, `${route} has an admin rail`);
    assert.match(html, /assets\/js\/[\w-]+\.js/, `${route} has a page entry`);
  }
  for (const name of ['login', 'portal']) {
    assert.ok(![...routes.values()].includes(name + '.html'));
    const html = read('../pages/' + name + '.html');
    assert.doesNotMatch(html, /data-rail=|assets\/(?:workspace|domain-detail)\.css/);
    assert.match(html, new RegExp('assets/js/' + name + '\\.js'));
  }
  assert.match(server, /case p == "\/login"/);
});

test('workspace navigation and static relative links resolve from every admin route', () => {
  for (const route of routes.keys()) for (const target of nav) checkRelative(target, route);
  for (const [route, html] of pages) {
    for (const match of html.matchAll(/<a\b[^>]*\bhref="([^"]+)"/g)) {
      const target = match[1];
      if (!target || target.startsWith('#') || /^(?:[a-z][\w+.-]*:|\/\/|\/)/i.test(target) || target.includes('${')) continue;
      checkRelative(target, route);
    }
  }
});

test('settings and logs hash links have corresponding tabs and hash handlers', () => {
  const settings = pages.get('/settings');
  const logs = pages.get('/logs');
  const settingsScript = read('../src/pages/settings.ts');
  const logsScript = read('../src/pages/logs.ts');
  assert.match(settingsScript, /location\.hash\.slice\(1\)/);
  assert.match(settingsScript, /addEventListener\('hashchange'/);
  assert.match(logsScript, /location\.hash\.slice\(1\)/);
  assert.match(logsScript, /addEventListener\('hashchange'/);
  const sources = [common, ...pages.values(), ...['settings', 'logs'].map(n => read('../src/pages/' + n + '.ts'))];
  const targets = new Set(sources.flatMap(source => [...source.matchAll(/\b(settings|logs)#([\w-]+)/g)].map(m => `${m[1]}#${m[2]}`)));
  for (const target of ['settings#general', 'settings#alerts', 'settings#update', 'logs#audit']) assert.ok(targets.has(target), `expected link ${target}`);
  for (const target of targets) {
    const [page, hash] = target.split('#');
    const html = page === 'settings' ? settings : logs;
    const attr = page === 'settings' ? 'data-tab' : 'data-t';
    assert.ok(html.includes(`${attr}="${hash}"`), `${target} has a tab`);
    if (page === 'settings') assert.ok(html.includes(`data-pane="${hash}"`), `${target} has a pane`);
  }
});

test('workspace styles are linked exactly once by each admin entry', () => {
  for (const [route, html] of pages) {
    for (const name of ['workspace', 'domain-detail']) {
      const links = [...html.matchAll(/<link\b[^>]*\bhref="([^"]+)"[^>]*>/g)].filter(m => m[1] === `assets/${name}.css`);
      assert.equal(links.length, 1, `${route}: ${name}.css`);
    }
  }
});
