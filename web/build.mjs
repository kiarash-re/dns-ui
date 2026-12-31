// Builds the web panel into ../internal/webui/dist, which the Go binary embeds.
import * as esbuild from 'esbuild';
import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { join, relative } from 'node:path';

const out = '../internal/webui/dist';
for (const f of existsSync(out) ? readdirSync(out) : []) if (f !== '.gitkeep') rmSync(join(out, f), { recursive: true, force: true });
mkdirSync(join(out, 'assets/js'), { recursive: true });

const pages = readdirSync('src/pages').filter(f => f.endsWith('.ts'));
// The portal service worker and its server use a fixed list of asset URLs.
const options = { bundle: true, minify: true, target: ['es2020'], legalComments: 'none', logLevel: 'warning' };
await esbuild.build({
  ...options, entryPoints: ['src/pages/portal.ts'], outfile: join(out, 'assets/js/portal.js'), format: 'iife',
});
const css = readdirSync('css').filter(f => f.endsWith('.css'));
const { metafile: { outputs } } = await esbuild.build({
  ...options, format: 'esm', splitting: true, metafile: true, external: ['../fonts/*'],
  entryPoints: [...pages.filter(f => f !== 'portal.ts').map(f => join('src/pages', f)), ...css.map(f => join('css', f))],
  outdir: join(out, 'assets/versioned'), entryNames: '[name]-[hash]', chunkNames: 'chunk-[hash]',
});
const entries = new Map(Object.entries(outputs).filter(([, info]) => info.entryPoint)
  .map(([file, info]) => [info.entryPoint, file]));
const url = file => relative(out, file).replaceAll('\\', '/');

function panelHTML(html) {
  const preload = new Set();
  function collect(file) {
    for (const dep of outputs[file].imports) {
      if (dep.kind !== 'import-statement' || preload.has(dep.path)) continue;
      preload.add(dep.path);
      collect(dep.path);
    }
  }
  html = html.replace(/href="assets\/([\w-]+\.css)"/g, (_, name) => `href="${url(entries.get('css/' + name))}"`);
  html = html.replace(/<script src="assets\/js\/([\w-]+)\.js">/g, (_, name) => {
    const file = entries.get('src/pages/' + name + '.ts');
    collect(file);
    return `<script type="module" src="${url(file)}">`;
  });
  const links = [...preload].map(file => `<link rel="modulepreload" href="${url(file)}">`).join('\n');
  return html.replace('</head>', links + '</head>');
}
for (const f of readdirSync('css')) cpSync(join('css', f), join(out, 'assets', f));
cpSync('static/logo.svg', join(out, 'assets/logo.svg'));
if (existsSync('static/fonts')) cpSync('static/fonts', join(out, 'assets/fonts'), { recursive: true });
cpSync('node_modules/flag-icons/flags/4x3', join(out, 'assets/flags'), { recursive: true });
for (const f of readdirSync('pages')) {
  const html = readFileSync(join('pages', f), 'utf8');
  writeFileSync(join(out, f), f === 'portal.html' ? html : panelHTML(html));
}
writeFileSync(join(out, '.gitkeep'), '');
console.log('web panel built:', pages.length, 'pages');
