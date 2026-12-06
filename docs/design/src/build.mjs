import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const out = path.resolve(here, '../prototype');
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(path.join(out, 'styles'), { recursive: true });
fs.mkdirSync(path.join(out, 'scripts'), { recursive: true });
fs.copyFileSync(path.join(here, 'tokens.css'), path.join(out, 'styles/tokens.css'));
fs.copyFileSync(path.join(here, 'app.css'), path.join(out, 'styles/app.css'));
fs.copyFileSync(path.join(here, 'app.js'), path.join(out, 'scripts/app.js'));

const P = async (n) => (await import(`./pages/${n}.mjs`)).default;
const pages = [
  ['launcher', 'launcher', 'dark'], ['split', 'split', 'dark'], ['knowledge', 'knowledge', 'dark'], ['ssh', 'ssh', 'dark'],
  ['db', 'db', 'dark'], ['rdp', 'rdp', 'dark'], ['settings', 'settings', 'dark'],
  ['palette', 'ssh', 'dark', { paletteOpen: true }],
  ['launcher-light', 'launcher', 'light'], ['knowledge-light', 'knowledge', 'light'], ['db-light', 'db', 'light'], ['ssh-light', 'ssh', 'light'],
];
for (const [file, mod, theme, opts] of pages) {
  const html = (await P(mod))(theme, opts || {});
  fs.writeFileSync(path.join(out, file + '.html'), html);
  console.log(file + '.html', (html.length / 1024).toFixed(1) + ' KiB');
}
if (fs.existsSync(path.join(here, 'pages/system.mjs'))) {
  const html = (await P('system'))();
  fs.writeFileSync(path.join(out, 'system.html'), html);
  console.log('system.html', (html.length / 1024).toFixed(1) + ' KiB');
}
