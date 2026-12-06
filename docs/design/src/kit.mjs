// Atelier 界面规范 v3 · 页面生成辅助
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ICON_DIR = fileURLToPath(new URL('../icons', import.meta.url));
const cache = {};
// Kubai 线性图标（MIT），24 网格、线宽 2，随文字颜色
export function icon(name, cls = '') {
  if (!cache[name]) {
    const s = fs.readFileSync(path.join(ICON_DIR, name + '.svg'), 'utf8').trim();
    cache[name] = s.replace(/^<svg[^>]*>/, '').replace(/<\/svg>$/, '').replaceAll('#010203', 'currentColor');
  }
  return `<svg class="ic${cls ? ' ' + cls : ''}" viewBox="0 0 24 24" aria-hidden="true">${cache[name]}</svg>`;
}
export const kbd = (...keys) => keys.map((k) => `<kbd class="kbd">${k}</kbd>`).join('');
export const env = (kind) => kind === 'prod' ? '<span class="env prod">生产</span>' : kind === 'stage' ? '<span class="env">预发</span>' : '';

export const TABS = [
  { id: 'home', icon: 'home', label: '启动台' },
  { id: 'split', icon: 'columns-2', label: '502 排障', prod: true },
  { id: 'kn', icon: 'book-open', label: 'Nginx 502 应急排查' },
  { id: 'ssh', icon: 'terminal', label: 'prod-web-01', prod: true },
  { id: 'db', icon: 'database', label: 'trade-core-pg', prod: true },
  { id: 'rdp', icon: 'monitor', label: 'win-erp-prod-01', prod: true },
];

const lights = '<div class="lights"><i></i><i></i><i></i></div>';

function tabbar(active, extraTab) {
  const tabs = extraTab ? [...TABS, extraTab] : TABS;
  return `<header class="bar">
  <div class="bar-lead">${lights}<button class="ibtn" data-act="sidebar" title="显示侧栏 ⌘B">${icon('sidebar')}</button></div>
  <nav class="tabs">${tabs.map((t) => `<button class="tab${t.id === active ? ' on' : ''}">${t.prod ? '<i class="tick"></i>' : ''}${icon(t.icon)}<span>${t.label}</span>${icon('x', 'x')}</button>`).join('')}<button class="ibtn" title="新标签页 ⌘T">${icon('plus')}</button></nav>
  <button class="jump" data-act="palette">${icon('search')}<span>搜索或跳转</span>${kbd('⌘K')}</button>
  <button class="ibtn${active === 'split' ? ' on' : ''}" title="分屏 ⌘\\">${icon('columns-2')}</button>
</header>`;
}

const NAV = [
  ['kn', 'book-open', '知识库'],
  ['ssh', 'terminal', '终端'],
  ['db', 'database', '数据库'],
  ['rdp', 'monitor', '远程桌面'],
];

// sidebar: { nav: 'kn'|'ssh'|'db'|'rdp', title?: string, filter: string, body: html }
export function sidebar({ nav, title, filter, body }) {
  const head = title
    ? `<div class="side-title">${title}</div>`
    : `<div class="nav">${NAV.map(([id, ic, label]) => `<button class="ibtn${id === nav ? ' on' : ''}" title="${label}">${icon(ic)}</button>`).join('')}<span class="sp"></span><button class="ibtn" title="新建">${icon('plus')}</button></div>`;
  return `<aside class="side">
  <div class="side-top">${lights}<button class="ibtn" data-act="sidebar" title="隐藏侧栏 ⌘B">${icon('sidebar')}</button></div>
  ${head}
  ${filter ? `<label class="filter">${icon('search')}<span>${filter}</span></label>` : ''}
  <div class="list">${body}</div>
  <div class="side-foot"><button class="row">${icon('folder')}<span class="trunc">trade-core</span>${icon('chevrons-up-down', 'chev')}</button><button class="ibtn" title="设置 ⌘,">${icon('settings')}</button></div>
</aside>`;
}

export function palette(open) {
  const r = (ic, t, m, on) => `<div class="pal-r${on ? ' on' : ''}">${icon(ic)}<span class="t trunc">${t}</span><span class="m">${m}</span></div>`;
  return `<div class="scrim" id="palette"${open ? '' : ' hidden'}>
  <div class="pal">
    <div class="pal-in">${icon('search')}<div class="q">502<i class="caret"></i></div>${kbd('esc')}</div>
    <div class="pal-g">场景</div>
    ${r('columns-2', '<em>502</em> 排障', 'Runbook 与 prod-web-01 并排 ' + kbd('⏎'), true)}
    <div class="pal-g">知识库</div>
    ${r('book-open', '线上 Nginx <em>502</em> 应急排查', 'Runbook · 12 分钟前')}
    ${r('book-open', '网关 <em>502</em> 与 504 的区别', '笔记 · 上周')}
    <div class="pal-g">指令</div>
    ${r('terminal', '查看 <em>502</em> 日志', '填入 prod-web-01 ' + env('prod'))}
    <div class="pal-g">数据库</div>
    ${r('database', 'orders_<em>502</em>.sql', 'trade-core-pg ' + env('prod'))}
    <div class="pal-f"><span>${kbd('/')}知识</span><span>${kbd('@')}主机</span><span>${kbd('#')}数据库</span><span>${kbd('&gt;')}动作</span><span class="sp"></span><span>${kbd('⌘', '⏎')}在分屏打开</span></div>
  </div>
</div>`;
}

const PARAMS = (theme) => JSON.stringify({
  theme: { type: 'choice', label: '主题', value: theme, options: ['dark', 'light'] },
  accent: { type: 'color', label: '强调色', value: '#d8a24a' },
});

export function head(title, theme = 'dark') {
  return `<!doctype html>
<html lang="zh-CN" data-theme="${theme}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&family=IBM+Plex+Sans:wght@400;500;600&display=swap" rel="stylesheet">
<link rel="stylesheet" href="styles/tokens.css">
<link rel="stylesheet" href="styles/app.css">
<script type="application/json" data-kettu-params>${PARAMS(theme)}</script>
</head>`;
}

// page: { title, theme, active, extraTab, side (html|null), main (html), status (html), paletteOpen }
export function page({ title, theme = 'dark', active, extraTab, side, collapsed = false, main, status, paletteOpen = false }) {
  return `${head(title, theme)}
<body>
<div class="win${collapsed ? ' nosb' : ''}">
${side}
<div class="main">
${tabbar(active, extraTab)}
${main}
<footer class="status">${status}</footer>
</div>
</div>
${palette(paletteOpen)}
<script src="scripts/app.js"></script>
</body>
</html>
`;
}
