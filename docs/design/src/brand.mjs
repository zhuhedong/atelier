// Atelier 应用图标与单色字形。几何都在这里，改完重新生成：
//   node docs/design/src/brand.mjs
// 输出 brand/*.svg 和两份 icons/atelier.svg；icns、ico、png 再由
//   cargo run -p atelier-desktop --example gen_app_icon
// 从 brand/*.svg 光栅化得到
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const INK = '#ecebe7', BRASS = '#d8a24a', PIN = '#1c1c1a';
const f = (n) => +n.toFixed(2);

// Apple 连续曲率圆角（macOS 图标外形）
function squircle(x, y, w, h, r) {
  const TL = (a, b) => `${f(x + a * r)} ${f(y + b * r)}`;
  const TR = (a, b) => `${f(x + w - a * r)} ${f(y + b * r)}`;
  const BR = (a, b) => `${f(x + w - a * r)} ${f(y + h - b * r)}`;
  const BL = (a, b) => `${f(x + a * r)} ${f(y + h - b * r)}`;
  return [
    `M${TL(1.52866483, 0)}`, `L${TR(1.52866471, 0)}`,
    `C${TR(1.08849323, 0)} ${TR(0.86840689, 0)} ${TR(0.66993427, 0.065496)}`, `L${TR(0.63149399, 0.074911)}`,
    `C${TR(0.37282392, 0.16905899)} ${TR(0.16906013, 0.37282401)} ${TR(0.07491176, 0.63149399)}`,
    `C${TR(0, 0.86840701)} ${TR(0, 1.08849299)} ${TR(0, 1.52866483)}`, `L${BR(0, 1.52866471)}`,
    `C${BR(0, 1.08849323)} ${BR(0, 0.86840689)} ${BR(0.06549569, 0.66993493)}`, `L${BR(0.07491111, 0.63149399)}`,
    `C${BR(0.16905883, 0.37282392)} ${BR(0.37282392, 0.16905883)} ${BR(0.63149399, 0.07491111)}`,
    `C${BR(0.86840689, 0)} ${BR(1.08849323, 0)} ${BR(1.52866471, 0)}`, `L${BL(1.52866483, 0)}`,
    `C${BL(1.08849299, 0)} ${BL(0.86840701, 0)} ${BL(0.66993397, 0.06549569)}`, `L${BL(0.63149399, 0.07491111)}`,
    `C${BL(0.37282401, 0.16905883)} ${BL(0.16906001, 0.37282392)} ${BL(0.074911, 0.63149399)}`,
    `C${BL(0, 0.86840689)} ${BL(0, 1.08849323)} ${BL(0, 1.52866471)}`, `L${TL(0, 1.52866483)}`,
    `C${TL(0, 1.08849299)} ${TL(0, 0.86840701)} ${TL(0.065496, 0.66993397)}`, `L${TL(0.074911, 0.63149399)}`,
    `C${TL(0.16906001, 0.37282401)} ${TL(0.37282401, 0.16906001)} ${TL(0.63149399, 0.074911)}`,
    `C${TL(0.86840701, 0)} ${TL(1.08849299, 0)} ${TL(1.52866483, 0)}`, 'Z',
  ].join('');
}

// 两脚规，1024 网格。铰链在 (512, ay)，两脚落在 (512 ± dx, fy)，
// 横梁是以铰链为圆心、半径 R 的一段弧；手柄从铰链往上伸出 rise
// 三档细节：full 给 64px 以上；small 给 24 到 48px，虚线并成实弧，去掉轴心，笔画加粗；
// tiny 给 16 到 20px，笔画再粗一档
const DETAIL = {
  full: { ay: 322, dx: 204, fy: 762, leg: 64, R: 338, arc: 30, dash: 28, gap: 52, hinge: 46, pin: 14, stem: 34, rise: 56 },
  small: { ay: 330, dx: 208, fy: 768, leg: 86, R: 318, arc: 52, span: 170, hinge: 58, pin: 0, stem: 52, rise: 44 },
  tiny: { ay: 336, dx: 212, fy: 768, leg: 104, R: 306, arc: 76, span: 132, hinge: 66, pin: 0, stem: 64, rise: 46 },
};

function dividers(g) {
  const ax = 512;
  const p = (deg) => { const t = (deg * Math.PI) / 180; return `${f(ax + g.R * Math.sin(t))} ${f(g.ay + g.R * Math.cos(t))}`; };
  const deg = (len) => (len / g.R) * (180 / Math.PI);
  const seg = (a, b) => `M${p(a)}A${g.R} ${g.R} 0 0 0 ${p(b)}`;
  const arc = g.span
    ? seg(-deg(g.span / 2), deg(g.span / 2))
    : [-1, 0, 1].map((i) => seg(i * deg(g.dash + g.gap) - deg(g.dash / 2), i * deg(g.dash + g.gap) + deg(g.dash / 2))).join('');
  return `<path d="${arc}" fill="none" stroke="${BRASS}" stroke-width="${g.arc}" stroke-linecap="round"/>`
    + `<path d="M${ax} ${g.ay}V${g.ay - g.hinge - g.rise}" stroke="${INK}" stroke-width="${g.stem}" stroke-linecap="round"/>`
    + `<path d="M${ax - g.dx} ${g.fy}L${ax} ${g.ay}L${ax + g.dx} ${g.fy}" fill="none" stroke="${INK}" stroke-width="${g.leg}" stroke-linecap="round" stroke-linejoin="round"/>`
    + `<circle cx="${ax}" cy="${g.ay}" r="${g.hinge}" fill="${BRASS}"/>`
    + (g.pin ? `<circle cx="${ax}" cy="${g.ay}" r="${g.pin}" fill="${PIN}"/>` : '');
}

// platform：mac 是 824 的连续圆角加投影；windows 是贴边的普通圆角，不带投影，字形放大一成
// idp 给同一页里的多个内联图标区分渐变 id
export function appIcon({ platform = 'mac', detail = 'full', size = 1024, idp = '' } = {}) {
  const win = platform === 'windows', full = detail === 'full';
  const glyph = dividers(DETAIL[detail]);
  const d = win ? 'M232 48H792A184 184 0 0 1 976 232V792A184 184 0 0 1 792 976H232A184 184 0 0 1 48 792V232A184 184 0 0 1 232 48Z' : squircle(100, 100, 824, 824, 185.4);
  const [y0, y1] = win ? [48, 976] : [100, 924];
  const span = `x1="0" y1="${y0}" x2="0" y2="${y1}" gradientUnits="userSpaceOnUse"`;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="${size}" height="${size}"><defs>`
    + `<linearGradient id="${idp}t" ${span}><stop offset="0" stop-color="#2b2b28"/><stop offset="1" stop-color="#141413"/></linearGradient>`
    + `<linearGradient id="${idp}r" ${span}><stop offset="0" stop-color="${INK}" stop-opacity=".26"/><stop offset=".5" stop-color="${INK}" stop-opacity=".07"/><stop offset="1" stop-color="${INK}" stop-opacity=".07"/></linearGradient>`
    + `<filter id="${idp}s" x="0" y="0" width="1024" height="1024" filterUnits="userSpaceOnUse"><feGaussianBlur stdDeviation="${full ? 16 : 10}"/></filter><clipPath id="${idp}c"><path d="${d}"/></clipPath></defs>`
    + (win ? '' : `<path d="${d}" transform="translate(0 ${full ? 14 : 10})" fill="#000" opacity=".4" filter="url(#${idp}s)"/>`)
    + `<path d="${d}" fill="url(#${idp}t)"/>`
    + (full ? `<path d="${d}" fill="none" stroke="url(#${idp}r)" stroke-width="${win ? 8 : 6}" clip-path="url(#${idp}c)"/>` : '')
    + (win ? `<g transform="translate(512 512) scale(1.1) translate(-512 -512)">${glyph}</g>` : glyph) + '</svg>';
}

// 单色字形：24 网格、线宽 2、圆头，和 Kubai 线性图标同一规格
const MARK = ['M12 2.75V4.5', 'M10.25 6.25A1.75 1.75 0 1 1 13.75 6.25A1.75 1.75 0 1 1 10.25 6.25Z', 'M11.25 7.83L5.5 20M12.75 7.83L18.5 20', 'M7.73 15.29A10 10 0 0 0 16.27 15.29'];
const markSvg = (stroke) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16">${MARK.map((d) => `<path d="${d}" fill="none" stroke="${stroke}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>`).join('')}</svg>`;

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const design = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const write = (file, text) => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, text + '\n'); console.log(path.relative(path.resolve(design, '../..'), file)); };
  for (const platform of ['mac', 'windows']) for (const detail of ['full', 'small', 'tiny']) {
    const name = ['app-icon', platform === 'windows' && 'windows', detail !== 'full' && detail].filter(Boolean).join('-');
    write(path.join(design, `brand/${name}.svg`), appIcon({ platform, detail }));
  }
  write(path.join(design, 'icons/atelier.svg'), markSvg('#010203'));
  write(path.resolve(design, '../../crates/atelier-desktop/assets/icons/atelier.svg'), markSvg('#010203'));
}
