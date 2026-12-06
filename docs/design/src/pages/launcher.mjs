import { icon, kbd, env, page } from '../kit.mjs';
import { sideKn } from '../sides.mjs';

const rw = (ic, t, m, e = '') => `<div class="rw">${icon(ic)}<span class="trunc">${t}</span><span class="m">${m}${e}</span></div>`;
const pj = (name, meta, right = '') => `<div class="pj"><span class="grow"><b>${name}</b><small>${meta}</small></span>${right}</div>`;
const tl = (ic, label) => `<div class="tl">${icon(ic)}<span>${label}</span></div>`;

export default (theme, opts = {}) => page({
  title: '启动台', theme, active: 'home', side: sideKn(), collapsed: true, ...opts,
  main: `<div class="lz"><div class="lz-in">
  <div class="lz-head">
    <div class="lz-date">12 月 6 日 周日<span>·</span><b>trade-core</b>${icon('chevrons-up-down')}</div>
    <div class="lz-search" data-act="palette">${icon('search')}<span>搜索笔记、主机和数据库，或输入动作</span>${kbd('⌘K')}</div>
    <div class="lz-hints"><span>${kbd('/')}知识</span><span>${kbd('@')}主机</span><span>${kbd('#')}数据库</span><span>${kbd('&gt;')}动作</span></div>
  </div>
  <div class="lz-col">
    <div class="sec-h"><span>继续</span></div>
    <div class="scene">
      <div>
        <h2>502 排障</h2>
        <p>Runbook 与 prod-web-01 并排，14:02 离开</p>
        <div class="pencil">${icon('pencil-line')}还有 1 条草稿没发送</div>
        <div class="acts"><button class="btn lg pri">恢复场景</button><button class="btn lg sec">只开 Runbook</button></div>
      </div>
      <div class="mini">
        <div class="mini-doc"><i class="h" style="width:72%"></i><i style="width:96%"></i><i class="m" style="width:58%"></i><i style="width:84%"></i><u></u><i style="width:90%"></i><i style="width:62%"></i><u></u></div>
        <div class="mini-term">
          <p><i class="g" style="width:26%"></i><i style="width:46%"></i></p>
          <p><i style="width:20%"></i><i class="r" style="width:18%"></i><i style="width:42%"></i></p>
          <p><i style="width:20%"></i><i class="y" style="width:12%"></i><i style="width:30%"></i><i class="c" style="width:16%"></i></p>
          <p><i style="width:20%"></i><i class="r" style="width:18%"></i><i style="width:28%"></i></p>
          <p><i class="g" style="width:26%"></i><i style="width:14%"></i></p>
          <u></u>
        </div>
      </div>
    </div>
    <div class="sec-h"><span>最近</span></div>
    ${rw('book-open', '线上 Nginx 502 应急排查', 'Runbook · 12 分钟前')}
    ${rw('terminal', 'prod-web-01', '已连接 · 4A', env('prod'))}
    ${rw('database', 'trade-core-pg', '只读', env('prod'))}
    ${rw('monitor', 'win-erp-prod-01', '经 SSH 隧道', env('prod'))}
    ${rw('eye-off', '内网 4A 跳板机拓扑与值班手册', '仅本机')}
  </div>
  <div class="lz-col">
    <div class="sec-h"><span>项目</span></div>
    ${pj('trade-core', '142 篇笔记 · 5 台主机 · 2 个库', '<span class="m">当前</span>')}
    ${pj('payments-uat', '38 篇笔记 · 3 台主机 · 1 个库')}
    ${pj('atelier-dev', '12 篇笔记 · 本机 · 1 个库')}
    <div class="sec-h"><span>小工具</span><span>离线可用</span></div>
    ${tl('braces', 'JSON 格式化')}
    ${tl('clock', '时间戳转换')}
    ${tl('key-round', 'JWT 解码')}
    ${tl('hash', 'Base64 与 UUID')}
  </div>
</div></div>`,
  status: `<span><i class="dot"></i>4 个模块运行中</span><span>内存 42.6 MB</span><span class="sp"></span><span>${icon('lock-open')}保险库已解锁</span>`,
});
