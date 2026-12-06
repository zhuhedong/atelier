import { icon, kbd, env, page } from '../kit.mjs';
import { sideSsh } from '../sides.mjs';

const P = '<span class="g">appuser@prod-web-01</span>:<span class="b">/var/log/nginx</span>$ ';
const step = (n, title, cmd, { used, warn } = {}) => {
  const attr = cmd.replaceAll('&', '&amp;').replaceAll('"', '&quot;');
  const right = used
    ? `<span class="done">${icon('check')}13:51 已发送</span>`
    : `<button class="btn sec" data-act="fill" data-cmd="${attr}" data-from="来自 Runbook 第 ${n} 步"${warn ? ' data-warn="1"' : ''}>${icon('pencil-line')}填入终端</button>`;
  return `<h2><span>${n}</span>${title}</h2>
<div class="rb"><div class="rb-h">${icon('terminal')}<span>prod-web-01</span>${warn ? '<span class="c3">发送前需确认</span>' : ''}${right}</div><pre>${cmd.replaceAll('&', '&amp;')}</pre></div>`;
};

export default (theme, opts = {}) => page({
  title: '502 排障', theme, active: 'split', side: sideSsh(), collapsed: true, ...opts,
  main: `<div class="split">
<section class="pane">
  <div class="pane-h">${icon('book-open')}<b>Nginx 502 应急排查</b><span class="c3">Runbook</span><span class="sp"></span><button class="ibtn" title="单独打开">${icon('maximize')}</button></div>
  <div class="pane-b">
    <h1>线上 Nginx 502 应急排查</h1>
    <p>按顺序做。每一步只会填进右边的输入框，由你按回车发送。</p>
    ${step(1, '拉取最近的 502 日志', 'tail -n 200 /var/log/nginx/error.log | grep -E "502|upstream timed out"', { used: true })}
    ${step(2, '看 8080 的连接队列', "ss -tan state established '( dport = :8080 )' | wc -l")}
    ${step(3, '校验配置并重载', 'sudo nginx -t && sudo systemctl reload nginx', { warn: true })}
  </div>
</section>
<i class="divd"></i>
<section class="pane">
  <div class="pane-h"><i class="dot"></i><b>prod-web-01</b>${env('prod')}<span class="mono c3 f12">appuser@10.20.30.41</span><span class="sp"></span><button class="ibtn" title="单独打开">${icon('maximize')}</button></div>
  <div class="term"><span class="d">已通过 4A 网关 ugate.corp.internal 登录，3 步验证自动完成</span>
${P}tail -n 200 /var/log/nginx/error.log | grep -E "502|upstream timed out"
2026/12/06 13:51:04 [<span class="r">error</span>] 1842#0: *9210 <span class="r">upstream timed out</span> (110: Connection timed out) while reading response header from upstream, client: <span class="c">10.20.1.8</span>, server: trade-api, upstream: "http://<span class="c">10.20.31.14</span>:8080/v2/order"
2026/12/06 13:51:05 [<span class="y">warn</span>] 1842#0: *9210 upstream server temporarily disabled while reading response header from upstream
2026/12/06 13:51:09 [<span class="r">error</span>] 1842#0: *9214 <span class="r">upstream timed out</span> (110: Connection timed out) while connecting to upstream, client: <span class="c">10.20.1.8</span>, server: trade-api, upstream: "http://<span class="c">10.20.31.14</span>:8080/v2/order"
2026/12/06 13:51:12 [<span class="r">error</span>] 1842#0: *9221 no live upstreams while connecting to upstream, client: <span class="c">10.20.1.9</span>, server: trade-api
${P}<i class="blk-caret"></i></div>
  <div class="composer">
    <div class="compose draft" id="compose">
      <div class="grow">
        <div class="txt" id="compose-txt">ss -tan state established '( dport = :8080 )' | wc -l</div>
        <div class="sub"><span class="pencil">${icon('pencil-line')}草稿</span><span id="compose-from">来自 Runbook 第 2 步</span><span class="warn" id="compose-warn" hidden>${icon('triangle-alert')}会重载生产 Nginx，发送前再确认一次</span></div>
      </div>
      <div class="acts"><button class="btn lg pri">发送${kbd('⏎')}</button></div>
    </div>
  </div>
</section>
</div>`,
  status: `<span>场景 502 排障</span><span>Runbook 与终端联动</span><span class="sp"></span><span>${icon('lock-open')}保险库已解锁</span>`,
});
