import { icon, kbd, env, page } from '../kit.mjs';
import { sideSsh } from '../sides.mjs';

const P = '<span class="g">appuser@prod-web-01</span>:<span class="b">/var/log/nginx</span>$ ';
export const termFull = `<span class="d">已通过 4A 网关 ugate.corp.internal 登录，3 步验证自动完成</span>
${P}systemctl status nginx --no-pager | head -n 6
<span class="g">●</span> nginx.service - A high performance web server and a reverse proxy server
     Loaded: loaded (/lib/systemd/system/nginx.service; enabled; vendor preset: enabled)
     Active: <span class="g">active (running)</span> since Thu 2026-11-26 02:14:07 CST; 1 week 3 days ago
   Main PID: 1840 (nginx)
      Tasks: 9 (limit: 38291)
     Memory: 412.6M
${P}tail -n 200 /var/log/nginx/error.log | grep -E "502|upstream timed out"
2026/12/06 13:51:04 [<span class="r">error</span>] 1842#0: *9210 <span class="r">upstream timed out</span> (110: Connection timed out) while reading response header from upstream,
  client: <span class="c">10.20.1.8</span>, server: trade-api, request: "POST /v2/order HTTP/1.1", upstream: "http://<span class="c">10.20.31.14</span>:8080/v2/order"
2026/12/06 13:51:05 [<span class="y">warn</span>] 1842#0: *9210 upstream server temporarily disabled while reading response header from upstream
2026/12/06 13:51:09 [<span class="r">error</span>] 1842#0: *9214 <span class="r">upstream timed out</span> (110: Connection timed out) while connecting to upstream,
  client: <span class="c">10.20.1.8</span>, server: trade-api, request: "POST /v2/order HTTP/1.1", upstream: "http://<span class="c">10.20.31.14</span>:8080/v2/order"
2026/12/06 13:51:12 [<span class="r">error</span>] 1842#0: *9221 no live upstreams while connecting to upstream, client: <span class="c">10.20.1.9</span>, server: trade-api
2026/12/06 13:51:40 [<span class="y">warn</span>] 1842#0: *9230 an upstream response is buffered to a temporary file /var/cache/nginx/proxy_temp/4/02/0000000024
${P}ss -tan state established '( dport = :8080 )' | wc -l
318
${P}curl -s -o /dev/null -w "%{http_code} %{time_total}s\\n" http://10.20.31.14:8080/healthz
<span class="r">000</span> 3.004s
${P}curl -s -o /dev/null -w "%{http_code} %{time_total}s\\n" http://10.20.31.15:8080/healthz
<span class="g">200</span> 0.012s
${P}<i class="blk-caret"></i>`;

const file = (ic, name, size) => `<div class="row">${icon(ic)}<span class="trunc mono">${name}</span><span class="meta">${size}</span></div>`;

export default (theme, opts = {}) => page({
  title: '终端', theme, active: 'ssh', side: sideSsh(), ...opts,
  main: `<div class="tool">
  <i class="dot"></i><h1>prod-web-01</h1>${env('prod')}<span class="mono c3 f12">appuser@10.20.30.41</span>
  <span class="sp"></span>
  <button class="btn" data-act="toggle" data-target="#bcast">${icon('radio-tower')}广播</button>
  <button class="btn" data-act="toggle" data-target="#files">${icon('folder')}文件</button>
  <button class="ibtn" title="更多">${icon('more-horizontal')}</button>
</div>
<div class="strip" id="bcast" hidden>${icon('radio-tower')}<span>正在广播到 2 台主机，其中 1 台是生产</span><span class="c3">prod-web-02 还没就绪，已跳过</span><button class="btn sec" data-act="close" data-target="#bcast">停止广播</button></div>
<div class="term">${termFull}</div>
<div class="composer">
  <div class="quick"><span>指令</span><button class="chip">查看 502 日志</button><button class="chip">nginx -t</button><button class="chip">8080 连接队列</button><span class="sp"></span><span>来自 Nginx 502 应急排查</span></div>
  <div class="compose draft" id="compose">
    <div class="grow">
      <div class="txt" id="compose-txt">sudo nginx -t &amp;&amp; sudo systemctl reload nginx</div>
      <div class="sub"><span class="pencil">${icon('pencil-line')}草稿</span><span id="compose-from">来自 Runbook 第 3 步</span><span class="warn" id="compose-warn">${icon('triangle-alert')}会重载生产 Nginx，发送前再确认一次</span></div>
    </div>
    <div class="acts"><button class="btn lg">广播到 2 台</button><button class="btn lg pri">发送${kbd('⏎')}</button></div>
  </div>
</div>
<div class="drawer" id="files" hidden>
  <div class="drawer-h"><b>文件</b><span class="mono c3 f12">/var/log/nginx</span><button class="ibtn" data-act="close" data-target="#files">${icon('x')}</button></div>
  <div class="list">
    ${file('file-text', 'access.log', '1.2 GB')}
    ${file('file-text', 'access.log.1', '4.8 GB')}
    ${file('file-text', 'error.log', '48.2 MB')}
    ${file('file-text', 'error.log.1', '112 MB')}
    ${file('file-text', 'nginx.pid', '5 B')}
  </div>
</div>`,
  status: `<span>已连接 14 分钟</span><span>经 4A 网关</span><span>监控已暂停</span><span class="sp"></span><span>会话日志 48.2 KB</span><span>UTF-8</span>`,
});
