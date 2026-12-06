import { icon, page } from '../kit.mjs';
import { sideKn } from '../sides.mjs';

export default (theme, opts = {}) => page({
  title: '知识库', theme, active: 'kn', side: sideKn(), ...opts,
  main: `<div class="tool">
  <div class="crumb"><span>默认空间</span>${icon('chevron-right')}<span>runbooks</span>${icon('chevron-right')}<b>nginx-502</b></div>
  <span class="sp"></span>
  <div class="seg"><button class="on">阅读</button><button>编辑</button></div>
  <button class="btn">${icon('highlighter')}划线<span class="mono c3">3</span></button>
  <button class="btn">${icon('message-square')}问这篇</button>
  <button class="ibtn" title="更多">${icon('more-horizontal')}</button>
</div>
<div class="kn"><article class="doc">
  <div class="blk"><header>
    <div class="path">runbooks/nginx-502.md</div>
    <h1>线上 Nginx 502 应急排查</h1>
    <div class="by"><span>Runbook</span><span>trade-core</span><span>12 分钟前更新</span><span>2 个反向链接</span></div>
  </header></div>
  <div class="blk gap"><p>当 trade-core 生产集群出现 <mark>502 Bad Gateway 或 upstream timed out</mark> 告警时，不要直接重启网关进程。先通过 4A 堡垒机拉取最近的错误日志，再核对上游探活和数据库阻塞情况。</p>
    <aside class="note">上次的根因是 trade-api 连接池没有配置 keepalive_timeout<small>12 月 2 日 · 值班记录</small></aside></div>
  <div class="blk"><h2><span>1</span>拉取最近的 502 日志</h2></div>
  <div class="blk tight"><div class="rb">
    <div class="rb-h">${icon('terminal')}<span>终端</span><span class="c3">prod-web-01</span><button class="btn sec">${icon('pencil-line')}填入终端</button></div>
    <pre>tail -n <span class="var">200</span> /var/log/nginx/error.log | grep -E "502|upstream timed out"</pre>
  </div></div>
  <div class="blk"><p>错误如果<mark class="g">集中在同一台上游</mark>，记下它的地址，再去看 8080 的连接队列有没有堆积。</p>
    <aside class="note g">10.20.31.14 最近三次都在名单里<small>今天 13:52</small></aside></div>
  <div class="blk"><h2><span>2</span>核对数据库有没有长事务</h2></div>
  <div class="blk tight"><div class="rb">
    <div class="rb-h">${icon('database')}<span>数据库</span><span class="c3">trade-core-pg</span><button class="btn sec">${icon('pencil-line')}填入编辑器</button></div>
    <pre>SELECT pid, state, wait_event_type, left(query, 88)
FROM   pg_stat_activity
WHERE  state &lt;&gt; 'idle'
ORDER  BY xact_start LIMIT 20;</pre>
  </div></div>
  <div class="blk"><p class="c2">相关笔记 <span class="wl c1">PostgreSQL 慢查询锁阻塞诊断</span></p></div>
</article></div>`,
  status: `<span>已保存</span><span class="sp"></span><span>3 处划线</span><span>1,284 字</span>`,
});
