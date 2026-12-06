import { icon, kbd, env, page } from '../kit.mjs';
import { sideDb } from '../sides.mjs';

const ids = [90481, 90479, 90472, 90466, 90451, 90440, 90433, 90427, 90419, 90402, 90398, 90391, 90377, 90365, 90352];
const mch = ['MCH_HZ_014', 'MCH_SH_008', 'MCH_HZ_014', 'MCH_BJ_021', 'MCH_SZ_003', 'MCH_HZ_014', 'MCH_GZ_017', 'MCH_SH_008', 'MCH_HZ_014', 'MCH_CD_005', 'MCH_BJ_021', 'MCH_HZ_014', 'MCH_SZ_003', 'MCH_NJ_011', 'MCH_HZ_014'];
const chn = ['alipay_direct', 'wxpay_v3', 'unionpay_b2b', 'alipay_direct', 'wxpay_v3', 'alipay_direct', 'wxpay_v3', 'unionpay_b2b', 'alipay_direct', 'wxpay_v3', 'alipay_direct', 'unionpay_b2b', 'wxpay_v3', 'alipay_direct', 'alipay_direct'];
const amt = ['12,840.00', '3,299.50', '860.00', '45,100.00', '1,420.00', '6,190.00', '288.00', '17,650.00', '940.80', '2,075.00', '33,000.00', '512.60', '7,880.00', '129.90', '21,400.00'];
const lat = ['3,012', '2,890', '3,084', '3,118', '2,764', '2,941', '3,201', '2,655', '3,007', '2,812', '3,340', '2,598', '2,977', '3,066', '2,731'];
const tm = ['13:51:04', '13:50:58', '13:49:11', '13:48:45', '13:44:22', '13:42:09', '13:41:37', '13:40:02', '13:38:51', '13:36:14', '13:35:40', '13:33:27', '13:31:09', '13:29:48', '13:27:15'];
const rows = ids.map((id, i) => `<div class="tr${i === 0 ? ' on' : ''}"><span class="i">${i + 1}</span><span>ORD-20261206-${id}</span><span>${mch[i]}</span><span>${chn[i]}</span><span class="num">${amt[i]}</span><span>TIMEOUT_RETRY</span><span class="num">${lat[i]}</span><span>12-06 ${tm[i]}</span></div>`).join('');

const fld = (name, v, x = '', tag = '') => `<div class="fld"><label>${name}${tag ? `<em>${tag}</em>` : ''}</label><div class="v">${v}</div>${x ? `<div class="x">${x}</div>` : ''}</div>`;

export default (theme, opts = {}) => page({
  title: '数据库', theme, active: 'db', side: sideDb(), ...opts,
  main: `<div class="db">
<div class="db-l">
  <div class="tool">
    <button class="btn on">orders_502.sql</button><button class="btn">blocking_locks.sql</button><button class="ibtn" title="新查询">${icon('plus')}</button>
    <span class="sp"></span>
    ${env('prod')}
    <button class="btn on" title="只读锁">${icon('lock')}只读</button>
    <button class="btn">解释</button>
    <button class="btn pri">${icon('play')}运行${kbd('⌘', '⏎')}</button>
  </div>
  <div class="ed"><div class="ln">1
2
3
4
5
6
7
8
9</div><pre><span class="sc">-- 最近 30 分钟超时重试的订单</span>
<span class="sk">SELECT</span> o.order_id, o.merchant_code, o.channel,
       o.amount_cents / <span class="sn">100.0</span> <span class="sk">AS</span> amount_cny,
       o.status, o.latency_ms, o.created_at
<span class="sk">FROM</span>   public.orders o
<span class="sk">JOIN</span>   public.users u <span class="sk">ON</span> u.id = o.user_id
<span class="sk">WHERE</span>  o.status = <span class="ss">'TIMEOUT_RETRY'</span>
  <span class="sk">AND</span>  o.created_at &gt;= <span class="sf">now</span>() - <span class="sk">interval</span> <span class="ss">'30 minutes'</span>
<span class="sk">ORDER  BY</span> o.created_at <span class="sk">DESC</span>;</pre></div>
  <div class="res-h">
    <button class="btn on">结果<b>50</b></button><button class="btn">暂存<b>0</b></button><button class="btn">历史</button>
    <span class="sp"></span>
    <span class="mono c3 f12">14.2 ms · 1–50 / 200 行</span>
    <button class="btn">${icon('download')}导出</button>
  </div>
  <div class="grid">
    <div class="tr th"><span class="i">#</span><span>order_id</span><span>merchant_code</span><span>channel</span><span class="num">amount_cny</span><span>status</span><span class="num">latency_ms</span><span>created_at</span></div>
    ${rows}
  </div>
</div>
<aside class="insp">
  <div class="insp-h"><b>第 1 行</b><span class="c3">orders</span><button class="ibtn" title="关闭">${icon('x')}</button></div>
  <div class="insp-b">
    ${fld('order_id', 'ORD-20261206-90481', '', '主键')}
    ${fld('merchant_code', 'MCH_HZ_014', `${icon('arrow-up-right')}跳到 merchants`, '外键')}
    ${fld('amount_cents', '1284000', '12,840.00 元')}
    ${fld('status', 'TIMEOUT_RETRY')}
    ${fld('latency_ms', '3012', '3.01 秒')}
    ${fld('created_at', '1796536264', `${icon('clock')}2026-12-06 13:51:04 +08:00`)}
    ${fld('email', 'z•••@corp.cn', `${icon('eye-off')}演示时自动遮住`)}
    <div class="fld"><label>payload<em>JSON</em></label><pre>{
  <span class="sf">"gateway"</span>: <span class="ss">"alipay_direct"</span>,
  <span class="sf">"retry"</span>: <span class="sn">2</span>,
  <span class="sf">"upstream"</span>: <span class="ss">"10.20.31.14:8080"</span>
}</pre></div>
  </div>
</aside>
</div>`,
  status: `<span>trade-core-pg</span><span>PostgreSQL 16.4</span><span>经 SSH 隧道</span><span class="sp"></span><span>只读事务</span><span>50 行 · 14.2 ms</span>`,
});
