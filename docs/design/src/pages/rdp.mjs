import { icon, env, page } from '../kit.mjs';
import { sideRdp } from '../sides.mjs';

const svc = (n, d, s, t, sel) => `<div class="w-lr${sel ? ' cur' : ''}"><span>${n}</span><span>${d}</span><span>${s}</span><span>${t}</span></div>`;

export default (theme, opts = {}) => page({
  title: '远程桌面', theme, active: 'rdp', side: sideRdp(), ...opts,
  main: `<div class="tool">
  <i class="dot"></i><h1>win-erp-prod-01</h1>${env('prod')}<span class="mono c3 f12">1136 × 639 · 30 fps · 8 ms</span>
  <span class="sp"></span>
  <button class="btn on">${icon('keyboard')}⌘ 当 Ctrl</button>
  <button class="btn on">${icon('clipboard')}剪贴板</button>
  <button class="btn">${icon('hard-drive')}共享文件夹</button>
  <button class="btn">发送按键${icon('chevron-down')}</button>
  <button class="btn">断开</button>
</div>
<div class="rd"><div class="rd-frame">
  <div class="w-ico" style="top:16px"><i></i>回收站</div>
  <div class="w-ico" style="top:92px"><i></i>结算批处理</div>
  <div class="w-win" style="left:112px;top:36px;width:560px;height:338px">
    <div class="w-tb"><span>管理员: Windows PowerShell</span><span class="sp"></span><b>–</b><b>□</b><b>×</b></div>
    <div class="w-ps">Windows PowerShell
版权所有 (C) Microsoft Corporation。保留所有权利。

PS C:\\Ops\\Batch&gt; <span class="y">Get-Service</span> TradeSettlementSvc

Status   Name               DisplayName
------   ----               -----------
<span class="g">Running</span>  TradeSettlementSvc Trade Settlement Daily Ledger

PS C:\\Ops\\Batch&gt; <span class="y">Get-Content</span> .\\logs\\settlement.log -Tail 3
[13:54:02] Batch #4821 committed 14,209 rows (0 errors)
[13:55:00] Heartbeat OK, queue depth 0
[13:56:00] Heartbeat OK, queue depth 0
PS C:\\Ops\\Batch&gt; _</div>
  </div>
  <div class="w-win" style="left:500px;top:206px;width:596px;height:350px">
    <div class="w-tb"><span>服务</span><span class="sp"></span><b>–</b><b>□</b><b>×</b></div>
    <div class="w-menu"><span>文件(F)</span><span>操作(A)</span><span>查看(V)</span><span>帮助(H)</span></div>
    <div class="w-list">
      <div class="w-lr h"><span>名称</span><span>描述</span><span>状态</span><span>启动类型</span></div>
      ${svc('TradeSettlementSvc', 'Trade Settlement Daily Ledger', '正在运行', '自动', true)}
      ${svc('W3SVC', 'World Wide Web 发布服务', '正在运行', '自动')}
      ${svc('WAS', 'Windows Process Activation Service', '正在运行', '手动')}
      ${svc('MSSQLSERVER', 'SQL Server (MSSQLSERVER)', '正在运行', '自动')}
      ${svc('SQLSERVERAGENT', 'SQL Server 代理 (MSSQLSERVER)', '正在运行', '自动')}
      ${svc('Spooler', 'Print Spooler', '', '已禁用')}
      ${svc('TermService', 'Remote Desktop Services', '正在运行', '手动')}
      ${svc('WinRM', 'Windows Remote Management', '正在运行', '自动')}
      ${svc('wuauserv', 'Windows Update', '', '手动')}
      ${svc('W32Time', 'Windows Time', '正在运行', '手动')}
      ${svc('Schedule', 'Task Scheduler', '正在运行', '自动')}
    </div>
  </div>
  <div class="w-task">
    <div class="w-start"><i></i></div>
    <div class="w-app"><i></i></div>
    <div class="w-app run"><i style="background:#2f6fd0"></i></div>
    <div class="w-app run"><i style="background:#c9c9c9"></i></div>
    <span class="sp"></span>
    <div class="w-clock">13:56<br>2026/12/6</div>
  </div>
</div></div>`,
  status: `<span>已连接 6 分钟</span><span>经 SSH 隧道 prod-web-01</span><span class="sp"></span><span>身份已验证</span><span>共享文件夹已关闭</span>`,
});
