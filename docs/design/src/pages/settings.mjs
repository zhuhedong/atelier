import { icon, page } from '../kit.mjs';
import { sideSettings } from '../sides.mjs';

const cr = (ic, name, use, last) => `<div class="cr"><span class="t">${icon(ic)}<span class="trunc">${name}</span></span><span class="m">${use}</span><span class="mono c3">••••••••</span><span class="r">${last}</span></div>`;
const mr = (ic, name, desc, ver, size, state) => `<div class="mr">${icon(ic)}<span><b>${name}</b><small>${desc}</small></span><span class="mono">${ver}</span><span class="mono">${size}</span><span class="a">${state}</span></div>`;
const run = '<i class="dot"></i>运行中';
const inst = '已安装';
const get = (label = '安装') => `<button class="btn sec">${label}</button>`;

export default (theme, opts = {}) => page({
  title: '设置', theme, active: 'set', extraTab: { id: 'set', icon: 'settings', label: '设置' }, side: sideSettings(), ...opts,
  main: `<div class="st"><div class="st-in">
<section>
  <h2>保险库</h2>
  <p class="lead">口令、私钥和令牌只存在这台电脑的加密文件里。每个模块只能读到自己用途内的那几条。</p>
  <div class="card">
    <div class="kv"><span class="k">状态</span><span class="v">已解锁<small>空闲 15 分钟后自动锁上</small></span><button class="btn sec">${icon('lock')}立即锁定</button></div>
    <div class="kv"><span class="k">自动锁定</span><span class="v"></span><span class="sel">15 分钟${icon('chevrons-up-down')}</span></div>
    <div class="kv"><span class="k">系统钥匙串</span><span class="v">用登录钥匙串解锁<small>关掉后每次启动都要输入主口令</small></span><i class="sw on"></i></div>
  </div>
  <div class="sub-h">已保存 5 条</div>
  <div class="card">
    <div class="cr h"><span>名称</span><span>用途</span><span>内容</span><span class="r">上次使用</span></div>
    ${cr('shield', '生产 4A 网关口令与动态码', '终端', '14 分钟前')}
    ${cr('key-round', 'prod-web 私钥 ed25519', '终端', '14 分钟前')}
    ${cr('database', 'trade-core-pg 只读账号', '数据库', '2 分钟前')}
    ${cr('monitor', 'CORP\\ops 域账号', '远程桌面', '6 分钟前')}
    ${cr('message-square', 'AI 服务密钥', 'AI', '3 天前')}
  </div>
</section>
<section>
  <h2>同步与备份</h2>
  <p class="lead">两台电脑之间的内容先在本机加密再传输，中转的网盘看不到明文。</p>
  <div class="card">
    <div class="sync">
      <div class="dev">${icon('laptop')}<div><b>这台 Mac</b><small>macOS 14.6 · 当前设备</small></div></div>
      <div class="wire"><span>${icon('lock')}2 分钟前</span></div>
      <div class="dev r"><div><b>ThinkPad X1</b><small>Windows 11 · 办公室</small></div>${icon('laptop')}</div>
    </div>
    <div class="kv"><span class="k">同步方式</span><span class="v">WebDAV<small class="mono">dav.corp.example/atelier</small></span><button class="btn sec">更改</button></div>
    <div class="kv"><span class="k">冲突</span><span class="v">没有冲突<small>两边都改过同一篇时，两份都会留下</small></span><button class="btn sec">${icon('sync')}立即同步</button></div>
    <div class="kv"><span class="k">加密备份</span><span class="v">上次导出 11 月 30 日<small>一个文件，换电脑时用同步口令恢复</small></span><button class="btn sec">${icon('download')}导出备份</button></div>
  </div>
</section>
<section>
  <h2>模块</h2>
  <p class="lead">用到哪个再下载哪个。安装前会校验签名，装不上会自动退回上一个版本。</p>
  <div class="card">
    ${mr('book-open', '知识库', '笔记、剪藏、订阅和 Runbook', '0.1.0', '18.4 MB', run)}
    ${mr('terminal', '终端', 'SSH、4A 堡垒机、文件传输和隧道', '0.1.0', '14.2 MB', run)}
    ${mr('database', '数据库', '查询、表设计、结构比对和导出', '0.1.0', '11.8 MB', run)}
    ${mr('monitor', '远程桌面', 'Windows 远程桌面', '0.1.0', '9.6 MB', run)}
    ${mr('puzzle', 'PostgreSQL 驱动', '数据库模块按需调用', '0.1.0', '6.2 MB', inst)}
    ${mr('puzzle', 'SQLite 驱动', '自带演示库', '0.1.0', '2.1 MB', inst)}
    ${mr('puzzle', 'MySQL 驱动', '兼容 MariaDB 和 TiDB', '0.1.0', '7.4 MB', inst)}
    ${mr('puzzle', 'Redis 驱动', '键浏览、慢日志和大键采样', '0.1.0', '4.9 MB', inst)}
    ${mr('puzzle', 'MongoDB 驱动', '集合浏览和聚合管道', '0.1.0', '12.6 MB', inst)}
    ${mr('puzzle', 'ClickHouse 驱动', '分区、压缩比和查询进程', '0.1.0', '3.8 MB', get())}
  </div>
</section>
</div></div>`,
  status: `<span>Atelier 0.1.0</span><span class="sp"></span><span>${icon('lock-open')}保险库已解锁</span>`,
});
