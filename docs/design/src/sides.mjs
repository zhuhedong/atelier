import { icon, sidebar, env } from './kit.mjs';

const doc = (ic, title, meta, on) => `<button class="row row2${on ? ' on' : ''}">${icon(ic)}<span class="grow"><b class="trunc">${title}</b><small class="trunc">${meta}</small></span></button>`;
const coll = (ic, label, n) => `<button class="row">${icon(ic)}<span>${label}</span><span class="meta">${n}</span></button>`;

export const sideKn = () => sidebar({ nav: 'kn', filter: '筛选笔记', body: `
<button class="row">${icon('library')}<span class="trunc">默认空间</span>${icon('chevrons-up-down', 'chev')}</button>
${coll('layers', '全部笔记', 142)}
${coll('square-terminal', 'Runbook', 18)}
${coll('scissors', '剪藏', 60)}
${coll('rss', '订阅', 24)}
${coll('eye-off', '仅本机', 11)}
<div class="grp">最近更新</div>
${doc('square-terminal', '线上 Nginx 502 应急排查', 'Runbook · 3 处划线', true)}
${doc('eye-off', '内网 4A 跳板机拓扑与值班手册', '仅本机 · 不发给 AI')}
${doc('square-terminal', 'PostgreSQL 慢查询锁阻塞诊断', 'Runbook · 3 条 SQL')}
${doc('scissors', 'Rust 2024 异步取消安全', '剪藏 · 微信公众号')}
${doc('rss', 'This Week in Rust 618', '订阅 · 今天')}
${doc('file-text', 'ClickHouse 分区裁剪与物化视图', '笔记 · 2 处划线')}
` });

const host = (live, name, addr, meta, on) => `<button class="row row2${on ? ' on' : ''}"><i class="dot${live ? '' : ' off'}"></i><span class="grow"><b class="trunc">${name}</b><small class="trunc mono">${addr}</small></span><span class="meta">${meta}</span></button>`;

export const sideSsh = () => sidebar({ nav: 'ssh', filter: '筛选主机', body: `
<div class="grp">堡垒机</div>
<button class="row row2">${icon('shield')}<span class="grow"><b class="trunc">生产 4A 网关</b><small class="trunc mono">ugate.corp:2222</small></span><span class="meta">3 步</span></button>
<div class="grp">trade-core${env('prod')}</div>
${host(true, 'prod-web-01', 'appuser@10.20.30.41', '4A', true)}
${host(false, 'prod-web-02', 'appuser@10.20.30.42', '4A')}
<div class="grp">本机与开发</div>
${host(true, '本机 zsh', '~/develop/atelier', '本机')}
${host(false, 'dev-k8s-worker-01', 'ubuntu@192.168.50.10', '直连')}
` });

const conn = (open, name, eng, prod) => `<button class="row">${icon(open ? 'chevron-down' : 'chevron-right', 'chev')}${prod ? '<i class="tick"></i>' : ''}<span class="trunc">${name}</span><span class="meta">${eng}</span></button>`;
const tbl = (name, n, on) => `<button class="row l2${on ? ' on' : ''}">${icon('table')}<span class="trunc mono">${name}</span><span class="meta">${n}</span></button>`;

export const sideDb = () => sidebar({ nav: 'db', filter: '筛选连接和表', body: `
${conn(true, 'trade-core-pg', 'PG 16', true)}
<button class="row l1">${icon('chevron-down', 'chev')}<span class="mono">public</span><span class="meta">4</span></button>
${tbl('orders', '1.42M', true)}
${tbl('order_items', '4.88M')}
${tbl('users', '86K')}
${tbl('settlement_ledger', '312K')}
${conn(false, 'local-atelier-demo', 'SQLite')}
${conn(false, 'payments-mysql-uat', 'MySQL')}
${conn(false, 'session-redis', 'Redis', true)}
${conn(false, 'audit-events', 'Mongo')}
${conn(false, 'metrics', '未装驱动')}
` });

export const sideRdp = () => sidebar({ nav: 'rdp', filter: '筛选主机', body: `
<div class="grp">trade-core${env('prod')}</div>
${host(true, 'win-erp-prod-01', '10.20.40.12', '隧道', true)}
<div class="grp">运维${env('stage')}</div>
${host(false, 'win-ops-bastion-02', '10.20.40.18', '直连')}
` });

const sec = (ic, label, on) => `<button class="row${on ? ' on' : ''}">${icon(ic)}<span>${label}</span></button>`;
export const sideSettings = () => sidebar({ title: '设置', body: `
${sec('settings', '通用')}
${sec('key-round', '保险库', true)}
${sec('message-square', 'AI 服务')}
${sec('globe', '网络')}
${sec('sync', '同步与备份')}
${sec('package', '模块')}
${sec('activity', '诊断')}
` });
