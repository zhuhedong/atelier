import { icon, kbd, env, head } from '../kit.mjs';
import { appIcon } from '../brand.mjs';

const sw = (v, name, hex) => `<div class="sw-c"><i style="background:${v}"></i><b>${name}</b><small>${hex}</small></div>`;
const ramp = (t) => t === 'dark'
  ? [sw('var(--bg-0)', '侧栏', '#111110'), sw('var(--bg-1)', '窗口', '#161615'), sw('var(--bg-2)', '卡片', '#1c1c1a'), sw('var(--bg-3)', '浮起', '#262624'), sw('var(--term-bg)', '终端', '#0c0c0b'),
     sw('var(--text-1)', '主要文字', '#ecebe7'), sw('var(--text-2)', '次要文字', '#a8a7a1'), sw('var(--text-3)', '辅助文字', '#8c8b85'), sw('var(--danger)', '生产与风险', '#e5604f'), sw('var(--live)', '在线', '#5cc08b')]
  : [sw('var(--bg-0)', '侧栏', '#efece6'), sw('var(--bg-1)', '窗口', '#f7f5f0'), sw('var(--bg-2)', '卡片', '#fdfcfa'), sw('var(--bg-3)', '浮起', '#ffffff'), sw('var(--term-bg)', '终端', '#fbfaf7'),
     sw('var(--text-1)', '主要文字', '#1d1b17'), sw('var(--text-2)', '次要文字', '#57534a'), sw('var(--text-3)', '辅助文字', '#716c62'), sw('var(--danger)', '生产与风险', '#c43d2c'), sw('var(--live)', '在线', '#1e8a52')];
const content = `${sw('var(--hl-yellow-ink)', '划线 黄', '重点')}${sw('var(--hl-green-ink)', '划线 绿', '结论')}${sw('var(--hl-blue-ink)', '划线 蓝', '疑问')}${sw('var(--hl-pink-ink)', '划线 粉', '风险')}${sw('var(--hl-purple-ink)', '划线 紫', '待办')}
${sw('var(--ansi-red)', '终端 红', 'error')}${sw('var(--ansi-yellow)', '终端 黄', 'warn')}${sw('var(--ansi-green)', '终端 绿', '提示符')}${sw('var(--ansi-cyan)', '终端 青', '地址')}${sw('var(--ansi-blue)', '终端 蓝', '路径')}`;

const ic = (n, label) => `<div>${icon(n)}${label}</div>`;
const sec = (no, title, body) => `<section class="ds-sec"><h2><span>${no}</span>${title}</h2><div>${body}</div></section>`;
const copy = (yes, no) => `<span>${yes}</span><span class="no">${no}</span>`;

export default () => `${head('界面规范').replace('<html lang="zh-CN"', '<html class="ds-root" lang="zh-CN"')}
<body class="ds">
<header class="ds-top"><h1>界面规范</h1><div><p>Atelier 是一个人用的本机运维工作台。笔记和 Runbook、终端、数据库、远程桌面放在同一个原生窗口里，离线也能用。</p><small>v3 · 2026-12-06 · macOS 与 Windows</small></div></header>

${sec('01', '方向', `<dl class="ds-dir">
<dt>气质</dt><dd>沉着、精确，带一点手艺感</dd>
<dt>世界</dt><dd>工作间的台面：石墨色的桌面，纸，黄铜量具</dd>
<dt>重点</dt><dd>外壳保持安静，每屏只让内容出彩：文档里的划线、终端输出、查询结果、远程画面</dd>
<dt>签名</dt><dd>铅笔稿。从别处填进来的命令和 SQL 先是黄铜色虚线的草稿，按回车才落笔</dd>
</dl>`)}

${sec('02', '色彩', `<div class="ds-two">
<div class="ds-panel theme-dark"><h3>深色</h3><div class="sws">${ramp('dark').join('')}</div></div>
<div class="ds-panel theme-light"><h3>浅色</h3><div class="sws">${ramp('light').join('')}</div></div>
</div>
<div class="ds-h3">强调色只出现在草稿、光标、焦点环和开关上，主按钮用文字色</div>
<div class="ds-row"><div class="sw-c" style="width:120px"><i style="background:var(--accent)"></i><b>黄铜</b><small>#d8a24a</small></div>
<button class="btn lg pri">恢复场景</button><button class="btn lg sec">只开 Runbook</button><i class="sw on"></i><span class="pencil">${icon('pencil-line')}草稿</span><span class="mono">tail -n <span class="var">200</span></span></div>
<div class="ds-h3">内容自己的颜色：划线有五种含义，终端和代码按语义着色</div>
<div class="sws" style="grid-template-columns:repeat(10,minmax(0,1fr))">${content}</div>`)}

${sec('03', '字体', `<div class="ds-type">
<span style="font-size:28px;line-height:36px;font-weight:600">线上 Nginx 502 应急排查</span><small>文档标题 28 / 36 · 600</small>
<span style="font-size:20px;line-height:28px;font-weight:500">同步与备份</span><small>区块标题 20 / 28 · 500</small>
<span style="font-size:15px;line-height:26px">先通过 4A 堡垒机拉取最近的错误日志，再核对上游探活</span><small>阅读正文 15 / 26</small>
<span>筛选主机　prod-web-01　经 4A 网关</span><small>界面 13 / 20</small>
<span class="c3 f12">Runbook · 12 分钟前更新</span><small>辅助 12 / 16</small>
<span class="mono">ORD-20261206-90481　12,840.00　3,012 ms</span><small>等宽 13 / 22 · 数字对齐</small>
</div>
<ul class="ds-list"><li>界面用 IBM Plex Sans，中文落到苹方和微软雅黑</li><li>命令、SQL、路径和数字用 IBM Plex Mono</li><li>只用 400 和 500，600 留给标题；层级靠字号和颜色</li></ul>`)}

${sec('04', '尺寸', `<div class="ds-dims">
<div><b>4</b><span>间距基数，所有尺寸是它的倍数</span></div>
<div><b>44</b><span>标签栏和工具栏</span></div>
<div><b>248</b><span>侧栏，⌘B 收起</span></div>
<div><b>28</b><span>状态栏和小按钮</span></div>
<div><b>32</b><span>列表行、表格行、大按钮</span></div>
<div><b>680</b><span>阅读栏宽，右侧 240 放批注</span></div>
<div><b>640</b><span>命令面板</span></div>
<div><b>312</b><span>行详情面板</span></div>
</div>
<div class="ds-h3">圆角按大小递增，里层等于外层减去间距</div>
<div class="ds-rad"><div><i style="border-radius:4px"></i>4 键帽</div><div><i style="border-radius:6px"></i>6 小按钮</div><div><i style="border-radius:8px"></i>8 行与输入框</div><div><i style="border-radius:12px"></i>12 卡片</div><div><i style="border-radius:16px"></i>16 大卡片</div></div>`)}

${sec('05', '图标', `<div class="ds-icons">
${ic('home', '启动台')}${ic('book-open', '知识库')}${ic('terminal', '终端')}${ic('database', '数据库')}${ic('monitor', '远程桌面')}${ic('settings', '设置')}${ic('sidebar', '侧栏')}${ic('columns-2', '分屏')}${ic('search', '搜索')}${ic('plus', '新建')}${ic('folder', '文件')}
${ic('pencil-line', '草稿')}${ic('highlighter', '划线')}${ic('radio-tower', '广播')}${ic('lock', '只读')}${ic('key-round', '保险库')}${ic('sync', '同步')}${ic('package', '模块')}${ic('play', '运行')}${ic('download', '导出')}${ic('eye-off', '仅本机')}${ic('shield', '堡垒机')}
</div>
<ul class="ds-list"><li>Kubai 线性图标，24 网格，线宽 2，界面里按 16 显示</li><li>颜色跟随所在文字，不单独上色</li><li>每行图标占同样的宽度，文字起点对齐</li></ul>
<div class="ds-h3">应用图标是一把张开的两脚规：字母 A，黄铜铰链和手柄，横梁是铅笔稿的那种虚线</div>
<div class="ds-row">${appIcon({ size: 96, idp: 'm96' })}${appIcon({ size: 64, idp: 'm64' })}${appIcon({ detail: 'small', size: 32, idp: 'm32' })}${appIcon({ detail: 'tiny', size: 16, idp: 'm16' })}${appIcon({ platform: 'windows', size: 64, idp: 'w64' })}${appIcon({ platform: 'windows', detail: 'small', size: 24, idp: 'w24' })}${appIcon({ platform: 'windows', detail: 'tiny', size: 16, idp: 'w16' })}<span class="row" style="width:auto">${icon('atelier')}Atelier 0.1.0</span></div>
<ul class="ds-list"><li>64px 以上画虚线弧和轴心，24 到 48px 并成实弧，16 到 20px 笔画再粗一档</li><li>macOS 用连续圆角加投影，Windows 用普通圆角、不带投影</li><li>单色字形和界面图标同一规格，颜色跟随文字</li></ul>`)}

${sec('06', '组件', `<div class="ds-row"><button class="btn pri">${icon('play')}运行${kbd('⌘', '⏎')}</button><button class="btn sec">${icon('pencil-line')}填入终端</button><button class="btn">${icon('download')}导出</button><button class="btn on">${icon('lock')}只读</button><button class="ibtn">${icon('more-horizontal')}</button><div class="seg"><button class="on">阅读</button><button>编辑</button></div><i class="sw on"></i><i class="sw"></i>${kbd('⌘K')}${kbd('⏎')}${kbd('esc')}</div>
<div class="ds-row"><span class="ds-cap">环境只给生产上色</span>${env('prod')}${env('stage')}<i class="tick"></i><span class="ds-cap">连接状态用圆点</span><span class="row" style="width:auto"><i class="dot"></i>已连接</span><span class="row" style="width:auto"><i class="dot off"></i>未连接</span><span class="chip">查看 502 日志</span></div>
<div class="ds-row" style="align-items:flex-start;margin-top:24px">
<div class="ds-spec"><button class="row row2 on"><i class="dot"></i><span class="grow"><b>prod-web-01</b><small class="mono">appuser@10.20.30.41</small></span><span class="meta">4A</span></button><button class="row row2"><i class="dot off"></i><span class="grow"><b>prod-web-02</b><small class="mono">appuser@10.20.30.42</small></span><span class="meta">4A</span></button><button class="row">${icon('layers')}<span>全部笔记</span><span class="meta">142</span></button></div>
<div style="flex:1;min-width:0"><div class="ds-bar"><button class="tab">${icon('home')}<span>启动台</span></button><button class="tab on"><i class="tick"></i>${icon('terminal')}<span>prod-web-01</span>${icon('x', 'x')}</button><button class="tab">${icon('book-open')}<span>Nginx 502 应急排查</span></button><span class="sp"></span><span class="jump" style="width:180px">${icon('search')}<span>搜索或跳转</span>${kbd('⌘K')}</span></div>
<p class="ds-cap" style="margin-top:12px">选中用一层浅色表面表示，不加描边和色条。生产标签前有一道红色竖线</p></div>
</div>`)}

${sec('07', '铅笔稿', `<div class="ds-two">
<div><div class="compose draft"><div class="grow"><div class="txt">sudo nginx -t &amp;&amp; sudo systemctl reload nginx</div><div class="sub"><span class="pencil">${icon('pencil-line')}草稿</span><span>来自 Runbook 第 3 步</span></div></div><div class="acts"><button class="btn lg pri">发送${kbd('⏎')}</button></div></div><p class="ds-cap" style="margin-top:12px">填进来的内容：虚线框，标明来源，等你发送</p></div>
<div><div class="compose"><div class="grow"><div class="txt c3">输入命令</div><div class="sub"><span>${icon('check')}</span><span>13:51 已发送</span></div></div><div class="acts"><button class="btn lg sec">发送${kbd('⏎')}</button></div></div><p class="ds-cap" style="margin-top:12px">发送之后：恢复成普通输入框</p></div>
</div>
<ul class="ds-list"><li>知识库的 Runbook、命令面板的指令、AI 给的 SQL，都只会变成草稿</li><li>会改动生产的草稿多一行提醒，发送时再确认一次</li><li>Runbook 里可以改的参数用同样的虚线标出</li></ul>`)}

${sec('08', '文案', `<div class="ds-copy"><span class="h">这样写</span><span class="h">不这样写</span>
${copy('填入终端', '仅填入 SSH Compose Bar，绝不自动回车')}
${copy('只读', '只读锁: 开 (引擎级 READ ONLY)')}
${copy('监控已暂停', '4A 防审计静默：已禁后台 /proc 探针')}
${copy('仅本机 · 不发给 AI', 'ai_exclude 已硬隔离')}
${copy('未装驱动', '零重驱动主控')}
${copy('生产', 'PROD · RO')}
</div>
<ul class="ds-list"><li>按钮和标签两到四个字，说动作或状态</li><li>不用感叹号，短句结尾不加句号</li><li>数字带千分位，同一列的小数位一致</li></ul>`)}

${sec('09', '窗口', `<div class="ds-two">
<div><div class="ds-bar"><div class="lights"><i></i><i></i><i></i></div><button class="ibtn">${icon('sidebar')}</button><button class="tab on">${icon('home')}<span>启动台</span></button><span class="sp"></span></div><p class="ds-cap" style="margin-top:12px">macOS：红绿灯在左，侧栏展开时落在侧栏顶部</p></div>
<div><div class="ds-bar"><button class="ibtn">${icon('sidebar')}</button><button class="tab on">${icon('home')}<span>启动台</span></button><span class="sp"></span><span class="wc"><span>–</span><span>□</span><span>×</span></span></div><p class="ds-cap" style="margin-top:12px">Windows：窗口按钮在右，其余不变</p></div>
</div>`)}
</body>
</html>
`;
