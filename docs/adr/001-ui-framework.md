# ADR-001：Phase 0 UI 框架实测对比与最终选型结论（已定稿）

> 状态：**Accepted（已定稿）**  
> 最终选定主力框架：**GPUI（稳定基线 `gpui 0.2.2` + `gpui-component 0.5.1` + `gpui-component-assets 0.5.1`）**  
> 测试基线：`rustc 1.97.0` (`stable-x86_64-pc-windows-msvc`)，共用同一套 `atelier-host-core` + 真实独立 Sidecar `mod-demo`。

---

## 1. 实测客观工程指标（Windows x64 Release）

| 指标维度 | `mod-demo` (Sidecar) | `poc-cpui` (`cpui 0.1.3`) | **`poc-gpui` (`gpui 0.2.2` + `gpui-component 0.5.1`)** |
| :--- | :---: | :---: | :---: |
| **唯一依赖 Crate 数** | `73` | `158` | `662` |
| **Release 构建耗时（基准）** | `13.46 s` | `23.03 s` | `99.09 s` |
| **Release 二进制体积（未 strip）** | **`1.34 MB`** | `7.08 MB` | **`20.78 MB`** |
| **稳定版 Rust 1.97.0 兼容性** | ✅ 原生通过 | ✅ 原生通过（MSRV 1.89） | ✅ 官方稳定 `gpui 0.2.2 + gpui-component 0.5.1` 零警告通过（注：`gpui-kit 0.12` 依赖未稳定的 `str::trim_prefix`，暂不采用） |
| **真机交互体感（Windows）** | — | 流畅，基础原语表现良好 | 流畅，基础原语表现与 CPUI 接近 |

---

## 2. 最终选型决策依据

尽管在 Phase 0 基础原语（10k 搜索、50k 虚拟列表、30fps 位图、分屏/多窗）中两者体感相近，但综合 **Atelier Phase 1 & Phase 2 的全量工作台目标（RFC-01 ~ RFC-06）**，正式锁定 **GPUI** 作为唯一主力 UI 框架：

1. **现成 IDE 级重组件大幅压缩研发周期**：`gpui-component 0.5.1` 原生内置 `dock`（自由拖拽标签分屏与布局序列化）、`input`（Rope 大文本 + Tree-sitter 多语言语法高亮 + 补全弹层）、`table`（冻结列/列宽拖拽/排序）、原生 Markdown 渲染与 `chart`/`plot`，直接覆盖知识库、SQL 编辑器、数据库大表与 ER/图表 70%+ 的前端基础设施，避免在 CPUI 上从零自研数月底层排版与 Dock 引擎。
2. **高分屏与重度渲染上限**：GPU 硬件合成在 4K 高分屏多终端分屏 + 30–60fps RDP 共享内存画面场景下 CPU 占用显著更低。
3. **可控的体积与稳定基线**：主壳 `20.78 MB`（正式发版配合 LTO/strip 约 12–15 MB）+ 动态 Sidecar 仅 `1.34 MB`，依然比 Electron 轻一个数量级；通过锁定官方稳定版 `gpui 0.2.2 + gpui-component 0.5.1` 规避上游 `-pre` 分支波动。

---

## 3. 架构落实动作
- 正式桌面主壳落盘于 `crates/atelier-desktop`，基于 `gpui 0.2.2 + gpui-component 0.5.1`；
- `crates/poc-cpui` 与 `crates/poc-gpui` 保留作为 Phase 0 基准对照参考，后续 Phase 1 稳定后可归档移除。
