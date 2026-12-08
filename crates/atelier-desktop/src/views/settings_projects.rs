//! Project Management view (`设置 → 项目`) & cross-module asset aggregation.
//!
//! Adheres strictly to Atelier Design System v3 (`AtelierPalette`, `ui.rs` primitives,
//! Kubai linear icons, ink primary button, 2px red production tick, quiet borderless rows).

use crate::app::AtelierApp;
use crate::icons::{Icon, icon_16};
use crate::theme::{AtelierPalette, format_thousands, mono_font_family};
use crate::ui::{
    BtnKind, env_badge, kv_row, seg_container, seg_item, settings_card, sub_heading, v3_btn,
    v3_input,
};
use crate::views::settings::section_head;
use atelier_host_core::{ProjectInfo, parse_project_tags, project_matches};
use atelier_protocol::EnvironmentLevel;
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use gpui_component::{h_flex, v_flex};
use std::collections::BTreeMap;

/// Aggregated cross-module asset counts belonging to a single project.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProjectAssetCounts {
    pub docs: usize,
    pub ssh_hosts: usize,
    pub db_conns: usize,
    pub rdp_hosts: usize,
}

impl ProjectAssetCounts {
    pub fn total(self) -> usize {
        self.docs + self.ssh_hosts + self.db_conns + self.rdp_hosts
    }

    /// Formats non-zero asset counts matching `docs/design/src/pages/launcher.mjs`
    /// (e.g. `"3 篇笔记 · 2 台主机 · 1 个库 · 1 台桌面"`).
    pub fn summary_line(self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.docs > 0 {
            parts.push(format!("{} 篇笔记", format_thousands(self.docs)));
        }
        if self.ssh_hosts > 0 {
            parts.push(format!("{} 台主机", format_thousands(self.ssh_hosts)));
        }
        if self.db_conns > 0 {
            parts.push(format!("{} 个库", format_thousands(self.db_conns)));
        }
        if self.rdp_hosts > 0 {
            parts.push(format!("{} 台桌面", format_thousands(self.rdp_hosts)));
        }
        parts.join(" · ")
    }
}

pub struct ProjectSettingsViewState {
    pub editor_open: bool,
    pub editing_id: Option<String>,
    pub confirm_delete_id: Option<String>,
    pub form_env: EnvironmentLevel,
    pub name_input: Entity<InputState>,
    pub id_input: Entity<InputState>,
    pub desc_input: Entity<InputState>,
    pub tags_input: Entity<InputState>,
    pub status_msg: String,
    pub status_is_err: bool,
    _subscriptions: Vec<Subscription>,
}

impl ProjectSettingsViewState {
    pub fn new(window: &mut Window, cx: &mut Context<AtelierApp>) -> Self {
        let name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("例如 核心交易系统 / 支付网关"));
        let id_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("可选，如 trade-core；留空则按名称生成")
        });
        let desc_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("可选，说明项目用途或关联服务")
        });
        let tags_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("可选，多个标签用逗号分隔，如 prod, trade")
        });

        let mut subs = Vec::new();
        for inp in [&name_input, &id_input, &desc_input, &tags_input] {
            subs.push(cx.subscribe_in(
                inp,
                window,
                |this, _, event: &InputEvent, window, cx| {
                    if matches!(event, InputEvent::PressEnter { .. })
                        && this.project_settings.editor_open
                    {
                        this.project_save_form(window, cx);
                    }
                },
            ));
        }

        Self {
            editor_open: false,
            editing_id: None,
            confirm_delete_id: None,
            form_env: EnvironmentLevel::Dev,
            name_input,
            id_input,
            desc_input,
            tags_input,
            status_msg: String::new(),
            status_is_err: false,
            _subscriptions: subs,
        }
    }

    pub fn open_create(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.editor_open = true;
        self.editing_id = None;
        self.confirm_delete_id = None;
        self.form_env = EnvironmentLevel::Dev;
        self.status_msg.clear();
        self.status_is_err = false;
        self.name_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.id_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.desc_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.tags_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.name_input.update(cx, |i, cx| i.focus(window, cx));
    }

    pub fn open_edit(
        &mut self,
        proj: &ProjectInfo,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.editor_open = true;
        self.editing_id = Some(proj.id.clone());
        self.confirm_delete_id = None;
        self.form_env = proj.env;
        self.status_msg.clear();
        self.status_is_err = false;
        let name = proj.name.clone();
        let id = proj.id.clone();
        let desc = proj.description.clone();
        let tags = proj.tags.join(", ");
        self.name_input
            .update(cx, |i, cx| i.set_value(name, window, cx));
        self.id_input
            .update(cx, |i, cx| i.set_value(id, window, cx));
        self.desc_input
            .update(cx, |i, cx| i.set_value(desc, window, cx));
        self.tags_input
            .update(cx, |i, cx| i.set_value(tags, window, cx));
        self.name_input.update(cx, |i, cx| i.focus(window, cx));
    }

    pub fn close_editor(&mut self) {
        self.editor_open = false;
        self.editing_id = None;
    }
}

impl AtelierApp {
    /// Aggregates cross-module asset counts for a project ID (case-insensitive).
    pub fn project_asset_counts(&self, project_id: &str) -> ProjectAssetCounts {
        let needle = Some(project_id);
        let docs = self
            .knowledge
            .all_docs
            .iter()
            .filter(|d| {
                let dp = (!d.project.trim().is_empty()).then_some(d.project.as_str());
                project_matches(dp, needle)
            })
            .count();
        let ssh_hosts = self
            .ssh
            .store
            .hosts
            .iter()
            .filter(|h| project_matches(h.project_id.as_deref(), needle))
            .count();
        let db_conns = self
            .database
            .connections
            .iter()
            .filter(|c| project_matches(c.config.project_id.as_deref(), needle))
            .count();
        let rdp_hosts = self
            .rdp
            .store
            .hosts
            .iter()
            .filter(|h| project_matches(h.project_id.as_deref(), needle))
            .count();
        ProjectAssetCounts {
            docs,
            ssh_hosts,
            db_conns,
            rdp_hosts,
        }
    }

    /// Discovers project tags used in Markdown notes that are not yet registered in `config.projects`.
    pub fn unregistered_note_projects(&self) -> Vec<(String, usize)> {
        let mut counts: BTreeMap<String, (String, usize)> = BTreeMap::new();
        for doc in &self.knowledge.all_docs {
            let trimmed = doc.project.trim();
            if trimmed.is_empty() || self.config.find_project(trimmed).is_some() {
                continue;
            }
            let key = trimmed.to_ascii_lowercase();
            let entry = counts
                .entry(key)
                .or_insert_with(|| (trimmed.to_owned(), 0usize));
            entry.1 += 1;
        }
        counts.into_values().collect()
    }

    /// Saves the inline Project create/edit form into `HostConfig` and persists `config.json`.
    pub fn project_save_form(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let name = self
            .project_settings
            .name_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let id = self
            .project_settings
            .id_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let description = self
            .project_settings
            .desc_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let tags_raw = self.project_settings.tags_input.read(cx).value().to_string();
        let tags = parse_project_tags(&tags_raw);
        let editing_id = self.project_settings.editing_id.clone();
        let is_edit = editing_id.is_some();

        let info = ProjectInfo {
            id,
            name,
            description,
            env: self.project_settings.form_env,
            tags,
        };

        match self.config.upsert_project(info, editing_id.as_deref()) {
            Ok(saved) => {
                self.save_config();
                self.project_settings.close_editor();
                self.project_settings.status_is_err = false;
                self.project_settings.status_msg = if is_edit {
                    format!("已更新项目「{}」", saved.display_name())
                } else {
                    format!("已创建项目「{}」", saved.display_name())
                };
                if self.palette_open {
                    self.rebuild_palette_entries();
                }
            }
            Err(err) => {
                self.project_settings.status_is_err = true;
                self.project_settings.status_msg = err;
            }
        }
        cx.notify();
    }

    /// Deletes a configured project, clears active filter if matched, and unbinds SSH/DB/RDP assets
    /// without deleting any notes, hosts, databases, or desktops.
    pub fn project_delete(&mut self, id: &str, cx: &mut Context<Self>) {
        let Some(removed) = self.config.delete_project(id) else {
            return;
        };

        // Reset active global project filter if it pointed to the deleted project.
        if self
            .active_project_id
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case(&removed.id))
        {
            self.set_active_project(None);
        }

        // Unbind SSH hosts referencing this project (preserving the hosts themselves).
        let mut unbound_assets = 0usize;
        let mut ssh_dirty = false;
        for host in &mut self.ssh.store.hosts {
            if host
                .project_id
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(&removed.id))
            {
                host.project_id = None;
                ssh_dirty = true;
                unbound_assets += 1;
            }
        }
        if self
            .ssh
            .new_host_project_id
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case(&removed.id))
        {
            self.ssh.new_host_project_id = None;
        }
        if ssh_dirty {
            let _ = self.ssh.store.save(&self.ssh.assets_path);
            self.rdp.ssh_store = self.ssh.store.clone();
        }

        // Unbind RDP hosts referencing this project.
        let mut rdp_dirty = false;
        for host in &mut self.rdp.store.hosts {
            if host
                .project_id
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(&removed.id))
            {
                host.project_id = None;
                rdp_dirty = true;
                unbound_assets += 1;
            }
        }
        if self
            .rdp
            .edit_project_id
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case(&removed.id))
        {
            self.rdp.edit_project_id = None;
        }
        if rdp_dirty {
            let _ = self.rdp.store.save(&self.rdp.assets_path);
        }

        // Unbind Database connections referencing this project.
        let mut db_dirty = false;
        let to_unbind: Vec<_> = self
            .database
            .connections
            .iter()
            .filter(|c| {
                c.config
                    .project_id
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(&removed.id))
            })
            .cloned()
            .collect();
        for mut entry in to_unbind {
            entry.config.project_id = None;
            if self.database.workbench.upsert_connection(entry).is_ok() {
                db_dirty = true;
                unbound_assets += 1;
            }
        }
        if self
            .database
            .form_project_id
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case(&removed.id))
        {
            self.database.form_project_id = None;
        }
        if db_dirty {
            self.database.connections = self.database.workbench.connections();
        }

        if self
            .project_settings
            .editing_id
            .as_deref()
            .is_some_and(|e| e.eq_ignore_ascii_case(&removed.id))
        {
            self.project_settings.close_editor();
        }
        self.project_settings.confirm_delete_id = None;
        self.save_config();

        self.project_settings.status_is_err = false;
        self.project_settings.status_msg = if unbound_assets > 0 {
            format!(
                "已删除项目「{}」，已解除 {unbound_assets} 项资产归属（原资产均已保留）",
                removed.display_name()
            )
        } else {
            format!("已删除项目「{}」", removed.display_name())
        };
        if self.palette_open {
            self.rebuild_palette_entries();
        }
        cx.notify();
    }

    /// One-click promotes an unregistered project name discovered in notes into `HostConfig.projects`.
    pub fn project_quick_register(&mut self, id: &str, cx: &mut Context<Self>) {
        let info = ProjectInfo {
            id: id.to_owned(),
            name: id.to_owned(),
            description: String::new(),
            env: EnvironmentLevel::Dev,
            tags: Vec::new(),
        };
        match self.config.upsert_project(info, None) {
            Ok(saved) => {
                self.save_config();
                self.project_settings.status_is_err = false;
                self.project_settings.status_msg =
                    format!("已将「{}」纳入项目管理", saved.display_name());
                if self.palette_open {
                    self.rebuild_palette_entries();
                }
            }
            Err(err) => {
                self.project_settings.status_is_err = true;
                self.project_settings.status_msg = err;
            }
        }
        cx.notify();
    }
}

fn env_str(env: EnvironmentLevel) -> &'static str {
    match env {
        EnvironmentLevel::Prod => "prod",
        EnvironmentLevel::Staging => "staging",
        EnvironmentLevel::Dev => "dev",
    }
}

/// Renders the Project Management tab inside Settings (`设置 → 项目`).
pub fn render_projects_tab(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ps = &app.project_settings;
    let is_editing = ps.editing_id.is_some();

    // Top action bar: Add button + active project indicator
    let actions_bar = h_flex()
        .flex_none()
        .w_full()
        .gap(px(8.0))
        .flex_wrap()
        .items_center()
        .child(
            v3_btn(
                "proj-new-toggle",
                if ps.editor_open {
                    "收起表单"
                } else {
                    "新增项目"
                },
                Some(if ps.editor_open {
                    Icon::X
                } else {
                    Icon::Plus
                }),
                if ps.editor_open {
                    BtnKind::Secondary
                } else {
                    BtnKind::Primary
                },
                false,
                pal,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                if this.project_settings.editor_open {
                    this.project_settings.close_editor();
                } else {
                    this.project_settings.open_create(window, cx);
                }
                cx.notify();
            })),
        )
        .child(div().flex_1())
        .child(
            h_flex()
                .flex_none()
                .gap(px(8.0))
                .items_center()
                .child(
                    div()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child(format!("当前筛选：{}", app.active_project_label())),
                )
                .when(app.active_project_id.is_some(), |el| {
                    el.child(
                        v3_btn(
                            "proj-clear-active",
                            "显示全部",
                            None,
                            BtnKind::Ghost,
                            false,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.set_active_project(None);
                            cx.notify();
                        })),
                    )
                }),
        );

    let status_line = (!ps.status_msg.is_empty()).then(|| {
        div()
            .flex_none()
            .mt(px(8.0))
            .text_size(px(12.0))
            .line_height(px(18.0))
            .text_color(if ps.status_is_err {
                pal.danger
            } else {
                pal.text_2
            })
            .child(ps.status_msg.clone())
    });

    // Inline Create / Edit form card
    let form_card = if ps.editor_open {
        let mut env_seg = seg_container(pal);
        for (lvl, lbl) in [
            (EnvironmentLevel::Dev, "开发"),
            (EnvironmentLevel::Staging, "预发"),
            (EnvironmentLevel::Prod, "生产"),
        ] {
            env_seg = env_seg.child(
                seg_item(
                    SharedString::from(format!("proj-env-{lvl:?}")),
                    lbl,
                    ps.form_env == lvl,
                    pal,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.project_settings.form_env = lvl;
                    cx.notify();
                })),
            );
        }

        let id_slot: AnyElement = if let Some(eid) = &ps.editing_id {
            v_flex()
                .flex_1()
                .min_w_0()
                .gap(px(2.0))
                .child(
                    div()
                        .font_family(mono_font_family())
                        .text_size(px(13.0))
                        .line_height(px(20.0))
                        .text_color(pal.text_1)
                        .child(eid.clone()),
                )
                .child(
                    div()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child("标识创建后固定，用于关联笔记与资产"),
                )
                .into_any_element()
        } else {
            div()
                .flex_1()
                .min_w_0()
                .child(v3_input(&ps.id_input, pal.bg_1, true))
                .into_any_element()
        };

        Some(
            div().mt(px(12.0)).child(
                settings_card(pal)
                    .child(
                        h_flex()
                            .flex_none()
                            .w_full()
                            .min_h(px(44.0))
                            .px(px(16.0))
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(pal.text_1)
                                    .child(if is_editing { "编辑项目" } else { "新建项目" }),
                            ),
                    )
                    .child(
                        kv_row("名称", false, pal).child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(v3_input(&ps.name_input, pal.bg_1, false)),
                        ),
                    )
                    .child(kv_row("标识", false, pal).child(id_slot))
                    .child(kv_row("环境", false, pal).child(env_seg))
                    .child(
                        kv_row("简介", false, pal).child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(v3_input(&ps.desc_input, pal.bg_1, false)),
                        ),
                    )
                    .child(
                        kv_row("标签", false, pal).child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(v3_input(&ps.tags_input, pal.bg_1, false)),
                        ),
                    )
                    .child(
                        h_flex()
                            .flex_none()
                            .w_full()
                            .px(px(16.0))
                            .py(px(12.0))
                            .gap(px(8.0))
                            .justify_end()
                            .border_t_1()
                            .border_color(pal.line)
                            .child(
                                v3_btn("proj-form-cancel", "取消", None, BtnKind::Ghost, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.project_settings.close_editor();
                                        cx.notify();
                                    })),
                            )
                            .child(
                                v3_btn(
                                    "proj-form-save",
                                    if is_editing { "保存修改" } else { "创建项目" },
                                    Some(Icon::Check),
                                    BtnKind::Primary,
                                    false,
                                    pal,
                                )
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.project_save_form(window, cx);
                                })),
                            ),
                    ),
            ),
        )
    } else {
        None
    };

    // Configured projects list card
    let mut projects_card = settings_card(pal);
    if app.config.projects.is_empty() {
        projects_card = projects_card.child(
            div()
                .w_full()
                .px(px(16.0))
                .py(px(24.0))
                .text_size(px(13.0))
                .line_height(px(20.0))
                .text_color(pal.text_3)
                .child("还没有项目，点击上方「新增项目」开始组织知识库、终端、数据库与远程桌面资产"),
        );
    } else {
        for (idx, proj) in app.config.projects.iter().enumerate() {
            let pid = proj.id.clone();
            let pid_toggle = proj.id.clone();
            let pid_del = proj.id.clone();
            let proj_edit = proj.clone();
            let is_active = app
                .active_project_id
                .as_deref()
                .is_some_and(|a| a.eq_ignore_ascii_case(&proj.id));
            let confirming = ps
                .confirm_delete_id
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case(&proj.id));
            let counts = app.project_asset_counts(&proj.id);
            let counts_str = counts.summary_line();
            let asset_summary = if counts_str.is_empty() {
                "暂无关联资产".to_string()
            } else {
                counts_str
            };
            let show_id_beside = !proj.display_name().eq_ignore_ascii_case(&proj.id);
            let tags_line = (!proj.tags.is_empty()).then(|| {
                proj.tags
                    .iter()
                    .map(|t| format!("#{t}"))
                    .collect::<Vec<_>>()
                    .join("  ")
            });

            let row = v_flex()
                .flex_none()
                .w_full()
                .px(px(16.0))
                .py(px(14.0))
                .gap(px(6.0))
                .when(idx > 0, |el| el.border_t_1().border_color(pal.line))
                .child(
                    h_flex()
                        .w_full()
                        .gap(px(8.0))
                        .items_center()
                        .child(icon_16(
                            if is_active {
                                Icon::FolderOpen
                            } else {
                                Icon::Folder
                            },
                            if is_active { pal.text_1 } else { pal.text_3 },
                        ))
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .gap(px(8.0))
                                .items_center()
                                .child(
                                    div()
                                        .truncate()
                                        .text_size(px(13.0))
                                        .line_height(px(20.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(pal.text_1)
                                        .child(proj.display_name().to_owned()),
                                )
                                .when(show_id_beside, |el| {
                                    el.child(
                                        div()
                                            .flex_none()
                                            .font_family(mono_font_family())
                                            .text_size(px(12.0))
                                            .line_height(px(16.0))
                                            .text_color(pal.text_3)
                                            .child(proj.id.clone()),
                                    )
                                })
                                .when_some(env_badge(env_str(proj.env), pal), |el, b| el.child(b))
                                .when(is_active, |el| {
                                    el.child(
                                        div()
                                            .flex_none()
                                            .text_size(px(12.0))
                                            .line_height(px(16.0))
                                            .text_color(pal.accent_ink)
                                            .child("当前"),
                                    )
                                }),
                        )
                        .child(
                            h_flex()
                                .flex_none()
                                .gap(px(4.0))
                                .items_center()
                                .child(
                                    v3_btn(
                                        ("proj-set-cur", idx),
                                        if is_active { "取消筛选" } else { "设为当前" },
                                        None,
                                        if is_active {
                                            BtnKind::Active
                                        } else {
                                            BtnKind::Secondary
                                        },
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let next = if this
                                            .active_project_id
                                            .as_deref()
                                            .is_some_and(|a| a.eq_ignore_ascii_case(&pid_toggle))
                                        {
                                            None
                                        } else {
                                            Some(pid_toggle.clone())
                                        };
                                        this.set_active_project(next);
                                        cx.notify();
                                    })),
                                )
                                .child(
                                    v3_btn(
                                        ("proj-edit", idx),
                                        "编辑",
                                        Some(Icon::Pencil),
                                        BtnKind::Ghost,
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.project_settings.open_edit(&proj_edit, window, cx);
                                        cx.notify();
                                    })),
                                )
                                .when(!confirming, |el| {
                                    let pid_ask = pid_del.clone();
                                    el.child(
                                        v3_btn(
                                            ("proj-del", idx),
                                            "删除",
                                            None,
                                            BtnKind::Ghost,
                                            false,
                                            pal,
                                        )
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.project_settings.confirm_delete_id =
                                                Some(pid_ask.clone());
                                            cx.notify();
                                        })),
                                    )
                                }),
                        ),
                )
                .child(
                    h_flex()
                        .w_full()
                        .pl(px(24.0))
                        .gap(px(12.0))
                        .flex_wrap()
                        .items_center()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .child(div().text_color(pal.text_2).child(asset_summary))
                        .when(!proj.description.trim().is_empty(), |el| {
                            el.child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_color(pal.text_3)
                                    .child(proj.description.clone()),
                            )
                        }),
                )
                .when_some(tags_line, |el, tl| {
                    el.child(
                        div()
                            .pl(px(24.0))
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(pal.text_3)
                            .child(tl),
                    )
                })
                .when(confirming, |el| {
                    let pid_go = pid.clone();
                    let linked = counts.total();
                    let confirm_hint = if linked > 0 {
                        format!(
                            "确认删除该项目？{linked} 项关联资产将解除归属，不会删除笔记、主机或数据库"
                        )
                    } else {
                        "确认删除该项目？删除后可随时重新创建".to_string()
                    };
                    el.child(
                        h_flex()
                            .w_full()
                            .mt(px(4.0))
                            .pl(px(24.0))
                            .gap(px(8.0))
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(12.0))
                                    .line_height(px(16.0))
                                    .text_color(pal.danger)
                                    .child(confirm_hint),
                            )
                            .child(
                                v3_btn(
                                    ("proj-del-go", idx),
                                    "确认删除",
                                    None,
                                    BtnKind::Danger,
                                    false,
                                    pal,
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.project_delete(&pid_go, cx);
                                })),
                            )
                            .child(
                                v3_btn(
                                    ("proj-del-no", idx),
                                    "取消",
                                    None,
                                    BtnKind::Ghost,
                                    false,
                                    pal,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.project_settings.confirm_delete_id = None;
                                    cx.notify();
                                })),
                            ),
                    )
                });

            projects_card = projects_card.child(row);
        }
    }

    // Unregistered project IDs discovered in Markdown notes
    let unregistered = app.unregistered_note_projects();
    let unregistered_section = (!unregistered.is_empty()).then(|| {
        let mut card = settings_card(pal);
        for (idx, (pid, doc_count)) in unregistered.into_iter().enumerate() {
            let pid_reg = pid.clone();
            card = card.child(
                h_flex()
                    .flex_none()
                    .w_full()
                    .min_h(px(48.0))
                    .px(px(16.0))
                    .py(px(8.0))
                    .gap(px(12.0))
                    .items_center()
                    .when(idx > 0, |el| el.border_t_1().border_color(pal.line))
                    .child(icon_16(Icon::BookOpen, pal.text_3))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(mono_font_family())
                            .text_size(px(13.0))
                            .text_color(pal.text_1)
                            .child(pid),
                    )
                    .child(
                        div()
                            .flex_none()
                            .text_size(px(12.0))
                            .text_color(pal.text_3)
                            .child(format!("{} 篇笔记", format_thousands(doc_count))),
                    )
                    .child(
                        v3_btn(
                            ("proj-adopt", idx),
                            "纳入管理",
                            Some(Icon::Plus),
                            BtnKind::Secondary,
                            false,
                            pal,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.project_quick_register(&pid_reg, cx);
                        })),
                    ),
            );
        }
        v_flex()
            .w_full()
            .child(sub_heading("笔记中发现的未登记项目", pal))
            .child(card)
    });

    v_flex()
        .w_full()
        .child(section_head(
            "项目",
            "按项目组织笔记、主机、数据库与远程桌面，切换后各模块侧栏自动联动筛选",
            pal,
        ))
        .child(actions_bar)
        .when_some(status_line, |el, s| el.child(s))
        .when_some(form_card, |el, f| el.child(f))
        .child(sub_heading(
            format!("已配置 {} 个项目", app.config.projects.len()),
            pal,
        ))
        .child(projects_card)
        .when_some(unregistered_section, |el, u| el.child(u))
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::cycle_project_id;

    #[::core::prelude::v1::test]
    fn project_asset_counts_formatting_and_totals() {
        let empty = ProjectAssetCounts::default();
        assert_eq!(empty.total(), 0);
        assert_eq!(empty.summary_line(), "");

        let partial = ProjectAssetCounts {
            docs: 1205,
            ssh_hosts: 0,
            db_conns: 2,
            rdp_hosts: 0,
        };
        assert_eq!(partial.total(), 1207);
        assert_eq!(partial.summary_line(), "1,205 篇笔记 · 2 个库");

        let full = ProjectAssetCounts {
            docs: 3,
            ssh_hosts: 2,
            db_conns: 1,
            rdp_hosts: 1,
        };
        assert_eq!(full.total(), 7);
        assert_eq!(full.summary_line(), "3 篇笔记 · 2 台主机 · 1 个库 · 1 台桌面");
    }

    #[::core::prelude::v1::test]
    fn cycle_project_id_cycles_cleanly() {
        let projects = vec![
            ProjectInfo {
                id: "trade-core".into(),
                name: "核心交易".into(),
                description: String::new(),
                env: EnvironmentLevel::Prod,
                tags: vec![],
            },
            ProjectInfo {
                id: "atelier".into(),
                name: "工作台".into(),
                description: String::new(),
                env: EnvironmentLevel::Dev,
                tags: vec![],
            },
        ];

        assert_eq!(cycle_project_id(None, &[]), None);
        assert_eq!(cycle_project_id(Some("orphan"), &[]), None);
        assert_eq!(
            cycle_project_id(None, &projects).as_deref(),
            Some("trade-core")
        );
        assert_eq!(
            cycle_project_id(Some("TRADE-CORE"), &projects).as_deref(),
            Some("atelier")
        );
        assert_eq!(cycle_project_id(Some("atelier"), &projects), None);
        assert_eq!(
            cycle_project_id(Some("custom-note-proj"), &projects).as_deref(),
            Some("trade-core")
        );
    }
}
