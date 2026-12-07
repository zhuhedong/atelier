//! Phase 2 — Editable AI Service Management & Role Routing (`设置 → AI 服务`).
//!
//! Strictly adheres to Atelier Design System v3 (`AtelierPalette`, `ui.rs` primitives,
//! Kubai linear icons) and zero-plaintext-secret policy (API keys referenced only by Vault ID).

use crate::app::AtelierApp;
use crate::icons::Icon;
use crate::theme::{AtelierPalette, mono_font_family};
use crate::ui::{
    BtnKind, chip_btn, kv_row, kv_row_top, seg_container, seg_item, select_btn, settings_card,
    sub_heading, v3_btn, v3_input,
};
use crate::views::settings::section_head;
use atelier_ai::{AiProviderKind, AiProviderProfile, ChatMessage, ChatRequest, ChatRole, RemoteAiClient};
use atelier_host_core::TaskStatus;
use atelier_protocol::PermissionScope;
use atelier_vault::{SecretScope, SecretValue};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use gpui_component::{h_flex, v_flex};
use std::sync::mpsc;
use std::time::Instant;

pub enum AiProbeEvent {
    Done {
        provider_id: String,
        task_id: String,
        result: Result<(String, u128), String>,
    },
}

pub struct AiSettingsViewState {
    pub editor_open: bool,
    pub editing_id: Option<String>,
    pub confirm_delete_provider_id: Option<String>,
    pub form_kind: AiProviderKind,
    pub name_input: Entity<InputState>,
    pub base_url_input: Entity<InputState>,
    pub chat_model_input: Entity<InputState>,
    pub embed_model_input: Entity<InputState>,
    pub secret_id_input: Entity<InputState>,
    pub api_key_input: Entity<InputState>,
    pub testing_provider_id: Option<String>,
    pub status_msg: String,
    async_tx: mpsc::Sender<AiProbeEvent>,
    async_rx: mpsc::Receiver<AiProbeEvent>,
    _subscriptions: Vec<Subscription>,
}

impl AiSettingsViewState {
    pub fn new(window: &mut Window, cx: &mut Context<AtelierApp>) -> Self {
        let name_input = cx.new(|cx| InputState::new(window, cx).placeholder("例如 DeepSeek / Claude"));
        let base_url_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("https://api.openai.com/v1")
        });
        let chat_model_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("例如 gpt-4o-mini / deepseek-chat"));
        let embed_model_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("可选，例如 text-embedding-3-small")
        });
        let secret_id_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("sec_ai_openai")
                .placeholder("保险库密钥 ID，例如 sec_ai_deepseek")
        });
        let api_key_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("可选：直接粘贴 API Key 加密存入保险库（不落盘明文）")
        });
        let mut subs = Vec::new();
        for inp in [
            &name_input,
            &base_url_input,
            &chat_model_input,
            &embed_model_input,
            &secret_id_input,
            &api_key_input,
        ] {
            subs.push(cx.subscribe_in(
                inp,
                window,
                |this, _, event: &InputEvent, window, cx| {
                    if matches!(event, InputEvent::PressEnter { .. }) && this.ai_settings.editor_open
                    {
                        this.ai_save_provider_form(window, cx);
                    }
                },
            ));
        }
        let (async_tx, async_rx) = mpsc::channel();
        Self {
            editor_open: false,
            editing_id: None,
            confirm_delete_provider_id: None,
            form_kind: AiProviderKind::OpenAiCompatible,
            name_input,
            base_url_input,
            chat_model_input,
            embed_model_input,
            secret_id_input,
            api_key_input,
            testing_provider_id: None,
            status_msg: String::new(),
            async_tx,
            async_rx,
            _subscriptions: subs,
        }
    }

    pub fn clear_api_key_input(&self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.api_key_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
    }

    pub fn close_editor(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.editor_open = false;
        self.editing_id = None;
        self.clear_api_key_input(window, cx);
    }

    pub fn load_provider_into_form(
        &mut self,
        prov: &AiProviderProfile,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.editor_open = true;
        self.editing_id = Some(prov.id.clone());
        self.confirm_delete_provider_id = None;
        self.form_kind = prov.kind;
        let name = prov.name.clone();
        let url = prov.base_url.clone();
        let chat = prov.chat_model.clone();
        let embed = prov.embedding_model.clone().unwrap_or_default();
        let sec = prov.api_key_secret_id.clone();
        self.name_input
            .update(cx, |i, cx| i.set_value(name, window, cx));
        self.base_url_input
            .update(cx, |i, cx| i.set_value(url, window, cx));
        self.chat_model_input
            .update(cx, |i, cx| i.set_value(chat, window, cx));
        self.embed_model_input
            .update(cx, |i, cx| i.set_value(embed, window, cx));
        self.secret_id_input
            .update(cx, |i, cx| i.set_value(sec, window, cx));
        self.clear_api_key_input(window, cx);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_preset(
        &mut self,
        name: &str,
        kind: AiProviderKind,
        base_url: &str,
        chat_model: &str,
        embed_model: &str,
        secret_id: &str,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.editor_open = true;
        self.editing_id = None;
        self.confirm_delete_provider_id = None;
        self.form_kind = kind;
        let (n, u, c, e, s) = (
            name.to_string(),
            base_url.to_string(),
            chat_model.to_string(),
            embed_model.to_string(),
            secret_id.to_string(),
        );
        self.name_input
            .update(cx, |i, cx| i.set_value(n, window, cx));
        self.base_url_input
            .update(cx, |i, cx| i.set_value(u, window, cx));
        self.chat_model_input
            .update(cx, |i, cx| i.set_value(c, window, cx));
        self.embed_model_input
            .update(cx, |i, cx| i.set_value(e, window, cx));
        self.secret_id_input
            .update(cx, |i, cx| i.set_value(s, window, cx));
        self.clear_api_key_input(window, cx);
    }

    pub fn drain_async_events(&mut self, tasks: &atelier_host_core::TaskCenter) -> bool {
        let mut changed = false;
        while let Ok(ev) = self.async_rx.try_recv() {
            changed = true;
            match ev {
                AiProbeEvent::Done {
                    provider_id,
                    task_id,
                    result,
                } => {
                    if self.testing_provider_id.as_deref() == Some(provider_id.as_str()) {
                        self.testing_provider_id = None;
                    }
                    match result {
                        Ok((model, ms)) => {
                            let msg = format!("连接成功：{model} · 响应 {ms} ms");
                            self.status_msg = msg.clone();
                            tasks.update_task(&task_id, TaskStatus::Completed, Some(msg));
                        }
                        Err(err) => {
                            self.status_msg = format!("测试失败：{err}");
                            tasks.update_task(&task_id, TaskStatus::Failed(err), None);
                        }
                    }
                }
            }
        }
        changed
    }
}

impl AtelierApp {
    pub fn ai_save_provider_form(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.ai_settings.name_input.read(cx).value().trim().to_owned();
        let base_url = self
            .ai_settings
            .base_url_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let chat_model = self
            .ai_settings
            .chat_model_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let embed_raw = self
            .ai_settings
            .embed_model_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let secret_id_raw = self
            .ai_settings
            .secret_id_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let api_key_raw = self
            .ai_settings
            .api_key_input
            .read(cx)
            .value()
            .trim()
            .to_owned();

        if name.is_empty() || base_url.is_empty() || chat_model.is_empty() {
            self.ai_settings.status_msg = "请填写服务名称、接口地址与对话模型".into();
            cx.notify();
            return;
        }
        if !base_url.starts_with("http://") && !base_url.starts_with("https://") {
            self.ai_settings.status_msg = "接口地址请以 http:// 或 https:// 开头".into();
            cx.notify();
            return;
        }
        let looks_like_raw_key = secret_id_raw.starts_with("sk-")
            || secret_id_raw.starts_with("AIza")
            || secret_id_raw.starts_with("gsk_")
            || secret_id_raw.starts_with("xai-")
            || secret_id_raw.contains(' ')
            || secret_id_raw.len() > 64;
        if looks_like_raw_key {
            self.ai_settings.status_msg =
                "「保险库密钥 ID」仅保存引用编号，请将真实 API Key 填在下方「API Key」栏以加密存入保险库"
                    .into();
            cx.notify();
            return;
        }
        let id = self.ai_settings.editing_id.clone().unwrap_or_else(|| {
            format!("ai-{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
        });
        let mut final_secret_id = if secret_id_raw.is_empty() {
            format!("sec_{}", id.replace('-', "_"))
        } else {
            secret_id_raw
        };

        let mut stored_key_to_vault = false;
        if !api_key_raw.is_empty() {
            let save_res = if let Ok(mut v) = self.vault.lock() {
                v.check_idle_lock();
                if v.is_locked() {
                    let _ = v.try_auto_unlock_with_os_keyring();
                }
                if v.is_locked() {
                    Err("保险库已锁定，请先在「设置 → 保险库」解锁后再存入 API Key".to_string())
                } else {
                    v.put_secret(
                        Some(final_secret_id.clone()),
                        format!("AI · {name}"),
                        SecretScope::RemoteAi,
                        SecretValue::new(api_key_raw),
                    )
                    .map(|meta| meta.id)
                    .map_err(|_| "写入保险库失败，请检查保险库状态".to_string())
                }
            } else {
                Err("无法访问保险库".to_string())
            };
            match save_res {
                Ok(saved_id) => {
                    final_secret_id = saved_id;
                    stored_key_to_vault = true;
                    self.sync_vault_state();
                }
                Err(msg) => {
                    self.ai_settings.status_msg = msg;
                    cx.notify();
                    return;
                }
            }
        }

        let profile = AiProviderProfile {
            id: id.clone(),
            name: name.clone(),
            kind: self.ai_settings.form_kind,
            base_url,
            chat_model,
            embedding_model: if embed_raw.is_empty() || !self.ai_settings.form_kind.supports_embedding() {
                None
            } else {
                Some(embed_raw)
            },
            api_key_secret_id: final_secret_id,
            timeout_secs: 60,
        };
        let key_note = if stored_key_to_vault {
            "（API Key 已加密存入保险库）"
        } else {
            ""
        };
        if let Some(existing) = self.config.ai_providers.iter_mut().find(|p| p.id == id) {
            *existing = profile;
            self.ai_settings.status_msg = format!("已更新服务「{name}」{key_note}");
        } else {
            self.config.ai_providers.push(profile);
            self.ai_settings.status_msg = format!("已添加服务「{name}」{key_note}");
        }
        self.ai_settings.close_editor(window, cx);
        self.ai_settings
            .name_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.ai_settings
            .base_url_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.ai_settings
            .chat_model_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.ai_settings
            .embed_model_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.ai_settings
            .secret_id_input
            .update(cx, |i, cx| i.set_value("sec_ai_openai".to_string(), window, cx));
        self.save_config();
        cx.notify();
    }

    pub fn ai_delete_provider(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        if self.config.ai_providers.len() <= 1 {
            self.ai_settings.status_msg = "至少保留一个 AI 服务配置".into();
            self.ai_settings.confirm_delete_provider_id = None;
            cx.notify();
            return;
        }
        self.config.ai_providers.retain(|p| p.id != id);
        if self.ai_settings.editing_id.as_deref() == Some(id) {
            self.ai_settings.close_editor(window, cx);
        }
        self.ai_settings.confirm_delete_provider_id = None;
        if self.config.ai_routing.rag_provider_id.as_deref() == Some(id) {
            self.config.ai_routing.rag_provider_id = None;
        }
        if self.config.ai_routing.embedding_provider_id.as_deref() == Some(id) {
            self.config.ai_routing.embedding_provider_id = None;
        }
        if self.config.ai_routing.sql_provider_id.as_deref() == Some(id) {
            self.config.ai_routing.sql_provider_id = None;
        }
        if self.config.ai_routing.ssh_diagnose_provider_id.as_deref() == Some(id) {
            self.config.ai_routing.ssh_diagnose_provider_id = None;
        }
        self.save_config();
        self.ai_settings.status_msg = "已移除服务配置".into();
        cx.notify();
    }

    pub fn ai_test_provider(&mut self, id: &str, cx: &mut Context<Self>) {
        if self.ai_settings.testing_provider_id.is_some() {
            return;
        }
        let Some(profile) = self.config.ai_providers.iter().find(|p| p.id == id).cloned() else {
            return;
        };
        let is_local =
            profile.base_url.contains("127.0.0.1") || profile.base_url.contains("localhost");
        let api_key = {
            let Ok(mut v) = self.vault.lock() else {
                self.ai_settings.status_msg = "无法访问保险库".into();
                cx.notify();
                return;
            };
            v.check_idle_lock();
            if v.is_locked() {
                let _ = v.try_auto_unlock_with_os_keyring();
            }
            self.vault_locked = v.is_locked();
            match v.get_secret_for_module(&profile.api_key_secret_id, &[PermissionScope::RemoteAi]) {
                Ok(sec) => sec,
                Err(_) if is_local => SecretValue::new("ollama-local".to_string()),
                Err(_) if v.is_locked() => {
                    self.ai_settings.status_msg =
                        "保险库已锁定，请先在「设置 → 保险库」解锁后再测试连通性".into();
                    cx.notify();
                    return;
                }
                Err(_) => {
                    self.ai_settings.status_msg = format!(
                        "保险库中未找到 AI 密钥「{}」，请点「编辑」并在下方直接存入 API Key",
                        profile.api_key_secret_id
                    );
                    cx.notify();
                    return;
                }
            }
        };

        let task_id = self.tasks.push_task(
            "atelier-ai",
            format!("测试连通性 · {}", profile.name),
            profile.base_url.clone(),
        );
        self.tasks
            .update_task(&task_id, TaskStatus::Running { percent: 30 }, None);
        self.ai_settings.testing_provider_id = Some(profile.id.clone());
        self.ai_settings.status_msg = format!("正在测试「{}」", profile.name);
        cx.notify();

        let net = self.config.network.to_ai_client_config();
        let tx = self.ai_settings.async_tx.clone();
        let wake = self.wake_notify.clone();
        let pid = profile.id.clone();

        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("ai probe rt");
            let t0 = Instant::now();
            let result = rt.block_on(async move {
                let client = RemoteAiClient::new(&net).map_err(|e| e.to_string())?;
                let req = ChatRequest {
                    messages: vec![ChatMessage {
                        role: ChatRole::User,
                        content: "Reply OK".into(),
                    }],
                    temperature: Some(0.0),
                    max_tokens: Some(8),
                    ai_exclude: false,
                };
                let resp = client
                    .chat(&profile, &api_key, &req)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((resp.model, t0.elapsed().as_millis()))
            });
            let _ = tx.send(AiProbeEvent::Done {
                provider_id: pid,
                task_id,
                result,
            });
            wake.notify_waiters();
        });
    }

    /// Resolves the configured AI provider for a specific role, falling back to the first compatible provider.
    pub fn provider_for_role(&self, role: &str) -> Option<AiProviderProfile> {
        let wanted = match role {
            "rag" => self.config.ai_routing.rag_provider_id.as_deref(),
            "embedding" => self.config.ai_routing.embedding_provider_id.as_deref(),
            "sql" => self.config.ai_routing.sql_provider_id.as_deref(),
            "ssh" => self.config.ai_routing.ssh_diagnose_provider_id.as_deref(),
            _ => None,
        };
        if role == "embedding" {
            if let Some(id) = wanted
                && let Some(p) = self
                    .config
                    .ai_providers
                    .iter()
                    .find(|p| p.id == id && p.kind.supports_embedding())
            {
                return Some(p.clone());
            }
            return self
                .config
                .ai_providers
                .iter()
                .find(|p| p.kind.supports_embedding())
                .cloned();
        }
        if let Some(id) = wanted
            && let Some(p) = self.config.ai_providers.iter().find(|p| p.id == id)
        {
            return Some(p.clone());
        }
        self.config.ai_providers.first().cloned()
    }
}

fn cycle_provider_id(providers: &[AiProviderProfile], current: Option<&str>) -> Option<String> {
    if providers.is_empty() {
        return None;
    }
    match current {
        None => Some(providers[0].id.clone()),
        Some(cur) => {
            let idx = providers.iter().position(|p| p.id == cur).unwrap_or(0);
            providers.get(idx + 1).map(|p| p.id.clone())
        }
    }
}

fn cycle_embedding_provider_id(
    providers: &[AiProviderProfile],
    current: Option<&str>,
) -> Option<String> {
    let eligible: Vec<&AiProviderProfile> = providers
        .iter()
        .filter(|p| p.kind.supports_embedding())
        .collect();
    if eligible.is_empty() {
        return None;
    }
    match current {
        None => Some(eligible[0].id.clone()),
        Some(cur) => match eligible.iter().position(|p| p.id == cur) {
            Some(idx) => eligible.get(idx + 1).map(|p| p.id.clone()),
            None => Some(eligible[0].id.clone()),
        },
    }
}

fn embedding_provider_name(providers: &[AiProviderProfile], id: Option<&str>) -> String {
    match id {
        None => "跟随默认".into(),
        Some(target) => providers
            .iter()
            .find(|p| p.id == target && p.kind.supports_embedding())
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "跟随默认".into()),
    }
}

fn provider_name(providers: &[AiProviderProfile], id: Option<&str>) -> String {
    match id {
        None => "跟随默认".into(),
        Some(target) => providers
            .iter()
            .find(|p| p.id == target)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "跟随默认".into()),
    }
}

pub fn render_ai_tab(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let mut cards = v_flex().flex_none().w_full().mt(px(16.0)).gap(px(16.0));
    for (idx, prov) in app.config.ai_providers.iter().enumerate() {
        let pid_test = prov.id.clone();
        let pid_del = prov.id.clone();
        let prov_edit = prov.clone();
        let testing = app.ai_settings.testing_provider_id.as_deref() == Some(prov.id.as_str());
        let any_testing = app.ai_settings.testing_provider_id.is_some();
        let can_delete = app.config.ai_providers.len() > 1;

        cards = cards.child(
            settings_card(pal)
                .child(
                    kv_row("服务名称", true, pal)
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .text_color(pal.text_1)
                                        .truncate()
                                        .child(prov.name.clone()),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .line_height(px(16.0))
                                        .text_color(pal.text_3)
                                        .truncate()
                                        .child(prov.kind.label()),
                                ),
                        )
                        .child(
                            h_flex()
                                .flex_none()
                                .gap(px(8.0))
                                .items_center()
                                .child(
                                    v3_btn(
                                        ("ai-test", idx),
                                        if testing { "测试中" } else { "测试连通" },
                                        Some(Icon::Activity),
                                        BtnKind::Secondary,
                                        false,
                                        pal,
                                    )
                                    .when(any_testing, |el| el.opacity(0.55))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.ai_test_provider(&pid_test, cx);
                                    })),
                                )
                                .child(
                                    v3_btn(
                                        ("ai-edit", idx),
                                        "编辑",
                                        Some(Icon::Pencil),
                                        BtnKind::Ghost,
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.ai_settings
                                            .load_provider_into_form(&prov_edit, window, cx);
                                        cx.notify();
                                    })),
                                )
                                .when(can_delete, |el| {
                                    let confirming = app
                                        .ai_settings
                                        .confirm_delete_provider_id
                                        .as_deref()
                                        == Some(prov.id.as_str());
                                    if confirming {
                                        let pid_go = pid_del.clone();
                                        el.child(
                                            v3_btn(
                                                ("ai-del-go", idx),
                                                "确认移除",
                                                None,
                                                BtnKind::Danger,
                                                false,
                                                pal,
                                            )
                                            .on_click(cx.listener(
                                                move |this, _, window, cx| {
                                                    this.ai_delete_provider(&pid_go, window, cx);
                                                },
                                            )),
                                        )
                                        .child(
                                            v3_btn(
                                                ("ai-del-no", idx),
                                                "取消",
                                                None,
                                                BtnKind::Ghost,
                                                false,
                                                pal,
                                            )
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.ai_settings.confirm_delete_provider_id = None;
                                                cx.notify();
                                            })),
                                        )
                                    } else {
                                        let pid_ask = pid_del.clone();
                                        el.child(
                                            v3_btn(
                                                ("ai-del", idx),
                                                "移除",
                                                None,
                                                BtnKind::Ghost,
                                                false,
                                                pal,
                                            )
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.ai_settings.confirm_delete_provider_id =
                                                    Some(pid_ask.clone());
                                                cx.notify();
                                            })),
                                        )
                                    }
                                }),
                        ),
                )
                .child(
                    kv_row("接口地址", false, pal).child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(pal.text_2)
                            .truncate()
                            .child(prov.base_url.clone()),
                    ),
                )
                .child(
                    kv_row("模型配置", false, pal).child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .flex_wrap()
                            .gap_x(px(16.0))
                            .gap_y(px(4.0))
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .line_height(px(18.0))
                            .child(div().text_color(pal.text_1).child(prov.chat_model.clone()))
                            .child(div().text_color(pal.text_3).child(format!(
                                "向量 {}",
                                prov.embedding_model
                                    .as_deref()
                                    .unwrap_or("未启用")
                            )))
                            .child(div().text_color(pal.text_3).child(format!(
                                "密钥 {}",
                                prov.api_key_secret_id
                            ))),
                    ),
                ),
        );
    }

    // Add / Edit provider toolbar
    let actions_bar = h_flex()
        .flex_none()
        .w_full()
        .gap(px(8.0))
        .flex_wrap()
        .items_center()
        .child(
            v3_btn(
                "ai-new-open",
                if app.ai_settings.editor_open {
                    "收起表单"
                } else {
                    "新增服务"
                },
                Some(if app.ai_settings.editor_open {
                    Icon::X
                } else {
                    Icon::Plus
                }),
                if app.ai_settings.editor_open {
                    BtnKind::Secondary
                } else {
                    BtnKind::Primary
                },
                false,
                pal,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                if this.ai_settings.editor_open {
                    this.ai_settings.close_editor(window, cx);
                } else {
                    this.ai_settings.editor_open = true;
                    this.ai_settings.editing_id = None;
                }
                cx.notify();
            })),
        )
        .child(
            div()
                .flex_none()
                .ml(px(4.0))
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_3)
                .child("快速模板"),
        )
        .child(chip_btn("ai-tpl-ds", "DeepSeek", pal).on_click(cx.listener(
            |this, _, window, cx| {
                this.ai_settings.apply_preset(
                    "DeepSeek",
                    AiProviderKind::OpenAiCompatible,
                    "https://api.deepseek.com/v1",
                    "deepseek-chat",
                    "",
                    "sec_ai_deepseek",
                    window,
                    cx,
                );
                cx.notify();
            },
        )))
        .child(chip_btn("ai-tpl-claude", "Claude", pal).on_click(cx.listener(
            |this, _, window, cx| {
                this.ai_settings.apply_preset(
                    "Anthropic Claude",
                    AiProviderKind::AnthropicClaude,
                    "https://api.anthropic.com/v1",
                    "claude-sonnet-4-5",
                    "",
                    "sec_ai_claude",
                    window,
                    cx,
                );
                cx.notify();
            },
        )))
        .child(chip_btn("ai-tpl-gemini", "Gemini", pal).on_click(cx.listener(
            |this, _, window, cx| {
                this.ai_settings.apply_preset(
                    "Google Gemini",
                    AiProviderKind::GoogleGemini,
                    "https://generativelanguage.googleapis.com/v1beta",
                    "gemini-2.5-flash",
                    "text-embedding-004",
                    "sec_ai_gemini",
                    window,
                    cx,
                );
                cx.notify();
            },
        )))
        .child(chip_btn("ai-tpl-ollama", "本地 Ollama", pal).on_click(cx.listener(
            |this, _, window, cx| {
                this.ai_settings.apply_preset(
                    "本地 Ollama",
                    AiProviderKind::OpenAiCompatible,
                    "http://127.0.0.1:11434/v1",
                    "qwen2.5-coder:7b",
                    "nomic-embed-text",
                    "sec_ai_local",
                    window,
                    cx,
                );
                cx.notify();
            },
        )));

    let status_is_err = app.ai_settings.status_msg.contains("失败")
        || app.ai_settings.status_msg.contains("请")
        || app.ai_settings.status_msg.contains("未能")
        || app.ai_settings.status_msg.contains("无法")
        || app.ai_settings.status_msg.contains("锁定")
        || app.ai_settings.status_msg.contains("未找到");
    let status_line = (!app.ai_settings.status_msg.is_empty()).then(|| {
        div()
            .flex_none()
            .mt(px(8.0))
            .text_size(px(12.0))
            .line_height(px(18.0))
            .text_color(if status_is_err { pal.danger } else { pal.text_2 })
            .child(app.ai_settings.status_msg.clone())
    });

    let form_card = if app.ai_settings.editor_open {
        let mut kind_seg = seg_container(pal);
        for (kind, lbl) in [
            (AiProviderKind::OpenAiCompatible, "OpenAI 兼容"),
            (AiProviderKind::AnthropicClaude, "Claude"),
            (AiProviderKind::GoogleGemini, "Gemini"),
        ] {
            kind_seg = kind_seg.child(
                seg_item(
                    SharedString::from(format!("aik-{kind:?}")),
                    lbl,
                    app.ai_settings.form_kind == kind,
                    pal,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.ai_settings.form_kind = kind;
                    cx.notify();
                })),
            );
        }

        let form_title = if app.ai_settings.editing_id.is_some() {
            "编辑服务"
        } else {
            "新增服务"
        };

        let ai_vault_secrets: Vec<(String, String)> = app
            .vault_secrets
            .iter()
            .filter(|s| s.scope == SecretScope::RemoteAi)
            .map(|s| (s.id.clone(), s.label.clone()))
            .collect();
        let mut quick_picks = h_flex().w_full().flex_wrap().gap(px(6.0)).items_center();
        for (si, (sid, slabel)) in ai_vault_secrets.iter().enumerate() {
            let sid_pick = sid.clone();
            quick_picks = quick_picks.child(
                chip_btn(
                    ("ai-pick-sec", si),
                    format!("{slabel} ({sid})"),
                    pal,
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.ai_settings
                        .secret_id_input
                        .update(cx, |i, cx| i.set_value(sid_pick.clone(), window, cx));
                    cx.notify();
                })),
            );
        }

        Some(
            v_flex()
                .flex_none()
                .w_full()
                .mt(px(16.0))
                .gap(px(8.0))
                .child(
                    div()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child(form_title),
                )
                .child(
                    settings_card(pal)
                        .child(kv_row("协议类型", true, pal).child(kind_seg))
                        .child(
                            kv_row("服务名称", false, pal).child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(v3_input(&app.ai_settings.name_input, pal.bg_1, false)),
                            ),
                        )
                        .child(
                            kv_row("接口地址", false, pal).child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(v3_input(&app.ai_settings.base_url_input, pal.bg_1, true)),
                            ),
                        )
                        .child(
                            kv_row("对话模型", false, pal).child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(v3_input(&app.ai_settings.chat_model_input, pal.bg_1, true)),
                            ),
                        )
                        .when(app.ai_settings.form_kind.supports_embedding(), |el| {
                            el.child(
                                kv_row("向量模型", false, pal).child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .child(v3_input(
                                            &app.ai_settings.embed_model_input,
                                            pal.bg_1,
                                            true,
                                        )),
                                ),
                            )
                        })
                        .child(
                            kv_row_top("保险库密钥 ID", false, pal).child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap(px(6.0))
                                    .child(v3_input(
                                        &app.ai_settings.secret_id_input,
                                        pal.bg_1,
                                        true,
                                    ))
                                    .when(!ai_vault_secrets.is_empty(), |el| el.child(quick_picks)),
                            ),
                        )
                        .child(
                            kv_row_top("API Key", false, pal).child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap(px(4.0))
                                    .child(
                                        v3_input(&app.ai_settings.api_key_input, pal.bg_1, true)
                                            .mask_toggle(),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .line_height(px(16.0))
                                            .text_color(pal.text_3)
                                            .child("填入后将在保存时加密写入保险库，配置文件仅保存密钥 ID"),
                                    ),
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
                                .items_center()
                                .border_t_1()
                                .border_color(pal.line)
                                .child(
                                    v3_btn("ai-cancel-btn", "取消", None, BtnKind::Ghost, false, pal)
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.ai_settings.close_editor(window, cx);
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    v3_btn(
                                        "ai-save-btn",
                                        "保存服务",
                                        Some(Icon::Check),
                                        BtnKind::Primary,
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.ai_save_provider_form(window, cx);
                                    })),
                                ),
                        ),
                ),
        )
    } else {
        None
    };

    // Per-scenario routing card
    let provs = &app.config.ai_providers;
    let r = &app.config.ai_routing;
    let routing_card = settings_card(pal)
        .child(
            kv_row("知识库问答", true, pal)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child("按文档与资料库检索作答"),
                )
                .child(
                    select_btn("ai-rt-rag", provider_name(provs, r.rag_provider_id.as_deref()), pal)
                        .on_click(cx.listener(|this, _, _, cx| {
                            let next = cycle_provider_id(
                                &this.config.ai_providers,
                                this.config.ai_routing.rag_provider_id.as_deref(),
                            );
                            this.config.ai_routing.rag_provider_id = next;
                            this.save_config();
                            cx.notify();
                        })),
                ),
        )
        .child(
            kv_row("语义检索", false, pal)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child("用于本地混合检索与相似段落匹配"),
                )
                .child(
                    select_btn(
                        "ai-rt-emb",
                        embedding_provider_name(provs, r.embedding_provider_id.as_deref()),
                        pal,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let next = cycle_embedding_provider_id(
                            &this.config.ai_providers,
                            this.config.ai_routing.embedding_provider_id.as_deref(),
                        );
                        this.config.ai_routing.embedding_provider_id = next;
                        this.save_config();
                        cx.notify();
                    })),
                ),
        )
        .child(
            kv_row("数据库助手", false, pal)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child("根据表结构生成查询草稿"),
                )
                .child(
                    select_btn("ai-rt-sql", provider_name(provs, r.sql_provider_id.as_deref()), pal)
                        .on_click(cx.listener(|this, _, _, cx| {
                            let next = cycle_provider_id(
                                &this.config.ai_providers,
                                this.config.ai_routing.sql_provider_id.as_deref(),
                            );
                            this.config.ai_routing.sql_provider_id = next;
                            this.save_config();
                            cx.notify();
                        })),
                ),
        )
        .child(
            kv_row("终端报错诊断", false, pal)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child("分析末尾输出并给出修复建议"),
                )
                .child(
                    select_btn(
                        "ai-rt-ssh",
                        provider_name(provs, r.ssh_diagnose_provider_id.as_deref()),
                        pal,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let next = cycle_provider_id(
                            &this.config.ai_providers,
                            this.config.ai_routing.ssh_diagnose_provider_id.as_deref(),
                        );
                        this.config.ai_routing.ssh_diagnose_provider_id = next;
                        this.save_config();
                        cx.notify();
                    })),
                ),
        );

    v_flex()
        .w_full()
        .child(section_head(
            "AI 服务",
            "管理远程或本地兼容模型并按场景分配。密钥仅存放在保险库，标为仅本机的内容不会外发",
            pal,
        ))
        .child(actions_bar)
        .when_some(status_line, |el, s| el.child(s))
        .when_some(form_card, |el, c| el.child(c))
        .child(cards)
        .child(sub_heading("按场景分配模型", pal))
        .child(routing_card)
        .into_any_element()
}
