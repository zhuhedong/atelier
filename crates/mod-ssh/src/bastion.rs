use crate::assets::ExpectStep;
use crate::totp::generate_totp_now;
use anyhow::{Context, Result, bail};
use regex::Regex;
use std::collections::HashMap;
use std::fmt;
use std::sync::OnceLock;
use zeroize::Zeroize;

/// Strip ANSI CSI, OSC, and single-byte ESC escape sequences before matching 4A bastion menus.
pub fn strip_ansi(input: &str) -> String {
    static ANSI_RE: OnceLock<Regex> = OnceLock::new();
    let re = ANSI_RE.get_or_init(|| {
        Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[@-Z\\-_]")
            .expect("valid ansi regex")
    });
    re.replace_all(input, "").into_owned()
}

/// Render compound 4A username templates such as `{{portal_user}}@{{target_user}}@{{target_ip}}`.
pub fn render_username_template(
    template: &str,
    portal_user: &str,
    target_user: &str,
    target_ip: &str,
) -> String {
    template
        .replace("{{portal_user}}", portal_user)
        .replace("{{target_user}}", target_user)
        .replace("{{target_account}}", target_user)
        .replace("{{target_ip}}", target_ip)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BastionState {
    ExpectingStep(usize),
    WaitingMfaPrompt { step_idx: usize, label: String },
    ShellReady,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpectAction {
    WaitMore,
    Send {
        payload: String,
        mask_log: bool,
        shell_ready_after: bool,
    },
    RequestMfaPrompt {
        label: String,
    },
    ShellReady,
}

/// Resolution context passed into the Expect engine (secrets resolved ephemerally by Vault).
/// Automatically zeroizes resolved secret material on drop and redacts values in `Debug`.
#[derive(Default, Clone)]
pub struct ExpectContext {
    pub portal_user: String,
    pub target_ip: String,
    pub target_account: String,
    pub vault_secrets: HashMap<String, String>,
    pub totp_secrets: HashMap<String, String>,
    pub fixed_totp_override: Option<String>,
}

impl fmt::Debug for ExpectContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExpectContext")
            .field("portal_user", &self.portal_user)
            .field("target_ip", &self.target_ip)
            .field("target_account", &self.target_account)
            .field("vault_secrets_count", &self.vault_secrets.len())
            .field("totp_secrets_count", &self.totp_secrets.len())
            .field("has_fixed_totp_override", &self.fixed_totp_override.is_some())
            .finish()
    }
}

impl Drop for ExpectContext {
    fn drop(&mut self) {
        for v in self.vault_secrets.values_mut() {
            v.zeroize();
        }
        for v in self.totp_secrets.values_mut() {
            v.zeroize();
        }
        if let Some(code) = &mut self.fixed_totp_override {
            code.zeroize();
        }
    }
}

/// Pure-Rust interactive 4A / UGate Expect state machine.
pub struct BastionExpectEngine {
    steps: Vec<(ExpectStep, Regex)>,
    state: BastionState,
    buffer: String,
}

impl BastionExpectEngine {
    pub fn new(steps: Vec<ExpectStep>) -> Result<Self> {
        let mut compiled = Vec::with_capacity(steps.len());
        for step in steps {
            let re = Regex::new(&step.expect)
                .with_context(|| format!("invalid expect regex: {}", step.expect))?;
            compiled.push((step, re));
        }
        let state = if compiled.is_empty() {
            BastionState::ShellReady
        } else {
            BastionState::ExpectingStep(0)
        };
        Ok(Self {
            steps: compiled,
            state,
            buffer: String::new(),
        })
    }

    pub fn state(&self) -> &BastionState {
        &self.state
    }

    pub fn is_shell_ready(&self) -> bool {
        self.state == BastionState::ShellReady
    }

    /// Feed raw PTY bytes from the 4A bastion; strips ANSI before regex matching.
    pub fn feed(&mut self, raw_chunk: &str, ctx: &ExpectContext) -> Result<ExpectAction> {
        if self.state == BastionState::ShellReady {
            return Ok(ExpectAction::ShellReady);
        }
        if let BastionState::WaitingMfaPrompt { label, .. } = &self.state {
            return Ok(ExpectAction::RequestMfaPrompt {
                label: label.clone(),
            });
        }

        let cleaned = strip_ansi(raw_chunk);
        self.buffer.push_str(&cleaned);
        if self.buffer.len() > 8192 {
            let mut drain_to = self.buffer.len() - 4096;
            while drain_to < self.buffer.len() && !self.buffer.is_char_boundary(drain_to) {
                drain_to += 1;
            }
            self.buffer.drain(..drain_to);
        }

        let BastionState::ExpectingStep(idx) = self.state else {
            return Ok(ExpectAction::WaitMore);
        };
        let (step, re) = &self.steps[idx];
        if !re.is_match(&self.buffer) {
            return Ok(ExpectAction::WaitMore);
        }

        if let Some(prompt_label) = extract_prompt_placeholder(&step.send) {
            self.state = BastionState::WaitingMfaPrompt {
                step_idx: idx,
                label: prompt_label.clone(),
            };
            self.buffer.clear();
            return Ok(ExpectAction::RequestMfaPrompt {
                label: prompt_label,
            });
        }

        let payload = expand_send_template(&step.send, ctx, None)?;
        let mask_log = step.mask_log
            || step.send.contains("{{vault:")
            || step.send.contains("{{totp:");
        self.buffer.clear();
        let next_idx = idx + 1;
        let shell_ready_after = next_idx >= self.steps.len();
        self.state = if shell_ready_after {
            BastionState::ShellReady
        } else {
            BastionState::ExpectingStep(next_idx)
        };
        Ok(ExpectAction::Send {
            payload,
            mask_log,
            shell_ready_after,
        })
    }

    /// Supply the user's interactive MFA / SMS code after `RequestMfaPrompt`.
    pub fn supply_mfa_response(
        &mut self,
        user_code: &str,
        ctx: &ExpectContext,
    ) -> Result<ExpectAction> {
        let BastionState::WaitingMfaPrompt { step_idx, .. } = self.state else {
            return Ok(ExpectAction::WaitMore);
        };
        let (step, _) = &self.steps[step_idx];
        let payload = expand_send_template(&step.send, ctx, Some(user_code))?;
        let next_idx = step_idx + 1;
        let shell_ready_after = next_idx >= self.steps.len();
        self.state = if shell_ready_after {
            BastionState::ShellReady
        } else {
            BastionState::ExpectingStep(next_idx)
        };
        Ok(ExpectAction::Send {
            payload,
            mask_log: true,
            shell_ready_after,
        })
    }
}

fn extract_prompt_placeholder(template: &str) -> Option<String> {
    static PROMPT_RE: OnceLock<Regex> = OnceLock::new();
    let re = PROMPT_RE.get_or_init(|| {
        Regex::new(r#"\{\{prompt:"([^"]+)"\}\}"#).expect("valid prompt regex")
    });
    re.captures(template).map(|c| c[1].to_string())
}

fn expand_send_template(
    template: &str,
    ctx: &ExpectContext,
    prompt_val: Option<&str>,
) -> Result<String> {
    let mut out = template
        .replace("{{portal_user}}", &ctx.portal_user)
        .replace("{{target_ip}}", &ctx.target_ip)
        .replace("{{target_account}}", &ctx.target_account);

    if let Some(p) = prompt_val {
        static PROMPT_RE: OnceLock<Regex> = OnceLock::new();
        let re = PROMPT_RE.get_or_init(|| {
            Regex::new(r#"\{\{prompt:"[^"]+"\}\}"#).expect("valid prompt regex")
        });
        out = re.replace_all(&out, p).into_owned();
    }

    static VAULT_RE: OnceLock<Regex> = OnceLock::new();
    let vre = VAULT_RE.get_or_init(|| Regex::new(r"\{\{vault:([^}]+)\}\}").unwrap());
    let mut vault_resolved = out.clone();
    for cap in vre.captures_iter(&out) {
        let key = &cap[1];
        if let Some(secret) = ctx.vault_secrets.get(key) {
            vault_resolved = vault_resolved.replace(&cap[0], secret);
        } else {
            bail!("未在凭据保险库中找到所需密钥（请先解锁保险库并检查密钥配置）");
        }
    }

    static TOTP_RE: OnceLock<Regex> = OnceLock::new();
    let tre = TOTP_RE.get_or_init(|| Regex::new(r"\{\{totp:([^}]+)\}\}").unwrap());
    let mut final_out = vault_resolved.clone();
    for cap in tre.captures_iter(&vault_resolved) {
        let key = &cap[1];
        let code = if let Some(fixed) = &ctx.fixed_totp_override {
            fixed.clone()
        } else if let Some(b32) = ctx.totp_secrets.get(key) {
            generate_totp_now(b32)?
        } else {
            bail!("未读取到动态口令密钥（请先解锁保险库或改为手动输入验证码）");
        };
        final_out = final_out.replace(&cap[0], &code);
    }

    Ok(final_out)
}
