//! RFC-01 & RFC-06: `atelier-ai` — Unified Remote AI API Gateway shared by
//! `mod-knowledge` (RAG & Embeddings), `mod-ssh` (error diagnosis), and `mod-db` (AI SQL Assistant).
//!
//! Supports OpenAI-compatible endpoints (OpenAI / DeepSeek / OpenRouter / self-hosted gateways),
//! Anthropic Claude Messages API, and Google Gemini API. All API keys are referenced by
//! `atelier-vault` secret IDs (never stored in plaintext config), and all outbound calls obey
//! the unified `NetworkClientConfig` (HTTP/SOCKS5 proxy + enterprise custom CA PEM certificates).

use atelier_vault::SecretValue;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AiError {
    #[error("AI request blocked by ai_exclude privacy guard")]
    BlockedByPrivacyGuard,
    #[error("provider not found: {0}")]
    ProviderNotFound(String),
    #[error("embedding is not supported for provider kind {0:?}")]
    EmbeddingUnsupported(AiProviderKind),
    #[error("HTTP client error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("remote AI API returned HTTP {status}: {body}")]
    RemoteApi { status: u16, body: String },
    #[error("unexpected response format: {0}")]
    InvalidResponse(String),
    #[error("failed to load custom CA certificate {path}: {source}")]
    CustomCa {
        path: String,
        source: std::io::Error,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiProviderKind {
    /// OpenAI, DeepSeek, Groq, OpenRouter, vLLM, or local Ollama `/v1` gateway.
    OpenAiCompatible,
    /// Anthropic Claude `/v1/messages`.
    AnthropicClaude,
    /// Google Gemini `generativelanguage.googleapis.com`.
    GoogleGemini,
}

impl AiProviderKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::OpenAiCompatible => "OpenAI 兼容 (OpenAI / DeepSeek / Ollama)",
            Self::AnthropicClaude => "Anthropic Claude",
            Self::GoogleGemini => "Google Gemini",
        }
    }
}

/// Non-sensitive AI provider profile (safe to persist & sync via `atelier-sync`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiProviderProfile {
    pub id: String,
    pub name: String,
    pub kind: AiProviderKind,
    pub base_url: String,
    pub chat_model: String,
    pub embedding_model: Option<String>,
    /// Vault secret ID holding the API key (never raw plaintext).
    pub api_key_secret_id: String,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_timeout_secs() -> u64 {
    60
}

impl AiProviderProfile {
    pub fn default_openai_template() -> Self {
        Self {
            id: "ai-openai-default".into(),
            name: "OpenAI / 兼容网关".into(),
            kind: AiProviderKind::OpenAiCompatible,
            base_url: "https://api.openai.com/v1".into(),
            chat_model: "gpt-4o-mini".into(),
            embedding_model: Some("text-embedding-3-small".into()),
            api_key_secret_id: "sec_ai_openai".into(),
            timeout_secs: 60,
        }
    }
}

/// Subset of RFC-06 `NetworkProfile` required to construct outbound HTTP clients.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkClientConfig {
    pub proxy_url: Option<String>,
    #[serde(default)]
    pub custom_ca_pem_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatRole {
    System,
    User,
    Assistant,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: ChatRole,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatRequest {
    pub messages: Vec<ChatMessage>,
    #[serde(default)]
    pub temperature: Option<f32>,
    #[serde(default)]
    pub max_tokens: Option<u32>,
    /// Hard RFC-02/04 privacy guard: if `true`, request is unconditionally rejected locally.
    #[serde(default)]
    pub ai_exclude: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatResponse {
    pub content: String,
    pub model: String,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddingRequest {
    pub inputs: Vec<String>,
    #[serde(default)]
    pub ai_exclude: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddingResponse {
    pub vectors: Vec<Vec<f32>>,
    pub model: String,
}

pub struct RemoteAiClient {
    http: Client,
}

impl RemoteAiClient {
    pub fn new(net: &NetworkClientConfig) -> Result<Self, AiError> {
        let mut builder = Client::builder().connect_timeout(Duration::from_secs(15));
        if let Some(proxy_url) = net.proxy_url.as_deref().filter(|s| !s.trim().is_empty()) {
            builder = builder.proxy(reqwest::Proxy::all(proxy_url)?);
        }
        for ca_path in &net.custom_ca_pem_paths {
            let pem = std::fs::read(ca_path).map_err(|source| AiError::CustomCa {
                path: ca_path.to_string_lossy().into_owned(),
                source,
            })?;
            let cert = reqwest::Certificate::from_pem(&pem)?;
            builder = builder.add_root_certificate(cert);
        }
        Ok(Self {
            http: builder.build()?,
        })
    }

    pub async fn chat(
        &self,
        profile: &AiProviderProfile,
        api_key: &SecretValue,
        req: &ChatRequest,
    ) -> Result<ChatResponse, AiError> {
        if req.ai_exclude {
            return Err(AiError::BlockedByPrivacyGuard);
        }
        match profile.kind {
            AiProviderKind::OpenAiCompatible => self.chat_openai(profile, api_key, req).await,
            AiProviderKind::AnthropicClaude => self.chat_claude(profile, api_key, req).await,
            AiProviderKind::GoogleGemini => self.chat_gemini(profile, api_key, req).await,
        }
    }

    pub async fn embed(
        &self,
        profile: &AiProviderProfile,
        api_key: &SecretValue,
        req: &EmbeddingRequest,
    ) -> Result<EmbeddingResponse, AiError> {
        if req.ai_exclude {
            return Err(AiError::BlockedByPrivacyGuard);
        }
        match profile.kind {
            AiProviderKind::OpenAiCompatible => self.embed_openai(profile, api_key, req).await,
            AiProviderKind::GoogleGemini => self.embed_gemini(profile, api_key, req).await,
            AiProviderKind::AnthropicClaude => {
                Err(AiError::EmbeddingUnsupported(profile.kind))
            }
        }
    }

    async fn chat_openai(
        &self,
        profile: &AiProviderProfile,
        api_key: &SecretValue,
        req: &ChatRequest,
    ) -> Result<ChatResponse, AiError> {
        let url = format!("{}/chat/completions", profile.base_url.trim_end_matches('/'));
        let body = serde_json::json!({
            "model": profile.chat_model,
            "messages": req.messages,
            "temperature": req.temperature,
            "max_tokens": req.max_tokens,
        });
        let resp = self
            .http
            .post(url)
            .timeout(Duration::from_secs(profile.timeout_secs))
            .bearer_auth(api_key.expose())
            .json(&body)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(AiError::RemoteApi {
                status: status.as_u16(),
                body: text,
            });
        }
        let parsed: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| AiError::InvalidResponse(e.to_string()))?;
        let content = parsed["choices"][0]["message"]["content"]
            .as_str()
            .ok_or_else(|| AiError::InvalidResponse("missing choices[0].message.content".into()))?
            .to_owned();
        Ok(ChatResponse {
            content,
            model: parsed["model"]
                .as_str()
                .unwrap_or(&profile.chat_model)
                .to_owned(),
            prompt_tokens: parsed["usage"]["prompt_tokens"].as_u64(),
            completion_tokens: parsed["usage"]["completion_tokens"].as_u64(),
        })
    }

    async fn chat_claude(
        &self,
        profile: &AiProviderProfile,
        api_key: &SecretValue,
        req: &ChatRequest,
    ) -> Result<ChatResponse, AiError> {
        let url = format!("{}/messages", profile.base_url.trim_end_matches('/'));
        let system_prompt: String = req
            .messages
            .iter()
            .filter(|m| m.role == ChatRole::System)
            .map(|m| m.content.as_str())
            .collect::<Vec<_>>()
            .join("\n\n");
        let messages: Vec<serde_json::Value> = req
            .messages
            .iter()
            .filter(|m| m.role != ChatRole::System)
            .map(|m| {
                serde_json::json!({
                    "role": if m.role == ChatRole::User { "user" } else { "assistant" },
                    "content": m.content,
                })
            })
            .collect();

        let mut body = serde_json::json!({
            "model": profile.chat_model,
            "max_tokens": req.max_tokens.unwrap_or(2048),
            "messages": messages,
        });
        if !system_prompt.is_empty() {
            body["system"] = serde_json::Value::String(system_prompt);
        }
        if let Some(t) = req.temperature {
            body["temperature"] = serde_json::json!(t);
        }

        let resp = self
            .http
            .post(url)
            .timeout(Duration::from_secs(profile.timeout_secs))
            .header("x-api-key", api_key.expose())
            .header("anthropic-version", "2023-06-01")
            .json(&body)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(AiError::RemoteApi {
                status: status.as_u16(),
                body: text,
            });
        }
        let parsed: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| AiError::InvalidResponse(e.to_string()))?;
        let content = parsed["content"][0]["text"]
            .as_str()
            .ok_or_else(|| AiError::InvalidResponse("missing content[0].text".into()))?
            .to_owned();
        Ok(ChatResponse {
            content,
            model: parsed["model"]
                .as_str()
                .unwrap_or(&profile.chat_model)
                .to_owned(),
            prompt_tokens: parsed["usage"]["input_tokens"].as_u64(),
            completion_tokens: parsed["usage"]["output_tokens"].as_u64(),
        })
    }

    async fn chat_gemini(
        &self,
        profile: &AiProviderProfile,
        api_key: &SecretValue,
        req: &ChatRequest,
    ) -> Result<ChatResponse, AiError> {
        let url = format!(
            "{}/models/{}:generateContent",
            profile.base_url.trim_end_matches('/'),
            profile.chat_model
        );
        let contents: Vec<serde_json::Value> = req
            .messages
            .iter()
            .filter(|m| m.role != ChatRole::System)
            .map(|m| {
                serde_json::json!({
                    "role": if m.role == ChatRole::User { "user" } else { "model" },
                    "parts": [{ "text": m.content }],
                })
            })
            .collect();
        let body = serde_json::json!({ "contents": contents });
        let resp = self
            .http
            .post(url)
            .timeout(Duration::from_secs(profile.timeout_secs))
            .header("x-goog-api-key", api_key.expose())
            .json(&body)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(AiError::RemoteApi {
                status: status.as_u16(),
                body: text,
            });
        }
        let parsed: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| AiError::InvalidResponse(e.to_string()))?;
        let content = parsed["candidates"][0]["content"]["parts"][0]["text"]
            .as_str()
            .ok_or_else(|| AiError::InvalidResponse("missing Gemini candidate text".into()))?
            .to_owned();
        Ok(ChatResponse {
            content,
            model: profile.chat_model.clone(),
            prompt_tokens: parsed["usageMetadata"]["promptTokenCount"].as_u64(),
            completion_tokens: parsed["usageMetadata"]["candidatesTokenCount"].as_u64(),
        })
    }

    async fn embed_openai(
        &self,
        profile: &AiProviderProfile,
        api_key: &SecretValue,
        req: &EmbeddingRequest,
    ) -> Result<EmbeddingResponse, AiError> {
        let model = profile
            .embedding_model
            .as_deref()
            .unwrap_or("text-embedding-3-small");
        let url = format!("{}/embeddings", profile.base_url.trim_end_matches('/'));
        let body = serde_json::json!({
            "model": model,
            "input": req.inputs,
        });
        let resp = self
            .http
            .post(url)
            .timeout(Duration::from_secs(profile.timeout_secs))
            .bearer_auth(api_key.expose())
            .json(&body)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(AiError::RemoteApi {
                status: status.as_u16(),
                body: text,
            });
        }
        let parsed: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| AiError::InvalidResponse(e.to_string()))?;
        let data = parsed["data"]
            .as_array()
            .ok_or_else(|| AiError::InvalidResponse("missing data array".into()))?;
        let mut vectors = Vec::with_capacity(data.len());
        for item in data {
            let arr = item["embedding"]
                .as_array()
                .ok_or_else(|| AiError::InvalidResponse("missing embedding array".into()))?;
            let vec: Vec<f32> = arr.iter().filter_map(|v| v.as_f64().map(|x| x as f32)).collect();
            vectors.push(vec);
        }
        Ok(EmbeddingResponse {
            vectors,
            model: model.to_owned(),
        })
    }

    async fn embed_gemini(
        &self,
        profile: &AiProviderProfile,
        api_key: &SecretValue,
        req: &EmbeddingRequest,
    ) -> Result<EmbeddingResponse, AiError> {
        let model = profile
            .embedding_model
            .as_deref()
            .unwrap_or("text-embedding-004");
        let url = format!(
            "{}/models/{}:batchEmbedContents",
            profile.base_url.trim_end_matches('/'),
            model
        );
        let requests: Vec<serde_json::Value> = req
            .inputs
            .iter()
            .map(|text| {
                serde_json::json!({
                    "model": format!("models/{model}"),
                    "content": { "parts": [{ "text": text }] }
                })
            })
            .collect();
        let resp = self
            .http
            .post(url)
            .timeout(Duration::from_secs(profile.timeout_secs))
            .header("x-goog-api-key", api_key.expose())
            .json(&serde_json::json!({ "requests": requests }))
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(AiError::RemoteApi {
                status: status.as_u16(),
                body: text,
            });
        }
        let parsed: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| AiError::InvalidResponse(e.to_string()))?;
        let embeds = parsed["embeddings"]
            .as_array()
            .ok_or_else(|| AiError::InvalidResponse("missing embeddings array".into()))?;
        let mut vectors = Vec::with_capacity(embeds.len());
        for item in embeds {
            let vals = item["values"]
                .as_array()
                .ok_or_else(|| AiError::InvalidResponse("missing values array".into()))?;
            vectors.push(
                vals.iter()
                    .filter_map(|v| v.as_f64().map(|x| x as f32))
                    .collect(),
            );
        }
        Ok(EmbeddingResponse {
            vectors,
            model: model.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn ai_exclude_blocks_requests_before_network() {
        let client = RemoteAiClient::new(&NetworkClientConfig::default()).unwrap();
        let profile = AiProviderProfile::default_openai_template();
        let key = SecretValue::new("sk-test");
        let err = client
            .chat(
                &profile,
                &key,
                &ChatRequest {
                    messages: vec![ChatMessage {
                        role: ChatRole::User,
                        content: "secret prod data".into(),
                    }],
                    temperature: None,
                    max_tokens: None,
                    ai_exclude: true,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, AiError::BlockedByPrivacyGuard));
    }

    #[tokio::test]
    async fn openai_compatible_chat_and_embed_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let body = if req_str.contains("/embeddings") {
                    r#"{"data":[{"embedding":[0.1,0.2,0.3]}],"model":"text-embedding-3-small"}"#
                } else {
                    r#"{"choices":[{"message":{"content":"SELECT 1;"}}],"model":"gpt-4o-mini","usage":{"prompt_tokens":10,"completion_tokens":4}}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let client = RemoteAiClient::new(&NetworkClientConfig::default()).unwrap();
        let mut profile = AiProviderProfile::default_openai_template();
        profile.base_url = format!("http://{addr}/v1");
        let key = SecretValue::new("sk-local-mock");

        let chat = client
            .chat(
                &profile,
                &key,
                &ChatRequest {
                    messages: vec![ChatMessage {
                        role: ChatRole::User,
                        content: "ping".into(),
                    }],
                    temperature: Some(0.1),
                    max_tokens: Some(32),
                    ai_exclude: false,
                },
            )
            .await
            .expect("chat ok");
        assert_eq!(chat.content, "SELECT 1;");
        assert_eq!(chat.prompt_tokens, Some(10));

        let emb = client
            .embed(
                &profile,
                &key,
                &EmbeddingRequest {
                    inputs: vec!["hello".into()],
                    ai_exclude: false,
                },
            )
            .await
            .expect("embed ok");
        assert_eq!(emb.vectors.len(), 1);
        assert_eq!(emb.vectors[0].len(), 3);

        server.await.unwrap();
    }
}
