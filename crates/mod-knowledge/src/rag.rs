//! RFC-02 Section 5: Remote AI RAG Pipeline (incremental BLAKE3 embedding + RRF hybrid retrieval
//! + grounded `[cite:doc_id:start_line]` Q&A + hard `ai_exclude` enforcement).

use crate::index::KnowledgeIndex;
use anyhow::Result;
use atelier_ai::{
    AiProviderProfile, ChatMessage, ChatRequest, ChatRole, EmbeddingRequest, RemoteAiClient,
};
use atelier_vault::SecretValue;

#[derive(Debug, Clone)]
pub struct RagCitation {
    pub doc_id: String,
    pub start_line: u32,
    pub excerpt: String,
}

#[derive(Debug, Clone)]
pub struct RagAnswer {
    pub answer_markdown: String,
    pub citations: Vec<RagCitation>,
    pub model: String,
}

/// Incrementally embeds only unembedded / changed chunks (excluding `ai_exclude` and non-starred `feeds/`).
pub async fn sync_pending_embeddings(
    index: &KnowledgeIndex,
    ai: &RemoteAiClient,
    profile: &AiProviderProfile,
    api_key: &SecretValue,
    batch_size: usize,
) -> Result<usize> {
    let model = profile
        .embedding_model
        .as_deref()
        .unwrap_or("text-embedding-3-small");
    let pending = index.pending_chunks_for_embedding(model, batch_size)?;
    if pending.is_empty() {
        return Ok(0);
    }
    let inputs: Vec<String> = pending.iter().map(|(_, text)| text.clone()).collect();
    let resp = ai
        .embed(
            profile,
            api_key,
            &EmbeddingRequest {
                inputs,
                ai_exclude: false,
            },
        )
        .await?;
    let mut updated = 0;
    for ((chunk_id, _), vector) in pending.iter().zip(resp.vectors.iter()) {
        index.store_chunk_embedding(chunk_id, &resp.model, vector)?;
        updated += 1;
    }
    Ok(updated)
}

/// Answers a question grounded in hybrid RRF retrieval (strictly filtering `ai_exclude = true`).
pub async fn ask_knowledge_rag(
    index: &KnowledgeIndex,
    ai: &RemoteAiClient,
    profile: &AiProviderProfile,
    api_key: &SecretValue,
    question: &str,
) -> Result<RagAnswer> {
    let q_vec = if profile.embedding_model.is_some() {
        ai.embed(
            profile,
            api_key,
            &EmbeddingRequest {
                inputs: vec![question.to_owned()],
                ai_exclude: false,
            },
        )
        .await
        .ok()
        .and_then(|r| r.vectors.into_iter().next())
    } else {
        None
    };

    let chunks = index.search_hybrid_rrf(question, q_vec.as_deref(), 6, true)?;
    let mut context_block = String::new();
    let mut citations = Vec::new();
    for (i, (_cid, doc_id, start_line, raw_text, _score)) in chunks.into_iter().enumerate() {
        context_block.push_str(&format!(
            "### Source [{}] (cite:{doc_id}:{start_line})\n{raw_text}\n\n",
            i + 1
        ));
        citations.push(RagCitation {
            doc_id,
            start_line,
            excerpt: raw_text.chars().take(160).collect(),
        });
    }

    let system = "你是 Atelier 个人知识库助手。请仅依据提供的参考片段作答，并在关键结论后用 `[cite:doc_id:line]` 标注来源。若参考片段不足以回答，请如实说明。";
    let user_prompt = format!("参考知识片段：\n{context_block}\n问题：{question}");

    let resp = ai
        .chat(
            profile,
            api_key,
            &ChatRequest {
                messages: vec![
                    ChatMessage {
                        role: ChatRole::System,
                        content: system.into(),
                    },
                    ChatMessage {
                        role: ChatRole::User,
                        content: user_prompt,
                    },
                ],
                temperature: Some(0.2),
                max_tokens: Some(1500),
                ai_exclude: false,
            },
        )
        .await?;

    Ok(RagAnswer {
        answer_markdown: resp.content,
        citations,
        model: resp.model,
    })
}
