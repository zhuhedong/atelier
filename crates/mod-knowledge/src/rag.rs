//! RFC-02 Section 5: Remote AI RAG Pipeline (incremental BLAKE3 embedding + RRF hybrid retrieval
//! + grounded `[cite:doc_id:start_line]` Q&A + hard `ai_exclude` enforcement).

use crate::index::KnowledgeIndex;
use crate::markdown::{MarkdownChunk, chunk_markdown};
use anyhow::{Result, bail};
use atelier_ai::{
    AiProviderProfile, ChatMessage, ChatRequest, ChatRole, EmbeddingRequest, RemoteAiClient,
};
use atelier_vault::SecretValue;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const DEFAULT_CHUNK_MAX_CHARS: usize = 1000;
const EMBED_BATCH_SIZE: usize = 32;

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

/// Report returned by `index_space_embeddings`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddingIndexReport {
    pub indexed_docs: usize,
    pub skipped_private: usize,
    pub skipped_unchanged: usize,
    pub total_chunks: usize,
}

/// Incrementally embeds all non-excluded documents in `index` into `chunk_embeddings`.
/// - Strictly skips `ai_exclude == true` documents (and scrubs any stale vectors).
/// - Reuses stored vectors for chunks whose `content_hash` has not changed (0 remote calls if unchanged).
/// - Calls `client.embed` in batches for new or modified chunks.
pub async fn index_space_embeddings(
    index: &mut KnowledgeIndex,
    client: &RemoteAiClient,
    profile: &AiProviderProfile,
    api_key: &SecretValue,
) -> Result<EmbeddingIndexReport> {
    struct DocWork {
        doc_id: String,
        chunks: Vec<MarkdownChunk>,
        vectors: Vec<Option<Vec<f32>>>,
    }

    let docs = index.list_documents()?;
    let mut report = EmbeddingIndexReport::default();
    let mut work_items: Vec<DocWork> = Vec::new();
    // (work_idx, chunk_pos, text_to_embed)
    let mut pending: Vec<(usize, usize, String)> = Vec::new();

    for (doc_id, _rel_path, title, _kind, _proj, ai_exclude) in docs {
        if ai_exclude {
            let _ = index.delete_doc_embeddings(&doc_id);
            report.skipped_private += 1;
            continue;
        }
        let Some((_t, body, body_ai_exclude)) = index.get_document_body(&doc_id)? else {
            continue;
        };
        if body_ai_exclude {
            let _ = index.delete_doc_embeddings(&doc_id);
            report.skipped_private += 1;
            continue;
        }

        let chunks = chunk_markdown(&body, DEFAULT_CHUNK_MAX_CHARS);
        if chunks.is_empty() {
            continue;
        }

        let existing = index.existing_doc_chunk_embeddings(&doc_id)?;
        let exact_match = existing.len() == chunks.len()
            && existing
                .iter()
                .zip(chunks.iter())
                .all(|((e_idx, e_hash, _), c)| *e_idx == c.chunk_idx && e_hash == &c.content_hash);
        if exact_match {
            report.skipped_unchanged += chunks.len();
            report.total_chunks += chunks.len();
            continue;
        }

        let existing_by_hash: HashMap<String, Vec<f32>> = existing
            .into_iter()
            .map(|(_, hash, vec)| (hash, vec))
            .collect();

        let work_idx = work_items.len();
        let mut vectors: Vec<Option<Vec<f32>>> = Vec::with_capacity(chunks.len());
        for (pos, chunk) in chunks.iter().enumerate() {
            if let Some(reused) = existing_by_hash.get(&chunk.content_hash) {
                vectors.push(Some(reused.clone()));
                report.skipped_unchanged += 1;
            } else {
                let embed_input = if chunk.heading.is_empty() {
                    format!("{title}\n{}", chunk.text)
                } else {
                    format!("{title} > {}\n{}", chunk.heading, chunk.text)
                };
                vectors.push(None);
                pending.push((work_idx, pos, embed_input));
            }
        }
        work_items.push(DocWork {
            doc_id,
            chunks,
            vectors,
        });
    }

    for batch in pending.chunks(EMBED_BATCH_SIZE) {
        let inputs: Vec<String> = batch.iter().map(|(_, _, text)| text.clone()).collect();
        let resp = client
            .embed(
                profile,
                api_key,
                &EmbeddingRequest {
                    inputs,
                    ai_exclude: false,
                },
            )
            .await?;
        if resp.vectors.len() != batch.len() {
            bail!(
                "embedding response count mismatch: expected {}, got {}",
                batch.len(),
                resp.vectors.len()
            );
        }
        for ((work_idx, pos, _), vec) in batch.iter().zip(resp.vectors) {
            work_items[*work_idx].vectors[*pos] = Some(vec);
        }
    }

    for item in work_items {
        let pairs: Vec<(MarkdownChunk, Vec<f32>)> = item
            .chunks
            .into_iter()
            .zip(item.vectors)
            .filter_map(|(c, v)| v.map(|vec| (c, vec)))
            .collect();
        let stored = index.upsert_doc_embeddings(&item.doc_id, &pairs)?;
        if stored > 0 {
            report.indexed_docs += 1;
            report.total_chunks += stored;
        }
    }

    Ok(report)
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

/// Answers a question strictly scoped to a single document (`doc_id`).
/// Hard privacy guard: refuses and never calls remote AI when `ai_exclude == true`.
pub async fn ask_document_rag(
    index: &KnowledgeIndex,
    ai: &RemoteAiClient,
    profile: &AiProviderProfile,
    api_key: &SecretValue,
    doc_id: &str,
    question: &str,
) -> Result<RagAnswer> {
    let Some((title, _body, ai_exclude)) = index.get_document_body(doc_id)? else {
        bail!("未找到当前文档");
    };
    if ai_exclude {
        bail!("当前笔记标记为仅本机（ai_exclude），严禁发送至远程 AI");
    }

    let chunks = index.search_doc_chunks(doc_id, question, 8, true, true)?;
    let mut context_block = String::new();
    let mut citations = Vec::new();
    for (i, (_cid, did, start_line, raw_text, _score)) in chunks.into_iter().enumerate() {
        context_block.push_str(&format!(
            "### 片段 [{}] (cite:{did}:{start_line})\n{raw_text}\n\n",
            i + 1
        ));
        citations.push(RagCitation {
            doc_id: did,
            start_line,
            excerpt: raw_text.chars().take(160).collect(),
        });
    }

    let system = "你是 Atelier 个人知识库助手。用户正在阅读单篇笔记，请仅依据该笔记提供的片段直接、清晰地作答，并在关键结论后用 `[cite:doc_id:line]` 标注出处。若文中未提及，请如实说明。";
    let user_prompt = format!("当前笔记：《{title}》\n\n笔记片段：\n{context_block}\n问题：{question}");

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
