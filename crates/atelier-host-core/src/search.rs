//! Stage-1 ultra-fast local launcher search index (< 5ms over 10,000 items).
//!
//! Supports prefix routing:
//! - `/` -> Knowledge & Runbooks
//! - `@` -> SSH & RDP hosts
//! - `#` -> Database connections
//! - `>` -> Commands & Apps

use atelier_protocol::{CatalogKind, CatalogSearchEntry};
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct SearchHit {
    pub entry: CatalogSearchEntry,
    pub score: i32,
}

#[derive(Default)]
pub struct Stage1SearchIndex {
    entries: Vec<IndexedEntry>,
    id_to_idx: HashMap<String, usize>,
}

struct IndexedEntry {
    entry: CatalogSearchEntry,
    title_lower: String,
    subtitle_lower: String,
    tags_lower: String,
}

impl Stage1SearchIndex {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn upsert_batch(&mut self, items: Vec<CatalogSearchEntry>, removed_ids: &[String]) {
        if !removed_ids.is_empty() {
            let remove_set: std::collections::HashSet<&str> =
                removed_ids.iter().map(String::as_str).collect();
            self.entries.retain(|e| !remove_set.contains(e.entry.id.as_str()));
            self.rebuild_lookup();
        }
        for entry in items {
            let indexed = IndexedEntry {
                title_lower: entry.title.to_lowercase(),
                subtitle_lower: entry.subtitle.to_lowercase(),
                tags_lower: entry.tags.join(" ").to_lowercase(),
                entry,
            };
            if let Some(&idx) = self.id_to_idx.get(&indexed.entry.id) {
                self.entries[idx] = indexed;
            } else {
                let idx = self.entries.len();
                self.id_to_idx.insert(indexed.entry.id.clone(), idx);
                self.entries.push(indexed);
            }
        }
    }

    fn rebuild_lookup(&mut self) {
        self.id_to_idx.clear();
        for (i, item) in self.entries.iter().enumerate() {
            self.id_to_idx.insert(item.entry.id.clone(), i);
        }
    }

    /// Queries the index and returns `(top_hits, elapsed_duration)`.
    pub fn query(&self, raw_query: &str, limit: usize) -> (Vec<SearchHit>, Duration) {
        let start = Instant::now();
        let trimmed = raw_query.trim();

        type KindPredicate = fn(CatalogKind) -> bool;
        let (kind_filter, body): (Option<KindPredicate>, &str) =
            if let Some(rest) = trimmed.strip_prefix('/') {
                (
                    Some(|k| matches!(k, CatalogKind::Knowledge | CatalogKind::Runbook)),
                    rest.trim(),
                )
            } else if let Some(rest) = trimmed.strip_prefix('@') {
                (
                    Some(|k| matches!(k, CatalogKind::SshHost | CatalogKind::RdpHost)),
                    rest.trim(),
                )
            } else if let Some(rest) = trimmed.strip_prefix('#') {
                (Some(|k| matches!(k, CatalogKind::Database)), rest.trim())
            } else if let Some(rest) = trimmed.strip_prefix('>') {
                (
                    Some(|k| matches!(k, CatalogKind::Command | CatalogKind::App)),
                    rest.trim(),
                )
            } else {
                (None, trimmed)
            };

        if body.is_empty() {
            let hits = self
                .entries
                .iter()
                .filter(|item| kind_filter.is_none_or(|f| f(item.entry.kind)))
                .take(limit)
                .map(|item| SearchHit {
                    entry: item.entry.clone(),
                    score: 100,
                })
                .collect();
            return (hits, start.elapsed());
        }

        let terms: Vec<String> = body
            .split_whitespace()
            .map(|t| t.to_lowercase())
            .filter(|t| !t.is_empty())
            .collect();

        let mut scored: Vec<SearchHit> = Vec::with_capacity(limit * 2);
        for item in &self.entries {
            if let Some(filter) = kind_filter
                && !filter(item.entry.kind)
            {
                continue;
            }
            let mut total_score = 0i32;
            let mut matched_all = true;
            for term in &terms {
                let mut term_score = 0i32;
                if item.title_lower == *term {
                    term_score = 160;
                } else if item.title_lower.starts_with(term.as_str()) {
                    term_score = 120;
                } else if item.title_lower.contains(term.as_str()) {
                    term_score = 80;
                } else if item.tags_lower.contains(term.as_str()) {
                    term_score = 55;
                } else if item.subtitle_lower.contains(term.as_str()) {
                    term_score = 30;
                } else if is_subsequence(term.as_str(), &item.title_lower) {
                    term_score = 20;
                }
                if term_score == 0 {
                    matched_all = false;
                    break;
                }
                total_score += term_score;
            }
            if matched_all {
                if item.entry.kind == CatalogKind::App {
                    total_score += 25;
                }
                scored.push(SearchHit {
                    entry: item.entry.clone(),
                    score: total_score,
                });
            }
        }

        scored.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.entry.id.cmp(&b.entry.id)));
        scored.truncate(limit);
        (scored, start.elapsed())
    }
}

fn is_subsequence(needle: &str, haystack: &str) -> bool {
    let mut h_chars = haystack.chars();
    for nc in needle.chars() {
        if !h_chars.any(|hc| hc == nc) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_10k_items_is_fast_and_accurate() {
        let mut idx = Stage1SearchIndex::default();
        idx.upsert_batch(mod_demo::generate_demo_catalog(), &[]);
        assert_eq!(idx.len(), 10_000);

        let (hits, elapsed) = idx.query("/nginx 502", 20);
        assert!(!hits.is_empty());
        assert_eq!(hits[0].entry.id, "runbook-nginx-502");
        assert!(elapsed.as_millis() < 200, "unexpectedly slow: {elapsed:?}");

        let (ssh_hits, _) = idx.query("@ugate prod", 20);
        assert!(ssh_hits.iter().any(|h| h.entry.id == "ssh-ugate-prod-01"));

        let (db_hits, _) = idx.query("#postgres trade_core", 20);
        assert!(db_hits.iter().any(|h| h.entry.id == "db-trade-pg-ro"));
        let (db_broad, _) = idx.query("#postgres trade", 20);
        assert!(!db_broad.is_empty());
        assert!(db_broad.iter().all(|h| h.entry.kind == CatalogKind::Database));
    }
}
