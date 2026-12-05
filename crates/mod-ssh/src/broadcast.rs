use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BroadcastTargetMeta {
    pub session_id: String,
    pub display_name: String,
    pub env: String,
    pub shell_ready: bool,
    pub muted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BroadcastPlan {
    pub active_targets: Vec<BroadcastTargetMeta>,
    pub skipped_not_ready: Vec<String>,
    pub skipped_muted: Vec<String>,
    pub requires_prod_confirm: bool,
    pub affected_prod_names: Vec<String>,
}

/// Multi-host synchronized broadcast coordinator with 3-layer safety guard:
/// 1) Per-session mute exclusion;
/// 2) 4A bastion `ShellReady` gate (never broadcast while stuck in 4A interactive menu);
/// 3) Explicit `prod` host detection forcing confirmation dialog.
#[derive(Debug, Default, Clone)]
pub struct BroadcastCoordinator {
    enabled: bool,
    members: BTreeMap<String, BroadcastTargetMeta>,
    selected_ids: BTreeSet<String>,
}

impl BroadcastCoordinator {
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn panic_stop(&mut self) {
        self.enabled = false;
    }

    pub fn register_session(&mut self, meta: BroadcastTargetMeta) {
        let id = meta.session_id.clone();
        self.members.insert(id.clone(), meta);
        self.selected_ids.insert(id);
    }

    pub fn unregister_session(&mut self, session_id: &str) {
        self.members.remove(session_id);
        self.selected_ids.remove(session_id);
    }

    pub fn set_shell_ready(&mut self, session_id: &str, ready: bool) {
        if let Some(m) = self.members.get_mut(session_id) {
            m.shell_ready = ready;
        }
    }

    pub fn set_muted(&mut self, session_id: &str, muted: bool) {
        if let Some(m) = self.members.get_mut(session_id) {
            m.muted = muted;
        }
    }

    pub fn active_count(&self) -> usize {
        if !self.enabled {
            return 0;
        }
        self.selected_ids
            .iter()
            .filter_map(|id| self.members.get(id))
            .filter(|m| !m.muted && m.shell_ready)
            .count()
    }

    pub fn has_prod_target(&self) -> bool {
        self.selected_ids
            .iter()
            .filter_map(|id| self.members.get(id))
            .any(|m| {
                !m.muted
                    && m.shell_ready
                    && (m.env.eq_ignore_ascii_case("prod")
                        || m.env.eq_ignore_ascii_case("production"))
            })
    }

    pub fn plan_dispatch(&self) -> BroadcastPlan {
        let mut active_targets = Vec::new();
        let mut skipped_not_ready = Vec::new();
        let mut skipped_muted = Vec::new();
        let mut affected_prod_names = Vec::new();

        for id in &self.selected_ids {
            let Some(m) = self.members.get(id) else {
                continue;
            };
            if m.muted {
                skipped_muted.push(m.display_name.clone());
                continue;
            }
            if !m.shell_ready {
                skipped_not_ready.push(m.display_name.clone());
                continue;
            }
            if m.env.eq_ignore_ascii_case("prod") || m.env.eq_ignore_ascii_case("production") {
                affected_prod_names.push(m.display_name.clone());
            }
            active_targets.push(m.clone());
        }

        BroadcastPlan {
            active_targets,
            skipped_not_ready,
            skipped_muted,
            requires_prod_confirm: !affected_prod_names.is_empty(),
            affected_prod_names,
        }
    }
}
