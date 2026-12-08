use crate::assets::{GatewayKind, GatewayProfile, HostAsset};
use crate::bastion::strip_ansi;
use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerMetrics {
    pub cpu_pct: f32,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub disk_root_pct: f32,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub load_1m: f32,
    pub probe_disabled_reason: Option<String>,
}

/// 4A audit protection: automatically disable background `/proc` probe on 4A bastions.
pub fn should_enable_monitor_probe(host: &HostAsset, gateway: Option<&GatewayProfile>) -> Result<(), String> {
    if !host.enable_monitor {
        return Err("主机未启用状态监控条".into());
    }
    if let Some(gw) = gateway
        && gw.kind == GatewayKind::Bastion4a
        && gw.disable_monitor_probe
    {
        return Err("4A 堡垒机防审计干扰护栏：已自动静默后台 /proc 探针".into());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CpuSample {
    pub total: u64,
    pub idle: u64,
}

/// Parse first `cpu ...` line from `/proc/stat`.
pub fn parse_proc_stat_line(proc_stat: &str) -> Option<CpuSample> {
    let line = proc_stat.lines().find(|l| l.starts_with("cpu "))?;
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse::<u64>().ok())
        .collect();
    if nums.len() < 4 {
        return None;
    }
    let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
    let total: u64 = nums.iter().sum();
    Some(CpuSample { total, idle })
}

pub fn cpu_usage_pct(prev: CpuSample, curr: CpuSample) -> f32 {
    let d_total = curr.total.saturating_sub(prev.total);
    let d_idle = curr.idle.saturating_sub(prev.idle);
    if d_total == 0 {
        return 0.0;
    }
    ((d_total.saturating_sub(d_idle)) as f32 / d_total as f32) * 100.0
}

/// Parse `/proc/meminfo` returning `(used_mb, total_mb)`.
pub fn parse_proc_meminfo(text: &str) -> (u64, u64) {
    let mut total_kb = 0_u64;
    let mut avail_kb = 0_u64;
    let mut free_kb = 0_u64;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "MemTotal:" => total_kb = val,
            "MemAvailable:" => avail_kb = val,
            "MemFree:" => free_kb = val,
            _ => {}
        }
    }
    let effective_avail = if avail_kb > 0 { avail_kb } else { free_kb };
    let used_kb = total_kb.saturating_sub(effective_avail);
    (used_kb / 1024, total_kb / 1024)
}

/// Parse `df -P /` output for root mount usage percentage.
pub fn parse_df_root_pct(text: &str) -> f32 {
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 6
            && cols[5] == "/"
            && let Some(pct) = cols[4].strip_suffix('%').and_then(|s| s.parse::<f32>().ok())
        {
            return pct;
        }
    }
    0.0
}

/// Parse `/proc/net/dev` total non-loopback `(rx_bytes, tx_bytes)`.
pub fn parse_proc_net_dev(text: &str) -> (u64, u64) {
    let mut rx = 0_u64;
    let mut tx = 0_u64;
    for line in text.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        if iface.trim() == "lo" {
            continue;
        }
        let cols: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|v| v.parse::<u64>().ok())
            .collect();
        if cols.len() >= 9 {
            rx = rx.saturating_add(cols[0]);
            tx = tx.saturating_add(cols[8]);
        }
    }
    (rx, tx)
}

/// Timestamped, ANSI-stripped, secret-redacted local session text logger.
#[derive(Debug, Clone)]
pub struct SessionLogger {
    path: PathBuf,
    enabled: bool,
}

impl SessionLogger {
    pub fn open(log_dir: &Path, session_label: &str, enabled: bool) -> Result<Self> {
        let safe_label: String = session_label
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        let now = Utc::now();
        let stamp = now.format("%Y%m%d_%H%M%S");
        let mut path = log_dir.join(format!("{safe_label}_{stamp}.log"));
        if enabled {
            std::fs::create_dir_all(log_dir)?;
            if path.exists() {
                let millis = now.timestamp_subsec_millis();
                path = log_dir.join(format!("{safe_label}_{stamp}_{millis:03}.log"));
                let mut seq = 1u32;
                while path.exists() {
                    path = log_dir.join(format!("{safe_label}_{stamp}_{millis:03}_{seq}.log"));
                    seq += 1;
                }
            }
            let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
            writeln!(
                f,
                "=== Atelier SSH Session Log [{session_label}] started at {} ===",
                now.to_rfc3339()
            )?;
        }
        Ok(Self { path, enabled })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append_output(&self, raw_chunk: &str) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let clean = strip_ansi(raw_chunk);
        let mut f = OpenOptions::new().create(true).append(true).open(&self.path)?;
        for line in clean.lines() {
            writeln!(f, "[{}] {}", Utc::now().format("%H:%M:%S"), line)?;
        }
        Ok(())
    }

    pub fn append_input(&self, text: &str, mask_secret: bool) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let mut f = OpenOptions::new().create(true).append(true).open(&self.path)?;
        if mask_secret {
            writeln!(f, "[{}] >>> [REDACTED SECRET/OTP]", Utc::now().format("%H:%M:%S"))?;
        } else {
            writeln!(
                f,
                "[{}] >>> {}",
                Utc::now().format("%H:%M:%S"),
                text.trim_end_matches(['\r', '\n'])
            )?;
        }
        Ok(())
    }
}
