use crate::assets::{RdpAsset, RdpDisplayMode, RdpQualityPreset};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use url::Url;

/// Parsed launch payload from a 4A / UGate Web Portal `.rdp` file or `rdp://` URI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalRdpTarget {
    pub hostname: String,
    pub port: u16,
    pub domain: Option<String>,
    pub username: Option<String>,
    pub desktop_width: Option<u16>,
    pub desktop_height: Option<u16>,
    pub gateway_hostname: Option<String>,
    pub load_balance_info: Option<String>,
    pub alternate_shell: Option<String>,
    pub raw_fields: BTreeMap<String, String>,
}

impl PortalRdpTarget {
    /// Convert a parsed 4A/Portal target into a ready-to-connect `RdpAsset`.
    /// Note: per RFC-05 security policy, `shared_folder` is ALWAYS `None` (RDPDR off by default)
    /// even if the downloaded `.rdp` file requested drive redirection.
    pub fn into_asset(self, id: impl Into<String>, env: impl Into<String>) -> RdpAsset {
        let display_mode = match (self.desktop_width, self.desktop_height) {
            (Some(w), Some(h)) if w >= 640 && h >= 480 => {
                RdpDisplayMode::FixedScale { width: w, height: h }
            }
            _ => RdpDisplayMode::DynamicResize,
        };
        RdpAsset {
            id: id.into(),
            name: format!("4A RDP ({}:{})", self.hostname, self.port),
            group: "portal/4a-rdp".into(),
            env: env.into(),
            project_id: None,
            tags: vec!["4a-portal".into(), "rdp".into()],
            hostname: self.hostname,
            port: self.port,
            domain: self.domain,
            username: self.username.unwrap_or_else(|| "Administrator".into()),
            auth_secret_id: None,
            ssh_tunnel_host_id: None,
            server_cert_fingerprint_sha256: None,
            quality: RdpQualityPreset::Balanced,
            display_mode,
            enable_clipboard: true,
            shared_folder: None, // Never auto-mount local drives from untrusted .rdp files
            prefer_native_client: false,
            gateway_hostname: self.gateway_hostname,
        }
    }
}

fn split_host_port(addr: &str) -> Result<(String, u16)> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        bail!("empty RDP host address");
    }
    // IPv6 bracketed form `[::1]:3389`
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(3389);
            return Ok((host.to_string(), port));
        }
        bail!("malformed IPv6 RDP address: {trimmed}");
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return Ok((host.to_string(), port));
    }
    Ok((trimmed.to_string(), 3389))
}

fn split_domain_user(raw_user: &str, explicit_domain: Option<String>) -> (Option<String>, String) {
    if let Some((dom, user)) = raw_user.split_once('\\') {
        let domain = if !dom.is_empty() {
            Some(dom.to_string())
        } else {
            explicit_domain
        };
        (domain, user.to_string())
    } else {
        (explicit_domain, raw_user.to_string())
    }
}

/// Parse Microsoft standard `.rdp` file content (`key:type:value` per line, BOM-safe).
pub fn parse_rdp_file(content: &str) -> Result<PortalRdpTarget> {
    let text = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut raw_fields = BTreeMap::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let mut parts = trimmed.splitn(3, ':');
        let Some(key) = parts.next() else { continue };
        let Some(_ty) = parts.next() else { continue };
        let Some(val) = parts.next() else { continue };
        raw_fields.insert(key.trim().to_ascii_lowercase(), val.trim().to_string());
    }

    let addr = raw_fields
        .get("full address")
        .or_else(|| raw_fields.get("alternate full address"))
        .context("missing `full address:s:...` in .rdp file")?;
    let (hostname, mut port) = split_host_port(addr)?;
    if let Some(p) = raw_fields
        .get("server port")
        .and_then(|s| s.parse::<u16>().ok())
    {
        port = p;
    }

    let explicit_domain = raw_fields
        .get("domain")
        .filter(|s| !s.is_empty())
        .cloned();
    let (domain, username) = match raw_fields.get("username").filter(|s| !s.is_empty()) {
        Some(u) => {
            let (d, usr) = split_domain_user(u, explicit_domain);
            (d, Some(usr))
        }
        None => (explicit_domain, None),
    };

    let desktop_width = raw_fields
        .get("desktopwidth")
        .and_then(|s| s.parse::<u16>().ok());
    let desktop_height = raw_fields
        .get("desktopheight")
        .and_then(|s| s.parse::<u16>().ok());
    let gateway_hostname = raw_fields
        .get("gatewayhostname")
        .filter(|s| !s.is_empty())
        .cloned();
    let load_balance_info = raw_fields
        .get("loadbalanceinfo")
        .filter(|s| !s.is_empty())
        .cloned();
    let alternate_shell = raw_fields
        .get("alternate shell")
        .filter(|s| !s.is_empty())
        .cloned();

    Ok(PortalRdpTarget {
        hostname,
        port,
        domain,
        username,
        desktop_width,
        desktop_height,
        gateway_hostname,
        load_balance_info,
        alternate_shell,
        raw_fields,
    })
}

/// Parse 4A / UGate / Microsoft Remote Desktop `rdp://` launch URIs.
/// Supports both:
/// - Microsoft URI format: `rdp://full%20address=s:10.20.40.15:3389&username=s:CORP%5Cops&desktopwidth=i:1920`
/// - Standard URL format:  `rdp://ops@10.20.40.15:3389?domain=CORP&width=1920&height=1080`
pub fn parse_rdp_uri(raw: &str) -> Result<PortalRdpTarget> {
    let trimmed = raw
        .trim()
        .strip_prefix("-url")
        .map(str::trim)
        .unwrap_or(raw.trim())
        .trim_matches('"');

    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("rdp://") {
        bail!("unsupported RDP URI scheme (expected rdp://): {trimmed}");
    }

    let after_scheme = &trimmed[6..];
    // Microsoft `rdp://full%20address=s:...&...` style
    if after_scheme.contains("=s:") || after_scheme.contains("=i:") {
        let mut rdp_lines = Vec::new();
        for pair in after_scheme.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let decoded_k = percent_decode(k);
                let decoded_v = percent_decode(v);
                rdp_lines.push(format!("{decoded_k}:{decoded_v}"));
            }
        }
        return parse_rdp_file(&rdp_lines.join("\n"));
    }

    // Standard URL style `rdp://user@host:3389?domain=CORP`
    let parsed = Url::parse(trimmed).with_context(|| format!("invalid rdp:// URI: {trimmed}"))?;
    let hostname = parsed
        .host_str()
        .context("missing hostname in rdp:// URI")?
        .to_string();
    let port = parsed.port().unwrap_or(3389);

    let mut raw_fields = BTreeMap::new();
    for (k, v) in parsed.query_pairs() {
        raw_fields.insert(k.to_ascii_lowercase(), v.to_string());
    }

    let explicit_domain = raw_fields.get("domain").cloned();
    let raw_user = if !parsed.username().is_empty() {
        Some(percent_decode(parsed.username()))
    } else {
        raw_fields.get("username").cloned()
    };

    let (domain, username) = match raw_user {
        Some(u) => {
            let (d, usr) = split_domain_user(&u, explicit_domain);
            (d, Some(usr))
        }
        None => (explicit_domain, None),
    };

    let desktop_width = raw_fields
        .get("width")
        .or_else(|| raw_fields.get("desktopwidth"))
        .and_then(|s| s.parse::<u16>().ok());
    let desktop_height = raw_fields
        .get("height")
        .or_else(|| raw_fields.get("desktopheight"))
        .and_then(|s| s.parse::<u16>().ok());

    Ok(PortalRdpTarget {
        hostname,
        port,
        domain,
        username,
        desktop_width,
        desktop_height,
        gateway_hostname: raw_fields.get("gateway").cloned(),
        load_balance_info: raw_fields.get("loadbalanceinfo").cloned(),
        alternate_shell: raw_fields.get("shell").cloned(),
        raw_fields,
    })
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
