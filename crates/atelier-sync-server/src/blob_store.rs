//! Object storage abstraction supporting:
//! 1. `LocalBlobStore`: zero-dependency local filesystem storage with HMAC-signed pre-signed URLs
//!    served at `/v1/blob-io/{token}` (identical protocol to S3 pre-signed URLs).
//! 2. `S3BlobStore`: pure-Rust AWS Signature V4 pre-signed PUT/GET/DELETE client compatible with
//!    AWS S3, Cloudflare R2, MinIO, and Aliyun OSS (zero AWS SDK / zero OpenSSL / zero `aws-lc-rs`),
//!    with optional S3 Object Lock headers for L3 immutable audit segments.

use crate::config::ObjectStoreConfig;
use crate::error::{AppError, AppResult};
use atelier_sync_proto::{constant_time_eq, sha256_bytes};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignedOp {
    Put,
    Get,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalSignedToken {
    pub op: SignedOp,
    pub key: String,
    pub max_bytes: u64,
    pub exp: i64,
}

#[derive(Clone)]
pub enum BlobStore {
    Local(LocalBlobStore),
    S3(S3BlobStore),
}

impl BlobStore {
    pub fn from_config(
        cfg: &ObjectStoreConfig,
        public_base_url: String,
        signing_secret: Vec<u8>,
    ) -> AppResult<Self> {
        match cfg {
            ObjectStoreConfig::Local { root_dir } => {
                std::fs::create_dir_all(root_dir).map_err(AppError::internal)?;
                Ok(Self::Local(LocalBlobStore {
                    root_dir: root_dir.clone(),
                    public_base_url: public_base_url.trim_end_matches('/').to_owned(),
                    signing_secret,
                }))
            }
            ObjectStoreConfig::S3 {
                endpoint,
                region,
                bucket,
                access_key_id,
                secret_access_key,
                force_path_style,
                object_lock_enabled,
            } => {
                let http = Client::builder()
                    .connect_timeout(Duration::from_secs(15))
                    .build()
                    .map_err(AppError::internal)?;
                Ok(Self::S3(S3BlobStore {
                    endpoint: endpoint.trim_end_matches('/').to_owned(),
                    region: region.clone(),
                    bucket: bucket.clone(),
                    access_key_id: access_key_id.clone(),
                    secret_access_key: secret_access_key.clone(),
                    force_path_style: *force_path_style,
                    object_lock_enabled: *object_lock_enabled,
                    http,
                }))
            }
        }
    }

    pub fn presign_put(
        &self,
        storage_key: &str,
        max_bytes: u64,
        ttl_secs: u64,
        retain_until: Option<DateTime<Utc>>,
    ) -> AppResult<String> {
        match self {
            Self::Local(local) => Ok(local.presign(SignedOp::Put, storage_key, max_bytes, ttl_secs)),
            Self::S3(s3) => s3.presign_url("PUT", storage_key, ttl_secs, retain_until),
        }
    }

    pub fn presign_get(&self, storage_key: &str, ttl_secs: u64) -> AppResult<String> {
        match self {
            Self::Local(local) => Ok(local.presign(SignedOp::Get, storage_key, 0, ttl_secs)),
            Self::S3(s3) => s3.presign_url("GET", storage_key, ttl_secs, None),
        }
    }

    pub async fn verify_exists_and_digest(
        &self,
        storage_key: &str,
        expected_size: i64,
        expected_sha256: &[u8],
    ) -> AppResult<()> {
        match self {
            Self::Local(local) => {
                let path = local.resolve_safe_path(storage_key)?;
                let data = tokio::fs::read(&path)
                    .await
                    .map_err(|_| AppError::bad_request("blob has not been uploaded yet"))?;
                if data.len() as i64 != expected_size {
                    return Err(AppError::bad_request(format!(
                        "uploaded blob size mismatch: got {}, expected {}",
                        data.len(),
                        expected_size
                    )));
                }
                let actual = sha256_bytes(&data);
                if !constant_time_eq(&actual, expected_sha256) {
                    return Err(AppError::bad_request("uploaded blob sha256 mismatch"));
                }
                Ok(())
            }
            Self::S3(s3) => s3.head_verify(storage_key, expected_size).await,
        }
    }

    pub async fn delete_object(&self, storage_key: &str) -> AppResult<()> {
        match self {
            Self::Local(local) => {
                let path = local.resolve_safe_path(storage_key)?;
                match tokio::fs::remove_file(&path).await {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(AppError::internal(e)),
                }
            }
            Self::S3(s3) => s3.delete_object(storage_key).await,
        }
    }

    pub fn as_local(&self) -> Option<&LocalBlobStore> {
        match self {
            Self::Local(l) => Some(l),
            Self::S3(_) => None,
        }
    }
}

#[derive(Clone)]
pub struct LocalBlobStore {
    root_dir: PathBuf,
    public_base_url: String,
    signing_secret: Vec<u8>,
}

impl LocalBlobStore {
    fn sign_token(&self, tok: &LocalSignedToken) -> String {
        let payload = serde_json::to_vec(tok).expect("serialize local blob token");
        let payload_b64 = B64URL.encode(payload);
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.signing_secret).expect("HMAC");
        mac.update(b"atelier:local-blob:v1|");
        mac.update(payload_b64.as_bytes());
        let sig_b64 = B64URL.encode(mac.finalize().into_bytes());
        format!("{payload_b64}.{sig_b64}")
    }

    pub fn verify_token(&self, raw_token: &str, expected_op: SignedOp) -> AppResult<LocalSignedToken> {
        let Some((payload_b64, sig_b64)) = raw_token.split_once('.') else {
            return Err(AppError::unauthorized("invalid blob token"));
        };
        let given_sig = B64URL
            .decode(sig_b64)
            .map_err(|_| AppError::unauthorized("invalid blob signature"))?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.signing_secret)
            .map_err(AppError::internal)?;
        mac.update(b"atelier:local-blob:v1|");
        mac.update(payload_b64.as_bytes());
        let expected_sig = mac.finalize().into_bytes();
        if !constant_time_eq(&given_sig, &expected_sig) {
            return Err(AppError::unauthorized("blob token signature mismatch"));
        }
        let payload_raw = B64URL
            .decode(payload_b64)
            .map_err(|_| AppError::unauthorized("corrupted blob token"))?;
        let tok: LocalSignedToken = serde_json::from_slice(&payload_raw)
            .map_err(|_| AppError::unauthorized("invalid blob token payload"))?;
        if tok.op != expected_op {
            return Err(AppError::forbidden("blob token operation mismatch"));
        }
        if tok.exp < Utc::now().timestamp() {
            return Err(AppError::unauthorized("blob pre-signed URL expired"));
        }
        Ok(tok)
    }

    fn presign(&self, op: SignedOp, storage_key: &str, max_bytes: u64, ttl_secs: u64) -> String {
        let tok = LocalSignedToken {
            op,
            key: storage_key.to_owned(),
            max_bytes,
            exp: Utc::now().timestamp() + ttl_secs as i64,
        };
        let signed = self.sign_token(&tok);
        format!("{}/v1/blob-io/{signed}", self.public_base_url)
    }

    pub fn resolve_safe_path(&self, storage_key: &str) -> AppResult<PathBuf> {
        let rel = Path::new(storage_key);
        if rel.is_absolute() {
            return Err(AppError::bad_request("absolute blob key rejected"));
        }
        let mut clean = self.root_dir.clone();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => clean.push(seg),
                _ => return Err(AppError::bad_request("path traversal in blob key rejected")),
            }
        }
        Ok(clean)
    }

    pub async fn write_bytes(&self, storage_key: &str, bytes: &[u8]) -> AppResult<()> {
        let target = self.resolve_safe_path(storage_key)?;
        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(AppError::internal)?;
        }
        let tmp = target.with_extension("uploading");
        tokio::fs::write(&tmp, bytes)
            .await
            .map_err(AppError::internal)?;
        tokio::fs::rename(&tmp, &target)
            .await
            .map_err(AppError::internal)?;
        Ok(())
    }

    pub async fn read_bytes(&self, storage_key: &str) -> AppResult<Vec<u8>> {
        let target = self.resolve_safe_path(storage_key)?;
        tokio::fs::read(&target)
            .await
            .map_err(|_| AppError::not_found("blob not found"))
    }
}

#[derive(Clone)]
pub struct S3BlobStore {
    endpoint: String,
    region: String,
    bucket: String,
    access_key_id: String,
    secret_access_key: String,
    force_path_style: bool,
    object_lock_enabled: bool,
    http: Client,
}

impl S3BlobStore {
    fn host_and_canonical_uri(&self, storage_key: &str) -> AppResult<(String, String, String)> {
        let parsed = reqwest::Url::parse(&self.endpoint)
            .map_err(|e| AppError::internal(format!("invalid S3 endpoint: {e}")))?;
        let scheme = parsed.scheme();
        let host = parsed
            .host_str()
            .ok_or_else(|| AppError::internal("S3 endpoint missing host"))?;
        let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
        let encoded_key = aws_uri_encode_path(storage_key);
        if self.force_path_style {
            let host_header = format!("{host}{port_part}");
            let uri = format!("/{}/{encoded_key}", aws_uri_encode_segment(&self.bucket));
            let base = format!("{scheme}://{host_header}");
            Ok((base, host_header, uri))
        } else {
            let host_header = format!("{}.{host}{port_part}", self.bucket);
            let uri = format!("/{encoded_key}");
            let base = format!("{scheme}://{host_header}");
            Ok((base, host_header, uri))
        }
    }

    /// Generates an AWS Signature Version 4 pre-signed URL for PUT or GET.
    pub fn presign_url(
        &self,
        method: &str,
        storage_key: &str,
        ttl_secs: u64,
        retain_until: Option<DateTime<Utc>>,
    ) -> AppResult<String> {
        let now = Utc::now();
        self.presign_url_at(method, storage_key, ttl_secs, retain_until, now)
    }

    pub fn presign_url_at(
        &self,
        method: &str,
        storage_key: &str,
        ttl_secs: u64,
        retain_until: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> AppResult<String> {
        let (base_url, host_header, canonical_uri) = self.host_and_canonical_uri(storage_key)?;
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);
        let credential = format!("{}/{credential_scope}", self.access_key_id);

        let mut query_params: Vec<(String, String)> = vec![
            ("X-Amz-Algorithm".into(), "AWS4-HMAC-SHA256".into()),
            ("X-Amz-Credential".into(), credential),
            ("X-Amz-Date".into(), amz_date.clone()),
            ("X-Amz-Expires".into(), ttl_secs.clamp(1, 604800).to_string()),
            ("X-Amz-SignedHeaders".into(), "host".into()),
        ];
        if method == "PUT"
            && self.object_lock_enabled
            && let Some(until) = retain_until
        {
            query_params.push(("x-amz-object-lock-mode".into(), "GOVERNANCE".into()));
            query_params.push((
                "x-amz-object-lock-retain-until-date".into(),
                until.to_rfc3339(),
            ));
        }
        query_params.sort_by(|a, b| a.0.cmp(&b.0));

        let canonical_query = query_params
            .iter()
            .map(|(k, v)| format!("{}={}", aws_uri_encode_segment(k), aws_uri_encode_segment(v)))
            .collect::<Vec<_>>()
            .join("&");

        let canonical_headers = format!("host:{host_header}\n");
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\nhost\nUNSIGNED-PAYLOAD"
        );
        let req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
        let string_to_sign =
            format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{req_hash}");

        let sig = sigv4_sign(&self.secret_access_key, &date_stamp, &self.region, "s3", &string_to_sign);
        Ok(format!(
            "{base_url}{canonical_uri}?{canonical_query}&X-Amz-Signature={sig}"
        ))
    }

    async fn head_verify(&self, storage_key: &str, expected_size: i64) -> AppResult<()> {
        let url = self.presign_url("HEAD", storage_key, 120, None)?;
        let resp = self
            .http
            .head(&url)
            .send()
            .await
            .map_err(|e| AppError::internal(format!("S3 HEAD failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(AppError::bad_request("S3 blob does not exist"));
        }
        if let Some(len) = resp.content_length()
            && len as i64 != expected_size
        {
            return Err(AppError::bad_request("S3 blob size mismatch"));
        }
        Ok(())
    }

    async fn delete_object(&self, storage_key: &str) -> AppResult<()> {
        let url = self.presign_url("DELETE", storage_key, 120, None)?;
        let resp = self
            .http
            .delete(&url)
            .send()
            .await
            .map_err(|e| AppError::internal(format!("S3 DELETE failed: {e}")))?;
        if resp.status().is_success() || resp.status().as_u16() == 404 {
            Ok(())
        } else {
            Err(AppError::internal(format!(
                "S3 DELETE returned status {}",
                resp.status()
            )))
        }
    }
}

fn hmac_bytes(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC key");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn sigv4_sign(secret: &str, date_stamp: &str, region: &str, service: &str, string_to_sign: &str) -> String {
    let k_secret = format!("AWS4{secret}");
    let k_date = hmac_bytes(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_bytes(&k_date, region.as_bytes());
    let k_service = hmac_bytes(&k_region, service.as_bytes());
    let k_signing = hmac_bytes(&k_service, b"aws4_request");
    hex::encode(hmac_bytes(&k_signing, string_to_sign.as_bytes()))
}

fn aws_uri_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn aws_uri_encode_path(path: &str) -> String {
    path.trim_start_matches('/')
        .split('/')
        .map(aws_uri_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn s3_sigv4_presign_matches_aws_reference_vector() {
        // AWS Signature V4 official GET presign test vector (examplebucket/test.txt).
        let store = S3BlobStore {
            endpoint: "https://s3.amazonaws.com".into(),
            region: "us-east-1".into(),
            bucket: "examplebucket".into(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            force_path_style: false,
            object_lock_enabled: false,
            http: Client::new(),
        };
        let dt = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
        let url = store
            .presign_url_at("GET", "test.txt", 86400, None, dt)
            .unwrap();
        assert!(url.contains(
            "X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
        ));
    }

    #[test]
    fn local_blob_store_blocks_path_traversal() {
        let dir = std::env::temp_dir().join(format!("atelier-blob-t-{}", uuid::Uuid::new_v4()));
        let local = LocalBlobStore {
            root_dir: dir.clone(),
            public_base_url: "http://127.0.0.1:8787".into(),
            signing_secret: b"0123456789abcdef0123456789abcdef".to_vec(),
        };
        assert!(local.resolve_safe_path("../escape").is_err());
        assert!(local.resolve_safe_path("/etc/passwd").is_err());
        assert!(local.resolve_safe_path("scopes/abc/chunk1").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
