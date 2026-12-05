use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use russh_sftp::client::SftpSession;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

pub const MAX_REMOTE_EDIT_BYTES: u64 = 5 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZmodemTrigger {
    /// Remote sent `sz` (ZRQINIT `**\x18B00`) -> local client should receive file.
    RemoteSendFile,
    /// Remote sent `rz` (ZRINIT `**\x18B01`) -> local client should upload file.
    RemoteReceiveFile,
}

/// Detect Zmodem (`rz`/`sz`) handshake markers in raw PTY byte stream.
/// Works seamlessly through 4A bastions even when SFTP subsystem is disabled.
pub fn detect_zmodem_header(bytes: &[u8]) -> Option<ZmodemTrigger> {
    const ZRQINIT_HEX: &[u8] = b"**\x18B00";
    const ZRINIT_HEX: &[u8] = b"**\x18B01";
    const ZBIN_INIT: &[u8] = b"*\x18A\x00";
    if bytes.windows(ZRQINIT_HEX.len()).any(|w| w == ZRQINIT_HEX)
        || bytes.windows(ZBIN_INIT.len()).any(|w| w == ZBIN_INIT)
    {
        return Some(ZmodemTrigger::RemoteSendFile);
    }
    if bytes.windows(ZRINIT_HEX.len()).any(|w| w == ZRINIT_HEX) {
        return Some(ZmodemTrigger::RemoteReceiveFile);
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SftpEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub permissions: u32,
    pub modified_unix: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Queued,
    Running,
    Paused,
    Completed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferTask {
    pub id: String,
    pub direction: TransferDirection,
    pub local_path: PathBuf,
    pub remote_path: String,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub state: TransferState,
    pub error: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Default, Clone)]
pub struct TransferQueue {
    pub tasks: Vec<TransferTask>,
}

impl TransferQueue {
    pub fn enqueue(
        &mut self,
        direction: TransferDirection,
        local_path: PathBuf,
        remote_path: String,
        total_bytes: u64,
    ) -> String {
        let id = Uuid::new_v4().to_string();
        self.tasks.push(TransferTask {
            id: id.clone(),
            direction,
            local_path,
            remote_path,
            total_bytes,
            transferred_bytes: 0,
            state: TransferState::Queued,
            error: None,
            updated_at: Utc::now(),
        });
        id
    }

    pub fn update_progress(&mut self, id: &str, transferred: u64, state: TransferState) {
        if let Some(task) = self.tasks.iter_mut().find(|t| t.id == id) {
            task.transferred_bytes = transferred.min(task.total_bytes.max(transferred));
            task.state = state;
            task.updated_at = Utc::now();
        }
    }
}

/// Safe remote config file editing tracker (< 5 MiB guard + mtime optimistic lock).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteEditHandle {
    pub remote_path: String,
    pub original_mtime_unix: u64,
    pub size_bytes: u64,
    pub content: String,
}

impl RemoteEditHandle {
    pub fn validate_size(size_bytes: u64) -> Result<()> {
        if size_bytes > MAX_REMOTE_EDIT_BYTES {
            bail!(
                "remote file exceeds 5 MiB direct-edit limit ({} bytes); download via dual-pane SFTP instead",
                size_bytes
            );
        }
        Ok(())
    }

    pub fn verify_mtime_unchanged(&self, current_mtime_unix: u64) -> Result<()> {
        if current_mtime_unix != self.original_mtime_unix {
            bail!(
                "remote file {} changed on server (mtime {} -> {}); refresh before overwriting",
                self.remote_path,
                self.original_mtime_unix,
                current_mtime_unix
            );
        }
        Ok(())
    }
}

/// Async SFTP client backed by `russh-sftp` over any SSH subsystem channel stream.
pub struct SftpRemoteClient {
    session: SftpSession,
}

impl SftpRemoteClient {
    pub async fn from_stream<S>(stream: S) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let session = SftpSession::new(stream)
            .await
            .context("initialize russh-sftp session")?;
        Ok(Self { session })
    }

    pub async fn list_dir(&self, remote_dir: &str) -> Result<Vec<SftpEntry>> {
        let dir = self
            .session
            .read_dir(remote_dir)
            .await
            .with_context(|| format!("sftp read_dir {remote_dir}"))?;
        let mut entries = Vec::new();
        for item in dir {
            let name = item.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let meta = item.metadata();
            let path = if remote_dir.ends_with('/') {
                format!("{remote_dir}{name}")
            } else {
                format!("{remote_dir}/{name}")
            };
            entries.push(SftpEntry {
                name,
                path,
                is_dir: meta.is_dir(),
                size_bytes: meta.size.unwrap_or(0),
                permissions: meta.permissions.unwrap_or(0o644),
                modified_unix: meta.mtime.unwrap_or(0) as u64,
            });
        }
        entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        Ok(entries)
    }

    pub async fn open_text_for_edit(&self, remote_path: &str) -> Result<RemoteEditHandle> {
        let meta = self
            .session
            .metadata(remote_path)
            .await
            .with_context(|| format!("sftp stat {remote_path}"))?;
        let size = meta.size.unwrap_or(0);
        RemoteEditHandle::validate_size(size)?;
        let mut file = self.session.open(remote_path).await?;
        let mut buf = Vec::with_capacity(size as usize);
        file.read_to_end(&mut buf).await?;
        let content = String::from_utf8(buf)
            .with_context(|| format!("remote file {remote_path} is not UTF-8 text"))?;
        Ok(RemoteEditHandle {
            remote_path: remote_path.to_string(),
            original_mtime_unix: meta.mtime.unwrap_or(0) as u64,
            size_bytes: size,
            content,
        })
    }

    pub async fn save_edited_text(&self, handle: &RemoteEditHandle, new_text: &str) -> Result<()> {
        let meta = self.session.metadata(&handle.remote_path).await?;
        handle.verify_mtime_unchanged(meta.mtime.unwrap_or(0) as u64)?;
        let tmp_path = format!("{}.atelier.tmp", handle.remote_path);
        let mut file = self.session.create(&tmp_path).await?;
        file.write_all(new_text.as_bytes()).await?;
        file.flush().await?;
        drop(file);
        let _ = self.session.remove_file(&handle.remote_path).await;
        self.session.rename(&tmp_path, &handle.remote_path).await?;
        Ok(())
    }
}
