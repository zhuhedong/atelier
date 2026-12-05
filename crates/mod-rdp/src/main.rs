use anyhow::{Context, Result};
use atelier_ipc::{ENV_IPC_ENDPOINT, ENV_SESSION_TOKEN, LocalIpcClient};

#[tokio::main]
async fn main() -> Result<()> {
    mod_rdp::ensure_rustls_crypto_provider();
    let Ok(endpoint) = std::env::var(ENV_IPC_ENDPOINT) else {
        let starter = mod_rdp::RdpAssetStore::starter_assets();
        println!(
            "mod-rdp v{} (Atelier RDP Sidecar Engine)\n\
             - 已就绪能力: 纯 Rust IronRDP (TLS/CredSSP/NLA) · SHM 零拷贝脏矩形帧 · macOS Cmd->Ctrl 映射 · 4A .rdp/rdp:// 解析 · CLIPRDR/RDPDR · 本机 mstsc 兜底\n\
             - 默认示例资产: {} 台\n\
             提示：请直接双击运行同目录下的 `atelier-desktop.exe`，在左侧栏点击「RDP 桌面」即可打开图形界面进行测试。",
            env!("CARGO_PKG_VERSION"),
            starter.hosts.len()
        );
        return Ok(());
    };
    let token = std::env::var(ENV_SESSION_TOKEN).context("ATELIER_SESSION_TOKEN not set")?;

    #[cfg(not(windows))]
    tokio::spawn(async {
        use tokio::io::AsyncReadExt;
        let mut stdin = tokio::io::stdin();
        let mut buf = [0u8; 16];
        loop {
            match stdin.read(&mut buf).await {
                Ok(0) | Err(_) => std::process::exit(0),
                Ok(_) => {}
            }
        }
    });

    let stream = LocalIpcClient::connect(&endpoint).await?;
    let (reader, writer) = stream.into_split();
    mod_rdp::run_rdp_sidecar(reader, writer, token).await
}
