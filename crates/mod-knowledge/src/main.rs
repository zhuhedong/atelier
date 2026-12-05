use anyhow::{Context, Result};
use atelier_ipc::{ENV_IPC_ENDPOINT, ENV_SESSION_TOKEN, LocalIpcClient};

#[tokio::main]
async fn main() -> Result<()> {
    let endpoint = std::env::var(ENV_IPC_ENDPOINT)
        .context("ATELIER_IPC_ENDPOINT not set (mod-knowledge must be launched by Atelier Host)")?;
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
    mod_knowledge::run_knowledge_sidecar(reader, writer, token).await
}
