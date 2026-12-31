//! Local task observation is explicitly selected at launch, never by a tool.
//! Missing observations cannot prevent ordinary work or authorize new actions.
use crate::{cli::TaskAction, server::ServerRuntimeConfig};
use anyhow::Result;
use cc_storage::EntryStatus;
use std::{path::Path, sync::Arc};

pub trait Observer: Send + Sync {
    fn begin(
        &self,
        origin: &Path,
        session: &str,
        client: &str,
        name: &str,
        args: &serde_json::Value,
    ) -> Result<String>;
    fn finish(
        &self,
        id: &str,
        status: EntryStatus,
        ledger_hash: Option<String>,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<()>;
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{attach, run};

#[cfg(not(target_os = "linux"))]
pub fn attach(_: &str, _: &ServerRuntimeConfig) -> Result<Arc<dyn Observer>> {
    anyhow::bail!("Task observation requires Linux with openat2. Use Linux or WSL2.")
}
#[cfg(not(target_os = "linux"))]
pub fn run(_: TaskAction) -> Result<()> {
    anyhow::bail!("Task observation requires Linux with openat2. Use Linux or WSL2.")
}
