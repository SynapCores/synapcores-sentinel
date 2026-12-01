//! Feed authority is independent of the unprivileged detector. Only this process
//! downloads/validates its root-owned configured sources and private cache.
use anyhow::{ensure, Context, Result};
use sentinel_core::{unix_ms, Config};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub type FeedStatus = Arc<Mutex<Value>>;
pub fn new_status(enabled: bool) -> FeedStatus {
    Arc::new(Mutex::new(
        json!({"enabled":enabled,"source":"independent enforcer HTTPS/signature validation","applied":false,"generation":null,"entries":0,"feeds":[],"error":null}),
    ))
}

/// An enforcer must not trust a detector-writable config or feed cache.
pub fn prepare_authority(config_path: &Path, state: &Path) -> Result<()> {
    ensure!(
        config_path.is_absolute() && state.is_absolute(),
        "privileged configuration and cache paths must be absolute"
    );
    check_parent_chain(config_path.parent().context("configuration parent")?)?;
    let meta = fs::symlink_metadata(config_path)?;
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink() && meta.len() <= 1024 * 1024,
        "enforcer configuration must be a regular bounded file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        ensure!(
            meta.uid() == 0 && meta.permissions().mode() & 0o022 == 0,
            "enforcer configuration must be root-owned and not group/world writable"
        );
    }
    if let Ok(meta) = fs::symlink_metadata(state) {
        ensure!(
            meta.is_dir() && !meta.file_type().is_symlink(),
            "enforcer intel state must be a private directory"
        );
    } else {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(state)?;
    }
    check_parent_chain(state)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = fs::metadata(state)?;
        ensure!(
            meta.uid() == 0 && meta.permissions().mode() & 0o077 == 0,
            "enforcer intel cache must be root-owned and mode0700"
        );
    }
    Ok(())
}

/// Root ownership of a leaf is insufficient when a detector-writable parent
/// can rename it between validation and loading. Check both the named chain and
/// canonical target chain; only root-owned sticky temporary roots are writable.
fn check_parent_chain(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let canonical = path.canonicalize()?;
        for parent in path.ancestors().chain(canonical.ancestors()) {
            let meta = fs::symlink_metadata(parent)?;
            ensure!(
                meta.uid() == 0,
                "privileged path has a non-root-owned ancestor: {}",
                parent.display()
            );
            if meta.file_type().is_symlink() {
                continue;
            }
            ensure!(meta.is_dir(), "privileged parent is not a directory");
            let mode = meta.permissions().mode();
            ensure!(
                mode & 0o022 == 0 || mode & 0o1000 != 0,
                "privileged path has an unsafe writable ancestor: {}",
                parent.display()
            );
        }
    }
    Ok(())
}

pub async fn run(
    config: Config,
    protected: Vec<std::net::IpAddr>,
    state_dir: PathBuf,
    nft_path: PathBuf,
    status: FeedStatus,
    cancel: CancellationToken,
) -> Result<()> {
    let mut config = config;
    config.intel.feeds.retain(|feed| feed.kernel);
    // Bound privileged parser memory before processing any publisher response.
    config.intel.max_total_entries = config.intel.max_total_entries.min(100_000);
    for feed in &mut config.intel.feeds {
        feed.max_entries = feed.max_entries.min(100_000);
    }
    let mut allowlist = config.allowlist.clone();
    allowlist.extend(config.shared_sources.iter().copied());
    for ip in &protected {
        allowlist.push((*ip).into());
    }
    let (handle, worker) =
        sentinel_intel::IntelWorker::open(&config.intel, &allowlist, &state_dir)?;
    let (tx, mut rx) = mpsc::channel(4);
    let worker_cancel = cancel.child_token();
    let child_cancel = worker_cancel.clone();
    let mut task = tokio::spawn(worker.run(tx, child_cancel));
    let guard = crate::Guard::new(config, protected);
    let mut generation = None;
    let mut last_apply = None::<Instant>;
    let mut pending = None;
    let mut timer = tokio::time::interval(Duration::from_secs(1));
    let outcome:Result<()> = async {loop {
        tokio::select! {
            _=cancel.cancelled()=>break Ok(()),
            stopped=&mut task=>{let result=stopped.context("independent feed worker join")?;break result.and_then(|_|Err(anyhow::anyhow!("independent feed worker stopped")));},
            Some(update)=rx.recv()=>{pending=Some(update);},
            _=timer.tick()=>{
                let Some(update)=pending.take()else{continue;};
                if generation==Some(update.generation){continue;}
                if last_apply.is_some_and(|when|when.elapsed()<Duration::from_secs(30)){pending=Some(update);continue;}
                let entries=handle.kernel_entries(unix_ms()).into_iter().map(|entry|crate::KernelFeedEntry{prefix:entry.network,expires_at_ms:entry.expires_at_ms}).collect::<Vec<_>>();
                let feeds=serde_json::to_value(handle.statuses())?;
                if entries.is_empty(){*status.lock().map_err(|_|anyhow::anyhow!("feed status lock poisoned"))?=json!({"enabled":true,"source":"independent enforcer validation","applied":false,"generation":update.generation,"entries":0,"feeds":feeds,"error":"no eligible live entries; previous kernel deadlines retained"});generation=Some(update.generation);continue;}
                let result:Result<(usize,Value)>=async {
                    let now=unix_ms();let live=crate::feeds::validate_entries(&guard,&entries,now)?;
                    let coverage=crate::feeds::coverage_info(&live);
                    crate::nft(&nft_path,&crate::feeds::replacement(&live,now)).await?;
                    Ok((live.len(),coverage))
                }.await;last_apply=Some(Instant::now());
                let applied=result.is_ok();let count=result.as_ref().map(|value|value.0).unwrap_or(0);let coverage=result.as_ref().map(|value|value.1.clone()).unwrap_or(Value::Null);let error=result.err().map(|e|e.to_string());
                *status.lock().map_err(|_|anyhow::anyhow!("feed status lock poisoned"))?=json!({"enabled":true,"source":"independent enforcer validation","applied":applied,"generation":update.generation,"entries":count,"coverage":coverage,"feeds":feeds,"error":error});
                if applied {generation=Some(update.generation);}else{pending=Some(update);}
            }
        }
    }}.await;
    worker_cancel.cancel();
    if !task.is_finished() {
        let _ = task.await;
    }
    outcome
}
