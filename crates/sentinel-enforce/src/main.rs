#![forbid(unsafe_code)]
use anyhow::{ensure, Result};
use clap::Parser;
use sentinel_core::{Config, Mode};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Privileged single-address nftables enforcer; no unblock protocol")]
struct Args {
    #[arg(long, default_value = "/etc/sentineld/config.toml")]
    config: PathBuf,
    #[arg(long)]
    allowed_uid: u32,
    #[arg(long, default_value = "/usr/sbin/nft")]
    nft_path: PathBuf,
    #[arg(long, default_value = "/usr/sbin/ip")]
    ip_path: PathBuf,
    #[arg(long, default_value = "/var/lib/sentinel-enforcer")]
    intel_state_dir: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let args = Args::parse();
    sentinel_enforce::authority::prepare_authority(&args.config, &args.intel_state_dir)?;
    let config = Config::load(&args.config)?;
    if config.intel.enabled {
        sentinel_intel::validate_config(&config.intel)?;
    }
    ensure!(
        config.mode == Mode::Enforce,
        "enforcer requires mode=enforce"
    );
    ensure!(cfg!(target_os = "linux"), "enforcement requires Linux");
    ensure!(
        args.nft_path.is_absolute() && args.ip_path.is_absolute(),
        "tool paths must be absolute"
    );
    let protected = sentinel_enforce::host_protection(&args.ip_path).await?;
    sentinel_enforce::initialize(&args.nft_path).await?;
    let cancel = tokio_util::sync::CancellationToken::new();
    let signal = cancel.clone();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("SIGTERM registration");
            tokio::select! { _=tokio::signal::ctrl_c()=>{}, _=term.recv()=>{} }
        }
        signal.cancel();
    });
    let feed_status = sentinel_enforce::authority::new_status(config.intel.enabled);
    let feed_task = if config.intel.enabled {
        let cfg = config.clone();
        let protected = protected.clone();
        let dir = args.intel_state_dir;
        let nft = args.nft_path.clone();
        let status = feed_status.clone();
        let stop = cancel.clone();
        Some(tokio::spawn(async move {
            if let Err(error) = sentinel_enforce::authority::run(
                cfg,
                protected,
                dir,
                nft,
                status.clone(),
                stop.clone(),
            )
            .await
            {
                tracing::error!(%error,"independent feed updater failed; single-IP enforcement remains active");
                if let Ok(mut current) = status.lock() {
                    current["applied"] = false.into();
                    current["error"] = error.to_string().into();
                }
            }
        }))
    } else {
        None
    };
    let result = sentinel_enforce::serve_with_status(
        config,
        args.allowed_uid,
        &args.nft_path,
        protected,
        feed_status,
        cancel.clone(),
    )
    .await;
    cancel.cancel();
    if let Some(task) = feed_task {
        task.await?;
    }
    result
}
