#![forbid(unsafe_code)]
use anyhow::Result;
use sentinel_core::{FeedConfig, FeedFormat, IntelConfig};
use sentinel_intel::IntelWorker;
#[tokio::main]
async fn main() -> Result<()> {
    let directory = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/private/tmp/sentineld-live-feed-validation".into());
    let config = IntelConfig {
        enabled: true,
        max_total_entries: 200_000,
        feeds: vec![
            FeedConfig::default(),
            FeedConfig {
                name: "blocklist-de-ssh".into(),
                url: "https://lists.blocklist.de/lists/ssh.txt".into(),
                format: FeedFormat::IpText,
                interval_secs: 1800,
                ttl_secs: 7200,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let (_, mut worker) = IntelWorker::open(&config, &[], std::path::Path::new(&directory))?;
    let update = worker.refresh_due(sentinel_core::unix_ms()).await?;
    println!(
        "{}",
        serde_json::to_string_pretty(
            &serde_json::json!({"feeds":update.feeds,"kernel_entries":update.kernel_entries.len()})
        )?
    );
    Ok(())
}
