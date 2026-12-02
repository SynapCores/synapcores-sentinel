#![forbid(unsafe_code)]
use anyhow::{Context, Result};
use sentinel_core::{BoundedStr, Config, Event, EventKind, Finding, HttpMeta, Service};
use sentinel_store::SynapClient;
use sentinel_triage::{triage_with_method, Incident};
#[tokio::main]
async fn main() -> Result<()> {
    let path = std::env::args()
        .nth(1)
        .context("supply a configuration file")?;
    let config = Config::load(path)?;
    let client = SynapClient::new(config.synapcores.as_ref().context("configure SynapCores")?)?;
    let mut event = Event::new(
        "triage-validation",
        Service::Http,
        EventKind::Request,
        Some("198.51.100.8".parse()?),
    );
    event.verified_src = true;
    event.http = Some(HttpMeta {
        method: BoundedStr::new("GET"),
        path: BoundedStr::new("/.env"),
        status: 404,
        user_agent: BoundedStr::new("scanner"),
        evidence: None,
    });
    event.raw=BoundedStr::new("Thirty unauthenticated error probes in thirty seconds; requests rejected. This is an isolated synthetic test.");
    let incident = Incident::new(
        event,
        Finding {
            score: 80,
            rules: vec!["http_scan".into()],
            risk: 0,
        },
    );
    let (verdict, method) = triage_with_method(&client, &config.triage, &incident).await?;
    println!(
        "{}",
        serde_json::to_string(&serde_json::json!({"verdict":verdict,"method":method}))?
    );
    Ok(())
}
