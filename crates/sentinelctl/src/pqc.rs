use anyhow::{Context, Result};
use sentinel_pqc::{assess, identify, inventory, REVISION, SCOPE, STANDARDS};
use sentinel_pqc::{cbom, materials};
use serde_json::json;
use std::io::Read;
use std::path::PathBuf;

#[derive(clap::Subcommand)]
pub enum Command {
    /// List built-in NIST standards and parameter sets.
    Standards,
    /// List declarations with file and line evidence.
    Inventory(Inputs),
    /// Explain each match and recommend follow-up.
    Assess(Inputs),
    /// Score local declarations. Defaults to discovery when no inputs are given.
    Readiness(Inputs),
    /// Export CycloneDX 1.6 JSON.
    Cbom(Inputs),
}

#[derive(clap::Args)]
pub struct Inputs {
    /// Include common local SSH, web server, OpenVPN and OpenSSL configurations.
    #[arg(long)]
    discover: bool,
    /// SSH or TLS config file. Repeatable.
    #[arg(long)]
    config: Vec<PathBuf>,
    /// Explicit algorithm identifier. Repeatable.
    #[arg(long)]
    algorithm: Vec<String>,
    /// Public X.509 PEM bundle or DER file. Repeatable.
    #[arg(long)]
    cert: Vec<PathBuf>,
    /// Read the last fleet hub TLS observation from a local Sentinel report.
    #[arg(long)]
    report: Option<PathBuf>,
    /// Include providers reported by the system OpenSSL CLI.
    #[arg(long)]
    providers: bool,
}

pub fn run(command: Command) -> Result<()> {
    let mut report = json!({"registry_revision":REVISION,"scope":SCOPE,"schema_version":1});
    let export = matches!(command, Command::Cbom(_));
    let scoring = matches!(command, Command::Readiness(_));
    let assessment = matches!(command, Command::Assess(_));
    match command {
        Command::Standards => report["standards"] = json!(STANDARDS),
        Command::Inventory(mut args)
        | Command::Assess(mut args)
        | Command::Readiness(mut args)
        | Command::Cbom(mut args) => {
            if !args.discover
                && args.config.is_empty()
                && args.algorithm.is_empty()
                && args.cert.is_empty()
                && args.report.is_none()
                && !args.providers
            {
                if scoring || export {
                    args.discover = true;
                } else {
                    args.config.push("/etc/ssh/sshd_config".into());
                }
            }
            let mut inventory_data = if args.discover && !scoring {
                materials::discover(&[])
            } else {
                materials::Materials::default()
            };
            if args.providers && (!args.discover || scoring) {
                inventory_data.openssl_providers = materials::providers()?;
            }
            for path in args.cert {
                inventory_data.certificates.extend(
                    materials::certificates(&path)
                        .with_context(|| format!("reading {}", path.display()))?,
                );
            }
            let tls = if let Some(path) = args.report {
                let mut data = Vec::new();
                std::fs::File::open(path)?
                    .take(16 * 1024 * 1024 + 1)
                    .read_to_end(&mut data)?;
                anyhow::ensure!(data.len() <= 16 * 1024 * 1024, "report exceeds 16 MiB");
                let mut snapshot: serde_json::Value = serde_json::from_slice(&data)?;
                let evidence = snapshot
                    .pointer_mut("/components/fleet_tls")
                    .context("report has no fleet TLS evidence")?
                    .take();
                Some(
                    serde_json::from_value::<cbom::Tls>(evidence)
                        .context("missing or malformed fleet TLS observation")?,
                )
            } else {
                None
            };
            let discovery = if args.discover {
                sentinel_pqc::discover()
            } else {
                Default::default()
            };
            report["discovery_truncated"] = json!(discovery.truncated);
            let mut assets = discovery.assets;
            let mut sources: Vec<_> = discovery.sources.iter().map(|s| json!(s)).collect();
            for path in args.config {
                let found =
                    inventory(&path).with_context(|| format!("reading {}", path.display()))?;
                sources.push(json!({"path":path.display().to_string(),"declarations":found.len()}));
                assets.extend(found);
            }
            assets.extend(args.algorithm.iter().map(|x| identify(x)));
            if export {
                let incomplete =
                    discovery.truncated || discovery.sources.iter().any(|s| s.status != "read");
                println!(
                    "{}",
                    serde_json::to_string_pretty(&cbom::export(
                        &assets,
                        &inventory_data,
                        tls.as_ref(),
                        incomplete
                    ))?
                );
                return Ok(());
            }
            let additional = tls.is_some()
                || !inventory_data.certificates.is_empty()
                || !inventory_data.openssl_providers.is_empty();
            report["materials"] = json!(inventory_data);
            report["fleet_tls"] = json!(tls);
            report["sources"] = json!(sources);
            report["evidence_status"] = json!(if additional {
                "inventory_available"
            } else if assets.is_empty() {
                "no_evidence"
            } else {
                "declarations_only"
            });
            if scoring || assessment {
                report["readiness"] = json!(sentinel_pqc::readiness(&assets));
            }
            if assessment {
                report["findings"] = json!(assets.iter().map(assess).collect::<Vec<_>>());
            } else if !scoring {
                report["assets"] = json!(assets);
            }
        }
    }
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
