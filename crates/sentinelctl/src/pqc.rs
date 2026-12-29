use anyhow::{Context, Result};
use sentinel_pqc::{assess, identify, inventory_with_references, REVISION, SCOPE, STANDARDS};
use sentinel_pqc::{cbom, materials};
use serde_json::json;
use std::io::Read;
use std::path::PathBuf;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Query live fleet evidence over the admin mTLS channel.
    Fleet {
        #[arg(long, requires = "public_key")]
        output: Option<PathBuf>,
        #[arg(long)]
        public_key: Option<PathBuf>,
        #[arg(long)]
        config: PathBuf,
    },
    /// Plan a managed SSH or TLS drop-in. Apply requires the exact plan ID.
    Remediate {
        #[arg(long,default_value="sshd",value_parser=["sshd","nginx","openssl"])]
        service: String,
        #[arg(long)]
        ca: Option<PathBuf>,
        #[arg(long)]
        server_name: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        #[arg(long,requires_all=["approve","key"])]
        apply: bool,
        #[arg(long, requires = "apply")]
        approve: Option<String>,
        #[arg(long, requires = "apply")]
        key: Option<PathBuf>,
    },
    /// Restore incomplete signed transactions after an interruption.
    Recover {
        #[arg(long)]
        key: PathBuf,
    },
    /// Restore the previous configuration using a signed plan.
    Rollback {
        id: String,
        #[arg(long)]
        key: PathBuf,
    },

    /// Inspect the effective fleet policy or strict defaults.
    Policy {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Opt in to a single managed loopback handshake.
    Probe {
        #[arg(long)]
        service: String,
        #[arg(long)]
        address: std::net::SocketAddr,
        #[arg(long)]
        protocol: String,
        #[arg(long)]
        server_name: Option<String>,
        #[arg(long)]
        ca: Option<PathBuf>,
        #[arg(long)]
        declaration: Option<PathBuf>,
    },
    /// Sign or verify an exact artifact with a separately trusted public key.
    Attest {
        #[command(subcommand)]
        command: Attest,
    },

    /// List built-in NIST standards and parameter sets.
    Standards,
    /// List declarations with file and line evidence.
    Inventory(Inputs),
    /// Explain each match and recommend follow-up.
    Assess(Inputs),
    /// Score observed fleet transport and count declarations. Defaults to discovery when no inputs are given.
    Readiness(Inputs),
    /// Export CycloneDX 1.6 JSON.
    Cbom(Inputs),
}

#[derive(clap::Args)]
pub struct Inputs {
    /// Include common local SSH, web server, OpenVPN and OpenSSL configurations.
    #[arg(long)]
    discover: bool,
    /// Write a new private file with a detached .sig sidecar.
    #[arg(long, requires = "signing_key")]
    output: Option<PathBuf>,
    #[arg(long)]
    signing_key: Option<PathBuf>,
    /// Read bounded .conf files from this directory.
    #[arg(long)]
    include_dir: Vec<PathBuf>,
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
    /// Verify the imported report against this pinned ML-DSA public key.
    #[arg(long, requires = "report")]
    report_public_key: Option<PathBuf>,
    /// Include providers reported by the system OpenSSL CLI.
    #[arg(long)]
    providers: bool,
}

#[derive(clap::Subcommand)]
pub enum Attest {
    Inline {
        file: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
    /// Verify each journal record and compare an independently saved head.
    Journal {
        file: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
        #[arg(long)]
        previous: Option<String>,
    },
    /// Verify a signed remediation record without access to a private key.
    Record {
        file: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },

    Generate {
        key: PathBuf,
    },
    Sign {
        file: PathBuf,
        #[arg(long)]
        key: PathBuf,
    },
    Verify {
        file: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
}

fn sidecar(path: &std::path::Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".sig");
    p.into()
}
fn emit(value: &serde_json::Value, output: Option<(PathBuf, PathBuf)>) -> Result<()> {
    use sentinel_crypto::evidence::{write_new, Signer};
    if let Some((path, key)) = output {
        let bytes = serde_json::to_vec_pretty(value)?;
        let sig = Signer::load(&key)?.sign(&bytes)?;
        anyhow::ensure!(!sidecar(&path).try_exists()?, "signature already exists");
        write_new(&path, &bytes)?;
        write_new(&sidecar(&path), &serde_json::to_vec(&sig)?)?;
    } else {
        println!("{}", serde_json::to_string_pretty(value)?);
    }
    Ok(())
}
fn attest(command: Attest) -> Result<()> {
    use sentinel_crypto::evidence::{verify, write_new, Signer};
    match command {
        Attest::Inline { file, public_key } => {
            sentinel_crypto::evidence::verify_inline(
                serde_json::from_slice(&std::fs::read(file)?)?,
                std::fs::read_to_string(public_key)?.trim(),
            )?;
            println!("Verified inline ML-DSA-65 signature");
        }
        Attest::Journal {
            file,
            public_key,
            previous,
        } => {
            return emit(
                &sentinel_crypto::evidence::checkpoint(
                    &file,
                    std::fs::read_to_string(public_key)?.trim(),
                    previous.as_deref(),
                )?,
                None,
            )
        }
        Attest::Record { file, public_key } => {
            let row: serde_json::Value = serde_json::from_slice(&std::fs::read(file)?)?;
            let payload = row["payload"].as_str().context("missing signed record")?;
            verify(
                payload.as_bytes(),
                &serde_json::from_value(row["signature"].clone())?,
                std::fs::read_to_string(public_key)?.trim(),
            )?;
            return emit(&serde_json::from_str(payload)?, None);
        }
        Attest::Generate { key } => println!("{}", Signer::generate(&key)?),
        Attest::Sign { file, key } => {
            let sig = Signer::load(&key)?.sign(&std::fs::read(&file)?)?;
            write_new(&sidecar(&file), &serde_json::to_vec(&sig)?)?;
        }
        Attest::Verify { file, public_key } => {
            verify(
                &std::fs::read(&file)?,
                &serde_json::from_slice(&std::fs::read(sidecar(&file))?)?,
                std::fs::read_to_string(public_key)?.trim(),
            )?;
            println!("Verified ML-DSA-65 signature");
        }
    }
    Ok(())
}
pub async fn run(command: Command) -> Result<()> {
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let mut output = None;
    let mut inline_key = None;
    let mut report = json!({"registry_revision":REVISION,"scope":SCOPE,"schema_version":1});
    let export = matches!(command, Command::Cbom(_));
    let scoring = matches!(command, Command::Readiness(_));
    let assessment = matches!(command, Command::Assess(_));
    match command {
        Command::Fleet {
            config,
            public_key,
            output,
        } => {
            let config = sentinel_core::Config::load(config)?;
            let mut report = sentinel_fleet::FleetClient::new(&config.fleet)?
                .pqc()
                .await?;
            if let Some(trust) = public_key {
                let sig = report
                    .as_object_mut()
                    .and_then(|o| o.remove("signature"))
                    .context("unsigned hub report")?;
                let bytes = serde_json::to_vec(&report)?;
                sentinel_crypto::evidence::verify(
                    &bytes,
                    &serde_json::from_value(sig.clone())?,
                    std::fs::read_to_string(trust)?.trim(),
                )?;
                if let Some(path) = output {
                    use sentinel_crypto::evidence::write_new;
                    anyhow::ensure!(!sidecar(&path).try_exists()?, "signature exists");
                    write_new(&path, &bytes)?;
                    return write_new(&sidecar(&path), &serde_json::to_vec(&sig)?);
                }
                report["signature"] = sig;
            }
            return emit(&report, None);
        }
        Command::Remediate {
            port,
            service,
            ca,
            server_name,
            apply,
            approve,
            key,
            ..
        } => {
            if service != "sshd" {
                use sentinel_enforce::remediation::tls;
                let plan = tls::plan(
                    service,
                    port.context("--port required")?,
                    ca.context("--ca required")?,
                    server_name.context("--server-name required")?,
                )?;
                let result = if apply {
                    tls::apply(
                        &plan,
                        approve.as_deref().context("approval required")?,
                        key.as_deref().context("key required")?,
                    )?
                } else {
                    plan
                };
                return emit(&result, None);
            }
            anyhow::ensure!(
                ca.is_none() && server_name.is_none(),
                "TLS options require a TLS service"
            );
            let port = port.unwrap_or(22);
            let result = if apply {
                sentinel_enforce::remediation::apply(
                    port,
                    approve.as_deref().context("approval required")?,
                    key.as_deref().context("key required")?,
                )
                .await?
            } else {
                sentinel_enforce::remediation::plan(port).await?
            };
            return emit(&result, None);
        }
        Command::Recover { key } => {
            return emit(&sentinel_enforce::remediation::recover(&key).await?, None)
        }
        Command::Rollback { id, key } => {
            return emit(
                &sentinel_enforce::remediation::rollback(&id, &key).await?,
                None,
            )
        }
        Command::Attest { command } => return attest(command),
        Command::Policy { config } => {
            let policy = if let Some(path) = config {
                let cfg = sentinel_core::Config::load(path)?;
                if cfg.fleet.policy_sync.is_some() {
                    return emit(
                        &sentinel_fleet::policy::inspect(&cfg.fleet, &cfg.state_dir)?,
                        None,
                    );
                }
                cfg.fleet.pqc
            } else {
                sentinel_crypto::Policy::default()
            };
            policy.provider()?;
            return emit(
                &json!({"policy":policy,"backend":sentinel_crypto::BACKEND,"protocol":"TLS1.3"}),
                None,
            );
        }
        Command::Probe {
            service,
            address,
            protocol,
            server_name,
            ca,
            declaration,
        } => {
            let probe = sentinel_pqc::probe::Listener {
                service,
                address,
                protocol,
                server_name,
                ca,
                declaration,
            };
            let mut obs = probe.observe()?;
            obs["listener_pids"] = json!(sentinel_pqc::services::Services::local().owners(address));
            return emit(&obs, None);
        }
        Command::Standards => report["standards"] = json!(STANDARDS),
        Command::Inventory(mut args)
        | Command::Assess(mut args)
        | Command::Readiness(mut args)
        | Command::Cbom(mut args) => {
            if args.output.is_none() {
                inline_key = args
                    .signing_key
                    .as_ref()
                    .map(|path| sentinel_crypto::evidence::Signer::load(path))
                    .transpose()?;
            }
            output = args.output.zip(args.signing_key);
            let include = !args.include_dir.is_empty();
            for dir in args.include_dir {
                for (i, file) in std::fs::read_dir(dir)?.enumerate() {
                    anyhow::ensure!(i < 128, "include directory exceeds 128 entries");
                    let path = file?.path();
                    if path.extension().is_some_and(|x| x == "conf") {
                        args.config.push(path);
                    }
                }
            }
            if !include
                && !args.discover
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
            let mut posture = serde_json::Value::Null;
            let mut peers = Vec::new();
            let mut omitted = false;
            let tls = if let Some(path) = args.report {
                let mut data = Vec::new();
                std::fs::File::open(&path)?
                    .take(16 * 1024 * 1024 + 1)
                    .read_to_end(&mut data)?;
                anyhow::ensure!(data.len() <= 16 * 1024 * 1024, "report exceeds 16 MiB");
                if let Some(trust) = args.report_public_key {
                    sentinel_crypto::evidence::verify(
                        &data,
                        &serde_json::from_slice(&std::fs::read(sidecar(&path))?)?,
                        std::fs::read_to_string(trust)?.trim(),
                    )?;
                    report["report_signature_verified"] = json!(true);
                } else {
                    anyhow::ensure!(
                        output.is_none() && inline_key.is_none(),
                        "signing imported evidence requires --report-public-key"
                    );
                    report["report_signature_verified"] = json!(false);
                }
                let mut snapshot: serde_json::Value = serde_json::from_slice(&data)?;
                posture = snapshot["components"]["fleet_posture"].take();
                let evidence = snapshot
                    .pointer_mut("/components/fleet_tls")
                    .context("report has no fleet TLS evidence")?
                    .take();
                omitted = posture["omitted"].as_u64().unwrap_or(0) > 0
                    || evidence["omitted_peers"].as_u64().unwrap_or(0) > 0;
                if let Some(map) = evidence["peers"].as_object() {
                    for sample in map.values() {
                        peers.push(serde_json::from_value::<cbom::Tls>(sample.clone())?);
                    }
                }
                Some(
                    serde_json::from_value::<cbom::Tls>(evidence)
                        .context("missing or malformed fleet TLS observation")?,
                )
            } else {
                None
            };
            report["host"] = json!(sentinel_pqc::services::hostname());
            let services = args.discover.then(sentinel_pqc::services::Services::local);
            let discovery = if args.discover {
                sentinel_pqc::discover()
            } else {
                Default::default()
            };
            report["discovery_truncated"] = json!(discovery.truncated);
            let mut references = discovery.certificate_references;
            let mut assets = discovery.assets;
            let mut sources: Vec<_> = discovery.sources.iter().map(|s| json!(s)).collect();
            for path in args.config {
                let (found, refs) = inventory_with_references(&path)
                    .with_context(|| format!("reading {}", path.display()))?;
                references.extend(refs);
                sources.push(json!({"path":path.display().to_string(),"declarations":found.len()}));
                assets.extend(found);
            }
            assets.extend(args.algorithm.iter().map(|x| identify(x)));
            report["certificate_references"] = json!(references);
            if export {
                let incomplete =
                    discovery.truncated || discovery.sources.iter().any(|s| s.status != "read");
                let mut bom = cbom::export(
                    &assets,
                    &inventory_data,
                    if peers.is_empty() {
                        tls.as_slice()
                    } else {
                        &peers
                    },
                    incomplete || omitted || services.as_ref().is_some_and(|s| s.partial),
                );
                cbom::attach_posture(&mut bom, &posture);
                cbom::link_certificates(&mut bom, &references, &inventory_data);
                if let Some(snapshot) = &services {
                    cbom::attach_services(&mut bom, snapshot);
                }
                if output.is_none() {
                    bom = sentinel_crypto::evidence::inline(bom, inline_key.as_ref())?;
                }
                return emit(&bom, output);
            }
            if let Some(snapshot) = services {
                report["services"] = json!(snapshot);
            }
            let additional = !references.is_empty()
                || tls.is_some()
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
                report["readiness"] =
                    json!(sentinel_pqc::readiness(&assets).with_tls(tls.as_ref()));
            }
            if assessment {
                report["findings"] = json!(assets.iter().map(assess).collect::<Vec<_>>());
            } else if !scoring {
                report["assets"] = json!(assets);
            }
        }
    }
    if output.is_none() {
        report = sentinel_crypto::evidence::inline(report, inline_key.as_ref())?;
    }
    emit(&report, output)
}
