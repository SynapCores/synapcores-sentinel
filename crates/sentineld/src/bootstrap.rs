use anyhow::{ensure, Context, Result};
use sentinel_core::{Config, FeedConfig, FeedFormat, HoneypotConfig};
use sentinel_discovery::{ApplyOptions, FirstRun, ScanOptions};
use std::{
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
};

pub struct Boot {
    pub config: Config,
    pub discovery: Option<FirstRun>,
    pub config_path: PathBuf,
}

pub fn default_state_dir() -> PathBuf {
    if let Some(path) = std::env::var_os("SENTINEL_STATE_DIR") {
        return path.into();
    }
    if let Some(path) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(path).join("sentineld");
    }
    if let Some(path) = std::env::var_os("HOME") {
        return PathBuf::from(path).join(".local/state/sentineld");
    }
    PathBuf::from("./state")
}

pub fn validate_features(config: &Config) -> Result<()> {
    config.validate()?;
    sentinel_intel::validate_config(&config.intel)?;
    sentinel_triage::validate_config(&config.triage)?;
    sentinel_fleet::validate_config(&config.fleet)?;
    if let Some(store) = &config.synapcores {
        sentinel_store::SynapClient::new(store)?;
    }
    Ok(())
}

fn available_port(preferred: u16) -> Result<u16> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, preferred))
        .or_else(|_| std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)))?;
    Ok(listener.local_addr()?.port())
}

pub fn save_config(path: &Path, config: &Config) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parent = path.parent().context("config parent")?;
    let created = !parent.exists();
    std::fs::create_dir_all(parent)?;
    ensure!(
        !std::fs::symlink_metadata(parent)?.file_type().is_symlink(),
        "configuration directory must not be a symlink"
    );
    if created {
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    ensure!(
        std::fs::metadata(parent)?.permissions().mode() & 0o077 == 0,
        "generated configuration directory must be private (0700)"
    );
    ensure!(
        !path.exists(),
        "refusing to overwrite an existing configuration"
    );
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(toml::to_string_pretty(config)?.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

pub fn configure_backend(
    boot: &mut Boot,
    url: Option<String>,
    token_file: Option<PathBuf>,
    model: Option<String>,
    persist: bool,
) -> Result<()> {
    if url.is_none() && token_file.is_none() && model.is_none() {
        return Ok(());
    }
    let previous = boot.config.synapcores.clone().unwrap_or_default();
    boot.config.synapcores = Some(sentinel_core::SynapcoresConfig {
        url: Some(
            url.or(previous.url)
                .unwrap_or_else(|| "http://127.0.0.1:8080".into()),
        ),
        socket: None,
        token_file: token_file.or(previous.token_file),
        ..previous
    });
    boot.config.triage.enabled = true;
    if let Some(model) = model {
        boot.config.triage.model = Some(model);
    }
    validate_features(&boot.config)?;
    if persist {
        use std::os::unix::fs::OpenOptionsExt;
        let path = &boot.config_path;
        let meta = std::fs::symlink_metadata(path)?;
        ensure!(
            meta.is_file() && !meta.file_type().is_symlink(),
            "configuration must be a regular file"
        );
        let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temporary)?;
        let result = (|| {
            file.write_all(toml::to_string_pretty(&boot.config)?.as_bytes())?;
            file.sync_all()?;
            std::fs::rename(&temporary, path)?;
            Ok::<_, anyhow::Error>(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(temporary);
        }
        result?;
    }
    Ok(())
}

pub async fn prepare(
    config_path: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    no_prompt: bool,
    operator_user: Option<String>,
) -> Result<Boot> {
    let explicit = config_path.is_some();
    let state = state_dir.clone().unwrap_or_else(default_state_dir);
    let path = config_path.unwrap_or_else(|| state.join("config.toml"));
    let new = !path.exists();
    ensure!(
        !explicit || !new,
        "specified configuration does not exist: {}",
        path.display()
    );
    let mut config = if new {
        let mut cfg = Config {
            state_dir: state.clone(),
            ..Default::default()
        };
        cfg.metrics_bind.set_port(available_port(9789)?);
        cfg.honeypots = vec![
            HoneypotConfig {
                bind: format!("127.0.0.1:{}", available_port(8088)?).parse()?,
                ..Default::default()
            },
            HoneypotConfig {
                name: "legacy-admin-decoy".into(),
                bind: format!("127.0.0.1:{}", available_port(8089)?).parse()?,
                ..Default::default()
            },
        ];
        cfg.intel.enabled = true;
        cfg.intel.feeds = vec![
            FeedConfig::default(),
            FeedConfig {
                name: "spamhaus-drop-v6".into(),
                url: "https://www.spamhaus.org/drop/drop_v6.json".into(),
                ..Default::default()
            },
            FeedConfig {
                name: "blocklist-de".into(),
                url: "https://lists.blocklist.de/lists/all.txt".into(),
                format: FeedFormat::IpText,
                interval_secs: 1800,
                ttl_secs: 86400,
                ..Default::default()
            },
        ];
        cfg
    } else {
        Config::load(&path)?
    };
    if let Some(state_dir) = state_dir {
        config.state_dir = state_dir;
    }
    let discovery = if config.discovery.enabled {
        let first = sentinel_discovery::load_or_scan(&ScanOptions {
            state_dir: config.state_dir.clone(),
            operator_user,
            ..Default::default()
        })
        .await?;
        if config.discovery.auto_sensors && config.sensors.is_empty() {
            config.sensors = first.report.suggested_sensors.clone();
        }
        for network in &first.report.management_allowlist {
            if !config.allowlist.contains(network) {
                config.allowlist.push(*network);
            }
        }
        if first.is_first_run || first.changed {
            eprintln!(
                "Environment: {} / {}; {} services, {} findings. Report: {}",
                first.report.distribution,
                first.report.architecture,
                first.report.services.len(),
                first.report.findings.len(),
                config.state_dir.join("environment.json").display()
            );
            eprintln!("{}", first.plan.summary());
            if !no_prompt
                && config.discovery.prompt_lockdown
                && std::io::stdin().is_terminal()
                && !first.plan.changes.is_empty()
            {
                let expected = format!("APPLY {}", first.plan.id);
                eprintln!("Apply this exact lockdown plan? Type {expected} to approve, or press Enter to keep it pending.");
                let mut input = String::new();
                std::io::stdin().read_line(&mut input)?;
                if input.trim() == expected {
                    let mut key_confirmed = false;
                    if first.plan.requires_operator_key_confirmation {
                        eprintln!("Have you successfully tested the displayed non-root SSH key in another session? Type TESTED KEY to confirm.");
                        input.clear();
                        std::io::stdin().read_line(&mut input)?;
                        key_confirmed = input.trim() == "TESTED KEY";
                    }
                    if first.report.effective_uid == Some(0) {
                        let applied = sentinel_discovery::apply_plan(
                            &first.plan,
                            &ApplyOptions {
                                backup_dir: "/var/lib/sentineld-lockdown".into(),
                                operator_key_confirmed: key_confirmed,
                                ..Default::default()
                            },
                            &first.plan.id,
                        )
                        .await?;
                        eprintln!("Lockdown result: {}", serde_json::to_string(&applied)?);
                    } else {
                        eprintln!("Approval captured for the displayed plan. Apply with administrative privileges: sudo sentinelctl lockdown apply --plan {} --approve {}{}",config.state_dir.join("lockdown-plan.json").display(),first.plan.id,if key_confirmed{" --operator-key-confirmed"}else{""});
                    }
                }
            } else if !first.plan.changes.is_empty() {
                eprintln!(
                    "Lockdown awaits review: sentinelctl lockdown apply --plan {} --approve {}",
                    config.state_dir.join("lockdown-plan.json").display(),
                    first.plan.id
                );
            }
        }
        Some(first)
    } else {
        None
    };
    // Credentials are supplied explicitly. Discovering an engine never bypasses
    // its authentication or reads another application's credential files.
    if new {
        if let Some(token_file) = std::env::var_os("SENTINEL_SYNAPCORES_TOKEN_FILE") {
            let url = std::env::var("SENTINEL_SYNAPCORES_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:8080".into());
            config.synapcores = Some(sentinel_core::SynapcoresConfig {
                url: Some(url),
                token_file: Some(token_file.into()),
                ..Default::default()
            });
            config.triage.enabled = true;
        }
        validate_features(&config)?;
        save_config(&path, &config)?;
    } else {
        validate_features(&config)?;
    }
    Ok(Boot {
        config,
        discovery,
        config_path: path,
    })
}
