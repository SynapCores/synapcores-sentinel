//! Linux operator gate. Own one new SSH drop-in only; no arbitrary edits or service commands.
use anyhow::{ensure, Context, Result};
use sentinel_crypto::evidence::{verify, write_new, Signer};
use sentinel_discovery::{activate_ssh_config, ssh_remediation_preimage};
use sentinel_pqc::probe::Listener;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::MetadataExt,
    path::Path,
};

pub mod tls;
const TARGET: &str = "/etc/ssh/sshd_config.d/00-sentinel-pqc.conf";
const STATE: &str = "/var/lib/sentinel-pqc";
const BODY: &str = "KexAlgorithms ^mlkem768x25519-sha256\n";

fn trusted(dir: &Path) -> Result<()> {
    for parent in dir.ancestors() {
        let m = parent.symlink_metadata()?;
        ensure!(
            m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
            "requires trusted root-owned directories"
        );
    }
    Ok(())
}
fn lock() -> Result<File> {
    let dir = Path::new(STATE);
    trusted(dir.parent().unwrap())?;
    if !dir.exists() {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    trusted(dir)?;

    let f = File::open(dir)?;
    fs2::FileExt::try_lock_exclusive(&f)?;
    Ok(f)
}
fn id_for(tree: &str, port: u16) -> String {
    hex::encode(Sha256::digest(format!("{tree}:{port}:{TARGET}:{BODY}")))
}
fn listener(port: u16) -> Listener {
    Listener {
        address: ([127, 0, 0, 1], port).into(),
        service: "sshd".into(),
        protocol: "ssh".into(),
        server_name: None,
        ca: None,
        declaration: None,
    }
}
pub async fn plan(port: u16) -> Result<Value> {
    ensure!(port != 0, "invalid SSH port");
    let supported = std::process::Command::new("/usr/bin/ssh")
        .env_clear()
        .args(["-Q", "kex"])
        .output()
        .is_ok_and(|o| {
            o.status.success()
                && o.stdout
                    .split(|x| *x == b'\n')
                    .any(|s| s == b"mlkem768x25519-sha256")
        });
    let tree = ssh_remediation_preimage().await.and_then(|(digest, pid)| {
        ensure!(
            sentinel_pqc::services::owns_loopback(pid, port),
            "SSH unit does not own the listener"
        );
        Ok(digest)
    });
    let available = supported && tree.is_ok() && !Path::new(TARGET).try_exists()?;
    let id = tree
        .ok()
        .filter(|_| available)
        .map(|tree| id_for(&tree, port));
    Ok(
        json!({"id":id,"dry_run":true,"port":port,"eligible":available,
 "reason":if !supported{"upgrade required"}else if !available{"standard service and absent drop-in required"}else{"review required"},
 "diff":format!("--- /dev/null\n+++ {TARGET}\n@@ -0,0 +1 @@\n+{BODY}")}),
    )
}
fn record(dir: &Path, kind: &str, signer: &Signer, event: Value) -> Result<()> {
    let payload =
        json!({"event":kind,"observed_ms":sentinel_core::unix_ms(),"payload":event}).to_string();
    let signature = signer.sign(payload.as_bytes())?;
    write_new(
        &dir.join(kind),
        &serde_json::to_vec(&json!({"payload":payload,"signature":signature}))?,
    )?;
    File::open(dir)?.sync_all()?;
    Ok(())
}
fn install(path: &Path) -> Result<()> {
    install_exact(path, BODY)
}
fn install_exact(path: &Path, body: &str) -> Result<()> {
    let parent = path.parent().context("invalid target")?;
    let mut staging = tempfile::NamedTempFile::new_in(parent)?;
    staging.write_all(body.as_bytes())?;
    staging.as_file().sync_all()?;
    staging.persist_noclobber(path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}
fn remove_owned(path: &Path) -> Result<()> {
    remove_exact(path, BODY)
}
fn remove_exact(path: &Path, body: &str) -> Result<()> {
    ensure!(
        path.symlink_metadata()?.is_file() && fs::read(path)? == body.as_bytes(),
        "operator changes detected; manual review required"
    );
    fs::remove_file(path)?;
    File::open(path.parent().context("invalid path")?)?.sync_all()?;
    Ok(())
}
// A reload command succeeding does not prove recovery. Bind the result to
// the negotiated baseline and record wall time from the start of reversal.
fn confirm_restore(
    dir: &Path,
    signer: &Signer,
    before: &Value,
    mut observed: Value,
    start: std::time::Instant,
) -> Result<Value> {
    observed["rollback_ms"] = json!(start.elapsed().as_millis());
    if !before["group"].is_string()
        || ["protocol", "group", "authenticated"]
            .iter()
            .any(|&field| observed[field] != before[field])
    {
        let _ = record(dir, "recovery-failed", signer, observed);
        anyhow::bail!("recovery negotiation differs from baseline; inspect service immediately")
    }
    record(dir, "rolled-back", signer, observed.clone())?;
    Ok(observed)
}

#[test]
fn mismatched_restore_is_never_committed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let signer = Signer::ephemeral()?;
    assert!(confirm_restore(
        dir.path(),
        &signer,
        &json!({"group":"X25519"}),
        json!({"group":"unknown"}),
        std::time::Instant::now()
    )
    .is_err());
    assert!(dir.path().join("recovery-failed").exists());
    assert!(!dir.path().join("rolled-back").exists());
    Ok(())
}
async fn restore(dir: &Path, signer: &Signer, port: u16, before: &Value) -> Result<Value> {
    let start = std::time::Instant::now();
    if Path::new(TARGET).try_exists()? {
        remove_owned(Path::new(TARGET))?;
    }
    activate_ssh_config().await?;
    let observation = listener(port).observe()?;
    confirm_restore(dir, signer, before, observation, start)
}
pub async fn apply(port: u16, approval: &str, key: &Path) -> Result<Value> {
    let _guard = lock()?;
    let signer = Signer::load(key)?;
    trusted(Path::new(TARGET).parent().unwrap())?;
    let before = listener(port).observe()?;
    let plan = plan(port).await?;
    ensure!(
        plan["id"].as_str() == Some(approval),
        "plan unavailable or changed"
    );
    let dir = Path::new(STATE).join(approval);
    fs::create_dir(&dir)?;
    File::open(STATE)?.sync_all()?;
    record(
        &dir,
        "prepared",
        &signer,
        json!({"plan":plan,"before":before}),
    )?;
    let after = transaction(Path::new(TARGET), &dir, &signer, &before, || async {
        activate_ssh_config().await?;
        listener(port).observe()
    })
    .await?;
    Ok(json!({"id":approval,"after":after}))
}

async fn transaction<F: std::future::Future<Output = Result<Value>>>(
    target: &Path,
    dir: &Path,
    signer: &Signer,
    before: &Value,
    mut activate_and_probe: impl FnMut() -> F,
) -> Result<Value> {
    install(target)?;
    let result = activate_and_probe().await.and_then(|after| {
        ensure!(
            after["group"] == "mlkem768x25519-sha256",
            "post-change hybrid probe failed"
        );
        record(dir, "applied", signer, after.clone())?;
        Ok(after)
    });
    if let Err(e) = result {
        let start = std::time::Instant::now();
        remove_owned(target).context("cannot restore original drop-in state")?;
        let restored = activate_and_probe()
            .await
            .context("automatic rollback failed; check sshd immediately")?;
        confirm_restore(dir, signer, before, restored, start)?;
        return Err(e.context("change rolled back"));
    }
    result
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn failed_probe_restores_before_recording() -> Result<()> {
    let dir = tempfile::tempdir_in("/dev/shm")?;
    let path = dir.path().join("key.der");
    let public = Signer::generate(&path)?;
    let signer = Signer::load(&path)?;
    let target = dir.path().join("fixture.conf");
    let result = transaction(
        &target,
        dir.path(),
        &signer,
        &json!({"group":"curve25519-sha256"}),
        || async { Ok(json!({"group":"curve25519-sha256","restored":!target.exists()})) },
    )
    .await;
    assert!(result.is_err() && !target.exists());
    let row: Value = serde_json::from_slice(&fs::read(dir.path().join("rolled-back"))?)?;
    let payload = row["payload"].as_str().unwrap();
    verify(
        payload.as_bytes(),
        &serde_json::from_value(row["signature"].clone())?,
        &public,
    )?;
    assert_eq!(
        serde_json::from_str::<Value>(payload)?["payload"]["restored"],
        true
    );
    transaction(
        &target,
        dir.path(),
        &signer,
        &json!({"group":"curve25519-sha256"}),
        || async { Ok(json!({"group":"mlkem768x25519-sha256"})) },
    )
    .await?;
    assert!(target.exists() && dir.path().join("applied").exists());
    Ok(())
}
pub async fn rollback(id: &str, key: &Path) -> Result<Value> {
    let _guard = lock()?;
    rollback_locked(id, key).await
}
async fn rollback_locked(id: &str, key: &Path) -> Result<Value> {
    ensure!(
        id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid plan ID"
    );
    let signer = Signer::load(key)?;
    let dir = Path::new(STATE).join(id);
    trusted(&dir)?;
    let row: Value = serde_json::from_slice(&fs::read(dir.join("prepared"))?)?;
    let payload = row["payload"].as_str().context("missing signed plan")?;
    verify(
        payload.as_bytes(),
        &serde_json::from_value(row["signature"].clone())?,
        &signer.public(),
    )?;
    let event: Value = serde_json::from_str(payload)?;
    let plan = &event["payload"]["plan"];
    ensure!(
        plan["id"] == id && !dir.join("rolled-back").try_exists()?,
        "invalid or already reversed plan"
    );
    ensure!(event["event"] == "prepared", "expected signed preparation");
    if plan["listener"].is_object() {
        return tls::rollback(plan, &dir, &signer, &event["payload"]["before"]);
    }
    trusted(Path::new(TARGET).parent().unwrap())?;
    restore(
        &dir,
        &signer,
        plan["port"].as_u64().context("missing port")?.try_into()?,
        &event["payload"]["before"],
    )
    .await
}
/// Resume only operator-owned signed transactions which never committed.
pub async fn recover(key: &Path) -> Result<Value> {
    let state = Path::new(STATE);
    trusted(state)?;
    let mut restored = Vec::new();
    for entry in fs::read_dir(state)? {
        let entry = entry?;
        let dir = entry.path();
        if !entry.file_type()?.is_dir()
            || !dir.join("prepared").is_file()
            || dir.join("applied").try_exists()?
            || dir.join("rolled-back").try_exists()?
        {
            continue;
        }
        let id = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid transaction"))?;
        // Recheck the commit marker while holding the same exclusion lock as apply.
        let guard = lock()?;
        if dir.join("applied").try_exists()? || dir.join("rolled-back").try_exists()? {
            continue;
        }
        rollback_locked(&id, key).await?;
        drop(guard);
        restored.push(id);
    }
    Ok(json!({"recovered":restored}))
}
#[test]
fn dropin_ownership() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path().join("managed.conf");
    install(&p)?;
    assert!(install(&p).is_err());
    remove_owned(&p)?;
    assert!(!p.exists());
    fs::write(&p, "operator edit")?;
    assert!(remove_owned(&p).is_err());
    assert_ne!(id_for("a", 22), id_for("b", 22));
    Ok(())
}

/// Exercise the same transaction and probe against disposable sshd processes.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires local OpenSSH with ML-KEM and isolated loopback sockets"]
async fn local_ssh_migration() -> Result<()> {
    use std::process::{Command, Stdio};
    let temp = tempfile::tempdir_in("/dev/shm")?;
    let root = temp.path();
    let dropin = root.join("managed.conf");
    let secret = root.join("signer.der");
    Signer::generate(&secret)?;
    let signer = Signer::load(&secret)?;
    let hostkey = root.join("host");
    ensure!(
        Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-N", "", "-t", "ed25519", "-f"])
            .arg(&hostkey)
            .status()?
            .success(),
        "generate test key"
    );
    let port = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let config = root.join("sshd_config");
    fs::write(&config,format!("ListenAddress 127.0.0.1\nPort {port}\nHostKey {}\nPidFile {}/pid\nPasswordAuthentication no\nPermitRootLogin no\nAllowUsers nobody\nInclude {}\nKexAlgorithms curve25519-sha256\n",hostkey.display(),root.display(),dropin.display()))?;
    let run = || async {
        let mut child = Command::new("/usr/sbin/sshd")
            .args(["-D", "-e", "-f"])
            .arg(&config)
            .stderr(Stdio::null())
            .spawn()?;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let observation = listener(port).observe();
        let _ = child.kill();
        child.wait()?;
        observation
    };
    let before = run().await?;
    assert_eq!(before["group"], "curve25519-sha256");
    let result = transaction(&dropin, root, &signer, &before, run).await?;
    assert_eq!(result["hybrid"], true);
    remove_owned(&dropin)?;
    assert_eq!(run().await?["group"], "curve25519-sha256");
    Ok(())
}
