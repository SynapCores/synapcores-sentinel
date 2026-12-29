//! Opt-in server-specific drop-ins. Never change the system-wide OpenSSL defaults.
use super::*;
use std::{
    path::PathBuf,
    process::{Command, Stdio},
    time::Duration,
};

#[derive(Clone, Copy)]
struct Profile {
    unit: &'static str,
    config: &'static str,
    include: &'static str,
    target: &'static str,
    body: &'static str,
}
const NGINX: Profile = Profile {
    unit: "nginx.service",
    config: "/etc/nginx/nginx.conf",
    include: "include /etc/nginx/sentinel-pqc.d/*.conf;",
    target: "/etc/nginx/sentinel-pqc.d/00-sentinel.conf",
    body: "ssl_protocols TLSv1.3;\nssl_conf_command Groups X25519MLKEM768;\n",
};
const OPENSSL: Profile = Profile {
    unit: "sentinel-tls.service",
    config: "/etc/ssl/sentinel/openssl.cnf",
    include: ".include /etc/ssl/sentinel/groups.d",
    target: "/etc/ssl/sentinel/groups.d/00-sentinel.cnf",
    body: "MinProtocol = TLSv1.3\nGroups = X25519MLKEM768\n",
};
fn profile(name: &str) -> Result<Profile> {
    match name {
        "nginx" => Ok(NGINX),
        "openssl" => Ok(OPENSSL),
        _ => anyhow::bail!("supported targets are sshd, nginx and openssl"),
    }
}
fn run(args: &[&str]) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut child = Command::new("/usr/bin/timeout")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .args(["-k", "1", "5"])
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut output = Vec::new();
    let read = child
        .stdout
        .take()
        .context("command output unavailable")?
        .take(1048577)
        .read_to_end(&mut output);
    let status = child.wait()?;
    ensure!(
        read? <= 1048576 && status.success(),
        "service command failed, timed out or exceeded output limit"
    );
    Ok(output)
}
fn checked(path: &Path) -> Result<Vec<u8>> {
    trusted(path.parent().context("missing parent")?)?;
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file()
            && meta.uid() == 0
            && meta.mode() & 0o022 == 0
            && meta.len() <= 2 * 1024 * 1024,
        "expected root-owned regular file"
    );
    Ok(fs::read(path)?)
}
fn owned(p: Profile, listener: &Listener) -> Result<()> {
    let id = run(&[
        "/usr/bin/systemctl",
        "show",
        "-p",
        "MainPID",
        "--value",
        p.unit,
    ])?;
    let pid = std::str::from_utf8(&id)?.trim().parse()?;
    ensure!(
        sentinel_pqc::services::owns_loopback(pid, listener.address.port()),
        "cannot verify service listener ownership"
    );
    Ok(())
}
fn eligible(p: Profile, listener: &Listener) -> Result<String> {
    let target = Path::new(p.target);
    trusted(target.parent().unwrap())?;
    ensure!(
        fs::read_dir(target.parent().unwrap())?.next().is_none(),
        "dedicated include directory must be empty"
    );
    let config = checked(Path::new(p.config))?;
    ensure!(
        std::str::from_utf8(&config)?
            .lines()
            .filter(|l| l.trim() == p.include)
            .count()
            == 1,
        "explicit include required"
    );
    let ca = checked(listener.ca.as_deref().context("CA required")?)?;
    let mut digest = Sha256::new();
    digest.update(Sha256::digest(config));
    digest.update(Sha256::digest(ca));
    digest.update(serde_json::to_vec(listener)?);
    digest.update(p.target);
    digest.update(p.body);
    run(&["/usr/bin/systemctl", "is-active", "--quiet", p.unit])?;
    owned(p, listener)?;
    digest.update(run(&[
        "/usr/bin/systemctl",
        "show",
        p.unit,
        "-p",
        "MainPID",
        "-p",
        "ExecStart",
        "-p",
        "ExecReload",
        "-p",
        "FragmentPath",
    ])?);
    if p.unit == NGINX.unit {
        digest.update(run(&["/usr/sbin/nginx", "-T", "-c", p.config])?);
    } else {
        let env = run(&[
            "/usr/bin/systemctl",
            "show",
            "--value",
            "-p",
            "Environment",
            p.unit,
        ])?;
        ensure!(
            std::str::from_utf8(&env)?
                .split_whitespace()
                .any(|s| s == "OPENSSL_CONF=/etc/ssl/sentinel/openssl.cnf"),
            "dedicated OpenSSL service profile required"
        );
        digest.update(Sha256::digest(env));
    }
    Ok(hex::encode(digest.finalize()))
}
pub fn plan(service: String, port: u16, ca: PathBuf, server_name: String) -> Result<Value> {
    let p = profile(&service)?;
    ensure!(
        port != 0 && ca.is_absolute() && !server_name.is_empty() && server_name.len() <= 253,
        "explicit port, absolute CA and server name required"
    );
    let listener = Listener {
        address: ([127, 0, 0, 1], port).into(),
        protocol: "tls".into(),
        service,
        ca: Some(ca),
        server_name: Some(server_name),
        declaration: None,
    };
    let supported = run(&["/usr/bin/openssl", "list", "-tls-groups"])
        .is_ok_and(|b| String::from_utf8_lossy(&b).contains("X25519MLKEM768"));
    let eligibility = eligible(p, &listener);
    let reason = if !supported {
        "upgrade required".to_string()
    } else {
        eligibility
            .as_ref()
            .err()
            .map_or_else(|| "review required".into(), ToString::to_string)
    };
    let id = eligibility.ok().filter(|_| supported);
    let diff = format!(
        "--- /dev/null\n+++ {}\n@@ -0,0 +1,{} @@\n{}",
        p.target,
        p.body.lines().count(),
        p.body
            .lines()
            .map(|line| format!("+{line}\n"))
            .collect::<String>()
    );
    Ok(
        json!({"id":id,"dry_run":true,"eligible":id.is_some(),"reason":reason,"listener":listener,"diff":diff}),
    )
}

fn reload(p: Profile, listener: &Listener) -> Result<Value> {
    if p.unit == NGINX.unit {
        run(&["/usr/sbin/nginx", "-t", "-c", p.config])?;
    }
    run(&["/usr/bin/systemctl", "reload", p.unit])?;
    run(&["/usr/bin/systemctl", "is-active", "--quiet", p.unit])?;
    std::thread::sleep(Duration::from_millis(300));
    owned(p, listener)?;
    listener.observe()
}

fn reverse(
    path: &Path,
    body: &str,
    dir: &Path,
    signer: &Signer,
    before: &Value,
    mut probe: impl FnMut() -> Result<Value>,
) -> Result<Value> {
    let start = std::time::Instant::now();
    if path.try_exists()? {
        remove_exact(path, body)?;
    }
    match probe() {
        Ok(value) => confirm_restore(dir, signer, before, value, start),
        Err(err) => {
            let _ = record(
                dir,
                "recovery-failed",
                signer,
                json!({"health":"unverified"}),
            );
            Err(err.context("restore failed; check service immediately"))
        }
    }
}

fn change(
    path: &Path,
    body: &str,
    dir: &Path,
    signer: &Signer,
    before: &Value,
    mut probe: impl FnMut() -> Result<Value>,
) -> Result<Value> {
    install_exact(path, body)?;
    let result = probe().and_then(|after| {
        ensure!(
            after["protocol"] == "TLSv1_3"
                && after["authenticated"] == true
                && after["group"]
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("X25519MLKEM768")),
            "verified hybrid TLS 1.3 required"
        );
        record(dir, "applied", signer, after.clone())?;
        Ok(after)
    });
    if let Err(error) = result {
        reverse(path, body, dir, signer, before, probe)?;
        return Err(error.context("health verification failed; change reversed"));
    }
    result
}

pub fn apply(plan: &Value, approval: &str, key: &Path) -> Result<Value> {
    let _guard = lock()?;
    let signer = Signer::load(key)?;
    let listener: Listener = serde_json::from_value(plan["listener"].clone())?;
    let p = profile(&listener.service)?;
    ensure!(
        plan["id"].as_str() == Some(approval),
        "plan unavailable or changed"
    );
    let before = listener.observe()?;
    ensure!(
        before["group"].is_string(),
        "cannot verify baseline key exchange"
    );
    ensure!(eligible(p, &listener)? == approval, "preimage changed");
    let dir = Path::new(STATE).join(approval);
    fs::create_dir(&dir)?;
    File::open(STATE)?.sync_all()?;
    record(
        &dir,
        "prepared",
        &signer,
        json!({"plan":plan,"before":before}),
    )?;
    let after = change(Path::new(p.target), p.body, &dir, &signer, &before, || {
        reload(p, &listener)
    })?;
    Ok(json!({"id":approval,"after":after}))
}

pub(super) fn rollback(plan: &Value, dir: &Path, signer: &Signer, before: &Value) -> Result<Value> {
    let listener: Listener = serde_json::from_value(plan["listener"].clone())?;
    let p = profile(&listener.service)?;
    let path = Path::new(p.target);
    trusted(path.parent().unwrap())?;
    reverse(path, p.body, dir, signer, before, || reload(p, &listener))
}

#[cfg(target_os = "linux")]
#[test]
fn tls_gate_rejects_failed_health_and_operator_edits() -> Result<()> {
    let tmp = tempfile::tempdir_in("/dev/shm")?;
    let dir = tmp.path();
    let signer = Signer::ephemeral()?;
    let path = dir.join("test");
    let before = json!({"group":"X25519"});
    let failed = change(&path, NGINX.body, dir, &signer, &before, || {
        Ok(json!({"group":"X25519"}))
    });
    assert!(failed.is_err() && !path.exists() && dir.join("rolled-back").exists());
    fs::write(&path, "edited")?;
    assert!(remove_exact(&path, NGINX.body).is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires disposable Nginx and OpenSSL 3.5+ on loopback"]
fn local_tls_migration() -> Result<()> {
    struct Server(std::process::Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    for p in [OPENSSL, NGINX] {
        let temp = tempfile::tempdir_in("/dev/shm")?;
        let dir = temp.path();
        let ca = dir.join("certificate.pem");
        let status = Command::new("/usr/bin/openssl")
            .current_dir(dir)
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-keyout",
                "key.pem",
                "-out",
                "certificate.pem",
            ])
            .status()?;
        ensure!(status.success(), "fixture certificate");
        let port = std::net::TcpListener::bind("127.0.0.1:0")?
            .local_addr()?
            .port();
        let listener = Listener {
            service: "lab".into(),
            protocol: "tls".into(),
            address: ([127, 0, 0, 1], port).into(),
            ca: Some(ca.clone()),
            server_name: Some("localhost".into()),
            declaration: None,
        };
        let root = dir.display();
        let includes = dir.join("dropins");
        fs::create_dir(&includes)?;
        let target = includes.join("00-sentinel.cnf");
        fs::write(dir.join("openssl.cnf"),format!("openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = profile\n[profile]\nGroups = X25519\n.include {root}/dropins\n"))?;
        fs::write(dir.join("nginx.conf"),format!("daemon off; master_process off; error_log stderr; pid {root}/nginx.pid; events {{}} http {{ access_log off; client_body_temp_path {root}/body; proxy_temp_path {root}/proxy; fastcgi_temp_path {root}/fcgi; scgi_temp_path {root}/scgi; uwsgi_temp_path {root}/uwsgi; server {{listen 127.0.0.1:{port} ssl; ssl_certificate {root}/certificate.pem; ssl_certificate_key {root}/key.pem; ssl_ecdh_curve X25519; include {root}/dropins/*.cnf; return 204; }} }}"))?;
        let mut server = None;
        let mut probe = || -> Result<Value> {
            drop(server.take());
            let mut command = if p.unit == NGINX.unit {
                let mut c = Command::new(
                    std::env::var("SENTINEL_TEST_NGINX")
                        .unwrap_or_else(|_| "/usr/sbin/nginx".into()),
                );
                c.arg("-p")
                    .arg(dir)
                    .args(["-c", "nginx.conf", "-e", "stderr"]);
                c
            } else {
                let mut c = Command::new("/usr/bin/openssl");
                c.env("OPENSSL_CONF", dir.join("openssl.cnf")).args([
                    "s_server",
                    "-www",
                    "-quiet",
                    "-cert",
                    "certificate.pem",
                    "-key",
                    "key.pem",
                    "-accept",
                    &format!("127.0.0.1:{port}"),
                ]);
                c
            };
            server = Some(Server(
                command
                    .current_dir(dir)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .spawn()?,
            ));
            std::thread::sleep(Duration::from_millis(300));
            listener.observe()
        };
        let before = probe()?;
        assert_eq!(before["group"], "X25519");
        let signer = Signer::ephemeral()?;
        record(
            dir,
            "prepared",
            &signer,
            json!({"before":before,"unit":p.unit}),
        )?;
        let after = change(&target, p.body, dir, &signer, &before, &mut probe)?;
        assert_eq!(after["hybrid"], true);
        assert!(after["signature"].is_string());
        if p.unit == NGINX.unit {
            if let Some(script) = std::env::var_os("SENTINEL_TEST_FLEET") {
                let mut command = Command::new("python3");
                command
                    .arg(script)
                    .args(["--listener", &port.to_string(), "--ca"])
                    .arg(&ca);
                if let Some(schema) = std::env::var_os("SENTINEL_CDX_SCHEMA") {
                    command.arg("--schema").arg(schema);
                }
                ensure!(
                    command.status()?.success(),
                    "three-node verification failed"
                );
            }
        }
        let restored = reverse(&target, p.body, dir, &signer, &before, &mut probe)?;
        assert_eq!(restored["group"], before["group"]);
        let elapsed = restored["rollback_ms"]
            .as_u64()
            .context("missing rollback measurement")?;
        println!("{} rollback including probe {elapsed} ms", p.unit);
        ensure!(elapsed < 5000, "exceeded five-second lab health interval");
    }
    Ok(())
}
