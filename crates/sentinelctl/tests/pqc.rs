use serde_json::Value;
use std::{fs, process::Command};

fn run(args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_sentinelctl"))
        .arg("pqc")
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn standalone_queries() {
    assert_eq!(
        run(&["standards"])["standards"].as_array().unwrap().len(),
        3
    );
    let report = run(&[
        "inventory",
        "--algorithm",
        "MLDSA65",
        "--algorithm",
        "unknown",
    ]);
    assert_eq!(report["assets"][0]["standard"], "FIPS 204");
    assert_eq!(report["assets"][1]["class"], "unknown");
    assert_eq!(report["sources"], serde_json::json!([]));
}

#[test]
fn config_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config");
    let path = file.to_str().unwrap();
    fs::write(
        &file,
        "# comment\nHostKey /private/secret\nKexAlgorithms -curve25519-sha256\n",
    )
    .unwrap();
    assert_eq!(
        run(&["assess", "--config", path])["evidence_status"],
        "no_evidence"
    );
    fs::write(&file,"HostKey /private/secret\nKexAlgorithms=+mlkem768x25519-sha256,curve25519-sha256 # secret\nHostKeyAlgorithms ML-KEM-768\nssl_ecdh_curve X25519MLKEM768:unknown;\n").unwrap();
    let report = run(&["assess", "--config", path]);
    assert!(!report.to_string().contains("secret"));
    let f = &report["findings"];
    assert_eq!(f[0]["evidence"]["line"], 2);
    assert_eq!(f[0]["disposition"], "hybrid_review");
    assert_eq!(f[1]["disposition"], "migration_review");
    assert_eq!(f[2]["disposition"], "purpose_mismatch");
    assert_eq!(f[3]["evidence"]["parameter"], "ML-KEM-768");
    assert_eq!(f[4]["disposition"], "unknown");
}

#[test]
fn readiness_matches_assessment() {
    let file = tempfile::NamedTempFile::new().unwrap();
    fs::write(
        file.path(),
        "SSLOpenSSLConfCmd Groups ML-DSA-44\ntls-groups X25519MLKEM768:X25519\n",
    )
    .unwrap();
    let path = file.path().to_str().unwrap();
    let r = run(&["readiness", "--config", path]);
    assert_eq!(
        r["readiness"],
        run(&["assess", "--config", path])["readiness"]
    );
    assert_eq!(r["readiness"]["mismatches"], 1);
    assert!(r["readiness"]["score"].is_null());
}

#[test]
fn public_certificate_and_runtime_cbom() {
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let path = dir.path().join("chain.pem");
    fs::write(&path, cert.cert.pem().repeat(2)).unwrap();
    let pem = path.to_str().unwrap();
    let inv = run(&["inventory", "--cert", pem]);
    let chain = inv["materials"]["certificates"].as_array().unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0]["sha256"].as_str().unwrap().len(), 64);
    fs::write(&path, cert.cert.der()).unwrap();
    let report = dir.path().join("report.json");
    fs::write(&report,r#"{"components":{"fleet_tls":{"observed_ms":123,"protocol":"TLSv1_3","cipher_suite":"TLS13_AES_256_GCM_SHA384","group":"X25519","provider":"rustls/ring","unexpected":"secret"}}}"#).unwrap();
    let bom = run(&[
        "cbom",
        "--cert",
        pem,
        "--algorithm",
        "ML-KEM-768",
        "--report",
        report.to_str().unwrap(),
    ]);
    assert_eq!(bom["specVersion"], "1.6");
    assert_eq!(
        bom["components"][1]["hashes"][0]["content"],
        chain[0]["sha256"]
    );
    assert_eq!(
        bom["components"][2]["cryptoProperties"]["assetType"],
        "protocol"
    );
    assert!(!bom.to_string().contains("secret"));
    fs::write(&path, cert.key_pair.serialize_pem()).unwrap();
    let rejected = Command::new(env!("CARGO_BIN_EXE_sentinelctl"))
        .args(["pqc", "inventory", "--cert", pem])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn detached_cbom_signature() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir_in("/dev/shm").unwrap();
    let ctl = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sentinelctl"))
            .current_dir(dir.path())
            .arg("pqc")
            .args(args)
            .output()
            .unwrap()
    };
    let key = dir.path().join("key.der");
    let public = ctl(&["attest", "generate", key.to_str().unwrap()]);
    assert!(public.status.success(), "{:?}", public.stderr);
    fs::write(dir.path().join("public"), public.stdout).unwrap();
    let signed = ctl(&[
        "cbom",
        "--algorithm",
        "ML-DSA-65",
        "--output",
        "cbom.json",
        "--signing-key",
        "key.der",
    ]);
    assert!(signed.status.success(), "{:?}", signed.stderr);
    let file = dir.path().join("cbom.json");
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    let verify = ["attest", "verify", "cbom.json", "--public-key", "public"];
    assert!(ctl(&verify).status.success());
    fs::write(file, "{}").unwrap();
    assert!(!ctl(&verify).status.success());
    assert!(!ctl(&["remediate", "--apply"]).status.success());
}
