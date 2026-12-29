//! Operator-signed, monotonic policy distribution over the pinned fleet channel.
use anyhow::{ensure, Context, Result};
use sentinel_core::{FleetConfig, FleetRole};
use sentinel_crypto::{evidence, Policy};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    payload: String,
    signature: evidence::Signature,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(default)]
    max_handshakes_per_minute: Option<u32>,
    schema: String,
    domain: String,
    revision: u64,
    mode: Mode,
    hub: Policy,
    agent: Policy,
}
#[derive(Deserialize, Serialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mode {
    Audit,
    Enforce,
}

pub(crate) struct Active {
    pub max_handshakes_per_minute: Option<u32>,
    pub envelope: Arc<Envelope>,
    pub effective: FleetConfig,
    pub revision: u64,
    pub digest: String,
    pub(crate) mode: Mode,
    hub: Policy,
    agent: Policy,
}

impl Active {
    pub fn kex_matches(&self, group: &str, agent: bool) -> bool {
        let allows = |p: &Policy| {
            if matches!(
                group.to_ascii_lowercase().as_str(),
                "x25519mlkem768" | "secp256r1mlkem768"
            ) {
                p.allow_alternate_hybrid || group.eq_ignore_ascii_case(&p.preferred_group)
            } else {
                !p.hybrid_required && matches!(group, "X25519" | "secp256r1")
            }
        };
        allows(&self.hub) && (!agent || allows(&self.agent))
    }

    pub fn status(&self) -> Value {
        json!({"max_handshakes_per_minute":self.max_handshakes_per_minute,"revision":self.revision,"sha256":self.digest,"mode":self.mode,"effective":self.effective.pqc,"targets":{"hub":self.hub,"agent":self.agent}})
    }

    pub fn save(&self, state: &Path) -> Result<()> {
        super::journal::atomic_json(&cache(state), self.envelope.as_ref())
    }
}

fn cache(state: &Path) -> PathBuf {
    state.join("fleet-policy.json")
}

fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= limit,
        "invalid policy input"
    );
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "policy input too large");
    Ok(bytes)
}

fn source(path: &Path) -> Result<Envelope> {
    let mut sig = path.as_os_str().to_owned();
    sig.push(".sig");
    Ok(Envelope {
        payload: String::from_utf8(read(path, 16384)?)?,
        signature: serde_json::from_slice(&read(Path::new(&sig), 16384)?)?,
    })
}

fn permits(old: &Policy, new: &Policy) -> bool {
    (!old.hybrid_required || new.hybrid_required) && (old.compat_mode || !new.compat_mode)
}

pub(crate) fn check(
    base: &FleetConfig,
    envelope: Envelope,
    current: Option<&Active>,
) -> Result<Active> {
    let sync = base.policy_sync.as_ref().context("policy sync disabled")?;
    let bytes = envelope.payload.as_bytes();
    ensure!(
        bytes.len() <= 16384 && envelope.signature.signature.len() <= 8192,
        "oversized policy"
    );
    let key = String::from_utf8(read(&sync.public_key, 8192)?)?;
    evidence::verify(bytes, &envelope.signature, key.trim())?;
    let doc: Document = serde_json::from_slice(bytes)?;
    ensure!(
        doc.schema == "sentinel-fleet-policy-v1"
            && crate::valid_host_id(&doc.domain)
            && doc.domain == sync.domain,
        "wrong policy schema or domain"
    );
    ensure!(
        doc.revision >= sync.min_revision && sync.min_revision > 0,
        "policy below local revision floor"
    );
    let digest = hex::encode(Sha256::digest(bytes));
    if let Some(old) = current {
        ensure!(
            doc.revision > old.revision || (doc.revision == old.revision && digest == old.digest),
            "policy replay or conflicting revision"
        );
    }
    ensure!(
        doc.max_handshakes_per_minute
            .is_none_or(|n| (60..=100000).contains(&n)),
        "invalid handshake limit"
    );
    doc.hub.provider()?;
    doc.agent.provider()?;
    ensure!(
        doc.hub.allow_alternate_hybrid
            || doc.agent.allow_alternate_hybrid
            || doc.hub.preferred_group == doc.agent.preferred_group,
        "no shared hybrid group"
    );
    let mut effective = base.clone();
    if doc.mode == Mode::Enforce {
        effective.pqc = match base.role {
            FleetRole::Hub => doc.hub.clone(),
            FleetRole::Agent => doc.agent.clone(),
        };
    }
    super::validate_config(&effective)?;
    ensure!(
        effective.pqc.compat_mode || effective.evidence_key.is_some(),
        "strict rollout requires evidence key"
    );
    ensure!(
        permits(&base.pqc, &effective.pqc),
        "policy weakens local security floor"
    );
    if let Some(old) = current {
        ensure!(
            old.mode != Mode::Enforce || doc.mode == Mode::Enforce,
            "an audit document cannot replace an enforced policy"
        );
        let prev = &old.effective.pqc;
        ensure!(
            permits(prev, &effective.pqc),
            "policy weakens active security floor"
        );
        if base.role == FleetRole::Hub {
            ensure!(
                prev.preferred_group == effective.pqc.preferred_group
                    || effective.pqc.allow_alternate_hybrid,
                "stage hub group changes with both hybrid groups enabled"
            );
        }
    }
    Ok(Active {
        max_handshakes_per_minute: doc.max_handshakes_per_minute,
        envelope: Arc::new(envelope),
        effective,
        revision: doc.revision,
        digest,
        mode: doc.mode,
        hub: doc.hub,
        agent: doc.agent,
    })
}

pub(crate) fn cached(base: &FleetConfig, state: &Path) -> Result<Option<Active>> {
    let Some(sync) = &base.policy_sync else {
        return Ok(None);
    };
    ensure!(
        sync.source.is_some() == (base.role == FleetRole::Hub),
        "only the hub requires a policy source"
    );
    let path = cache(state);
    if !path.try_exists()? {
        return Ok(None);
    }
    Ok(Some(check(
        base,
        serde_json::from_slice(&read(&path, 128 * 1024)?)?,
        None,
    )?))
}

pub(crate) fn candidate(base: &FleetConfig, current: Option<&Active>) -> Result<Option<Active>> {
    let Some(path) = base.policy_sync.as_ref().and_then(|s| s.source.as_ref()) else {
        return Ok(None);
    };
    let env = source(path)?;
    if current.is_some_and(|old| {
        old.envelope.payload == env.payload
            && old.envelope.signature.signature == env.signature.signature
    }) {
        return Ok(None);
    }
    let next = check(base, env, current)?;
    if current.is_none() {
        ensure!(
            base.pqc.preferred_group == next.effective.pqc.preferred_group
                || next.effective.pqc.allow_alternate_hybrid,
            "first rollout must retain bootstrap group"
        );
    }
    Ok(Some(next))
}

pub fn inspect(base: &FleetConfig, state: &Path) -> Result<Value> {
    let current = cached(base, state)?;
    let next = candidate(base, current.as_ref())?;
    Ok(
        json!({"local":base.pqc,"cached":current.map(|p|p.status()),"candidate":next.map(|p|p.status())}),
    )
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn signed_cache_binds_domain_revision_and_trust_key() -> Result<()> {
    let dir = tempfile::tempdir_in("/dev/shm")?;
    let key = dir.path().join("operator.der");
    let public = dir.path().join("operator.pub");
    std::fs::write(&public, evidence::Signer::generate(&key)?)?;
    let signer = evidence::Signer::load(&key)?;
    let cfg = FleetConfig {
        policy_sync: Some(sentinel_core::PolicySync {
            domain: "lab".into(),
            public_key: public.clone(),
            min_revision: 5,
            source: None,
        }),
        evidence_key: Some(key),
        ..Default::default()
    };
    let sign = |domain: &str, revision: u64, mode: &str| -> Result<Envelope> {
        let payload=json!({"schema":"sentinel-fleet-policy-v1","domain":domain,"revision":revision,"mode":mode,"hub":Policy::default(),"agent":Policy::default()}).to_string();
        Ok(Envelope {
            signature: signer.sign(payload.as_bytes())?,
            payload,
        })
    };
    assert!(check(&cfg, sign("lab", 4, "enforce")?, None).is_err());
    assert!(check(&cfg, sign("other", 5, "enforce")?, None).is_err());
    let installed = check(&cfg, sign("lab", 6, "enforce")?, None)?;
    installed.save(dir.path())?;
    let last = cached(&cfg, dir.path())?.unwrap();
    assert_eq!(installed.digest, last.digest);
    assert!(check(&cfg, sign("lab", 5, "enforce")?, Some(&last)).is_err());
    assert!(check(&cfg, sign("lab", 7, "audit")?, Some(&last)).is_err());
    let mut modified = sign("lab", 7, "enforce")?;
    modified.payload.push(' ');
    assert!(check(&cfg, modified, Some(&last)).is_err());
    std::fs::write(
        public,
        evidence::Signer::generate(&dir.path().join("other.der"))?,
    )?;
    assert!(cached(&cfg, dir.path()).is_err());
    Ok(())
}
