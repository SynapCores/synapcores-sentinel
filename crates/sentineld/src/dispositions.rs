//! Bound automatic response identity by incident age, not by firewall TTL.
//! An unexpired ID is never evicted to make room for an attacker-controlled ID.
use anyhow::{ensure, Result};
use sentinel_store::{AuditEntry, MAX_RECORD_BYTES};
use std::{
    collections::HashMap,
    fs::File,
    io::{BufRead, BufReader, Read},
    path::Path,
};

#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    New,
    Duplicate,
    Full,
    Expired,
}
pub struct Dispositions {
    ids: HashMap<String, u64>,
    capacity: usize,
    age_ms: u64,
    blocked_until_ms: u64,
}
impl Dispositions {
    pub fn new(capacity: usize, age_secs: u64) -> Self {
        Self {
            ids: HashMap::new(),
            capacity: capacity.max(1),
            age_ms: age_secs.saturating_mul(1000),
            blocked_until_ms: 0,
        }
    }
    pub fn recover(path: &Path, capacity: usize, age_secs: u64, now_ms: u64) -> Result<Self> {
        let mut cache = Self::new(capacity, age_secs);
        sentinel_store::verify(path)?;
        if !path.exists() {
            return Ok(cache);
        }
        let mut input = BufReader::new(File::open(path)?);
        loop {
            let mut bytes = Vec::new();
            let n = (&mut input)
                .take(MAX_RECORD_BYTES as u64 + 1)
                .read_until(b'\n', &mut bytes)?;
            if n == 0 {
                break;
            }
            ensure!(
                n <= MAX_RECORD_BYTES && bytes.last() == Some(&b'\n'),
                "bad disposition audit framing"
            );
            let entry: AuditEntry = serde_json::from_slice(&bytes)?;
            let p = entry.payload;
            if p["type"] != "triage" || p["handled_for_enforcement"] == false {
                continue;
            }
            let Some(id) = p["incident_id"].as_str() else {
                continue;
            };
            let created = p["incident_created_ms"].as_u64().unwrap_or(entry.ts_ms);
            if now_ms.saturating_sub(created) > cache.age_ms {
                continue;
            }
            if cache.ids.len() < cache.capacity || cache.ids.contains_key(id) {
                cache.ids.insert(id.into(), created);
            } else {
                cache.blocked_until_ms = cache
                    .blocked_until_ms
                    .max(created.saturating_add(cache.age_ms));
            }
        }
        Ok(cache)
    }
    pub fn admit(&mut self, id: &str, created: u64, now: u64) -> Admission {
        if created > now.saturating_add(1000) || now.saturating_sub(created) > self.age_ms {
            return Admission::Expired;
        }
        self.ids
            .retain(|_, ts| now.saturating_sub(*ts) <= self.age_ms);
        if self.ids.contains_key(id) {
            return Admission::Duplicate;
        }
        if self.ids.len() >= self.capacity || now < self.blocked_until_ms {
            return Admission::Full;
        }
        self.ids.insert(id.into(), created);
        Admission::New
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn duplicate_outlives_block_and_capacity_never_evicts_it() {
        let mut cache = Dispositions::new(1, 86400);
        assert_eq!(cache.admit("a", 1000, 1000), Admission::New);
        assert_eq!(cache.admit("b", 2000, 2000), Admission::Full);
        assert_eq!(cache.admit("a", 1000, 700000), Admission::Duplicate);
        assert_eq!(cache.admit("a", 1000, 86402000), Admission::Expired);
    }
    #[test]
    fn restart_recovers_committed_ids_and_overflow_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let mut log = sentinel_store::AuditLog::open(&state, 65536).unwrap();
        log.append(serde_json::json!({"type":"triage","incident_id":"a","incident_created_ms":1000,"handled_for_enforcement":true})).unwrap();
        log.append(serde_json::json!({"type":"triage","incident_id":"b","incident_created_ms":1100,"handled_for_enforcement":true})).unwrap();
        let mut cache = Dispositions::recover(&state.join("audit.jsonl"), 1, 86400, 2000).unwrap();
        assert_eq!(cache.admit("a", 1000, 2000), Admission::Duplicate);
        assert_eq!(cache.admit("b", 1100, 2000), Admission::Full);
        assert_eq!(cache.admit("c", 2000, 2000), Admission::Full);
    }
}
