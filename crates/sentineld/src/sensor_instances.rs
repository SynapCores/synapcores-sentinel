//! Individual sensor instances retain separate health and event identities.
use anyhow::Result;
use sentinel_core::{BoundedStr, Event, ParserKind, SensorConfig};
use sentinel_report::Reporter;
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub fn identity(config: &SensorConfig) -> String {
    let parser = match config.parser {
        ParserKind::Ssh => "sshd_log",
        ParserKind::Nginx => "nginx_log",
        ParserKind::Json => "json_log",
    };
    let hash = hex::encode(Sha256::digest(
        serde_json::to_vec(config).expect("typed sensor configuration"),
    ));
    let label = config
        .path
        .as_ref()
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| config.units.join(","));
    BoundedStr::<64>::new(format!("{parser}:{}:{label}", &hash[..16])).to_string()
}

pub async fn run(
    config: SensorConfig,
    tx: mpsc::Sender<Event>,
    reporter: Reporter,
    cancel: CancellationToken,
) -> Result<()> {
    let name = identity(&config);
    reporter.register_sensor(&name);
    loop {
        let status = if config.path.as_ref().is_some_and(|p| !p.exists()) {
            "waiting_for_log"
        } else {
            "running"
        };
        reporter.sensor_health(&name, status, None);
        let (local_tx, mut local_rx) = mpsc::channel(128);
        let mut reader = Box::pin(sentinel_sensors::run(
            config.clone(),
            local_tx,
            cancel.clone(),
        ));
        let result = loop {
            tokio::select! {
                _=cancel.cancelled()=>{reporter.sensor_health(&name,"stopped",None);return Ok(());},
                result=&mut reader=>break result,
                Some(mut event)=local_rx.recv()=>{
                    event.sensor=BoundedStr::new(&name);
                    tokio::select!{_=cancel.cancelled()=>return Ok(()),result=tx.send(event)=>{if result.is_err(){return Ok(());}}}
                }
            }
        };
        if cancel.is_cancelled() {
            return Ok(());
        }
        let error = result
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| "sensor exited".into());
        reporter.sensor_health(&name, "restarting", Some(&error));
        tokio::select! {_=cancel.cancelled()=>return Ok(()),_=tokio::time::sleep(Duration::from_secs(1))=>{}}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn same_parser_and_basename_at_different_paths_have_distinct_stable_ids() {
        let one = SensorConfig {
            path: Some("/one/access.log".into()),
            parser: ParserKind::Nginx,
            ..Default::default()
        };
        let two = SensorConfig {
            path: Some("/two/access.log".into()),
            ..one.clone()
        };
        assert_ne!(identity(&one), identity(&two));
        assert_eq!(identity(&one), identity(&one));
        assert!(identity(&one).len() <= 64);
    }
    #[tokio::test]
    async fn one_failed_instance_cannot_look_healthy_due_to_another_instances_events() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.log");
        std::fs::write(&path,"Nov 30 00:00:00 host sshd[1]: Failed password for user from 192.0.2.2 port 1234 ssh2\n").unwrap();
        let healthy = SensorConfig {
            path: Some(path),
            from_start: true,
            ..Default::default()
        };
        let failed = SensorConfig {
            path: Some(dir.path().to_path_buf()),
            ..healthy.clone()
        };
        let report = Reporter::new(8);
        let cancel = CancellationToken::new();
        let (tx, mut rx) = mpsc::channel(8);
        let a = tokio::spawn(run(
            healthy.clone(),
            tx.clone(),
            report.clone(),
            cancel.clone(),
        ));
        let b = tokio::spawn(run(failed.clone(), tx, report.clone(), cancel.clone()));
        let event = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(event.sensor.as_str(), identity(&healthy));
        report.observe(&serde_json::json!({"type":"event","event":event}));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if report.snapshot()["sensors"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| {
                        s["name"] == identity(&failed) && s["errors"].as_u64().unwrap_or(0) > 0
                    })
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(report.snapshot()["sensors"].as_array().unwrap().len(), 2);
        cancel.cancel();
        a.await.unwrap().unwrap();
        b.await.unwrap().unwrap();
    }
}
