#![forbid(unsafe_code)]
//! Bounded JSONL adapter for evaluating the exact production triage function.
//! It reads no provider keys, starts no engine and has no firewall client.
use anyhow::{Context, Result};
use sentinel_core::{BoundedStr, Config, Event, Finding};
use sentinel_store::SynapClient;
use sentinel_triage::{triage_with_method, Incident};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};

const MAX_LINE_BYTES: usize = 64 * 1024;
const MAX_CASES: usize = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaseInput {
    id: String,
    event: Event,
    finding: Finding,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn error_id(bytes: &[u8], line: usize) -> String {
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .and_then(|value| value.get("id").and_then(Value::as_str).map(str::to_owned))
        .filter(|id| valid_id(id))
        .unwrap_or_else(|| format!("line-{line}"))
}

fn emit(output: &mut impl Write, value: &Value) -> Result<()> {
    serde_json::to_writer(&mut *output, value)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let path = std::env::args()
        .nth(1)
        .context("supply a Sentinel configuration file")?;
    let config = Config::load(path)?;
    sentinel_triage::validate_config(&config.triage)?;
    let client = SynapClient::new(config.synapcores.as_ref().context("configure SynapCores")?)?;
    let provider = BoundedStr::<64>::new(
        std::env::var("SENTINEL_EVAL_PROVIDER").unwrap_or_else(|_| "synapcores".into()),
    );
    let model = config.triage.model.as_deref().unwrap_or("backend_default");
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut line = 0;
    loop {
        let mut bytes = Vec::with_capacity(4096);
        // Take limits allocation before read_until sees attacker-controlled input.
        let count =
            Read::take(&mut input, (MAX_LINE_BYTES + 1) as u64).read_until(b'\n', &mut bytes)?;
        if count == 0 {
            break;
        }
        line += 1;
        let id = error_id(&bytes, line);
        let error = if line > MAX_CASES {
            Some("case_limit")
        } else if bytes.len() > MAX_LINE_BYTES {
            Some("line_limit")
        } else {
            None
        };
        if let Some(error) = error {
            emit(
                &mut output,
                &json!({"id":id,"status":"error","verdict":null,"method":"none","provider":provider,"model":model,"error_type":error}),
            )?;
            // Stop rather than interpreting the rest of a truncated line as cases.
            break;
        }
        let parsed = serde_json::from_slice::<CaseInput>(&bytes);
        let case = match parsed {
            Ok(case) if valid_id(&case.id) => case,
            _ => {
                emit(
                    &mut output,
                    &json!({"id":id,"status":"error","verdict":null,"method":"none","provider":provider,"model":model,"error_type":"invalid_case"}),
                )?;
                continue;
            }
        };
        let started = std::time::Instant::now();
        let incident = Incident::new(case.event, case.finding);
        let result = triage_with_method(&client, &config.triage, &incident).await;
        let elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let value = match result {
            Ok((verdict, method)) => {
                json!({"id":case.id,"status":"triaged","verdict":verdict,"method":method,"provider":provider,"model":model,"elapsed_ms":elapsed_ms})
            }
            // Provider bodies can contain credentials or echoed evidence. Only a
            // fixed code crosses this protocol; errors still count as failures.
            Err(_) => {
                json!({"id":case.id,"status":"error","verdict":null,"method":"none","provider":provider,"model":model,"elapsed_ms":elapsed_ms,"error_type":"triage_failed"})
            }
        };
        emit(&mut output, &value)?;
    }
    Ok(())
}
