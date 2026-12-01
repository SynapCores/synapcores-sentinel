# Automatic model triage

Automatic triage consumes ambiguous verified observations on a bounded background
queue. It calls SynapCores SQL, validates the response, and returns a proposal to
the daemon's independent local policy. It has no firewall client and never runs
model-suggested commands.

```toml
[synapcores]
url = "http://127.0.0.1:8080"
token_file = "/etc/sentineld/synapcores.token"
timeout_secs = 120

[triage]
enabled = true
persona = "aidb-assistant"
model = "qwen2.5:7b"
queue_capacity = 256
max_pending = 1024
max_attempts = 5
retry_base_secs = 30
timeout_secs = 90
min_confidence = 0.8
auto_block = false
generation_fallback = true
use_memory = false
max_incident_age_secs = 86400
```

Start with model blocking disabled while evaluating representative incidents.
The model's reported confidence is not a calibrated accuracy measurement. Rules
and deterministic blocks remain active when the backend, model, queue or model
response fails.

## Inference paths

The primary call is parameterized `AGENT_RUN`, with the configured persona/model,
five agent iterations and a bounded deadline. Evidence and recalled memory are
delimited as untrusted data. The daemon never calls a model HTTP endpoint. The
[official SQL reference](https://docs.synapcores.com/sql-reference/)
defines the agent, generation, persona and memory contracts.

`generation_fallback = true` explicitly permits a second SynapCores SQL call when
the agent yields no valid verdict. It uses `GENERATE` with a fixed closed-schema
GBNF grammar, temperature zero, fixed seed and output-token cap. This path runs
on the **backend's configured generation model**; the per-call `triage.model`
override applies to `AGENT_RUN`. It provides bounded classification when a small
model cannot complete a ReAct tool loop. It does not claim to have performed
agent tool retrieval. Set the flag false to require the agent path exclusively.

Every persisted triage result identifies `method = agent_run`, `generate`, or
`none`. Both paths use the same closed schema, finite confidence range, TTL cap,
protected-source checks and enforcement policy. Unknown fields, prose, Markdown,
NULL, model errors and invalid values never become commands or arbitrary targets.

For a dedicated tool-disabled JSON persona on a dedicated instance, an operator
can run:

```sql
CREATE PERSONA sentinel_triage WITH (
  system_prompt = 'Classify defensive security evidence. Return exactly the requested JSON schema, without commands or external text.',
  response_type = 'json',
  tool_enabled = false
);
```

Then set `persona = "sentinel_triage"`. A tool-capable generation model is required
for full agent retrieval. Current local-provider models must be installed through
the engine's OCI registry into that instance's `data_dir/models`; a loose GGUF
in a legacy models directory is not automatically an installed registry alias.

## Durability and retry

The worker commits incidents before inference, preserves pending retries across
restart, uses capped exponential backoff, and coalesces equivalent source/rule
observations into five-minute buckets. The disk queue, completed-ID retention,
input queue, incident bytes and number of attempts have hard bounds. A lifetime
lock prevents concurrent writers. Disk writes occur on blocking workers so fsync
does not stall the async event loop.

A resolved result stays on disk and is redelivered until the daemon acknowledges
its disposition. The daemon acknowledges only after its triage audit record is
fsynced. Proposal evaluation does not reserve live policy state or consume the
block budget. Only after commit does the daemon recheck current policy and
dispatch, recording a separate `triage_enforcement` decision. If the audit is
full, deterministic protection remains available without a ghost model block.
A crash after commit but before dispatch can omit a model action; old evidence
is not replayed to compensate. Notification/no-action recommendations remain
notifications even when the classification is malicious. Recovery also scans recent verified audit observations to recover a
notification interrupted before the worker's initial commit. Exhausted attempts
or expired incidents produce a `needs_human` result with no automatic action.
Queue errors disable model actions and are reported separately from deterministic
protection. Inspect the triage component's queue/retry/error counters in the report.

When `use_memory = true`, the worker recalls at most three matches from each of
`sentinel_incidents` and `sentinel_feedback`. A successful verdict can update a
signature lesson through parameterized `MEMORY_UPSERT` with
`replace_higher_confidence`. This requires the backend's embedding model and
appropriate permissions. Recalled text is bounded untrusted evidence; it cannot
change the local allowlist, TTL bounds or command protocol.

## Native end-to-end validation

The reusable harness starts temporary authenticated, loopback-only SynapCores and
daemon instances, drives 30 synthetic nginx failures through the actual file
sensor, and waits for an automatic, durable typed verdict. It removes temporary
credentials, logs and processes. No host firewall or real account is changed.

```sh
cargo build --workspace --locked
cargo build -p sentinel-triage --example live_triage --locked
# Prepare a separate engine data directory and pull a model there using its CLI.
python3 scripts/validate-triage.py \
  --engine-bin /absolute/path/to/synapcores \
  --model-store /absolute/path/to/isolated-engine-data \
  --model-name qwen2.5:0.5b \
  --output native-triage-results.json
```

The implementation test exercised real native inference on SynapCores 2.5.1-ce
and Qwen 2.5 0.5B through the explicit constrained-generation fallback. This proves
integration and failure handling; the small model's classifications were **not**
qualified for production accuracy. The result artifact records that limitation.
Use representative benign, malicious, shared-NAT and prompt-injection fixtures
with the intended production model before enabling model-driven blocks.
