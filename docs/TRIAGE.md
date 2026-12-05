# Automatic model triage

See the [recorded frontier qualification](AI_QUALIFICATION.md) for the live setup,
40-case results and remaining classification limits.

Automatic triage consumes selected verified observations on a bounded background
queue. It calls SynapCores SQL, validates the response, and returns a proposal to
the daemon's independent local policy. It has no firewall client and never runs
model-suggested commands.

## First-run SynapCores and OpenAI setup

Run `sentineld` interactively with no existing profile. First-run setup explains
cloud processing and prompts for the path to a private OpenAI API-key file.
For unattended setup, supply the file explicitly:

```sh
sentineld --ai-key-file /private/openai.key
# Reuse an operator-verified portable engine instead of downloading one:
sentineld --ai-key-file /private/openai.key \
  --synapcores-bin /absolute/path/to/synapcores
```

The file contains one raw API key, has mode `0600` or stricter, and must not be a
shell script or symlink. Its contents never enter generated TOML or command
arguments. Do not paste keys into logs or the dashboard. `--triage-model` selects
another explicitly supported model; the managed profile defaults to
`gpt-6.2-astra`. Operator-provided engine executables must already be trusted;
a version probe alone is not an authenticity check.

The managed profile downloads the pinned, SHA-256-verified SynapCores 2.5.1-ce
archive when needed, starts a private authenticated loopback instance and creates
a tool-disabled `sentinel_triage` persona. Data, engine cache, bounded private log
and durable application credentials live under
`state_dir/managed-synapcores`. The owned process stops with the daemon; restarting
the daemon reopens its data and application key. It does not modify another
SynapCores installation or use another application's secrets.

Managed bootstrap and SQL use HTTPS with a private persisted trust anchor
(`managed-synapcores/backend-ca.pem`, recorded as `[synapcores].ca_file`). The
client verifies the server identity before sending its bootstrap password or
application token; a competing local listener cannot gain trust by answering a
plain `/health` request. The upstream OpenAI key stays in the private adapter.
The engine receives a separate short-lived adapter capability, rotated on
adapter startup, rather than the real cloud credential.

The profile enables asynchronous review of deterministic detections and sparse
ordinary-traffic sampling (`review_blocked = true`,
`benign_sample_every = 1000`). Only verified, non-allowlisted sources are admitted.
Sampling is not analysis of every successful request. Automatic model-driven
blocking remains off. The OpenAI adapter currently caps requests at 100 per UTC
day and generated output at 2048 tokens per request, including any reasoning
budget. These are call/token limits, not a guarantee of a particular dollar bill.

Cloud triage sends the bounded incident projection to OpenAI and uses the
operator's paid API account. The pinned engine's legacy OpenAI SQL dispatcher is
not frontier-compatible. Sentinel therefore uses an authenticated private
loopback adapter on the engine's Anthropic-compatible wire; the actual cloud
provider is OpenAI. The adapter refuses tools and arbitrary model/endpoint
changes and emits modern, strict-schema OpenAI requests. No Anthropic cloud key
is needed for this route. The [next-release provider SRD](SYNAPCORES_OPENAI_PROVIDER_UPGRADE_SRD.md)
describes removal of this workaround after native engine qualification.

Pressing Enter without a key leaves AI setup pending. `--no-prompt` never searches
for credentials; provide `--ai-key-file` explicitly or use `--without-ai` to opt
out. AI setup/provider failures leave deterministic detection running and appear
as unavailable in the dashboard. Backend storage readiness is separate from a
successful typed model verdict.

## Use an existing SynapCores instance

Existing installations can continue to configure an authenticated backend and
its already available model. The following is an explicit example, not the
managed frontier profile:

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
delimited as untrusted data. The triage worker submits inference through the
authenticated engine SQL gateway; the managed adapter supplies cloud HTTP
transport when selected. The
[official SQL reference](https://docs.synapcores.com/sql-reference/)
defines the agent, generation, persona and memory contracts.

For the managed OpenAI profile, the engine reaches the private compatibility
adapter, which makes the cloud HTTP request. Its strict JSON-schema controls
replace unsupported legacy provider generation knobs on that transport; local
model grammar/sampling settings should not be interpreted as an OpenAI contract.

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

This historical Qwen result is preserved; it does not qualify the managed
frontier model. The new setup's engine-to-stub SQL/restart test and direct OpenAI
readiness request establish different integration layers. Combined real-engine,
paid-model attack/benign evaluation must retain every false classification,
refusal and incomplete response and identify the exact model and corpus used.

## Dashboard results

The `/report#ai` section and JSON report's `ai` object show current provider,
model, setup/readiness state, pending work, actual model calls and a bounded
history of received verdicts. Each result identifies its provider/model/method,
class, category, model-reported confidence, redacted explanation and policy
disposition. Model confidence is not measured accuracy.

Analysis attempts count worker incident attempts, while provider requests count
actual upstream HTTP requests. An agent attempt and generation fallback can
consume more than one provider request. When available, the dashboard displays
the UTC day's provider requests/limit and per-request generated-token cap;
unavailable usage stays unknown rather than appearing as zero. These counters
do not guarantee a particular monetary spend.

Null/invalid verdicts, queued work and enforcement records do not count as
completed model analyses. Proposals remain distinct from committed policy
decisions and confirmed firewall results. Receipt correlation is scoped to each
daemon process so reused proposal IDs after restart cannot confirm a new action
using an old receipt. Historical entries without model metadata are marked as
not recorded rather than attributed to the current model.
