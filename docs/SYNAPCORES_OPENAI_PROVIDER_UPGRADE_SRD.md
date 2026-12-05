# SynapCores OpenAI provider upgrade — software requirements

**Status:** proposed engineering specification for the next engine release.

**Prepared:** December 5, 2026.

**Owners:** SynapCores NLP/provider, gateway, SQL execution, security and release teams.

**Consumers:** Sentinel automatic triage, SQL `GENERATE`/`AGENT_RUN`, REST AI and chat agents.

## 1. Problem and acceptance boundary

The inspected OpenAI completion provider builds legacy Chat Completions requests
for text generation, tool calling, vision and its health probe. It sends
`max_tokens`; its advertised model list contains GPT-3.5/GPT-4-era identifiers.
A live request to `gpt-6.2-astra` rejected that token parameter. A modern request
using `max_completion_tokens`, medium reasoning and strict structured output
succeeded. A configured cloud key therefore does not establish that the engine
can run the selected frontier model.

Sentinel needs a dependable, bounded classification service with provider/model
identity visible in its audit and dashboard. The next engine release must
remove the need for a consumer-specific compatibility adapter. Correct transport
and valid JSON are separate from classification accuracy: neither a successful
probe nor a stronger model establishes error-free security decisions.

This specification covers OpenAI text generation, tools, structured output,
streaming, provider setup and operational reporting. Existing embedding behavior
must remain compatible and receive regression coverage. New security models,
unrestricted autonomous tools, automatic firewall authority and cross-vendor
fallback are outside scope.

**MUST** requirements are release gates. **SHOULD** requirements require either
implementation or an explicit, reviewed deferral in the release report. Proposed
configuration names below describe the contract; the team may rename them before
implementation while preserving the requirements and migration behavior.

## 2. Observed evidence and its limits

| Evidence | Confirmed observation | What it establishes |
| --- | --- | --- |
| Source inspection | `aidb-nlp/src/providers/openai.rs`: `complete`, `chat_with_tools`, `complete_multimodal` and completion `health_check` use `/chat/completions` and `max_tokens`; health requests one token. | Current inspected source behavior, not the identity of every released binary. |
| Source inspection | `complete` and `chat_with_tools` use `self.model`, despite requests carrying a model override. Vision selects an override but reports the configured model in its response metadata. | An implementation gap requiring override and provenance tests. |
| Source inspection | Gateway OpenAI setup honors configured `base_url`; the SQL dispatcher constructs its OpenAI provider with `base_url: None` and a different timeout. | Potential SQL/REST routing divergence, including bypass of a configured private endpoint. |
| Source inspection | Gateway OpenAI setup reads `OPENAI_API_KEY` when the config lacks a key; the inspected SQL OpenAI arm initializes only when its `ai_config.api_key` is populated. | Environment-key parity needs an engine integration test; do not assume one builder proves the other receives the resolved credential. |
| Direct upstream request | `gpt-6.2-astra`, `max_tokens:512`, `temperature:0`: HTTP 400, code `unsupported_parameter`, parameter `max_tokens`; response requested `max_completion_tokens`. | Reproduction of the legacy-token incompatibility. It does not establish which other legacy fields are accepted. |
| Direct upstream request | `max_completion_tokens:2048`, `reasoning_effort:"medium"`, strict JSON schema, no sampling fields: HTTP 200, parsed `ready:true`, about 2.74 seconds and 53 reported total tokens. | One successful authenticated upstream inference; no throughput, security accuracy or production SLO claim. |
| Released-engine integration with a local stub | Owned SynapCores 2.5.1-ce booted with authentication, returned the exact marker through SQL `GENERATE` using the configured Anthropic-compatible loopback adapter, and reused its durable application key after restart. | Confirms engine SQL reaches the selected adapter and avoids a silent stub service. The adapter endpoint was a local no-inference test stub; it does not prove paid OpenAI inference. |

Source was inspected under `/Users/workcomputer/IP/aidb`, repository HEAD
`15d5069c`. Capture the actual reviewed source tree and built binary hashes in
the implementation report; a checkout identifier alone does not certify a
clean tree or establish release provenance. No key or Authorization header is
included in this document.

Sentinel's current managed workaround keeps the public provider identity OpenAI,
but uses the qualified engine's Anthropic-compatible loopback wire format to an
authenticated private adapter. That adapter builds modern requests for the real
OpenAI upstream. The wire format does not imply use of Claude or an Anthropic
cloud account. Engine-to-local-stub integration and direct OpenAI inference have
been verified separately; the combined paid-inference path and attack/benign
quality qualification must be reported from their own actual test results.

The managed integration must authenticate the local engine's identity as well
as its API client. Literal loopback binding alone does not prevent another local
process from winning a startup-port race or rebinding a stopped listener.
Qualification must exercise pinned local TLS against a different certificate
and confirm rejection before bootstrap passwords or application keys are sent.
The engine-to-adapter credential must be a separate private capability token;
the real OpenAI key must remain in the adapter and never enter engine arguments,
configuration or environment. These are Sentinel integration controls, not
evidence that the unchanged native engine OpenAI provider has been upgraded.

The [OpenAI model catalog](https://developers.openai.com/api/docs/models/gpt-6.2-astra)
currently documents Astra support for Chat Completions, Responses, structured
output, streaming and function calling. It also rejects reasoning effort `none`.
This is a dated compatibility reference, not a permanent model allowlist.

## 3. Architecture and source touchpoints

Use one capability-aware provider factory and normalized request/response
contract beneath both SQL and REST dispatch. The selected transport serializer
must be shared by ordinary generation, agent tool calls, vision where supported,
and inference readiness probes. Endpoint selection must precede submission.

| Touchpoint | Required work |
| --- | --- |
| `crates/aidb-nlp/src/providers/openai.rs` | Replace fixed legacy serialization; implement transport adapters, bounded parsing, typed outcomes and safe errors. |
| `crates/aidb-nlp/src/providers/mod.rs` | Extend request settings, capability and result metadata without silently changing other providers. |
| `crates/aidb-nlp/src/service.rs` | Resolve and validate the actual model before cache lookup and dispatch; propagate deadlines and metadata. |
| `crates/aidb-nlp/src/provider_arms.rs` | Centralize the OpenAI factory alongside shared cloud-provider configuration. |
| `crates/aidb-gateway/src/server.rs`, `config.rs` | Adopt the factory, validate settings, expose separated readiness and sanitized operational state. |
| `crates/aidb-core-ops/src/query_ops.rs` | Adopt the same factory for tenant SQL, including base URL, credentials, timeout and model settings. |
| Agent adapters and `_system_agent_runs` | Preserve tool-call protocol and record actual model/transport/completion status. |
| Configuration examples, migrations and release tests | Document defaults, compatibility, security profiles and gated qualification commands. |

**OAI-001 — MUST:** SQL `GENERATE`, SQL `AGENT_RUN` and REST AI must resolve
equivalent provider settings identically. Tenant authorization may restrict a
setting but must not silently replace it. A custom endpoint must never be
honored by REST while SQL sends the same workload elsewhere.

**Priority P0:** dispatch parity, credential resolution and modern token
serialization jointly block release. Renaming `max_tokens` in the NLP serializer
alone is insufficient. Integration tests must cover an environment-only key,
explicit key-file/config selection and a configured private endpoint through
the tenant SQL path as well as the master REST path. Do not infer released-binary
behavior solely from a source builder or a direct upstream request.

**OAI-002 — MUST:** Resolve model precedence explicitly: authorized per-call
override, persona/agent selection, then provider default. Honor the request's
resolved model in every path and cache key. Persist both requested and returned
model identities; never report the default as the model used after an override.

**OAI-003 — MUST:** Unknown provider names, denied models and missing credentials
return typed configuration/authorization failures. They must not select a stub,
empty response, different vendor or smaller model. Fallback requires an explicit
operator policy naming the alternative and must remain visible in provenance.

## 4. Capabilities, APIs and generation controls

**OAI-010 — MUST:** Define a versioned model-capability registry describing
supported transports, token-limit parameter, reasoning settings, sampling,
structured output, tools, streaming and input modalities. `GET /models`
availability is not a complete capability description. Support administrator
overrides for private compatible endpoints, validate contradictions, and expose
the effective profile/version. Unknown models requiring security-critical
features must fail closed until a reviewed profile is supplied.

**OAI-011 — MUST:** Support explicit `chat_completions`, `responses` and
capability-driven `auto` transport selection. `auto` must resolve before the
first inference request; it must not retry a failed generation through another
API with changed semantics. Existing configurations retain their documented
transport until migrated; newly generated frontier profiles may select Responses.
OpenAI recommends Responses for reasoning workloads while continuing to support
Chat Completions. [Reasoning guide](https://developers.openai.com/api/docs/guides/reasoning)

| Normalized intent | Modern Chat Completions | Responses |
| --- | --- | --- |
| Input conversation | `messages` | `input` items and permitted instructions |
| Generated-token budget | `max_completion_tokens` | `max_output_tokens` |
| Reasoning effort | `reasoning_effort` | `reasoning.effort` |
| Strict JSON schema | `response_format.json_schema` | `text.format` with JSON schema |
| Function invocation/results | Tool calls and matching tool messages | Function-call/output items and matching `call_id` |
| Completion outcome | Finish reason, refusal and choices | Response status, incomplete details and typed output items |

**OAI-012 — MUST:** Serialize exactly one valid token-limit field. Retain
`max_tokens` only for an explicitly compatible legacy profile; never send it
alongside a modern limit. Document that generated-token budgets can include
non-visible reasoning/formatting, so a budget is not a guarantee of that many
visible answer tokens. Report an exhausted reasoning budget as incomplete even
if no visible text was produced. [Token-budget semantics](https://developers.openai.com/api/docs/guides/reasoning#controlling-costs)

**OAI-013 — MUST:** Validate reasoning effort against the selected profile.
Omit sampling/stop fields when they are unsupported and were merely inherited
defaults. Reject explicit unsupported caller settings with the offending field
and a safe remediation. Do not silently discard an operator's explicit request
or retry by removing parameters until the provider accepts something.

**OAI-014 — MUST:** Bound request bytes, response bytes, output tokens, schema
size/depth, tool definitions and conversation length independently of advertised
model context capacity. Reject input that exceeds the chosen model's budget
without silently truncating security evidence. Reject non-finite sampling values,
zero budgets, conflicting old/new aliases and unsupported modalities before I/O.

**OAI-015 — SHOULD:** Preserve a stable common completion interface while adding
optional advanced settings. Keep embeddings routed to a separately selected
embedding model; completion defaults must not redirect `EMBED()` to a chat model.
Usage/cost metadata must follow the actual overridden embedding or generation model.

## 5. Structured results, tools and streaming

**OAI-020 — MUST:** Offer strict, supported JSON-schema output on both transports.
Validate schema compatibility before dispatch and validate the returned payload
again against application business rules. Sentinel's verdict schema remains
closed, with bounded rationale, enumerated classes/actions, finite confidence
and bounded TTL. Structured output is format control, not a security verdict.
OpenAI documents refusal, incomplete response and API error as separate outcomes
that applications still must handle. [Structured output](https://developers.openai.com/api/docs/guides/structured-outputs)

**OAI-021 — MUST:** Normalize outcomes as completed text/JSON, tool calls,
refused, incomplete, canceled or failed. Preserve safe finish/incomplete reasons.
Empty choices, null content, refusal, malformed JSON, truncated UTF-8, exhausted
budgets and unexpected output item types must not become successful empty text
or a valid-looking partial security verdict. Do not repair a truncated verdict
by appending braces or inventing missing fields.

**OAI-022 — MUST:** Map tools with stable identifiers and lossless structured
arguments. Validate function names, argument schema, call/result associations,
duplicate call IDs and resource limits before execution. Reject malformed
arguments rather than treating an arbitrary string as executable input. Enforce
tenant permissions and agent allowlists independently of the model's request.

**OAI-023 — MUST:** Security classification personas run without tools by default:
no shell, SQL writes, network fetches, hosted tools or MCP calls. Caller-selected
evidence cannot enable tools, change persona permissions or choose a different
provider endpoint. General-purpose agents may enable reviewed tools explicitly;
per-run call, iteration, time and spend budgets apply across the entire loop.

**OAI-024 — MUST:** Streaming parsers handle split SSE lines, UTF-8 boundaries,
typed events, concurrent tool-call deltas and ordered completion metadata.
Per-call buffering is bounded. Partial tool arguments must never execute, and
partial security JSON must never authorize an action. Cancellation stops local
reading and scheduling, without claiming that upstream computation or billing
has necessarily stopped. Responses uses different structured-output and event
shapes; it is not a URL substitution. [Migration reference](https://developers.openai.com/api/docs/guides/migrate-to-responses)

## 6. Reliability, privacy and readiness

**OAI-030 — MUST:** Propagate one absolute caller deadline through provider calls,
agent iterations and retry delays. Configure connection/read/overall limits;
streaming cannot evade the overall deadline. Cancel queued work when the request
or engine shuts down. Do not block deterministic Sentinel detection on inference.

**OAI-031 — MUST:** Retry only classified transient failures, with capped
exponential backoff, jitter and bounded `Retry-After`. Authentication, permission,
bad parameter, unsupported model and exhausted account-quota failures are
non-retryable until configuration/account state changes. Distinguish transient
429 rate limits from quota exhaustion. Expose actual upstream attempt counts
so nested engine/consumer retries cannot silently multiply the spend budget.

**OAI-032 — MUST:** Treat ambiguous network outcomes as potentially billed.
Do not claim exactly-once inference from a request identifier. Persist a local
consumer operation/incident ID and terminal disposition; never repeat a tool or
firewall effect merely to compensate for a missing response. Use upstream
idempotency facilities only where their endpoint contract explicitly supports
the required behavior; document the remaining uncertainty.

**OAI-033 — MUST:** Replace raw upstream error-body logging with a bounded,
sanitized error type: status, approved code, parameter name, retry classification
and request ID. Exclude credentials, prompts, bodies, cookies, arbitrary provider
messages and model explanations from normal logs. Bound bodies before parsing.
Require HTTPS with certificate verification for external origins; prohibit
credentials/query strings in base URLs and prevent cross-origin credential
forwarding through redirects. Proxy/custom-origin behavior must be explicit.

**OAI-034 — MUST:** Support private key files or approved secret injection,
restricted file permissions and rotation without key material in configuration
exports, Debug output, process arguments or dashboard payloads. Security triage
must send only the reviewed, minimized incident projection. Document external
processing and provider retention choices. Disable server-side storage and
background inference for this profile unless the operator enables them explicitly.
Do not expose raw reasoning traces as explanations.

**OAI-035 — MUST:** Separate configuration validity, key/account access, model
availability and successful inference readiness. A model-list HTTP 200 is not an
inference test. Replace the unconditional one-token generation probe with a
profile-aware, bounded, tool-disabled structured probe. A refusal or inadequate
budget is a typed non-ready outcome, not proof that the host is offline. Cache
successful readiness for a documented interval; probes have their own rate/spend
cap and never run on every incoming request.

**OAI-036 — SHOULD:** Publish states such as `setup_required`, `ready`, `pending`,
`rate_limited`, `quota_exhausted`, `unsupported_request` and `unavailable`.
Successful probe readiness must be distinguishable from actual incident verdicts.
A configured model, queued request or null verdict must not increment completed
analysis counts. Recovery must not erase the previous failure's audit evidence.

## 7. Usage, provenance and compatibility

**OAI-040 — MUST:** Persist provider, configured/requested/returned model,
transport, capability-profile version, method, timing, terminal status, approved
error classification and request ID. Preserve input/output/total usage plus
reasoning/cached-token details when available. Unknown usage remains unknown,
not zero. Never label a compatibility adapter or fallback as native engine support.

**OAI-041 — MUST:** Enforce configured per-request, concurrency and run/account
budgets before scheduling additional work. Separate provider-reported usage from
estimated price and actual billing. Pricing must be dated/versioned and unknown
pricing must be explicit; do not assign old-model rates to an unrecognized model.
Expose budget exhaustion to consumers so Sentinel can retain deterministic
protection and request human review instead of silently dropping incidents.
Reserve per-attempt allocations atomically across concurrent requests and retain
a conservative reservation for ambiguous outcomes. Engine limits cover its own
credential allocation, not charges created by unrelated applications using the
same upstream account. Unpriced models still require explicit token/call caps.

**OAI-042 — MUST:** Preserve existing pinned model configurations and public SQL
result contracts. Introduce normalized setting names with documented deprecated
aliases, actionable validation and deterministic precedence. Unknown advanced
settings fail validation. No upgrade may silently replace a selected model with
GPT-4, a local 0.5B model, a stub or a different vendor. Rollback instructions
must identify which persisted configuration/metadata fields older releases accept.

**OAI-043 — SHOULD:** Provide a redacted `check-ai`/diagnostics command reporting
resolved model, transport, capabilities and independent readiness stages.
Migration documentation must include separate SQL/REST probes, key-file setup,
quotas, privacy, token-budget semantics, tools disabled by default and how to pin
a model. Fix stale supported-model hints without making a static hint list the
only authority for account-specific availability.

## 8. Sanitized direct reproduction

This probe contacts OpenAI directly; it does **not** test SynapCores dispatch.
It reads a private key file, keeps credentials out of command arguments and
prints only selected result metadata. Use an approved test account and synthetic
input. Do not enable shell tracing. The successful shape is deliberately small;
2048 tokens is a probe budget, not a universal production recommendation.

```bash
set -eu
umask 077
probe_dir=$(mktemp -d)
trap 'rm -rf -- "$probe_dir"' EXIT
python3 - "$probe_dir" "$HOME/.openai" <<'PY'
import json, os, pathlib, stat, sys
root, key_path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
info = key_path.lstat()
assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
assert info.st_uid == os.getuid() and info.st_mode & 0o077 == 0
assert 0 < info.st_size <= 8192
key = key_path.read_text().strip()
assert key and '\n' not in key and '\r' not in key
(root/'headers').write_text('Authorization: Bearer '+key+'\nContent-Type: application/json\n')
base = {'model':'gpt-6.2-astra', 'store':False,
 'messages':[{'role':'user','content':'Return a readiness object with ready true.'}],
 'response_format':{'type':'json_schema','json_schema':{
   'name':'readiness','strict':True,'schema':{'type':'object',
   'properties':{'ready':{'type':'boolean'}},'required':['ready'],
   'additionalProperties':False}}}}
for name, settings in [('legacy', {'max_tokens':512,'temperature':0}),
                       ('modern', {'max_completion_tokens':2048,'reasoning_effort':'medium'})]:
 (root/(name+'.json')).write_text(json.dumps(base | settings))
PY
for shape in legacy modern; do
  code=$(curl --silent --show-error --max-time 90 \
    --header "@$probe_dir/headers" \
    --data-binary "@$probe_dir/$shape.json" \
    --output "$probe_dir/$shape.response" --write-out '%{http_code}' \
    https://api.openai.com/v1/chat/completions)
  python3 - "$probe_dir/$shape.response" "$shape" "$code" <<'PY'
import json, pathlib, sys
data = json.loads(pathlib.Path(sys.argv[1]).read_text())
error, usage = data.get('error') or {}, data.get('usage') or {}
choices = data.get('choices', [])
print(json.dumps({'shape':sys.argv[2], 'http_status':int(sys.argv[3]),
 'model':data.get('model'), 'error_code':error.get('code'),
 'error_param':error.get('param'), 'total_tokens':usage.get('total_tokens'),
 'finish_reason':choices[0].get('finish_reason') if choices else None}))
PY
done
```

For a release test, assert the legacy rejection's typed code/parameter separately
from the modern request's completed, non-refusal, schema-valid `ready:true`.
Save sanitized metadata and hashes; do not retain the headers file or raw response
as a normal public artifact. A modern HTTP 200 with truncated output fails.

## 9. Test matrix and release gates

| Layer | Required coverage | Requirements |
| --- | --- | --- |
| Unit serialization | Modern/legacy token keys, omitted unsupported defaults, explicit unsupported settings, model override, null omission, invalid limits, endpoint resolution. | 001–015 |
| Mock HTTP outcomes | Valid strict JSON, refusal, null content, empty choices, malformed/schema-invalid/truncated output, returned-model mismatch, oversized body, safe errors. | 020–021, 033, 040 |
| Streaming/tools | Fragmented UTF-8/SSE, interleaved deltas, malformed/duplicate calls, lost results, cancellation and no partial execution; tool-disabled persona refuses all tools. | 022–024, 030 |
| Reliability/account | 401/403/404/400 non-retry; transient versus exhausted-quota 429; 5xx/backoff, deadlines, cancellation, concurrent budget reservations and ambiguous retries. | 030–041 |
| Engine integration | Identical SQL/REST routing through a recording mock; base URL, environment/file credentials, model override, timeout and factory parity. | 001–003, 035, 042 |
| Gated upstream | Both selected APIs on an account-accessible modern model; strict readiness, harmless tool round trip only in a tool-enabled test persona, usage and errors. | 010–043 |
| Sentinel acceptance | Real engine and daemon; labeled attack/benign fixtures, outage/restart/quota/refusal/injection cases, actual dashboard results, no model-authorized command execution. | 020–043 |

**OAI-050 — MUST:** CI's normal unit/mock tests require no cloud credentials or
external inference. Gated live tests require an explicit flag, private key path,
model, maximum calls/spend and isolated engine state. No test attacks an external
host or real user account. Artifacts contain exact source/binary/model identifiers,
schema/prompt/corpus hashes, actual transport, pass/fail/skipped counts and safe
usage/error metadata. Skipped live inference is not a pass.

**OAI-051 — MUST:** Before release, all MUST requirement cases pass, including
real engine SQL and REST inference with the declared modern model. Existing
legacy and non-OpenAI provider regressions remain green. Sentinel qualification
must report a confusion matrix, schema/refusal/incomplete rates and latency,
with attack and benign cases separated and all false classifications retained.
Confidence scores must not be reported as measured accuracy. An approved corpus
with no observed errors supports only that corpus; it is not a zero-error claim.

## 10. Delivery, migration and unresolved decisions

**Phase A:** freeze failing request fixtures, review shared types/capability
contract, and unify the SQL/REST factory. Deliver override, token and safe-error
fixes on Chat Completions first; qualify both dispatch paths with recording mocks.

**Phase B:** implement strict output, lifecycle handling, bounded streaming and
Responses mapping. Add security persona, cancellation, retry, budget and
provenance coverage. Existing profiles remain pinned until explicit migration.

**Phase C:** run gated direct-provider and released-engine tests, then Sentinel
attack/benign qualification. Publish migration examples and a signed/pinned
release artifact. Remove the consumer compatibility adapter only after native
engine coverage passes; retain a rollback path for the prior engine/profile.

Decisions requiring named owners before implementation: capability-profile
update ownership and expiry; public SQL option names and metadata access;
customer-specific endpoint trust policy; account-budget accounting boundaries;
model snapshot pinning when upstream returns an alias; and the reviewed Sentinel
corpus/release acceptance thresholds. Pricing and account entitlements are runtime
facts and must not be frozen into an undocumented assumption.

Main risks are dispatcher drift, silently changed semantics, model alias changes,
hidden reasoning consuming output budgets, upstream policy/refusal changes,
duplicate billed requests, prompt injection, cost amplification and false security
classifications. Required mitigations are shared dispatch, explicit capabilities,
bounded resources, preserved provenance and independent local authorization.
Sentinel's dashboard must distinguish configured, pending, unavailable, actual
model verdicts, policy proposals and confirmed enforcement—including after process
restarts when local proposal identifiers can be reused.
