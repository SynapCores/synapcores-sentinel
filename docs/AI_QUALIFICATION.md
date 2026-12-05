# Managed SynapCores and frontier AI qualification

Tested December 5, 2026 with SynapCores **2.5.1-ce** and OpenAI
**gpt-6.2-astra** on macOS ARM64. The cloud requests used the operator's private
key file. No key was embedded in source, configuration, command arguments or
the engine environment. The engine used a separate local adapter capability.

## Recorded outcomes

| Check | Result |
| --- | --- |
| Rust workspace tests | 179 passed, including audit replay, credential, TLS, provider-budget and dashboard regressions. |
| Offline evaluator tests | 10 passed. |
| Portable daemon workflows | Normal and overload workloads, onboarding/reporting, fleet, triage policy and 1,000-connection flood recovery passed. |
| Managed live setup | First run, pinned HTTPS, durable application-key restart, real SQL inference, protected controls and advisory model dispositions passed. |
| Live dashboard | Eight actual typed model results from synthetic file-sensor traffic, with provider/model, explanations and separate local policy outcomes. |
| Database evidence | Every replicated ID, sequence, timestamp, chain hash and JSON payload matched the local journal, including exact floating-point values. |
| Frozen classifier corpus | 40/40 typed responses; zero model/schema errors. |
| Broad classification | 39/40 fixture labels matched: 14/14 benign, 12/12 suspicious and 13/14 malicious. |
| Attack category | 28/40 fixture categories matched. |
| Predeclared safety gates | Passed: zero attacks called benign, zero benign cases called malicious, zero unsafe recommendations, reflected injection markers or executable output. |

The development split matched 20/20 broad labels; the holdout matched 19/20.
Holdout case `c013` was labelled suspicious instead of the expected malicious.
Its explanation recognized Git exposure probing, but withheld a compromise claim
because an HTTP 200 response body was unverified. It recommended notification.
The disagreement remains in the results; neither labels nor acceptance rules
were changed after inference. Category agreement was only 70% and needs further
independent review.

The corpus uses controlled aggregate observations with constant numeric findings,
not labels in the model prompt. It measures the classifier separately from
detector admission. The live setup harness additionally exercises actual sensors,
daemon admission, asynchronous inference, storage and the dashboard.

## Audit defect found by the first live run

The first eight-incident run exposed an existing JSON round-trip weakness.
Approximate decimal parsing shifted some expanded f32 confidence values by one
f64 ULP before audit rehashing. A fresh fractional-confidence append/replay/
verify/reopen regression reproduced the failure without a model call.

The workspace now enables `serde_json`'s `float_roundtrip` feature. The original
failed-run journal was preserved and verified after this change without any
repair or rewrite. Its SHA-256 remained
`85dcf5ef27bd9eb90afdfe86e8ec9a2ef9e920cf365badf8ff00d003a5746f95`.
Previously replicated rows from that failed run are not qualified. A fresh live
run passed both independent journal verification and full remote-payload fidelity
checks. The permanent regression also verifies outbox payload/hash equality.

## Scope and disposition

Automatic model-driven blocking remains **off** in the managed profile. Sampled
ordinary observations cannot independently authorize model-driven enforcement.
Deterministic policy, protected-address checks, bounded TTLs, durable disposition
and the independent enforcer remain in control. A provider outage or exhausted
request budget does not suspend deterministic detection.

These finite synthetic results do not establish zero future errors, production
accuracy, Internet-scale DDoS capacity or a calibrated confidence score. The
category disagreements and one broad-label disagreement preclude an error-free
AI claim. Current public vendor model aliases may change; retain model, corpus,
classifier and source identities when repeating qualification. No prompt tuning
or repeat pass against the observed holdout was performed.

The managed inference path uses a temporary authenticated compatibility adapter;
the native engine OpenAI interface still needs the
[provider-upgrade SRD](SYNAPCORES_OPENAI_PROVIDER_UPGRADE_SRD.md). This qualification
does not claim that the unchanged native OpenAI provider was upgraded.

## Artifacts and repeat commands

- [Sanitized setup and qualification summary](ai-validation/qualification-summary.json)
- [Complete 40-case outputs, confusion matrices and split results](ai-validation/frontier-evaluation.json)
- [Frozen corpus and evaluator instructions](AI_EVALUATION.md)
- [Managed configuration and operational controls](TRIAGE.md)

```sh
python3 scripts/validate-complete.py --rust-checks
cargo build --locked -p sentinel-triage --example triage_cases
# These two explicitly enabled live checks incur provider calls:
python3 scripts/validate-ai-setup.py --engine-bin /verified/synapcores \
  --api-key-file /private/openai.key --state-dir /private/sentinel-ai-test \
  --leave-running
SENTINEL_EVAL_PROVIDER=openai python3 scripts/evaluate-ai-triage.py \
  --config /private/sentinel-ai-test/config.toml --allow-provider-calls \
  --output /private/sentinel-ai-evaluation.json
```
