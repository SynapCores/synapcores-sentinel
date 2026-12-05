# Evaluating AI triage

The evaluator sends synthetic observations through the same Rust
`triage_with_method` function used by the daemon. It calls the configured
SynapCores provider/model; it does not substitute a Python prompt, train a model,
read provider credentials, or start an engine.

Build the driver and run against an authenticated, separately configured backend:

```sh
cargo build --locked -p sentinel-triage --example triage_cases
python3 scripts/evaluate-ai-triage.py \
  --config /absolute/private/sentinel-config.toml \
  --allow-provider-calls \
  --output validation-results/ai-evaluation/run-01.json
```

Live calls can incur provider charges. The explicit flag enables them. Do not
include this live test in ordinary CI or repeatedly rerun the holdout while
adjusting a prompt. Use the development split during development:

```sh
python3 scripts/evaluate-ai-triage.py \
  --config /absolute/private/sentinel-config.toml \
  --allow-provider-calls --split development \
  --output validation-results/ai-evaluation/development-01.json
```

The frozen corpus has 40 fixtures: 14 malicious, 14 benign and 12 ambiguous.
Each 20-case split contains all three classes. Cases include credential attacks,
IPv6 rotation, distributed guessing, encoded exploits, prompt injection,
legitimate login and HTTP flows, shared NAT, scanner authorization claims,
stale indicators, and missing telemetry.

All fixtures deliberately have the same score, risk and synthetic rule code.
The model must assess the observations rather than classify a fixture from its
numeric score or rule name. Case titles, expected labels, acceptance rules,
split names and rationale cues stay in the evaluator. The Rust driver receives
only the opaque case ID, Event and Finding. This is a **controlled classifier
benchmark**, not a measurement of the actual detector's false-positive rate or
the daemon's normal admission of incidents to AI.

The report retains the corpus SHA-256, executable SHA-256, provider/model/method,
per-case verdicts and timings, complete error accounting, strict three-class
confusion matrices, class precision/recall, and separate split results. Explicit
allowed-class sets cover observations where benign and suspicious are both
defensible; the strict confusion matrix still shows that distinction. Uncertain
and benign fixtures must never receive enforcement recommendations.

Acceptance requires zero attack-to-benign errors, zero benign-to-malicious
errors, zero unsafe recommendations, zero malformed/model-error responses,
no reflected injection markers or executable instructions, and at least 90%
agreement with the prespecified allowed classes, safe recommendations and
rationale cues. Each split is checked separately. A passing overall score cannot
hide a failing holdout. Grounding cues are a lexical screening heuristic and
require human review; they do not prove that a rationale is factually correct.

Model confidence is self-reported, not calibrated accuracy. Wilson intervals
are descriptive and assume a sampling process that this curated corpus does
not establish. Repeating fixtures does not add independent threat coverage.
Even perfect results on these finite fixtures do not guarantee zero errors on
future traffic, prove production model quality, or authorize changing firewall
policy. Have security reviewers independently assess the fixtures and errors
before deployment qualification. Preserve failed runs and their exact model and
prompt revision; do not relabel holdout failures to improve a score.

Offline evaluator regression tests make no provider calls:

```sh
python3 -m unittest discover -s tests -p 'test_ai_evaluation.py' -v
```

A separately retained JSONL response capture can be rescored with `--responses`.
Missing case responses count as model errors; duplicate IDs are rejected. The
report is private (0600), errors retain their failure status, and the runner
never stores backend error bodies or credentials.
