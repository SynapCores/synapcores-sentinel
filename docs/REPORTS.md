# Monitoring and activity reports

The daemon maintains a bounded, read-only activity summary alongside the durable
journal. Its local report endpoint shows sensor state and last activity, observed
sources, rule hits, proposed actions, actual enforcement successes/failures, and
component summaries for feeds, automatic triage, fleet and environment discovery.

Open the daemon's loopback `/report` endpoint. `/api/report` returns the same
summary as JSON; `/metrics` supplies operational counters, queue pressure and
storage losses. The HTML refreshes every 15 seconds. Browser Find searches the
rendered report. All resources are local, and the dashboard has no mutation API.
Keep it on loopback; use a trusted authenticated tunnel for remote access.

The periodic export writes `activity.json` and self-contained `activity.html` in
the configured report directory using atomic replacement. The CLI can build an
export from an existing journal after verifying its hash chain. This keeps
reporting available without SynapCores or a model. Current counters restart with
the process unless the caller rebuilds them from the journal. Their scope is
explicit in the report; sampled or dropped audit records cannot be reconstructed.

Only normalized metadata is projected: time, sensor, source IP, service, score,
rule names and action/result. Original log strings, request bodies, credentials,
usernames and model rationale are excluded from the activity projection. HTML
escapes every dynamic value and uses a restrictive Content-Security-Policy with
no executable scripts or remote assets. Component summaries must likewise be
constructed from daemon-owned status, not copied credentials or raw payloads.

The report caps recent rows, source/rule/action keys, sensor identities and
component summary sizes. High-cardinality overflow is counted. An event's
`block` decision remains a proposal; only a separate successful `enforcement`
record increments applied blocks. A source IP describes an observed network
endpoint and does not identify the person behind it.

The report shows the operating mode prominently: dry-run is explicitly labeled
as simulated firewall action, and an unavailable mode is not presented as
protection. Audit loss is shown separately; absent runtime metrics are displayed
as unknown rather than zero. Journal replay keeps the trusted receipt times
from verified records and labels sensor state as historical until the running
sensor updates it. Component projections recursively omit common credential,
raw-payload and model-rationale fields.

```sh
sentinelctl report ./private-state/audit.jsonl --output ./activity-report
sentinelctl report ./private-state/audit.jsonl --output ./activity-report --json
```

The daemon server checks complete bounded HTTP headers and a local Host/Origin
before serving the report, rejecting DNS-rebinding and duplicate-Host requests.
It does not enable CORS. The user-facing report remains read-only; lockdown
approval is a separate exact-plan CLI/terminal action.
