# SynapCores integration contract

The daemon runs locally without SynapCores. With `[synapcores]` configured, a background worker copies its durable journal to `sentinel_records`; detection and firewall decisions have no database dependency. The adapter passed mock contract tests and a live, isolated SynapCores **2.5.1-ce** test on macOS arm64 on November 30, 2026. This establishes the tested storage and recovery behavior; it is not a production certification.

The live test verified the official release archive's published SHA-256 checksum, started the extracted portable binary with temporary data and loopback-only HTTP, enabled authentication, disabled telemetry and model downloads, and stopped every process afterward. Exact schema creation, positional parameters containing SQL-injection text, 64-bit timestamps, and conflict-ignore retries passed. The actual daemon retained observations during a backend outage, restarted while the backend remained unavailable, and recovered all **23 journal records as 23 unique database IDs**, with zero audit errors, dropped records or duplicate IDs. Submitted password markers were absent from the audit. See [the sanitized machine-readable results](synapcores-validation-results.json). No LLM inference or kernel firewall behavior was exercised by that test.

## Verified public contract

The current [developer reference](https://synapcores.com/developers) documents `POST /v1/query/execute`, positional `$1` SQL parameters in a `parameters` array, and successful results inside `data`. JWTs and API keys use `Authorization: Bearer`; the old `X-API-Key` header is retired. The [documentation hub](https://synapcores.com/docs) links the running engine's `/v1/openapi.json` contract and labels its examples as tested on 2.5.0-ce. Pin your own engine release and image digest and save its schema before deployment.

The [SQL reference](https://docs.synapcores.com/sql-reference/) and an official [conversation-state example](https://synapcores.com/learn/ai-agents/make-chatbot-remember-conversations) describe conflict-handling inserts. This adapter's exact `ON CONFLICT (id) DO NOTHING` form passed on 2.5.1-ce. Validate it again on your pinned engine with the probe below. Documentation from different releases may disagree: the running engine's contract and the probe results decide compatibility.

## Configuration

```toml
[synapcores]
url = "http://127.0.0.1:8080"
token_file = "/etc/sentineld/synapcores.token"
timeout_secs = 30
```

Put the bearer token in that file using a secret-management workflow, set mode `0600`, and make it readable by the daemon account. The file must be a regular file, not a symlink, and at most 8 KiB. Tokens are never put into SQL or logged. Redirects and environment HTTP proxies are disabled. Plain HTTP requires a literal loopback IP; use authenticated HTTPS for a remote endpoint.

An alternative `socket = "/run/synapcores/query.sock"` replaces `url` **only if your engine actually offers an HTTP Unix-socket listener**. This code supplies HTTP transport over that socket. It does not implement peer-credential authentication in the engine or imply that a current CE release supports it. `token_file` can still be used with the socket. Exactly one transport must be configured.

`sentinelctl check-config config/sentineld.toml` checks the local configuration and token-file constraints. It does not contact the engine.

## Stored records and retry behavior

The worker creates this small compatibility schema:

```sql
CREATE TABLE IF NOT EXISTS sentinel_records (
  id TEXT PRIMARY KEY,
  seq INTEGER,
  ts_ms INTEGER,
  previous_hash TEXT,
  hash TEXT,
  payload TEXT
);
```

Every insert uses fixed SQL with six bound values. `payload` is the complete JSON event or enforcement observation, including findings and policy decisions. `id` equals the SHA-256 chain hash. A replay repeats the same ID and conflict-ignore insert, making a retry after an ambiguous HTTP failure idempotent. The durable local cursor advances only after a successful server response.

The adapter limits each request to 100,000 bytes and each response to 1 MiB, rejects truncated results, checks errors before `data`, and enforces connection and request deadlines. Replay snapshots at most 32 records per daemon pass; network waits occur outside the journal mutex.

`state_dir/audit.jsonl` is fsynced after each committed batch of at most 64 records and 2 MiB. The entire batch is validated against per-record and spool limits before any write. A lifetime advisory lock prevents cooperating daemon processes from writing the same state directory concurrently. Replay maintains its byte offset so acknowledged history is not repeatedly scanned. Any append or fsync error poisons the writer; additional appends are refused until restart verifies the journal. An incomplete final line is an explicit error, preserving evidence for operator repair.

The byte cap covers the entire retained journal, including acknowledged history. There is no automatic history rotation or deletion. At the cap, new records are refused and the daemon reports audit errors; detection can continue. Archive and rotate with the daemon stopped, preserve an independently trusted chain head, and deliberately reset the matching cursor for a new journal. Never remove unacknowledged evidence. A hash chain without an independently saved head does not prevent a privileged attacker from rewriting the whole history.

## Live acceptance probe

The reusable integration harness repeats both the SQL probe and the actual daemon's outage/restart test:

```bash
cargo build --locked --workspace
python3 scripts/validate-synapcores.py \
  --engine-bin /absolute/path/to/verified-release/synapcores \
  --bin-dir target/debug \
  --output synapcores-validation-results.json
```

It currently accepts **2.5.1-ce** so its startup isolation flags remain tied to a tested release. Obtain and verify the portable release yourself; the script downloads and installs nothing. It uses temporary data, fresh authentication credentials and loopback ports, disables warm-up, automatic model pulls, telemetry and auxiliary listeners, and always stops both processes and removes temporary credential/log files. Its recovery snapshot is taken before final graceful shutdown; a final shutdown observation may remain durably queued for the next start. The report contains no credentials or backend logs.

Use a dedicated test instance of the exact intended engine release. This checks the adapter's envelope, parameter binding, DDL, large integer, conflict-ignore and row-result requirements. It creates a small test table and removes its own row. The bearer token stays in the local mode-0600 file.

```bash
python3 - /etc/sentineld/synapcores.token <<'PY'
import json, pathlib, sys, urllib.request, uuid

origin = 'http://127.0.0.1:8080'
token = pathlib.Path(sys.argv[1]).read_text().strip()
def query(sql, parameters):
    body = json.dumps({'sql': sql, 'parameters': parameters, 'max_rows': 1000}).encode()
    request = urllib.request.Request(origin + '/v1/query/execute', data=body,
        headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token})
    with urllib.request.urlopen(request, timeout=30) as response:
        raw = response.read(1048577)
    assert len(raw) <= 1048576, 'oversized response'
    envelope = json.loads(raw)
    assert not envelope.get('error'), 'server query error'
    assert envelope.get('success') is not False, 'server rejected query'
    assert not envelope.get('truncated'), 'truncated result'
    data = envelope['data']
    assert not isinstance(data, dict) or not data.get('truncated')
    return data

query('CREATE TABLE IF NOT EXISTS sentinel_contract_probe (id TEXT PRIMARY KEY, n INTEGER, payload TEXT)', [])
identifier = 'sentinel-probe-' + uuid.uuid4().hex
statement = 'INSERT INTO sentinel_contract_probe (id,n,payload) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING'
payload = "untrusted'); DELETE FROM sentinel_contract_probe; --"
try:
    query(statement, [identifier, 1764547200000, payload])
    query(statement, [identifier, 1764547200000, payload])
    result = query('SELECT COUNT(*) AS n FROM sentinel_contract_probe WHERE id=$1 AND payload=$2 AND n=$3',
                   [identifier, payload, 1764547200000])
    row = result['rows'][0]
    count = row['n'] if isinstance(row, dict) else row[0]
    assert int(count) == 1, 'binding, integer, or idempotency contract failed'
    print('SynapCores storage contract passed')
finally:
    query('DELETE FROM sentinel_contract_probe WHERE id=$1', [identifier])
PY
```

Then enable the adapter on a dry-run daemon, generate several decoy requests, stop the test engine, generate more requests, restart it, and check that `sentinel_outbox_pending` returns to zero and each journal ID occurs once in `sentinel_records`. Restart the daemon during an outage as well. Preserve the results, engine version, OpenAPI schema, and image digest with your deployment evidence.

## Deliberate limits relative to the design

This compatibility schema is not the design's six normalized tables, immutable encrypted table, embeddings, graph, memory namespaces, or scheduled-agent system. The local hash chain is not encrypted storage or an off-host anchor. Protect its state directory and include it in your backup/retention controls.

`sentinelctl triage` requests an explicit, operator-triggered `AGENT_RUN` and validates the closed verdict schema. Its output is advisory only. There is no background LLM policy, model warm-up, automatic model-driven firewall change, or claim that prompt text can enforce server-side read-only permissions. The engine and its role permissions remain a separate deployment boundary.
