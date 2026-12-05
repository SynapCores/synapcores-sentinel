# SynapCores integration contract

The daemon runs locally without SynapCores. With `[synapcores]` configured, a background worker copies its durable journal to `sentinel_records`; detection and firewall decisions have no database dependency. The adapter passed mock contract tests and a live, isolated SynapCores **2.5.1-ce** test on macOS arm64 on November 30, 2026. This establishes the tested storage and recovery behavior; it is not a production certification.

The live test verified the official release archive's published SHA-256 checksum, started the extracted portable binary with temporary data and loopback-only HTTP, enabled authentication, disabled telemetry and model downloads, and stopped every process afterward. Exact schema creation, positional parameters containing SQL-injection text, 64-bit timestamps, and conflict-ignore retries passed. The actual daemon retained observations during a backend outage, restarted while the backend remained unavailable, and recovered all **23 journal records as 23 unique database IDs**, with zero audit errors, dropped records or duplicate IDs. Submitted password markers were absent from the audit. See [the sanitized machine-readable results](synapcores-validation-results.json). No LLM inference or kernel firewall behavior was exercised by that test.

## Managed first-run setup

Linux managed setup uses the verified archive's complete sibling `lib/`
directory for both the engine version probe and the owned process. Its scoped
library search path contains only that validated directory; ambient preload and
library-search overrides are not inherited. Keep the portable runtime layout
intact when providing an explicitly selected engine binary.

`sentineld --ai-key-file /private/openai.key` enables a private, owned SynapCores
instance and OpenAI GPT-6.2 Astra triage. On an interactive first run, the daemon
offers the same setup by asking for a private key-file path. It stores the path,
not its contents, in the generated profile. The file must contain one raw API
key, have mode `0600` or stricter and be readable by the daemon account. Cloud
analysis sends minimized incident evidence to the operator's paid OpenAI account.

The managed runtime is pinned to SynapCores 2.5.1-ce, with published archive
checksums pinned per supported platform. It is downloaded into private daemon
state when missing; `--synapcores-bin /absolute/path/to/synapcores` selects an
already trusted portable binary instead. Data and credentials persist under
`state_dir/managed-synapcores`. The process is owned by Sentinel and is stopped
with it. `--without-ai` explicitly selects deterministic-only operation;
`--no-prompt` does not discover another application's API keys.

The managed backend uses a persisted local TLS certificate and private key.
Sentinel pins its private trust anchor before bootstrap and authenticated SQL,
so loopback port ownership alone is never used as server authentication. The
public OpenAI credential remains in the provider adapter; only a separate,
rotating local capability is given to the engine. Generated TOML contains paths
and provider/model selections, not those credential values.

The engine provides both evidence storage and the authenticated SQL path for
triage. The qualified engine's legacy OpenAI dispatcher does not yet support the
selected frontier request correctly, so Sentinel runs a private authenticated
provider adapter using the engine's Anthropic-compatible wire. The actual
upstream provider remains OpenAI; no Claude/Anthropic cloud account is used by
this profile. Provider/model/compatibility metadata remain visible in reports.
See [automatic triage and dashboard results](TRIAGE.md) and the
[engine provider upgrade SRD](SYNAPCORES_OPENAI_PROVIDER_UPGRADE_SRD.md).

Storage readiness, provider readiness and model classification quality are
separate. The released-engine test with a local adapter stub proved SQL routing
and durable-key reuse; it did not perform paid cloud inference. The direct
OpenAI readiness request separately proved one successful frontier inference.
Combined attack/benign evaluation needs its own exact model/corpus result;
neither of those integration checks implies zero classification errors.
The subsequent [managed AI qualification](AI_QUALIFICATION.md) records the
completed combined live setup and frozen attack/benign evaluation, including
its classification disagreements and advisory-only disposition.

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

For an existing private HTTPS backend, set `url = "https://127.0.0.1:8443"`
and `ca_file = "/private/backend-ca.pem"` in `[synapcores]`. The server certificate
must match the URL's hostname/IP. An explicit `ca_file` selects that trust anchor
and disables built-in public roots for this client; it does not disable TLS
verification. Use the correct issued trust anchor for the actual backend, not
an arbitrary certificate supplied by a listener. Managed setup generates and
persists this configuration automatically.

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

This compatibility schema is not the design's six normalized tables, immutable encrypted table, embeddings, graph, or scheduled-agent system. Optional triage memory uses the engine's memory namespaces when enabled; that does not replace the audit schema or train a new detector. The local hash chain is not encrypted storage or an off-host anchor. Protect its state directory and include it in your backup/retention controls.

`sentinelctl triage` remains an explicit, advisory operator request. The daemon
also implements automatic background triage through a durable bounded queue;
managed first-run setup enables that path. Model-driven blocking stays off by
default and requires separate configuration plus independent local policy
checks. The model cannot execute commands or bypass protected sources. Prompt
text is not a server-side permission boundary: engine roles and persona/tool
permissions remain separately enforced. No local model download or warm-up is
needed by the managed cloud profile.
