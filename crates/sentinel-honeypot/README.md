# Passive honeypots

`bind_all` creates the configured TCP listeners before the daemon starts its task
loop. `BoundHoneypot::run` accepts sessions and emits bounded `Event` values.

`http` accepts one HTTP/1.0 or HTTP/1.1 request per connection. GET/HEAD `/`
presents a classic Apache `It works!` facade. Login attempts always receive 401;
missing routes receive 404. Every HTTP response uses the constant
`Server: Apache/2.2.22 (Unix)` identity and a small Apache-style HTML page. No
Apache process or old Apache vulnerabilities are installed. Oversized headers or bodies are
rejected, and ambiguous framing such as duplicate Content-Length or
Transfer-Encoding is rejected. This is a decoy, not a web application or proxy.

`banner` sends a configured banner, reads at most one bounded input chunk and
closes. It does not implement the SSH transport, authenticate SSH clients, or
provide a shell. Use a dedicated, isolated SSH honeypot if full SSH interaction
is required.

No request bodies, passwords, cookies, Authorization headers, usernames, arbitrary
URLs or password hashes are persisted. HTTP paths are reduced to reviewed route
signatures (`/.env`, `/login`, `/[path-traversal]`, etc.); user agents are reduced
to tool names (`curl`, `sqlmap`, `nmap`, `browser`, etc.). Unknown values become
`/[other]` and `other`. Source identity comes only from the accepted TCP peer;
forwarding headers are ignored. Useful evidence includes source IP, destination
port, time, method, signature, authentication outcome and repeated interactions.

Connections have one overall deadline, a configured byte cap, a per-listener
concurrency limit and a shared limit of 1,024 sessions. Shared per-source
concurrency, monotonic global/source token buckets and a hard source-cache cap
prevent port-hopping from bypassing the budgets. Capacity/rate refusals close
without allocating workers or returning an HTTP body. Responses are constant,
small, and do not reflect input. A full event queue drops telemetry and increments
`events_dropped`; it cannot block the session task. Capacity refusal, session
timeouts, accepted sessions and oversized requests have separate counters.
Shutdown aborts and reaps every remaining session task.

Listeners require an explicit `public_bind = true` for any non-loopback bind.
Public operation should use a dedicated decoy host or network namespace with
outbound traffic denied and no production secrets mounted. The crate has no
outbound networking, payload execution, downloads or attacker callback feature.

Run the socket tests with `cargo test -p sentinel-honeypot`. They exercise 1,000
local clients, independent-source fairness, rate refill, hard source-state caps,
Apache headers and pages, login
data redaction, peer spoofing, header and body size caps, slow sessions, capacity
rejection, recovery, queue pressure, shutdown, banner behavior and public-bind
opt-in using ephemeral loopback listeners. See [the flood validation guide](../../docs/DDOS.md)
and `scripts/validate-flood.py` for the complete daemon test and upstream limits.
