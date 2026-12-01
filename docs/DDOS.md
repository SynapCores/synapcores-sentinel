# Flood resistance and the Apache decoy facade

The HTTP decoy presents `Server: Apache/2.2.22 (Unix)` on every HTTP response it
actually sends. GET and HEAD `/` present a classic `It works!` page. Authentication
attempts receive 401; missing routes, malformed requests and oversized requests
receive constant Apache-style error pages with the same identity/footer. No
attacker-controlled host, path, header or body is reflected. HEAD advertises the
corresponding content length and sends no body.

This is a facade implemented by the Rust honeypot. It does not launch Apache,
install that old version, execute PHP/CGI, expose a shell, or implement the
vulnerabilities associated with the advertised identity. Explicit TCP banner
decoys remain protocol-specific; an SSH banner is not wrapped in HTTP.

## Admission limits

```toml
[[honeypots]]
name = "apache-decoy"
protocol = "http"
bind = "127.0.0.1:8088"
max_connections = 64
max_connections_per_source = 16
max_new_connections_per_sec = 2000
max_new_connections_per_source_per_sec = 100
max_tracked_sources = 4096
read_timeout_ms = 2000
max_bytes = 8192
```

Each listener has its configured concurrency cap. All listeners also share a
hard 1,024-session ceiling and one admission budget keyed by the actual TCP peer.
The most restrictive configured source-concurrency, connection-rate and
source-cache values apply across the listeners. Moving between ports or
IPv4-mapped IPv6 representations cannot reset a source's budget. Forwarding
headers do not supply the peer identity.

Global and source token buckets use monotonic time, with a one-second burst
capacity. A source rejected by its own limit does not spend global admission
tokens, preserving headroom for other sources. A full source cache refuses new
identities; active entries are never evicted to reset their limits. Idle entries
can be collected after 60 seconds, with at most one bounded cache scan per second.
This limits memory; it does not promise fairness against arbitrarily many real
attacking source addresses.

Capacity and rate refusal closes the connection before allocating a session
worker or request buffer. It does not send a 429/503 body for every refused
connection, which would add avoidable work and bandwidth during a flood. A TCP
close is not an HTTP reply; every HTTP response actually emitted retains the
Apache facade.

Admitted sessions have an absolute deadline covering reads and writes, a total
byte cap, a header-count cap and constant responses under 1 KiB. Fragmented
headers are searched incrementally, preserving delimiter overlap while keeping
total scanning linear in accepted bytes. No body length controls an unbounded
allocation. Session permits and source counters are released on completion,
timeout, reset and task cancellation. Event queues and audit queues remain
bounded; telemetry losses are counted separately from refused sessions.

The hardened systemd units also set process CPU and memory quotas. These are
host resource boundaries, while the admission limits control decoy work. CPU
quotas do not limit the host kernel's packet-processing cost or add uplink capacity.

## Monitor and validate

The metrics/report expose accepted sessions, capacity refusals, rate refusals,
source-cache refusals, active sessions, per-listener peak sessions, tracked
sources, timeouts, oversized requests and telemetry drops. The summed per-listener
peak is explicitly an upper bound, not a measured simultaneous global peak.

```sh
cargo test -p sentinel-honeypot --locked
cargo build --workspace --locked
python3 scripts/validate-flood.py --connections 1000 --output flood-results.json
```

The integration harness starts its own loopback-only daemon. It checks the Apache
identity on 200, HEAD, 400, 401, 404, 413 and 431 responses; holds slow headers;
sends 1,000 bounded local requests; verifies an independent IPv6-loopback client
still receives service during the single-source flood; exercises token-bucket
refusal; and checks recovery after deadlines/refill. It measures child-process
CPU time and peak RSS for this fixed workload and verifies the 512 MiB deployment
memory budget. It requires IPv6 loopback for its independent-source assertion.
No external service, real account, host firewall, or public interface is targeted.

Unit/socket regressions also exercise 100,000 synthetic distinct source identities,
the hard source-state cap, protected active entries, global-budget fairness,
credential redaction, fragmented input, cancellation cleanup and overload counters.
These fixed tests establish the observed bounds and recovery behavior, not an
Internet-facing requests-per-second or gigabits-per-second capacity claim.

## Upstream protection

Traffic that saturates a host's uplink has already exhausted a resource before
this daemon can reject it. Public deployments need an upstream filtering or
scrubbing arrangement, capacity appropriate to their services, and an activation
and recovery procedure tested with the provider. This follows
[CISA/FBI/MS-ISAC DDoS guidance](https://www.cisa.gov/sites/default/files/2024-03/understanding-and-responding-to-distributed-denial-of-service-attacks_508c.pdf)
and [NCSC upstream-defence guidance](https://www.ncsc.gov.uk/collection/denial-service-dos-guidance-collection/preparing-denial-service-dos-attacks1/upstream-defences), plus [CISA volumetric DDoS technical guidance](https://www.cisa.gov/sites/default/files/2023-09/TLP%20CLEAR%20-DDOS%20Mitigations%20Guidance_508c.pdf).

The local controls follow the layered approach in the
[OWASP Denial of Service Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html):
bound session time, input size, expensive work and admission volume, then verify
resource use and recovery. Production SSH/nginx/application endpoints need their
own protocol-aware limits; the decoy's token buckets protect decoys and are not
a transparent traffic shaper for every service on the host.
