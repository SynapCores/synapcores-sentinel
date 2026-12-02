# Detector policy

All settings below belong in `[policy]`. Existing configurations inherit the new
defaults. Start in `mode = "dry-run"`, review the reports, and add management
networks to `allowlist` before enabling enforcement.

Each finding has an event `score` and a decaying cumulative `risk`. Policy uses
the larger value: the default triage threshold is 40 and block threshold is 100.
Only events that fire a rule expose accumulated risk; ordinary successful
requests do not trigger action merely because a source has prior risk. Repeated
rules contribute at most once in their configured contribution window, except
exploit and scanner signatures, which contribute on each matching event.

| Setting | Default | Purpose |
| --- | --- | --- |
| `risk_half_life_secs` | 900 | Time for accumulated risk to halve; minimum 60 seconds. |
| `risk_cap` | 1000 | Maximum accumulated risk; must be at least `block_score`. |
| `ssh_failures` | 5 | Fallback short auth threshold, including SSH; normally a 60-second window. |
| `auth_failures_ssh`, `auth_failures_db`, `auth_failures_synapcores`, `auth_failures_http` | unset | Per-service short thresholds; each falls back to `ssh_failures`. SMTP uses 10 failures in 300 seconds. |
| `auth_failures_long` | 20 | Per-service failures within the long window; maximum 4096 and greater than all short thresholds. |
| `auth_long_window_secs` | 3600 | Long auth window; must exceed 60 seconds. |
| `success_after_failures` | 3 | Recent same-service failures that make a subsequent observed `AuthOk` suspicious; maximum 256. |
| `stuffing_users` | 10 | Distinct usernames failing from a source within 300 seconds. |
| `port_scan_ports` | 20 | Distinct ports observed in verified scan events. |
| `port_scan_window_secs` | 300 | Port observation window; minimum 10 seconds. |
| `http_scan_requests` | 30 | Distinct normalized paths with status 400, 403, 404 or 405. Retries of one path, 401 and 429 do not count. |
| `http_scan_window_secs` | 30 | HTTP path observation window; minimum 10 seconds. |
| `ipv6_state_prefix` | 64 | IPv6 prefix sharing per-source counters; configurable from 48 to 128. |
| `prefix_sources` | 10 | Distinct failing addresses within an IPv4 /24 or IPv6 /64 in 300 seconds. |
| `max_prefixes` | unset | Prefix table cap; falls back to `max_sources`. |
| `spray_sources` | 10 | Distinct failing prefixes targeting one username within 600 seconds. |
| `max_tracked_users` | 4096 | Maximum username hashes in the distributed spray table. |

For example, retain the defaults but tune HTTP authentication independently:

```toml
[policy]
auth_failures_http = 8
auth_failures_long = 30
auth_long_window_secs = 3600
risk_half_life_secs = 900
```

Sources, prefix tables and username tables remain capped. Capacity pressure can
evict low-risk source state; a refused allocation is visible in detector counters.
Exploit signature checks run before allocation, so a full table does not suppress
those findings. HTTP classification keeps signature flags and normalized path
fingerprints for redacted honeypot events, without retaining request queries,
arbitrary paths or user agents.

Allowlisted sources are never blocked. Their matching exploit signatures can
notify, and outbound indicators always notify because they describe the local
querying host. Unverified events cannot populate enforcement counters. IPv6 and
cross-source aggregation correlate evidence; any resulting enforcement still
targets a single event address, never a subnet. `RateLimit` remains advisory.

`AuthOk` and verified `Scan` rules require a producer of those event kinds. The
current SSH log parser produces authentication failures, and JSON input cannot
assert source verification. These rules do not imply that an SSH success parser
or an active network scan has been added.

Run the [complete validation suite](VALIDATION.md) after tuning thresholds. Unit
tests include synthetic clocks for long windows and a mixed-traffic campaign;
portable tests exercise real daemon processes on temporary local listeners.
