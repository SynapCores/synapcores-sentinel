# Threat intelligence

The background updater fetches validated feeds and publishes a lock-free snapshot
for the detector. It never places an HTTP request between an event and a decision.
In dry-run the unprivileged daemon fetches all configured feeds. In enforcement
mode, the privileged enforcer independently fetches `kernel = true` feeds using
its root-owned, read-only configuration and private root-owned cache; the daemon
fetches only non-kernel scoring/domain feeds. The enforcer independently filters
and caps candidates before atomically replacing dedicated inbound and outbound
feed sets. Dynamic temporary blocks are separate.

The daemon cannot submit arbitrary bulk indicators to the enforcer. That write
protocol is refused, so compromising the daemon does not confer bulk-feed
authority. A read-only socket request exposes feed status to the activity report.
Use the supplied hardened unit and root-owned configuration/cache for this boundary.

## Configure feeds

```toml
[intel]
enabled = true
max_total_entries = 100000
allow_loopback_http = false

[[intel.feeds]]
name = "spamhaus-drop-v4"
url = "https://www.spamhaus.org/drop/drop_v4.json"
format = "spamhaus_json"
interval_secs = 86400
ttl_secs = 172800
min_ipv4_prefix = 16
min_ipv6_prefix = 32
weight = 100
kernel = true

[[intel.feeds]]
name = "blocklist-de-ssh"
url = "https://lists.blocklist.de/lists/ssh.txt"
format = "ip_text"
interval_secs = 1800
ttl_secs = 7200
weight = 100
kernel = true
```

`spamhaus_json` accepts the publisher's newline-delimited JSON, preserving its
attribution metadata. The same adapter handles `drop_v6.json`. `ip_text` accepts
one IPv4/IPv6 address or CIDR per line and ignores comment lines. `domain_text`
accepts ASCII DNS names for resolver observations; set `kernel = false` because
host address sets cannot enforce a domain name directly.

The [Spamhaus Project DROP documentation](https://www.spamhaus.org/blocklists/do-not-route-or-peer/)
publishes IPv4/IPv6 JSON feeds and requires product attribution and conservative
download frequency. sentineld credits **The Spamhaus Project**, retains the
publisher's metadata in its private cache and report status, and enforces at
least 24 hours between attempts to Spamhaus hosts. A host runs one downloader per
feed in each mode. When transitioning from dry-run to enforcement, preserve the
publisher's cooldown before the first privileged fetch; do not immediately
re-fetch through a second process. The
[blocklist.de export documentation](https://www.blocklist.de/en/export.html)
specifies one address per line, with lists regenerated every 30 minutes.
Respect each publisher's current licensing and redistribution terms.

## Validation and last-known-good behavior

HTTP transport requires HTTPS. Redirects and environment proxy settings are
disabled. Literal loopback HTTP is available only with the explicit testing flag
`allow_loopback_http = true`. Requests have connection/whole-request deadlines;
downloads, lines, entries, merged entries, and header values are bounded.

Each successful body is parsed completely before publication. The updater rejects
malformed data, oversized bodies, suspicious additions/removals beyond
`max_change_ratio`, and candidates with fewer than `min_entries` accepted entries.
Duplicate entries still count toward the input bound. Protected or overly broad
ranges are excluded; an overlapping management address excludes the whole range.
Loopback, private-use, link-local, multicast and unspecified ranges are never
published from public feeds. IPv4-mapped IPv6 addresses are canonicalized.

`max_change_ratio` compares the larger of added and removed entries to the previous
accepted entry count. Its default is 0.5. A rejected update leaves the previous
snapshot active until its original expiry. No rejected body can empty a valid
kernel feed set. Kernel timeouts still expire without the daemon.

ETag and Last-Modified validators are reused. A 304 response refreshes the valid
body's lifetime only after the renewed cache is committed. The next download
attempt time survives restart, including failed attempts, to avoid restart loops
violating publisher frequency limits. Errors and stale/expired cache status appear
in the report. The final merged entry count is capped on both refresh and restart.

The private `state_dir/intel` cache contains the exact downloaded body, digest,
ETag, configuration fingerprint, fetch time, expiry and optional signature. Cache
writes use a private temporary file, fsync and atomic rename. Reload reparses and
revalidates the body, digest, signature, configuration and deadline. A bad cache
is rejected without replacing the original. Cache or network failure does not
authorize broader blocks. Expired entries no longer match the in-process detector.

## Optional artifact authentication

For an operator-controlled signed feed, configure an Ed25519 public key and the
URL of a detached **hex-encoded 64-byte** signature over the exact body bytes:

```toml
public_key = "64_HEX_DIGITS_FOR_A_32_BYTE_ED25519_KEY"
signature_url = "https://intel.example.net/addresses.txt.sig"
```

Both fields must be present together. Signature responses are capped at 512 bytes.
The signing key remains outside the daemon. A fixed body can instead be pinned
with `sha256 = "64_HEX_DIGITS"`; a new digest requires an explicit configuration
update. HTTPS publisher feeds do not claim to carry detached signatures when the
publisher does not provide them. Detached signatures authenticate the bytes;
publisher-specific signed version/expiry manifests are not inferred from plain
IP lists. Transport freshness, the configured TTL and update sanity checks remain
part of that trust boundary.

## Tests

```sh
cargo test -p sentinel-intel --locked
# One live fetch per publisher; the private cache preserves the attempt schedule.
cargo run -p sentinel-intel --example live_feeds -- /tmp/sentineld-feed-check
```

Tests cover protected-range overlap, mapped addresses, malformed input, duplicate
and size limits, domains, publisher metadata, pinned digests, Ed25519 tampering,
mass-update rejection, poisoned refreshes, conditional 304 requests, expiry and
cache reload. The complete daemon's isolated Linux test checks actual packet
drops and expiring feed sets; an in-memory match alone is not packet enforcement.
