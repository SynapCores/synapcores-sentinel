# Security review and adversarial validation

This review covers the Rust workspace, privileged boundary, first-run workflow,
reporting, threat feeds, model queue, fleet, honeypots, deployment templates and
validation scripts. Separate collaborating agents reviewed components outside
their implementation assignments; concrete failures were reproduced and fixed.
This is an engineering review with regression evidence, not a claim that every
possible defect has been eliminated or an external penetration-test certificate.

## Findings addressed

| Finding | Impact | Fix and regression evidence |
| --- | --- | --- |
| Raw bulk-feed IPC could bypass single-address block authority | A compromised detector could select large victim ranges | Removed bulk-payload authority. Root-owned source configuration/private cache and independent enforcer acquisition determine kernel feeds. Raw-IPC regression and real signed-feed namespace test verify refusal. |
| Root-owned configuration leaf under a writable parent | A detector could replace the path between ownership validation and loading | Privileged paths require absolute, root-owned original and canonical ancestor chains; only root-owned sticky temporary roots are writable. |
| First-fetch list coverage was insufficiently bounded by entry count | A list of valid-width prefixes could cover most of the Internet | Independent disjoint IPv4/IPv6 address-space coverage caps, prefix/count/lifetime caps and protected-range exclusions. Oversized-coverage regression rejects before mutation. |
| Overlapping prefixes with different expiry | A longer-lived narrow indicator could disappear with a broad parent | Bounded CIDR partitioning preserves exact lifetimes without extending broad ranges. Partition-explosion and timed-overlap regressions. |
| nft stdin write occurred outside its deadline | A stopped child could stall privileged enforcement indefinitely | The entire child operation, including stdin, is deadline-bound and killed. Regression uses a child that never reads stdin. |
| Existing block replacement could shorten a deadline | A short request acted as an implicit unblock | Existing deadlines cannot be shortened; missing expiry refuses replacement. Actual kernel TTL-shortening test and fake-backend regression. |
| Mapped IPv6/shared/gateway protection inconsistencies | Equivalent addresses or multipath gateways could bypass exemptions | Canonical IP matching, configured shared-source checks, all route tables, multipath/nexthop and local-address discovery. |
| Stale/contradictory enforcement results and overlapping extensions | Old failures could clear newer or confirmed policy reservations | Generation IDs, explicit success acknowledgement, one pending extension per source and restoration of the confirmed deadline. Adversarial sequence tests. |
| Model request started before attempt budget was durable | Crash could repeat inference beyond the intended retry budget | Persist attempt/resolution state before dispatch or delivery. Actual mock SQL gateway checks the fsynced queue before returning every verdict. |
| Model effect or live policy reservation preceded its committed audit disposition | A crash could repeat an action; failed persistence could leave a nonexistent block suppressing deterministic protection | A stateless proposal commits first, then the writer releases its evidence for a fresh live-policy check and dispatch. Failed admission/fsync makes no reservation. A crash after commit but before dispatch can omit that action; old evidence is never retried to compensate. The actual-daemon small-spool regression checks continued deterministic protection. |
| Resolved model verdict replay after TTL/restart | Old evidence could cause another automatic block | Age-bounded disposition IDs survive restart through committed audit replay. Unexpired identities are never evicted for new ones; capacity fails closed. Real post-fsync/pre-ACK replay causes Ignore and no second model call. |
| Attacker-controlled URL variations multiplied model incidents | A scanner could consume queue/model capacity with unique paths | Coalescing uses canonical peer/service/rule/domain/time bucket; arbitrary paths and usernames do not define identity. |
| Optional workers could stop deterministic protection | Reporting, model or feed failures could terminate the entire detector | Optional-component failure is surfaced and parked; deterministic sensing/policy remains active. Network/model calls are absent from the deterministic path. |
| Oversized component records could reject neighboring audit records | A large report/feed summary poisoned a whole append batch | Bounded admission, small environment summaries, per-feed records and a rejection marker. Regression commits a valid neighboring security record. |
| FIFO/symlink log replacement | A blocking open could strand sensor/runtime shutdown | Nonblocking/no-follow opens and opened-file regular-type checks; actual FIFO and symlink regressions. |
| SSH username could contain a forged inner sshd failure | The parser could mark a victim as the verified source | Full trusted framing and terminal session-peer parsing; hostile nested IPv4/IPv6 username regressions. |
| Multiple sensors shared a parser-level report identity | A healthy source could hide another source's failure | Stable per-configuration identities and separate health/event rows. A failed and healthy same-parser instance are tested together. |
| Report DNS rebinding, HTML and secret projection | A browser could reach local posture data or render attacker markup | Complete bounded HTTP headers, exact Host/Origin checks, no CORS, restrictive CSP, escaped HTML and a normalized projection that excludes credentials/rationale. Actual attacker-Host rejection and XSS tests. |
| Full fleet suggestion cache never pruned | New recommendations could remain permanently ignored | Expiry pruning precedes capacity checks; existing-target replacement is allowed. |
| Fleet role/identity/chain confusion | Hosts could write another host's history or read admin data | Actual mutual TLS, explicit certificate pins/roles, original sequence/hash-chain checks and independent remote anchors; foreign/expired/unregistered identities and forged host IDs are rejected. |
| Fleet replay rescanned all history for each duplicate | Replays could become quadratic | Bounded fixed-size hash index, rebuilt from verified journal; original journal remains authoritative and both writes commit before acknowledgement. |
| Certificate-tool portability and executable trust | SHA-1/default-v1 or PATH-selected tooling broke strict clients | Fixed trusted OpenSSL path, bounded execution, explicit SHA-256/v3 constraints/SKI/AKI and private exclusive provisioning. Rustls and strict Python clients are exercised. |
| Existing state-directory chmod | A mistaken path could change permissions on an unrelated directory | Existing directories must already satisfy privacy/type requirements; no automatic chmod of arbitrary existing paths. |
| Default SSH config inspection did not prove the running service used it | Authentication changes might be applied to the wrong configuration or service | Only a qualified active root-controlled unit with matching live executable/arguments and empty overrides can offer authentication autofixes. Custom `-f`/`-o`, environment options and unit drop-ins require manual review; live proof is fingerprinted and rechecked before apply and after the exact unit reload. |
| Stale or unsafe lockdown plans/rollback | Host changes could lock out access or overwrite later edits | Exact plan ID, host identity, current preimages/ownership/modes, SSH tree and runtime preconditions, tested-key confirmation, typed content, private root backups, validation and postimage-aware rollback. Fixture failures and real disposable-VM apply/rollback are tested. |
| Admission, header scanning and source-state growth | Flood traffic could monopolize sessions or amplify parsing work | Global/per-source rate and concurrency budgets, bounded source cache, linear header scan, small constant responses, whole-session deadlines, RAII permits and counted loss. Actual 1,000-client drill and 100,000 synthetic-source unit campaign. |

## Dependency review

`cargo audit` and `cargo deny` were run against the locked workspace and current
RustSec database. The review initially found RUSTSEC-2026-0620 in
curve25519-dalek 4.1.3, the unmaintained rustls-pemfile wrapper, and an older
rustix extended-attribute issue in development dependencies. The implementation
uses ed25519-dalek 3 / curve25519-dalek 5.1, maintained rustls-pki-types PEM APIs,
and rustix 1.1.6. No advisory ignores were added. Sanitized final results are
recorded in `security-validation-results.json`; duplicate-version informational
warnings are distinguished from failures.

Primary references: [RustSec cryptography advisory](https://rustsec.org/advisories/RUSTSEC-2026-0620.html),
[maintained PEM API](https://docs.rs/rustls-pki-types/latest/rustls_pki_types/pem/trait.PemObject.html).

## Tested trust boundaries

- Normal and overloaded local event pipelines, malicious/invalid model output,
  SQL binding, protected addresses, source verification, queue persistence,
  crash/restart and duplicate delivery.
- A live isolated SynapCores 2.5.1-ce engine and native Qwen inference. The small
  model produced a semantically wrong classification in a synthetic scan case;
  functional plumbing is proven, model accuracy is not. Model-driven blocking
  therefore defaults off pending qualification.
- Actual multi-process hub/two-agent mutual TLS, remote roles/anchors,
  recommendations, outage/restart and exact ID recovery.
- Actual Linux IPv4/IPv6 packet drops, protected control traffic, non-shortening
  TTLs, verified signed feed acquisition/cache recovery and kernel expiry after
  process death.
- Actual typed sysctl apply and exact rollback inside the disposable Linux VM.
  The user's macOS configuration and existing VM profiles were not hardened.
- Apache facade, slow headers, oversized messages, per-source isolation, rate
  exhaustion, state caps, resource measurements and post-flood recovery.

## Practical limits

Host CPU/kernel capacity and finite network bandwidth remain finite. Local
admission controls are not upstream volumetric DDoS protection. Public decoys
should have appropriate upstream capacity and isolation; every rejected packet
cannot be promised an HTTP response. See `DDOS.md` and its primary guidance.

A root-compromised host can rewrite local history; independently retained hub
anchors and expected heads are needed to expose rollback. A trusted feed or
multiple enrolled hosts can still report bad intelligence, bounded by the host
policy and protected ranges. A valid model schema and confidence are not a
calibrated security verdict. Physical TPM hardware/provider behavior remains a
separate qualification step despite the tested TLS signing interface.

Private files and trusted/root-owned ancestors are required as documented;
operator root processes remain privileged. Disk caps are explicit and require
archiving before exhaustion. Additional service parsers, upstream/CDN policy
adapters and XDP are outside the requested v0.2 features. The tests do not claim
Internet-scale DDoS capacity, universal OS coverage or an absence of undiscovered
bugs. Repeat acceptance tests on the actual deployment distribution and model.
