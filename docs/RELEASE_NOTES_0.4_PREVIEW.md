# Sentinel v0.4 preview release notes

The post-quantum inventory preview is available in source builds of
`sentinelctl` and `sentineld`. The workspace version remains 0.3.0.

## What's new

- **Local cryptographic inventory.** Inspect declarations in common OpenSSH,
  Nginx, Apache, OpenSSL and OpenVPN configurations. Findings include file
  and line references, recognized algorithm names and suggested follow-up.
- **NIST standards registry.** Look up all 18 parameter sets in FIPS 203
  (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA). The assessment flags
  conflicts between key establishment and signature roles.
- **Quantum readiness dashboard.** Review the score, identifier recognition,
  source errors and up to 32 findings. Use the CLI for the full inventory.
- **Certificates and providers.** Inspect public X.509 PEM chains and DER
  certificates for issuers, subjects, validity dates, fingerprints and
  algorithm identifiers. List providers loaded by the system OpenSSL CLI.
- **Fleet TLS evidence.** A hub records the most recent successful handshake
  with a registered peer. The dashboard and JSON report show the protocol,
  cipher suite, provider, observation time and key exchange group when
  available. This observation resets when the hub restarts.
- **CycloneDX 1.6 export.** Generate a cryptographic bill of materials (CBOM)
  with algorithm declarations, certificates and providers. Optionally import
  the TLS observation from a trusted local report.

## Try the preview

From the repository root, run the following commands. The restrictive file
creation mask helps protect exports containing local paths and certificate names.

```sh
cargo build --locked -p sentinelctl -p sentineld
target/debug/sentinelctl pqc standards
target/debug/sentinelctl pqc readiness
target/debug/sentinelctl pqc assess --discover
(umask 077 && target/debug/sentinelctl pqc cbom --discover > sentinel.cdx.json)
```

With daemon discovery enabled, the dashboard updates at startup and on the
configured rescan schedule. The new checks are read-only. They do not change
host cryptography or firewall policy. The JSON report exposes the inventory
summary under `components.pqc` and hub evidence under `components.fleet_tls`.

## Interpreting the results

The declarations-v1 score averages distinct declarations. A matching NIST
parameter earns 100 points, a recognized ML-KEM hybrid earns 50, and other
declarations earn zero. Unknowns stay in the denominator. Without recognized
evidence the dashboard shows **Unscored**. Check source errors and truncation
before comparing scores across hosts.

These weights are Sentinel's heuristic. The score excludes certificate,
provider and handshake evidence. It cannot establish system-wide negotiated
usage or FIPS validation. Certificate date checks do not verify trust chains
or revocation. Provider results describe the OpenSSL CLI process only.

See the [inventory guide](../README.md#post-quantum-inventory-v04-preview-source-builds)
for supported inputs, discovery limits and report import examples.
