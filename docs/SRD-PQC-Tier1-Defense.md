# System Requirements Document — SynapCores Sentinel: Tier‑1 Post‑Quantum Defense

- Document ID: SRD-SENTINEL-PQC-001
- Status: Draft v1.0 (for review)
- Date: 2026-12-29
- Baseline: `main` @ `dc0915b` (v0.4 PQC *inventory* preview; workspace version 0.3.0)
- Owner: SynapCores / Sentinel
- Classification: Internal — product requirements

---

## 1. Purpose

Sentinel today **sees** post‑quantum (PQ) risk: the v0.4 preview inventories crypto
declarations, certificates, providers and one observed fleet‑TLS handshake, scores
"quantum readiness," and exports a CycloneDX CBOM. It does **not protect** anything —
its own fleet mTLS still negotiates classical X25519 + ECDSA/RSA through the rustls
`ring` provider, and it performs no remediation.

This SRD defines the requirements to convert that visibility feature into a **tier‑1,
post‑quantum defensive system**: a host and fleet protection product whose own control
plane is quantum‑resistant, that continuously discovers and *closes* PQ‑crypto gaps,
and that produces signed, auditable, standards‑aligned evidence suitable for
regulated buyers.

"Tier‑1" here means: quantum‑resistant by default, crypto‑agile, fail‑safe, FIPS‑aligned,
attested, and defensible under audit — not a demo.

## 2. Scope

### 2.1 In scope
- Hardening Sentinel's own transport, identity, keys and signing to hybrid PQC.
- Expanding discovery from declarations to *effective, negotiated* cryptography.
- Active, gated remediation of weak crypto on managed hosts.
- Continuous fleet attestation, alerting and compliance reporting (CBOM + policy).
- Crypto‑agility: algorithm policy as configuration, swappable without redeploys.

### 2.2 Out of scope (this revision)
- Breaking changes to the existing detection/honeypot/threat‑feed/AI‑triage features
  beyond adding PQ signals.
- Custom cryptographic primitive implementation. Sentinel MUST use vetted libraries
  (aws-lc-rs / rustls / liboqs via a maintained binding) — never hand‑rolled PQC.
- Endpoint agents for Windows/macOS hosts (Linux fleet first).

## 3. Definitions
- **PQC** — Post‑Quantum Cryptography (NIST FIPS 203 ML‑KEM, 204 ML‑DSA, 205 SLH‑DSA).
- **Hybrid** — concatenation of a classical and a PQ algorithm so the channel is safe
  if either survives (e.g., `X25519MLKEM768` key exchange).
- **HNDL** — "Harvest Now, Decrypt Later": adversary records ciphertext today to
  decrypt once a cryptographically‑relevant quantum computer exists.
- **CBOM** — Cryptographic Bill of Materials (CycloneDX 1.6).
- **Control plane** — sentineld ⇄ hub ⇄ sentinelctl channels and their identities.
- **Effective crypto** — what is actually negotiated on the wire, vs. *declared* in config.

## 4. Baseline (as‑is, verified this session)
| Area | Current state |
|---|---|
| Fleet mTLS | rustls + `ring` provider; X25519 KEX; ECDSA‑P256 / RSA‑PSS client auth (`crates/sentinel-fleet/src/transport.rs`) |
| PQC feature | Read‑only inventory only; `#![forbid(unsafe_code)]`; `/etc` config scan; X.509 parse; OpenSSL provider list; 1 hub TLS observation; CBOM export |
| Enforcement | `sentinel-enforce` applies nft rules; **no** crypto remediation |
| Deployment | **Not** running on any of our 5 servers; Python `sentinel.py` is the live ban tool on 4 boxes |
| Identity/keys | Static long‑lived cert/key material; no rotation/attestation requirements |

## 5. Goals and success criteria
- **G1** Sentinel's own control plane is quantum‑resistant (hybrid) by default.
- **G2** Discovery reflects *effective* negotiated crypto, not just declarations.
- **G3** Operators can *remediate* weak crypto from Sentinel, safely and reversibly.
- **G4** Every protective action and report is signed with a PQ signature and auditable.
- **G5** Output satisfies a regulated buyer (CNSA 2.0 / FIPS 140‑3 posture, CBOM, policy).
- **Success**: an external assessor can verify, from Sentinel evidence alone, that a
  given host/fleet negotiates hybrid PQC on its control plane and is converging to a
  stated PQC policy, with no classical‑only fallback silently in use.

---

## 6. Functional requirements

### 6.1 PQC‑hardened control plane (G1) — *the core conversion*
- **FR‑TLS‑1** Sentinel's fleet TLS MUST use the `aws-lc-rs` rustls provider and offer
  hybrid key exchange `X25519MLKEM768` by default, preferred over classical groups.
  *(Replaces `ring::default_provider()` in `transport.rs`.)*  **Verify:** handshake
  evidence shows `key_exchange_group = X25519MLKEM768`.
- **FR‑TLS‑2** TLS 1.3 only on the control plane; classical‑only groups MAY remain
  offered **only** when `compat_mode = true`, and every classical‑only handshake MUST
  raise a `pq_downgrade` finding.
- **FR‑TLS‑3** Downgrade protection: when policy is `hybrid_required`, a peer that
  cannot negotiate a PQ group MUST be refused, logged, and surfaced on the dashboard.
- **FR‑ID‑1** Peer authentication MUST support PQ/hybrid signatures (ML‑DSA‑65, or
  hybrid ECDSA+ML‑DSA) for client/hub certificates, with classical certs accepted only
  under `compat_mode`.
- **FR‑ID‑2** Control‑plane identities MUST be short‑lived (≤ 24 h default) and
  auto‑rotated; no static long‑lived private keys on managed hosts.
- **FR‑KMS‑1** Private keys MUST be stored sealed (TPM 2.0 where present — the
  `sentinel-fleet/src/tpm.rs` path already exists; OS keystore otherwise) and never
  written in plaintext to disk.

### 6.2 Effective‑crypto discovery (G2)
- **FR‑DISC‑1** Expand discovery beyond the fixed `/etc` file list to include
  configured include‑dirs, running‑service detection, and operator‑supplied paths.
- **FR‑DISC‑2** Add **active probing**: Sentinel MUST, on operator opt‑in, perform a
  local TLS/SSH handshake against managed listeners to record *negotiated* algorithms
  (protocol, cipher, KEX group, signature, cert chain) — closing the declared‑vs‑actual
  gap called out as a limitation in the preview.
- **FR‑DISC‑3** Discovery MUST attribute each finding to a host, service, file:line,
  and observation method (declared / negotiated / certificate), and flag conflicts.
- **FR‑DISC‑4** Scoring MUST distinguish *declared*, *negotiated*, and *enforced*
  states; the readiness score MUST NOT count a declaration as protection.

### 6.3 Active remediation (G3) — *visibility → protection*
- **FR‑REM‑1** Sentinel MUST generate remediation plans that raise a host toward the
  PQC policy (e.g., enable hybrid groups in OpenSSH/Nginx/OpenSSL where the installed
  stack supports them; disable deprecated ciphers/sig algorithms).
- **FR‑REM‑2** Remediation MUST be **dry‑run by default**, show an exact diff, require
  explicit approval, be **atomic with automatic rollback** on service‑health failure,
  and record a signed before/after record. *(Mirror the enforce crate's gated model.)*
- **FR‑REM‑3** Remediation MUST verify success by re‑probing (FR‑DISC‑2), not by
  re‑reading the edited file.
- **FR‑REM‑4** A single command MUST roll back any remediation set by ID.

### 6.4 Detection and response (defensive core)
- **FR‑DET‑1** Add PQ‑relevant detections: observed TLS downgrade attempts, use of
  deprecated/weak algorithms on exposed services, certificate expiry/weak‑sig, and
  anomalous handshake patterns, integrated with existing ban/alert actions.
- **FR‑DET‑2** PQ findings MUST feed the existing enforcement pipeline (alert / block)
  under policy, never auto‑block crypto by default.
- **FR‑DET‑3** The AI triage layer MUST explain each PQ finding in plain language with
  a concrete, ranked remediation, and MUST NOT invent algorithm capabilities.

### 6.5 Attestation, evidence and compliance (G4, G5)
- **FR‑ATT‑1** The hub MUST retain rolling, timestamped handshake evidence per peer
  (not a single value reset on restart), with signed, append‑only storage.
- **FR‑EV‑1** Every report, CBOM and remediation record MUST be signed with a PQ/hybrid
  signature; a verifier MUST be able to validate authenticity and integrity offline.
- **FR‑CBOM‑1** CBOM export MUST include negotiated evidence and policy conformance per
  component, not only declarations, and remain CycloneDX 1.6‑valid.
- **FR‑POL‑1** PQC policy (allowed/required algorithms per role, `compat_mode`,
  enforcement level) MUST be declarative configuration, fleet‑distributable, and
  versioned; changing policy MUST NOT require a rebuild (crypto‑agility).
- **FR‑RPT‑1** A fleet report MUST state, per host: declared vs negotiated vs enforced
  posture, policy conformance, and open HNDL exposure, with severity.

### 6.6 Interfaces
- **FR‑CLI‑1** Extend `sentinelctl pqc` with `probe`, `remediate --dry-run|--apply`,
  `rollback <id>`, `policy`, and `attest`; all exports default to `umask 077`.
- **FR‑API‑1** The daemon MUST expose the PQ posture and evidence over the existing
  authenticated report channel in machine‑readable JSON (schema‑versioned).

---

## 7. Non‑functional requirements
- **NFR‑SEC‑1** No `unsafe` in PQ crates (`#![forbid(unsafe_code)]`); all PQC via vetted
  libraries; cryptographic operations MUST be constant‑time as provided by the library.
- **NFR‑SEC‑2** Fail‑safe/fail‑closed: when PQ policy is `required` and PQ is
  unavailable, the control plane refuses rather than silently downgrades.
- **NFR‑FIPS‑1** A FIPS‑mode build MUST use a FIPS‑validated backend (aws-lc‑rs FIPS)
  and document the validated boundary; non‑FIPS builds MUST be clearly labeled.
- **NFR‑PERF‑1** Hybrid handshake overhead on the control plane MUST stay within
  budget (target: added handshake latency < 5 ms on fleet hardware; discovery scan of a
  host < 2 s; active probe timeout‑bounded).
- **NFR‑AVAIL‑1** No remediation or policy change may reduce control‑plane availability;
  rollback MUST restore service within one health‑check interval.
- **NFR‑AGIL‑1** Adding/retiring an algorithm MUST be a config + library update, with no
  change to calling code paths (crypto‑agility by construction).
- **NFR‑COMPAT‑1** `compat_mode` MUST allow staged rollout across mixed‑version fleets
  without a flag day; every compat exception is logged and reported.
- **NFR‑SUPPLY‑1** Reproducible, `--locked` builds; dependency audit gate retained
  (the tar‑parser audit precedent); pinned PQC library versions.

## 8. Architecture impact
- New crate `sentinel-crypto` (provider/policy abstraction) wraps rustls+aws-lc‑rs and
  the signing backend; `sentinel-fleet` depends on it instead of calling `ring` directly.
- `sentinel-pqc` gains active‑probe and remediation‑plan modules (read side stays
  read‑only; write side lives behind the enforce‑style gate).
- `sentinel-enforce` extends from network rules to **crypto‑config remediation** with
  the same privileged‑enforcer + rollback discipline.
- Hub gains signed, append‑only evidence storage and policy distribution.

## 9. Phased delivery (milestones + exit criteria)
- **M0 — Harden self (G1).** FR‑TLS‑1/2, FR‑ID‑1, FR‑KMS‑1. *Exit:* live fleet handshake
  shows `X25519MLKEM768`; downgrade refused under `hybrid_required`. *(This is the
  spike I offered — smallest change, biggest real protection gain.)*
- **M1 — See the truth (G2).** Active probing + declared/negotiated/enforced scoring.
  *Exit:* dashboard shows negotiated evidence for every managed listener.
- **M2 — Close gaps (G3).** Gated, reversible remediation + re‑probe verification.
  *Exit:* a weak host is remediated and verified hybrid, with one‑command rollback.
- **M3 — Prove it (G4/G5).** Signed evidence, rolling attestation, policy engine,
  conformance CBOM, FIPS‑mode build. *Exit:* third party verifies posture from Sentinel
  evidence alone; CNSA‑2.0/FIPS posture documented.

## 10. Acceptance / verification
- Each FR has a test: handshake‑group assertions, downgrade‑refusal tests, probe‑vs‑
  declaration diff tests, remediation dry‑run/apply/rollback tests, signature‑verify
  tests, CBOM schema validation, and FIPS‑backend smoke.
- End‑to‑end: stand up a 3‑node test fleet, prove hybrid negotiation, remediate a
  deliberately weak node, and export a signed conformance CBOM that an independent
  verifier validates.

## 11. Risks, assumptions, dependencies
- **R1** PQC standards/algorithm choices evolve → mitigated by NFR‑AGIL‑1 (agility).
- **R2** Managed hosts' installed OpenSSH/OpenSSL may predate hybrid support →
  remediation MUST detect capability and report "upgrade required" rather than fail.
- **R3** FIPS validation is a process, not a flag → M3 documents the boundary; code
  MUST NOT claim FIPS validation it cannot substantiate (consistent with the preview's
  "FIPS validation is unverified" honesty).
- **R4** Hybrid certs/interop immaturity across stacks → `compat_mode` + staged rollout.
- **Dependencies:** aws-lc‑rs (incl. FIPS build), rustls hybrid KEX, a maintained
  ML‑DSA/SLH‑DSA signing binding, TPM 2.0 availability for FR‑KMS‑1 (graceful fallback).

## 12. Explicit non‑claims (truth‑in‑advertising)
Sentinel MUST NOT claim quantum *immunity*, FIPS validation without a certificate, or
system‑wide protection from host‑local evidence. Marketing claims MUST trace to a
verifiable Sentinel measurement (negotiated evidence, signed report), per the preview's
own scoping discipline.
