# Tier 1 production acceptance

A local pass qualifies a development build. Release owners need the following
evidence for the **same commit** on each supported deployment profile.
Keep private keys and credential bundles out of issue trackers and CI artifacts.

| P0 | Evidence required |
|---|---|
| 001–002 | Green RustSec and cargo-deny checks with the locked dependencies. The OpenSSL exception applies only to aws-lc-fips-sys 0.14.6. Ship [notices](AWS-LC-FIPS-LICENSE.txt) and review them again on upgrades. |
| 003–004 | Successful Ubuntu and macOS acceptance jobs on the release commit. The compatibility exercise requires a visibly downgraded P-256 administrator session and hybrid Rust agents. Strict fleet tests separately require refusal of classical KEX. |
| 005–006 | Inventory confirmation of physical TPM 2.0, real sealed key recovery across boots, tested independent backup restoration and refusal on TPM loss. |
| 007–008 | Signed service changes and reversals, external availability measurements and recovery within the configured health interval for each supported service. |
| 009 | Independent hub and agent hosts, fresh signed post-reboot handshake evidence and successful renewal over the deployed management channel. |
| 010 | Independent security review, findings, remediation and sign-off tied to the release commit. |

## Sealing and boot exercise

Follow [managed enrollment](FLEET-LIFECYCLE.md) on a separate hub and at least
two separate agents. Work on disposable machines with a recovery console and
an independently protected enrollment backup. Record physical TPM inventory
and the expected machine IDs out of band. The hosted systemd smoke test uses
synthetic secrets in a temporary directory and can run with a host secret.
It tests a new service process without rebooting the machine.

Install the same revision of `qualify-tier1.py` and `sentinel_lifecycle.py`
together in a root-owned directory outside the working tree. Use a trusted,
absolute sentinelctl path. On each managed machine, substitute its actual
identity for `alpha`. Capture a receipt, reboot through the site change process,
then capture the second receipt. Do not manually restore files between boots.

```sh
sudo /usr/bin/python3 -I /usr/local/libexec/qualify-tier1.py capture /run/alpha.before.json
# Copy the JSON and .sig off-host before reboot. Repeat after startup.
sudo /usr/bin/python3 -I /usr/local/libexec/qualify-tier1.py capture /run/alpha.after.json
```

Check the service journal for a successful credential restore before daemon
startup. Transfer all receipts and sidecars to a private administrator
directory. Use a separate trusted directory of public evidence keys named
`hub.pub`, `alpha.pub`, `beta.pub` and one per additional expected agent.
Wait for a new authenticated connection from each agent after the last
capture. Run within 24 hours of the first capture, with synchronized clocks.

```sh
/usr/bin/python3 -I /usr/local/libexec/qualify-tier1.py verify receipts trusted-pins admin.toml
```

The verifier checks distinct machines, key pins, boot transitions, signer
continuity, certificate fingerprints and recent strict fleet handshakes.
Receipts are host statements. They cannot distinguish a virtual TPM from
physical hardware or prove the integrity of a compromised privileged host.
Repeat renewal across the real SSH channel and check replacement pins.
Test TPM loss and restore from backup on an isolated clone without modifying
the original TPM. A host without the enrolled TPM must refuse to load its bundle.

## Privileged service and availability exercise

Use an isolated systemd deployment with a second management console. Review
the [service prerequisites and approval procedure](TIER1-OPERATIONS.md).
For each service record the approved plan ID, independent public key, health
interval and representative application request. Start an external monitor
of both the application and the fleet control plane before applying the plan.
Exercise normal rollback and a controlled failed health check separately.
Retain probe timestamps and successful requests spanning the whole exercise.

```sh
sentinelctl pqc rollback "$PLAN_ID" --key "$EVIDENCE_KEY"
sentinelctl pqc attest record "/var/lib/sentinel-pqc/$PLAN_ID/rolled-back" --public-key operator.pub
```

The signed recovery payload contains `rollback_ms` measured from reversal
through the local probe. Compare the restored group, authentication status
and protocol to the signed preparation. Verify the service is active,
clients can reconnect, external recovery time is below the site's interval
and control-plane traffic continued. The five-second loopback test interval
is a lab threshold only. A missing or failed recovery record requires manual
inspection. Preserve the original signed records and monitor data separately.

## Independent review

Give the reviewer the exact commit, dependency findings, signed evidence,
operator procedures and target inventory. Include credential ownership and
rollback, CA isolation, privilege boundaries, SSH listener ownership, policy
replay, administrator access, stale reports and evidence truncation in scope.
Record reviewer identity, findings and disposition outside the deployment.
