# First run and approved host hardening

On first run, sentineld inventories the local environment and saves a private
`environment.json` and `lockdown-plan.json` in its state directory. Discovery is
read-only. It inspects OS/distribution, kernel, architecture, container hints,
privileges, active services, readable standard log paths, local listening TCP
sockets, nftables availability, SSH settings, selected sysctls and file modes.
It never probes another host, downloads software, reads private SSH keys or
changes a firewall policy during the scan.

Known SSH/journal and nginx log sources become sensor suggestions. The daemon
can merge these into an automatically generated configuration; an explicit
operator configuration remains authoritative. nginx origin/proxy identity and
custom log formats still need review before enforcement. Missing permissions or
unsupported commands produce an unknown/unavailable check, not a clean result.
This is a local posture and configuration check, not a comprehensive CVE or
package vulnerability scanner.

The proposal lists concrete files, before hashes/modes, exact new content,
activation steps, manual findings and a unique plan ID. Interactive startup asks
whether the operator wants to review the proposal. Noninteractive startup keeps
it pending and continues dry-run monitoring. No prompt response is inferred.

Approved automatic actions are deliberately typed and bounded:

- A dedicated sysctl drop-in for redirect controls and SYN cookies; forwarding
  and routing are not changed.
- A dedicated SSH key-only/root-denial drop-in only when effective settings can
  be inspected, the main configuration has a supported Include layout without
  conditional/nested overrides, and a non-root operator's authorized key exists.
  The active root-controlled service must also prove it uses that configuration;
  custom daemon arguments, environment options or unit drop-ins make the finding
  manual review. The operator must explicitly confirm that key access has been tested.
- Repair of group/other-writable SSH configuration permissions.

A live apply requires Linux, root, the exact reviewed plan ID, unchanged host and
configuration preconditions, and a private root-controlled backup directory.
The scanner never escalates itself. Backups and a transaction manifest are
written before changes. SSH syntax/effective settings and service reload are
validated; reversible kernel values are preserved. A failed apply restores the
original files and kernel settings. Explicit rollback uses the saved plan ID
and backup manifest. Protect those backups and keep console/recovery access
while changing login policy.

The applier has no arbitrary path, command, shell, package installer, remote
firewall flush, or model-written configuration capability. Public services,
nonstandard SSH Include/Match arrangements, missing recovery-key proof and
unsupported platforms remain concrete manual-review findings.

Implementation tests use temporary fixture roots and never change the developer
host. Primary behavior references: [OpenSSH configuration semantics](https://man.openbsd.org/sshd_config),
[Linux IP sysctl behavior](https://docs.kernel.org/networking/ip-sysctl.html), and
[procps sysctl](https://man7.org/linux/man-pages/man8/sysctl.8.html).

## Commands

```sh
# Starts discovery, safe defaults, monitoring and the approval prompt.
sentineld

# Create/review a profile without starting the daemon.
sentinelctl setup --state-dir ./private-state --no-prompt
sentinelctl scan --state-dir ./private-state --operator-user deploy
sentinelctl lockdown show --plan ./private-state/lockdown-plan.json

# Explicit privileged application after reviewing the displayed exact plan ID.
sudo sentinelctl lockdown apply --plan ./private-state/lockdown-plan.json \
  --approve EXACT_PLAN_ID --backup-dir /var/lib/sentineld-lockdown

# SSH changes additionally require --operator-key-confirmed after a successful
# independent key-login test. A mode-0600 root-owned backup manifest is returned.
sudo sentinelctl lockdown rollback --manifest /var/lib/sentineld-lockdown/EXACT_PLAN_ID.json \
  --approve EXACT_PLAN_ID
```

Global/default redirect controls are insufficient on their own for Linux
`send_redirects`: an interface setting can still enable the behavior. Discovery
therefore includes observed per-interface controls in the exact proposal,
including VLAN names via sysctl slash notation. Current kernel values are
checked again immediately before apply and restored individually on rollback.
The proposal does not change IP forwarding, routes, interface addresses, service
ports or the host firewall's general policy.

SSH plans are refused when the main/drop-in tree has changed since review, an
operator key or ownership/permissions changed, a conditional/nested Include
layout cannot be assessed, or the target/ancestor permissions are unsafe. A
rollback also refuses to overwrite a later operator edit. Recovery attempts all
reversible items even when one is unavailable, and reports any remaining manual
recovery work with preserved original backups.

The first-run and report harness passed against the actual macOS daemon without
changing host SSH/sysctl settings. A separately approved, sysctl-only live
transaction inside a disposable Ubuntu VM verified all 11 proposed kernel
controls and then restored every original value and removed the created drop-in.
See [linux-lockdown-validation-results.json](linux-lockdown-validation-results.json).

SSH authentication autofix additionally requires a proved standard active service:
its systemd launch and reload commands, actual `/proc` executable/arguments,
namespace, root-controlled unit/environment files, empty `SSHD_OPTS`, and absence
of custom unit overrides are checked. Custom `-f`/`-o` launch flags, an unknown
wrapper/environment, or unreadable service metadata become manual review. The
proof is part of the plan and is rechecked before changes and after reload;
checking the default file with `sshd -T` alone never authorizes an authentication
change. This conservative qualification targets the standard supported service
layout and does not infer the policy of a separate custom SSH instance.
