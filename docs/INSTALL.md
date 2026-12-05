# Install a Sentinel binary

Clone or download from [synapcores.com/sentinel](https://synapcores.com/sentinel).
The 0.3.0 Linux packages cover the database's two native CPU architectures:

| System | Package |
| --- | --- |
| Linux on Intel or AMD x86-64 | `sentineld-0.3.0-linux-x86_64.tar.gz` |
| Linux on ARM64/aarch64 | `sentineld-0.3.0-linux-aarch64.tar.gz` |

The earlier macOS Apple Silicon package is
`sentineld-0.2.0-macos-arm64.tar.gz`. It is a separate, older release and does not
establish 0.3.0 coverage. Do not relabel its binaries as 0.3.0.

Use the matching prebuilt package; supported users do not need Rust or a compiler.
The Linux packages are built on Ubuntu22.04 with glibc2.35. Architecture and actual
GLIBC symbol requirements are recorded per executable in `BUILD-INFO.json`.
Use the validation and source identity in the selected package's
`BUILD-INFO.json`; architecture alone does not prove that a binary was tested.
The older `release-matrix/validation.json` records 0.2.0, not the new build.

## Verify and run

Check your machine with `uname -s` and `uname -m`, then download the matching
release archive and its matching `.sha256` file. Verify the selected file before extracting.
For example, for Linux x86-64, with both files in the current directory:

```sh
sha256sum --check sentineld-0.3.0-linux-x86_64.tar.gz.sha256
tar -xzf sentineld-0.3.0-linux-x86_64.tar.gz
cd sentineld-0.3.0-linux-x86_64
./bin/sentineld
```

On macOS, use `shasum -a 256 -c ARCHIVE.tar.gz.sha256` to verify the matching
checksum file. A missing file is not a checksum success: ensure the tool reports the
archive you downloaded as `OK` before extraction.

The first run discovers the local environment, creates a private configuration,
starts in dry-run, and prints the local dashboard address. Keep its generated
hardening plan pending until the exact changes and recovery access are reviewed.
The local scan reports unreadable checks explicitly; it is not a package/CVE audit.

macOS supports discovery, sensors, reporting, feeds, triage, fleet and decoys.
The implemented nftables firewall backend requires Linux. CPU coverage does not
change that backend requirement. The web console has no built-in login; use an
authenticated SSH tunnel or HTTPS gateway when administering remotely.

## Optional managed SynapCores and AI

Interactive first run offers AI setup. For unattended setup with a private
OpenAI key file, run:

```sh
./bin/sentineld --no-prompt --ai-key-file /private/openai.key
```

Use your actual key-file path. The file contains one raw key, must belong to the
daemon's effective account, have one link, and have mode `0600` or stricter.
Its contents never belong in the command line or a configuration example.
Managed setup downloads a pinned, checksum-verified SynapCores 2.5.1-ce runtime
when missing, uses private authenticated TLS, and configures OpenAI GPT-6.2 Astra
triage. Cloud processing uses your paid provider account. AI-driven blocking
remains off; deterministic detection continues if the provider is unavailable.

The engine has separate Community Edition terms and its own runtime requirements.
Keep the downloaded portable archive's library layout intact. If selecting an
already trusted engine with `--synapcores-bin`, the executable and its `lib/`
files must belong to the daemon's effective account and must not be writable by
other users. A shared root-owned executable is not an accepted managed-engine
path for an unprivileged service account. Use a separately authenticated existing
engine instead when the daemon should not own that process.

On Linux, the pinned engine needs its bundled FFmpeg and ONNX libraries in
the sibling `lib/` directory. Sentinel sets that private library directory for
the engine's version check and owned process. Do not copy just `synapcores`
out of its archive or configure a global library-search override.
Linux runtime paths must not contain `:`, `;` or `$`, which the loader interprets
as search-list separators or expansion tokens.

For the supplied service, place the key in a protected path accessible to
`sentineld`, such as `/etc/sentineld/openai.key`, owned by that account with mode
`0600`. The unit hides administrator home directories. Keep managed data beneath
the service's private `/var/lib/sentineld` state. See the
[managed service configuration](DEPLOYMENT_RUNBOOK.md#synapcores-triage) and
[triage contract](TRIAGE.md). `--without-ai` explicitly disables AI setup.

## Run continuously on a Linux server

Install the three programs in `bin/` into your chosen executable directory.
The supplied `deploy/` templates use `/usr/local/bin`, a dedicated `sentineld`
service account, `/etc/sentineld/config.toml`, and private service state directories.
Review paths and log permissions for your distribution before installing them.

Start the detector in dry-run first. Configure trusted SSH/NGINX log sources and
your real management/VPN ranges in `allowlist`. Fill the enforcer template's
`SENTINEL_UID` with `id -u sentineld`; production config and its parent directories
must be root-owned. The monitoring process must not be able to rewrite privileged
policy. The enforcer's cache is separate and root-private.

After reviewing dry-run behavior, stop the daemon, set the shared profile to
`mode = "enforce"`, validate it, start the enforcer and check its socket, then start
the daemon against the same profile. `sentineld --check-config --config PATH`
checks the profile without starting it. Keep tested recovery access available.
See [first run](FIRST_RUN.md), [reporting](REPORTS.md), and the supplied deployment
configuration for feature settings. Apply host hardening only after approval.

## For release maintainers

Build the Linux targets against the Ubuntu22.04/glibc2.35 baseline rather than
turning the development workstation's ABI into the advertised requirement:

```sh
scripts/build-linux-release.sh --target x86_64-unknown-linux-gnu
scripts/build-linux-release.sh --target aarch64-unknown-linux-gnu
```

Use native runners or configure the matching GNU cross-linker, Rust target std
component and execution runner. An emulated test is labeled as such; it is not
native x86 hardware qualification. Keep Rust's portable default target CPU.

Run the bounded local integration/onboarding suites and the isolated nftables
namespace lab against each Linux artifact. Record actual binary hashes with the
results, then invoke `scripts/package-release.py` with those validated artifacts.
The packager rejects the wrong ELF/Mach-O architecture or an executable that
differs from the validated SHA256. It includes public project files only and
preserves earlier version archives.
