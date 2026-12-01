# Install a Sentinel binary

Release packages match the SynapCores database native CPU coverage:

| System | Package |
| --- | --- |
| Linux on Intel or AMD x86-64 | `sentineld-0.2.0-linux-x86_64.tar.gz` |
| Linux on ARM64/aarch64 | `sentineld-0.2.0-linux-aarch64.tar.gz` |
| macOS on Apple Silicon | `sentineld-0.2.0-macos-arm64.tar.gz` |

Use the matching prebuilt package; supported users do not need Rust or a compiler.
The Linux packages are built on Ubuntu22.04 with glibc2.35. Architecture and actual
GLIBC symbol requirements are recorded per executable in `BUILD-INFO.json`.
Recorded runtime coverage and limitations are in `release-matrix/validation.json`.

## Verify and run

Check your machine with `uname -s` and `uname -m`, then download the matching
release archive and its matching `.sha256` file. Verify the selected file before extracting.
For example, for Linux x86-64, with both files in the current directory:

```sh
sha256sum --check sentineld-0.2.0-linux-x86_64.tar.gz.sha256
tar -xzf sentineld-0.2.0-linux-x86_64.tar.gz
cd sentineld-0.2.0-linux-x86_64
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
