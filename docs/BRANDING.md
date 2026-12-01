# SynapCores Sentinel identity

The product display name is **SynapCores Sentinel**. The dashboard and exported
HTML reports use that name and the original SynapCores logo supplied by the
project owner. The established `sentineld`, `sentinelctl` and
`sentinel-enforcer` commands retain their existing names for compatibility.

Galileo was considered, but Debian already distributes
[`galileo-daemon`](https://packages.debian.org/sid/science/galileo-daemon), a
systemd service for Fitbit synchronization. SynapCores Sentinel distinguishes
this product while keeping the company name prominent.

The palette follows the logo: teal, blue and purple over a dark navy surface.
The original dark wordmark is displayed on a light tile. The original image is
preserved unchanged under `crates/sentinel-report/assets/`; its provenance and
encoding command are documented there.

The logo is embedded as a compile-time PNG data URL. Live and exported reports
therefore remain self-contained, with no remote image, font, script or asset
requests. The CSP permits embedded image data while retaining the existing
script and remote-resource restrictions. Dynamic report strings remain escaped;
the regression allows exactly the trusted logo image and rejects attacker HTML.
Dry-run status remains prominent, and a branding change never arms enforcement.

The current branding build was checked with the four reporting regressions,
strict Clippy for the affected report/daemon/CLI targets, and the actual-process
onboarding, privacy, Host-check and standalone-export harness. Its receipt is
`media/qa/branding-validation.json`. The previously packaged v0.2 archives and
their recorded Linux qualification hashes remain the baseline artifacts; the
branding work does not rewrite those historical validation records.

The technical videos use this identity. See `media/README.md` for reproducible
production, narration and caption instructions. The public call to action uses
`synapcores.com` as the brand destination; no unpublished Sentinel-specific
release URL is invented.
