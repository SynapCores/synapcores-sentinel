# Source checkout contents

The source tree contains the Rust workspace, Cargo lockfile, configuration and
service templates, tests, validation/build/package scripts, and documentation.
The supplied dashboard logo and its embedded data URL are product source assets
and remain in `crates/sentinel-report/assets/`.

Editable video tooling, scene scripts, campaign copy and artwork briefs are also
kept as source. Generated films, speech recordings, screenshots, rendered frames,
provider voice catalogs and production output are excluded from Git. Recreating
a film requires the corresponding local media assets and configured speech access;
the daemon itself builds and tests independently of those media artifacts.

Runtime state, audit journals, local demonstration state, credentials, caches,
compiled programs and release archives are excluded. Obtain a binary archive from
the release distribution and verify its matching SHA-256 checksum before use.
