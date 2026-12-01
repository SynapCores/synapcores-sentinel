# SynapCores Sentinel cinematic edition

Campaign hook: **Don't get hacked. Protect your data.**

The user selected a cinematic visual direction and Fish Audio's licensed
**Luminous Expressive Female** voice after hearing two actual auditions.
All 29 scenes have new recordings using `s2.1-pro-free`; no OpenAI narration
from earlier editions is reused.

The package contains a landscape product film, a practical deployment film,
and two dedicated portrait Shorts with captions in the social safe area.
Camera and light motion, alternate studio angles and soft dissolves replace
the earlier static card layouts. Actual Linux console and dashboard regions
remain distinct from the generated studio artwork.

Linux x86-64 and ARM64 binaries are available in `dist/`, with matching archive
checksums. Both were built against Ubuntu 22.04/glibc 2.35. They passed the full
Rust suite, bounded integration/onboarding and real isolated IPv4/IPv6 packet
blocking/crash-expiry tests. x86-64 execution used QEMU. macOS Apple Silicon
also has a validated native package; its backend does not apply nftables rules.

## Reproduce media

The following uses existing narration and makes no provider requests:

```sh
/private/tmp/sentinel-media-env/bin/python media/revision-v3/render-films.py \
  --script media/revision-v3/product-film.json \
  --voice-dir media/revision-v3/voice \
  --output-dir media/revision-v3/output --cinematic
```

Repeat the render command with `deploy-film.json`, `short-product.json` and
`short-deploy.json`, then master the four sources:

```sh
/private/tmp/sentinel-media-env/bin/python media/master-videos.py \
  --source-dir media/revision-v3/output \
  --output-dir media/revision-v3/delivery --true-peak-db -3.0
python3 media/revision-v3/package-delivery.py
```

The renderer assembles source PCM once, preventing AAC-concatenation artifacts.
Portrait open captions use actual font widths and retain every narration word.
Each movie passes full audiovisual decoding and independent QuickTime/Nero
chapter checks. Mastering measures the encoded result against loudness/peak
limits. The complete configuration handout retains all 178 reference entries.

`PUBLISHING.txt` supplies titles and description copy. Put the actual public
Sentinel release URL in the description before posting. No video, artwork or
binary was published to an external service in this task.
