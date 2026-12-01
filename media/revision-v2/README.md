# SynapCores Sentinel — revised demos

This edition leads with the administrator's problem: repeated password attempts,
web probing, manual response time and unclear visibility. It shows the protection
path, then the steps to deploy, configure and monitor it.

The user selected **OpenAI Coral** from two new narration samples and chose a
practical deployment video plus a complete reference handout. All 38 scenes
have new recordings; v1 videos and narration remain available separately.

The Linux footage comes from a fresh Ubuntu 24.04 ARM64 build inside a private,
disposable VM and two isolated network namespaces. Five actual SSH failures,
five decoy login failures and a real NGINX probe caused three source blocks.
An allowlisted source retained access and all blocked sources recovered after
their 15-second demo timeout. The production default is 600 seconds. The VM has
been removed and the original Mac console remains running on port 9789.

## Reproduce the media exports

Run from the project root with FFmpeg/ffprobe and the existing Pillow environment.
The following commands use recorded WAV files and make no speech API requests.

```sh
/private/tmp/sentinel-media-env/bin/python media/render-videos.py \
  --script media/revision-v2/deploy-and-protect.json \
  --script media/revision-v2/product-demo.json \
  --capture-map media/revision-v2/capture-map.json \
  --voice-dir media/revision-v2/voice \
  --output-dir media/revision-v2/output --scene-gap 0.15 \
  --tts-instructions-file media/revision-v2/narration-direction.txt --voice coral
/private/tmp/sentinel-media-env/bin/python media/master-videos.py \
  --source-dir media/revision-v2/output \
  --output-dir media/revision-v2/delivery --true-peak-db -3.0
python3 media/revision-v2/package-delivery.py
```

Mastering targets -16 LUFS and reserves 3 dB of peak headroom before AAC encoding.
The final encoded track must independently pass the true-peak limit and full
playback decoding. Both QuickTime and Nero chapters are verified separately at
a 1,000-tick movie timescale. Frame overflow warnings must be empty.

The package includes the practical deployment runbook and complete 178-entry
HTML/JSON configuration reference. AI-assisted attack urgency follows the primary
sources in `ai-threat-sources.json`; there are no invented growth statistics or
claims of identifying AI-origin attacks. This recording demonstrates reactive
host source blocking, not unlimited DDoS resilience or inline request filtering.

The free-copy CTA uses the verified SynapCores brand homepage. Add the real
public release-download URL to the publishing description when available.
Nothing has been published to an external video platform.
