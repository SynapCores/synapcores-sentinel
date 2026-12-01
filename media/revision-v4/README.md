# SynapCores Sentinel — directed Fish Audio revision

V4 changes the spoken performance and campaign copy while preserving the earlier
cinematic visual edition. The written brand remains **SynapCores**. Its spoken
pronunciation is **Sinap Cores**, as supplied by the user. The opening should land
as **“Don't get hacked!”** with a deliberate punch, then move into an energetic,
confident explanation of the protection.

This edition records new directed Fish Audio narration. Increasing playback
volume alone does not supply the requested enthusiasm. The original narration
text is retained for captions and its hash; the speech helper separately records
the prepared spoken text, pronunciation alias and delivery profile.

## Production

The V4 renderer reads genuine UI/console captures by their existing project
paths and shares unchanged visual artwork under `media/revision-v3/assets`.
It writes all new frames, clips, audio assembly and final films under V4.
It never accesses a speech credential or calls an API.

```sh
/private/tmp/sentinel-media-env/bin/python media/revision-v4/render-films.py \
  --script media/revision-v4/product-film.json \
  --voice-dir media/revision-v4/voice \
  --output-dir media/revision-v4/output --cinematic
```

Repeat with `deploy-film.json`, `short-product.json` and `short-deploy.json`.
The two main films are 1920 x 1080; the dedicated Shorts are 1080 x 1920.
The renderer requires 48 kHz mono PCM16 WAVs and their `.fish.json` sidecars.
Production sidecars must explicitly declare `brand_pronunciation: "Sinap Cores"`
and the selected `delivery_profile`. Old V3 recordings cannot silently satisfy
the V4 renderer, even for a scene whose written narration has not changed.

The source narration and WAV hashes, provider and consistent selected voice are
verified. The original narration hash remains the caption/display source; any
TTS-only alias or emotion cue belongs in separate speech metadata. PCM scenes
are assembled once before encoding AAC. Measured portrait caption wrapping,
corrected sensor cropping and independent QuickTime/Nero chapter verification
are inherited from the validated V3 renderer. There is no new caption service
or dependency install.

After all four final sources pass their checks:

```sh
/private/tmp/sentinel-media-env/bin/python media/master-videos.py \
  --source-dir media/revision-v4/output \
  --output-dir media/revision-v4/delivery --true-peak-db -3.0
python3 media/revision-v4/package-delivery.py
```

The master script accepts landscape and portrait source manifests. Mastering
checks the encoded speech at approximately -16 LUFS with safe peak headroom,
while retaining video and captions. The packaging script accepts only reviewed
V4 source manifests, copies the four covers and stable deployment/reference
handouts, writes checksums and produces a separate V4 ZIP. It uses a V4
`PUBLISHING.txt` when present and otherwise the existing V3 publication notes.
Nothing is uploaded or published.

## Product wording

AI-assisted attacks supply the urgency. The defense copy must distinguish the
independent deterministic blocking path from optional SynapCores-assisted
incident triage. Model-driven blocking remains disabled until qualification.
Neither the “Don't get hacked!” hook nor the generated artwork is a guarantee
that every breach or large network flood is prevented.
