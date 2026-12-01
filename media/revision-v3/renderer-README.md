# V3 editorial motion renderer

`render-films.py` is local-only. It never reads a speech key or sends a request.
It consumes the four scene scripts and the Fish Audio WAVs made by `audio-fish.py`.

The cinematic mode uses the generated clean studio art as moving background
photography, a slow camera push, a separate low-opacity moving light, the exact
supplied logo, and readable original UI/terminal panels. Alternate secondary
shots use the matching macro background. Scene dissolves replace the tail of a
shot without changing total narration timing. There are no navy bullet grids.

```sh
/private/tmp/sentinel-media-env/bin/python media/revision-v3/render-films.py \
  --script media/revision-v3/product-film.json \
  --voice-dir media/revision-v3/voice \
  --output-dir media/revision-v3/output --cinematic
```

Repeat with `deploy-film.json`, `short-product.json` and `short-deploy.json`.
Landscape scripts render 1920×1080; dedicated vertical scripts render1080×1920.
The portrait composition uses purposeful original screenshot regions, not a
letterboxed desktop or an unreadable center crop. The actual captured UI values
are never recreated. Console excerpts are labeled as recorded output; operator
commands are labeled separately.

For a local visual proof, without speech or any API connection:

```sh
/private/tmp/sentinel-media-env/bin/python media/revision-v3/render-films.py \
  --script media/revision-v3/product-film.json \
  --output-dir media/revision-v3/cinematic-preview \
  --preview-only --preview-seconds 20 --cinematic
```

`--preview-audio /absolute/audition.wav` can attach a supplied audition to that
short preview. `--frames-only` checks every full-size shot and contact sheet
without encoding a film or reading audio.

Each final scene requires a48kHz mono PCM16WAV and adjacent `.fish.json` provenance.
The renderer verifies the WAV SHA256, current narration SHA256, real-versus-test
mode and a consistent provider/model/voice identity throughout the film. PCM
scenes and silence are joined once and AAC is encoded only for the complete film;
AAC scene concatenation is avoided. The final track remains unmastered until the
separate loudness-mastering step.

Final films include English mov_text subtitles and SRT. Vertical films also burn
large two-line captions above the social interface safe area. Caption grouping
uses the actual48pxfont width and retains every narration word, rather than
assuming that a fixed character count fits two lines. This uses native
Pillow-rendered alpha strips and the built-in QTRLE encoder because this local
FFmpeg build has no libass filter. No external font or caption service is used.

All final films use an explicit1000-tick MP4 movie clock. Both QuickTime and Nero
chapter variants are checked independently, then mapped audio/video must decode
without diagnostics. Overflow is a hard failure, never silent truncation. The
source script must retain its initial hash throughout a render.

An offline integration test used two clearly marked synthetic-WAV fixtures in
`/private/tmp/sentinel-v3-render-fixture`. These were not Fish service tests and
are not release deliverables. They exercised landscape and portrait final mux,
alpha captions, PCM joining, chapter variants and full decoding. Test stubs are
rejected in ordinary release mode. No test fixture belongs in the delivered kit.
