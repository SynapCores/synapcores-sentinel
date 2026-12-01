# SynapCores Sentinel video production

This folder produces two 1920×1080 technical videos from the reviewed scene
scripts in `production/first-run.json` and `production/features.json`. Each scene
has a title, up to five bullets, narration and optional configuration table,
console excerpt, genuine product capture or recorded evidence reference.

The renderer preserves the supplied logo artwork, uses local fonts, and labels
the source of real captures and recorded validation separately. Configuration
cards show option/default/meaning tables; accompanying code in those scenes is
an illustration, not a copy-ready complete TOML profile. Full narration and the
supporting reference remain available beside the video.

Revised practical walkthroughs can live entirely under `media/revision-v2/`.
Select their scripts, captures, voices, rendered output and mastered delivery
explicitly so the original videos remain available. The complete configuration
reference can stay as a separate handout rather than a narrated field catalog.

## Local requirements and storyboard review

Install FFmpeg/ffprobe through your normal package workflow. Pillow can live in
a temporary private virtual environment without modifying system Python:

```sh
python3 -m venv /private/tmp/sentinel-media-env
/private/tmp/sentinel-media-env/bin/python -m pip install Pillow
/private/tmp/sentinel-media-env/bin/python media/render-videos.py --preview-only
```

No key, speech service or network connection is used by `--preview-only`. It
writes PNG frames, paginated contact sheets, a readable `storyboard.html`, and a
scene manifest beneath `media/output/{first-run,features}/`. Review at full size;
contact sheets are composition checks rather than a substitute for reading the
configuration tables. Text overflow is recorded in each manifest's `warnings`.

Select one script with `--script media/production/features.json`. Use
`--output-dir /private/path` for another destination. macOS Arial/Menlo fonts are
used locally, with DejaVu Sans as a Linux fallback. The renderer invokes FFmpeg
with two codec threads and bounded subprocess deadlines.

## Capture map

The optional `media/captures/map.json` associates scenes with actual local
captures. Paths are repository-relative or absolute filesystem paths:

```json
{
  "captures": {
    "dashboard": {
      "path": "media/captures/dashboard-overview.jpg",
      "label": "LIVE LOCAL DEMO · MACOS · DRY-RUN",
      "full_width": true
    },
    "console": {
      "path": "media/captures/first-run-console.txt",
      "label": "RECORDED FIRST-RUN CONSOLE",
      "start_line": 1,
      "max_lines": 18,
      "full_width": true
    }
  },
  "scene_captures": {
    "feature-01": "dashboard",
    "feature-02": "console"
  }
}
```

Use `--capture-map` for a different map. Image captures retain their aspect ratio;
`full_width` improves UI legibility. `.txt`/`.log` captures are rendered as local
terminal cards. A map may provide an explicitly reviewed `excerpt` instead of
`start_line`/`max_lines`. Capture maps must already exclude credentials and
unrelated private host inventory. They are never sent to the speech API.

Scenes without captures use branded workflow, code or recorded-evidence cards.
Evidence cards only extract selected scalar result fields from their approved
JSON source and retain the supporting path. This is a recorded result, not
filming of a new live test.

A scene may supply `workflow_steps` as one to five short strings, for example
`["Attack observed", "Threshold reached", "Temporary block", "Report updated"]`.
These replace the generic supporting-card workflow when no code or evidence
card takes precedence. Optional `source_note` adds a quiet 14-pixel source line
without turning the scene into an evidence lecture; keep it short, particularly
on full-frame desktop captures.
Set `end_card: true` on a closing scene for the dedicated branded free-copy and
homepage card. The revised deployment/product scenes use that card with a simple
one-server invitation; legacy scene IDs retain their original styling.

## Narrated production

Final production requires an actual narration WAV for every scene. For supplied
WAVs, the renderer looks for `VOICE_DIR/VIDEO_NAME/SCENE_ID.wav`, then
`VOICE_DIR/SCENE_ID.wav`:

```sh
/private/tmp/sentinel-media-env/bin/python media/render-videos.py \
  --voice-dir /private/approved-narration
```

The default disclosure is **AI-generated narration**. Use `--voice-kind human`
only for approved human recordings. No operating-system voice, silent audio or
different service is substituted when narration is missing.

Explicit `--tts` enables the OpenAI adapter. Configure `OPENAI_API_KEY` in the
process environment, or provide an owner-controlled mode-0600 key file:

```sh
/private/tmp/sentinel-media-env/bin/python media/render-videos.py \
  --tts --api-key-file /private/path/openai.key
```

Only the reviewed narration strings are sent to
`https://api.openai.com/v1/audio/speech`; screenshots, evidence documents,
environment scans, runtime configuration, and credential-file contents are not
speech inputs. The credential is used only for request authentication. Keys,
authentication headers and remote response bodies are never printed. Explicit
generation can incur API charges; there are no automatic retries after an
ambiguous transport failure.

The adapter requests WAV using `gpt-4o-mini-tts-2025-12-15` and the built-in
`coral` voice. It splits requests at the documented 4,096-character input bound,
normalizes generated WAV containers, and caches script/model/voice fingerprints
alongside audio hashes. Other supported built-in voices can be selected with
`--voice`. The pinned snapshot is currently marked deprecated in the model
catalog: verify account availability before production rather than silently
changing models. See the official [speech API reference](https://developers.openai.com/api/reference/resources/audio/subresources/speech/methods/create)
and [model catalog](https://developers.openai.com/api/docs/models/gpt-4o-mini-tts).

Use `--tts-instructions-file /path/to/reviewed-direction.txt` for a reviewed,
nonempty UTF-8 voice-direction file of at most 4,096 bytes. Its exact text becomes
the speech instructions and participates in the audio cache fingerprint; a new
direction cannot silently reuse old generated audio. Without this flag, the
original instructions and cache fingerprints are unchanged. The file may also
be specified with supplied WAVs to record its direction hash without making a
speech request. It must contain generic production direction, not credentials or
private runtime data.

The rendered opening and footer disclose AI-generated narration, as required by
the [OpenAI text-to-speech guide](https://developers.openai.com/api/docs/guides/text-to-speech).
There is no voice cloning or impersonation. Review pronunciation, pacing and
the complete resulting audio before publication.

## Outputs and validation

Every narrated scene lasts its measured audio duration plus the configured
`--scene-gap`. The legacy default remains one second; `--scene-gap 0.15` supports
a more continuous presentation with less artificial silence. The
renderer outputs H.264/AAC MP4 with a fast-start header, embedded English subtitle
track, standalone `captions.srt`, chapters and a JSON scene manifest. Captions are
distributed within measured scene audio duration rather than forced alignment;
review their timing before publication. The manifest retains exact frame/audio/
video hashes, source evidence paths and audio durations. FFprobe verifies codecs,
resolution and timing, and FFmpeg decodes the entire final video as a check.

The MP4 mux explicitly uses a 1,000-tick movie timescale. FFmpeg 9's automatic
mixed-stream clock can otherwise overflow long QuickTime chapter samples. Both
QuickTime text-track chapters and Nero chapter atoms are retained, and isolated
temporary variants verify each form's titles and seek times independently. The
standard FFprobe notice that BIN_DATA codec 98314 has no audiovisual decoder is
retained in the chapter proof; chapter metadata is not an audio/video stream.
Mapped audio/video decoding must complete without diagnostics. See the official
[FFmpeg MP4 muxer reference](https://ffmpeg.org/ffmpeg-formats.html#mov_002c-mp4_002c-ismv).

For an expressly silent editing review, `--visual-only` produces a prominently
marked `*-VISUAL-REVIEW-NO-NARRATION.mp4`. It is not a final narrated deliverable
and cannot be combined with `--tts`. `--visual-duration` sets each review card's
duration; default is six seconds. Storyboards and silent reviews do not imply
that a narration service or the production model has been tested.

Confirm that every spoken claim matches its labeled source and limitations,
including dry-run versus actual Linux enforcement, model-quality limits, the
absence of built-in dashboard login, and the need for upstream DDoS capacity.
The renderer does not publish videos or claim that a public download page exists.

## Separate revision mastering

`master-videos.py` reads each rendered folder's `manifest.json` to locate the
video, chapter metadata, original script reference and actual scene list. New
video names do not require changes to the tool. It performs the existing
two-pass loudness mastering while copying video and captions, preserving the
1,000-tick chapter timescale and validating the resulting chapter titles/counts.

```sh
/private/tmp/sentinel-media-env/bin/python media/render-videos.py \
  --script media/revision-v2/deploy-and-protect.json \
  --script media/revision-v2/product-demo.json \
  --capture-map media/revision-v2/capture-map.json \
  --voice-dir media/revision-v2/voice \
  --output-dir media/revision-v2/output --scene-gap 0.15 \
  --tts-instructions-file media/revision-v2/narration-direction.txt --voice coral

python3 media/master-videos.py \
  --source-dir media/revision-v2/output \
  --output-dir media/revision-v2/delivery --plan-only

python3 media/master-videos.py \
  --source-dir media/revision-v2/output \
  --output-dir media/revision-v2/delivery
```

The render example uses supplied WAVs; it makes no speech request. Run the
mastering plan after rendered manifests exist. `--plan-only` validates paths and
lists intended destinations without encoding or writing outputs. Use repeated
`--video FOLDER_NAME` to select particular videos and `--jobs 1` for serial
mastering. With no arguments, the original `media/output` → `media/delivery`
workflow and legacy filenames remain supported. A custom source directory
requires an explicit separate output directory and cannot target the legacy
delivery directory.

`--true-peak-db -3.0` can reserve additional pre-encoding headroom for AAC peaks.
The default remains -1.5 dBTP. Mastering independently measures the encoded
track and fails if it exceeds the final peak/loudness limits.
