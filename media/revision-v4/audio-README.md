# Fish Audio delivery revision

The user’s latest selection is **Kai**, published by **Fish Official**, model
ID `0db6e93af420470b9d9b9a886dbaa954`. The official API lists this English
voice as public, trained, active and `source=voice_design`. Its API `licensed`
flag is **false**, and that value is preserved rather than inventing a PVC
license claim. The explicit reviewed stock selection is recorded in
`voice-selection-reviewed.json`.

All 29 current V4 scenes were recorded with Kai using `s2.1-pro-free`, speed
**1.0**, and the punchy delivery profile. No paid endpoint, account top-up,
other narration provider, recording upload or new voice clone was used.

The earlier alias split the brand into three words. V4 sends **Sinap Cores**
as two words in the TTS text and pronunciation dictionary. Original scripts,
brand spelling and captions retain **SynapCores**. Literal URLs are left intact.
Technical narration also receives explicit readings for NGINX, SSH, CPU,
x86-64/x86_64, ARM64 and systemd. The full alias map is recorded in each sidecar.

Fish's [S2 emotion guide](https://docs.fish.audio/developer-guide/core-features/emotions)
supports sentence-local cues, emphasis, short breaks and concise descriptive
intensity. The new hook has explicit excited/determined delivery and emphasis;
the body uses energetic confidence or urgency instead of a blanket warm cue.
The [official TTS API](https://docs.fish.audio/api-reference/endpoint/openapi-v1/text-to-speech)
provides speed/prosody and inline pronunciation dictionaries.

The current probe is `voice-auditions/Kai-punchy-preview.mp3` (13.949 seconds).
It uses the requested hook emphasis and corrected spoken aliases. The probe’s
1.08 speed is brisk; the completed films use speed 1.0 for technical clarity.
Earlier Luminous A/B experiments remain separate and are superseded by the
user’s Kai selection.

The preview is matched to approximately -16 LUFS. Raw Fish WAV/MP3 sources are
preserved. Full recording QA checks source formats, hashes, clipping, prepared
spoken-text aliases and decoding. It does not establish perceived pronunciation
or enthusiasm. ASR spelling normalization is not a phonetic listening verdict.

To reproduce the completed recordings from the locked scripts:

```sh
python3 media/revision-v4/audio-fish.py \
  --key-file /Users/workcomputer/.fishaudio narrate \
  --voice-id 0db6e93af420470b9d9b9a886dbaa954 \
  --model s2.1-pro-free --direction 'confident, energetic' --speed 1.0 \
  --delivery-profile punchy --jobs 2 \
  --script media/revision-v4/product-film.json \
  --script media/revision-v4/deploy-film.json \
  --script media/revision-v4/short-product.json \
  --script media/revision-v4/short-deploy.json \
  --output-dir media/revision-v4/voice
```

A scene's optional `voice_direction` overrides the global body cue. The hook
still receives its explicit performance beat. Sidecars preserve the original
`narration_sha256`, alongside the prepared `spoken_text_sha256`, alias map,
delivery profile, direction, speed and audio hashes. Cache fingerprints include
the complete new request payload. Previous editions are never overwritten.
Credentials are read only from the private owner-controlled key file or Fish
environment variable and never enter output, logs or request bodies.
