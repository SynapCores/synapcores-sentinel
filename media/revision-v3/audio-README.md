# Fish Audio narration

The narration helper uses the user-supplied Fish Audio credential from a
private file. The paid `s2.1-pro` model returned HTTP 402; both auditions then
succeeded with the explicitly selected `s2.1-pro-free` evaluation model. No
account credit, card, or billing settings were changed. The existing OpenAI
key is never substituted. No cloning or recording uploads are implemented.

Configure `FISH_API_KEY` in the process environment, or use an owner-controlled
regular key file with mode 0600/0400. The key file accepts a raw token or one
`FISH_API_KEY=...` assignment. Never paste its contents into chat.

## Discover and audition

These commands run from the project root. Replace the private path and voice-ID
placeholders after credential access is configured.

```sh
python3 media/revision-v3/audio-fish.py \
  --key-file /private/path/to/fish-key voices
python3 media/revision-v3/audio-fish.py \
  --key-file /private/path/to/fish-key audition --model s2.1-pro-free \
  --voice-id FIRST_LICENSED_VOICE_ID \
  --voice-id SECOND_LICENSED_VOICE_ID
```

Discovery requests only public English voices whose `licensed` flag is true.
Review their titles, descriptions and tags for a generic professional female
voice. The helper refuses voice IDs absent from that discovery result. It does
not silently choose a community clone, celebrity voice, or new custom voice.

Auditions use `voice-audition-script.txt`, with a 90-word upper bound. Outputs
are 48 kHz mono PCM16 WAV and 192 kbps MP3, plus safe model, reference-ID,
duration, text-fingerprint and file-hash metadata. The user should hear these
short auditions before another complete video is narrated.

## Record reviewed scripts later

Once a voice has been selected, scene JSON follows the existing `scenes` array
format with an `id` and `narration` string per scene:

```sh
python3 media/revision-v3/audio-fish.py \
  --key-file /private/path/to/fish-key narrate --model s2.1-pro-free \
  --voice-id SELECTED_LICENSED_VOICE_ID \
  --script media/revision-v3/deploy-film.json \
  --script media/revision-v3/product-film.json \
  --script media/revision-v3/deploy-short.json \
  --script media/revision-v3/product-short.json \
  --output-dir media/revision-v3/voice --jobs 2
```

The helper defaults to the paid `s2.1-pro` model, while the commands above
explicitly select the working `s2.1-pro-free` model used by the auditions.
Each clip is cached against the
exact payload/model fingerprint and audio hash. Only reviewed narration text,
voice ID, delivery controls and pronunciation guidance enter a TTS request.
The helper implements no recording uploads, cloning or model creation.

All credentialed requests use verified HTTPS to `api.fish.audio`; redirects and
proxies are disabled, retries/response sizes are bounded, and remote response
bodies are excluded from errors. Requests never include screenshots, host logs,
server configuration, private inventory, or other project data.

Official references: [TTS API](https://docs.fish.audio/api-reference/endpoint/openapi-v1/text-to-speech)
and [licensed voice discovery](https://docs.fish.audio/api-reference/endpoint/model/list-models).

The default delivery cue is the concise `[warm, confident, conversational]`.
S2-family square-bracket cues accept natural language descriptions; short cues
avoid interrupting the spoken text. See the official [emotion reference](https://docs.fish.audio/api-reference/emotion-reference).

## Current auditions

- A: **Luminous Expressive Female**, reference `57bdc0132f1d4e658a3e0f418d4d939d`,
  21.316 seconds, `voice-auditions/fish-voice-1.mp3` and `.wav`.
- B: **Calm Female Narrator**, reference `dca8ce7b938c4ff283270c69c51e8590`,
  15.139 seconds, `voice-auditions/fish-voice-2.mp3` and `.wav`.

Both were returned by the official API with `licensed=true`, English language,
and generic professional female descriptions. Both complete MP3 files decoded
successfully; WAV/MP3 hashes match their provider receipts. These are voice
selection clips, not complete new demos. The user selected voice A; all four
film/short scripts have now been recorded with that exact voice and settings.
The raw auditions are around -22 LUFS; apply final mix mastering when assembling
the new movies rather than treating them as already mastered release tracks.

## Completed full narration

The user selected **A — Luminous Expressive Female**. All 29 scenes in
`product-film`, `deploy-film`, `short-product` and `short-deploy` are recorded
with the exact approved voice ID, free model, delivery cue and speed. Each
scene has a 48 kHz mono PCM16 WAV, MP3 and provider/hash sidecar.

`voice/fish-narration-qa.json` verifies the current per-scene narration hashes,
exact voice settings, media hashes, source PCM format, no saturated samples,
and complete MP3 decoding. The short-deploy script's visual-only edit changes
its full-file hash; its narration hashes still match the frozen script.
Final movie loudness mastering remains separate from these raw recordings.
