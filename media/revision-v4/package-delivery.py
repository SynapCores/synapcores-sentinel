#!/usr/bin/env python3
"""Package the reviewed V4 films without changing previous editions."""
from pathlib import Path
import hashlib, html, json, re, shutil, zipfile

BASE=Path(__file__).resolve().parent
DEST=BASE/'delivery'
ROOT=BASE.parents[1]
COMMON=ROOT/'media/revision-v3'
ASSET_ROOT=COMMON/'assets'
JOBS=('product-film','deploy-film','short-product','short-deploy')

def stamp(seconds):
    total=int(seconds)
    return f'{total//3600:02d}:{total//60%60:02d}:{total%60:02d}'

def main():
    proof=json.loads((DEST/'verification.json').read_text())
    assert proof['passed'] and len(proof['videos'])==4
    videos={v['video']:v for v in proof['videos']}
    selected=json.loads((BASE/'voice-selection-reviewed.json').read_text())['verified_model']
    cards=[]
    for name in JOBS:
        script=json.loads((BASE/f'{name}.json').read_text())
        manifest=json.loads((BASE/'output'/name/'manifest.json').read_text())
        assert manifest['full_audio_video_decode']=='passed' and manifest['chapter_validation']['passed'] and not manifest['warnings']
        assert manifest['schema_version']==4 and manifest['script_sha256']==hashlib.sha256((BASE/f'{name}.json').read_bytes()).hexdigest()
        assert manifest['voice']['brand_pronunciation']=='Sinap Cores' and manifest['voice']['delivery_profile'] in {'punchy','cinematic'}
        assert manifest['voice']['voice_id']==selected['id'] and selected['title']=='Kai'
        result=videos[name]; stem=Path(result['filename']).stem
        assert hashlib.sha256((DEST/result['filename']).read_bytes()).hexdigest()==result['sha256']
        srt=(BASE/'output'/name/'captions.srt').read_text()
        (DEST/f'{stem}.srt').write_text(srt)
        (DEST/f'{stem}.vtt').write_text('WEBVTT\n\n'+re.sub(r'(\d\d:\d\d:\d\d),(\d{3})',r'\1.\2',srt))
        (DEST/f'{stem}-transcript.txt').write_text(script['title']+'\n\n'+ '\n\n'.join(s['title']+'\n'+s['narration'] for s in script['scenes'])+'\n')
        (DEST/f'{stem}-chapters.txt').write_text('\n'.join(stamp(s['start_seconds'])+' '+s['title'] for s in manifest['scenes'])+'\n')
        cards.append(f'<section><h2>{html.escape(script["title"])}</h2><p>{stamp(result["duration_seconds"])} · Fish Audio narration · {result["chapters"]} chapters</p><video controls preload="metadata" src="{html.escape(result["filename"])}"><track kind="subtitles" label="English" srclang="en" src="{stem}.vtt"></video><p><a href="{stem}-transcript.txt">Transcript</a> · <a href="{stem}-chapters.txt">Chapters</a> · <a href="{stem}.srt">SRT captions</a></p></section>')
    for source,name in [(ROOT/'media/production/configuration-reference.html','configuration-reference.html'),(ROOT/'media/production/configuration-reference.json','configuration-reference.json'),(COMMON/'deployment-runbook.md','deployment-runbook.md'),(COMMON/'ai-threat-sources.json','ai-threat-sources.json')]:
        shutil.copyfile(source,DEST/name)
    (DEST/'index.html').write_text('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SynapCores Sentinel — cinematic films</title><style>body{margin:40px auto;padding:0 24px;max-width:1150px;background:#111713;color:#f3f0e6;font:18px/1.5 system-ui}h1{color:#6ce0b2;font-size:42px}a{color:#6ce0b2}video{display:block;width:100%;max-height:80vh;object-fit:contain;background:#000;border:1px solid #304963;border-radius:12px}section{margin:36px 0}</style><h1>SynapCores Sentinel</h1><p>Don’t get hacked! Protect your data.</p><p>Fish Audio · Kai · Directed performance · Spoken brand: Sinap Cores · AI-generated narration</p>'+''.join(cards)+'<p><a href="deployment-runbook.md">Deployment runbook</a> · <a href="configuration-reference.html">Complete configuration reference — 178 entries</a></p></html>')
    (DEST/'README.txt').write_text("""SYNAPCORES SENTINEL — CINEMATIC VIDEO KIT (V4)

Don't get hacked! Protect your data.

This kit contains two landscape films and two dedicated portrait Shorts.
All scenes use new directed Fish Audio recordings with the user-selected Kai voice and the official s2.1-pro-free model.
The spoken brand pronunciation is Sinap Cores. The written brand remains SynapCores.
Fresh performance direction gives the opening punch and a more energetic pace.
The earlier video editions are preserved separately.

The visual direction uses cinematic studio artwork, camera and light movement,
soft scene transitions, and genuine software and console close-ups. The server
illustrations are marketing artwork. Actual recorded Linux demonstrations are
labeled: three applied blocks, management access retained, and automatic expiry.
The demo uses 15-second blocks; the production default is 600 seconds.

Ready-to-run releases cover Linux x86-64 and ARM64, plus macOS Apple Silicon.
Supported users do not need to compile the software. Linux builds target the
Ubuntu 22.04 / glibc 2.35 baseline. Both passed isolated packet tests; x86-64
execution was validated under QEMU rather than native x86 hardware.

Films include English captions, transcripts, chapter markers and SRT/VTT files.
Portrait Shorts also have captions inside the social safe area. Speech is
mastered to -16 LUFS and measured after AAC encoding, with peak headroom.
All four movies must pass full playback decoding and both chapter formats.
Captions use scene-local timing rather than forced word alignment.

The practical deployment runbook and complete 178-entry reference are included.
Keep the dashboard private and use an authenticated tunnel or HTTPS gateway.
There is no built-in web login. Log-based source blocks stop subsequent traffic;
keep applications patched and use upstream protection for large network floods.

The CTA uses synapcores.com. Add the actual free Sentinel release-download URL
to the publishing description before posting. Nothing has been published here.
PUBLISHING.txt provides suggested titles, description and publication notes.

YouTube thumbnails are 1280 x 720; portrait covers are 1080 x 1920 JPEGs.
Original PNG masters and generation prompts are in the separate artwork ZIP.
No API credentials are included. SHA256SUMS covers the delivery files.
""")
    shutil.copyfile(BASE/'PUBLISHING.txt',DEST/'PUBLISHING.txt')
    for name in ['youtube-dont-get-hacked.jpg','youtube-install-protect-monitor.jpg','short-dont-get-hacked.jpg','short-install-protect-monitor.jpg']:
        shutil.copyfile(ASSET_ROOT/name, DEST/name)
    # Only the deliberately populated delivery folder goes into the ZIP.
    files=sorted(x for x in DEST.rglob('*') if x.is_file() and x.name!='SHA256SUMS')
    (DEST/'SHA256SUMS').write_text(''.join(hashlib.sha256(x.read_bytes()).hexdigest()+'  '+x.relative_to(DEST).as_posix()+'\n' for x in files))
    bundle=ROOT/'media/synapcores-sentinel-cinematic-kit-v4.zip'
    with zipfile.ZipFile(bundle,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
        for f in sorted(DEST.rglob('*')):
            if f.is_file():archive.write(f,'synapcores-sentinel-cinematic-v4/'+f.relative_to(DEST).as_posix())
    print(json.dumps({'bundle':str(bundle),'bytes':bundle.stat().st_size,'sha256':hashlib.sha256(bundle.read_bytes()).hexdigest(),'videos':[{k:v[k] for k in ('filename','duration_seconds','chapters')} for v in proof['videos']]},indent=2))

if __name__=='__main__':main()
