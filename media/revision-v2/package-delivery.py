#!/usr/bin/env python3
"""Package the reviewed second video edition without changing the first edition."""
from pathlib import Path
import hashlib, html, json, re, shutil, zipfile

BASE=Path(__file__).resolve().parent
DEST=BASE/'delivery'
ROOT=BASE.parents[1]
JOBS=('product-demo','deploy-and-protect')

def stamp(seconds):
    total=int(seconds)
    return f'{total//3600:02d}:{total//60%60:02d}:{total%60:02d}'

def main():
    proof=json.loads((DEST/'verification.json').read_text())
    assert proof['passed'] and len(proof['videos'])==2
    videos={v['video']:v for v in proof['videos']}
    cards=[]
    for name in JOBS:
        script=json.loads((BASE/f'{name}.json').read_text())
        manifest=json.loads((BASE/'output'/name/'manifest.json').read_text())
        assert manifest['validation']['passed'] and not manifest['warnings']
        result=videos[name]; stem=Path(result['filename']).stem
        assert hashlib.sha256((DEST/result['filename']).read_bytes()).hexdigest()==result['sha256']
        srt=(BASE/'output'/name/'captions.srt').read_text()
        (DEST/f'{stem}.srt').write_text(srt)
        (DEST/f'{stem}.vtt').write_text('WEBVTT\n\n'+re.sub(r'(\d\d:\d\d:\d\d),(\d{3})',r'\1.\2',srt))
        (DEST/f'{stem}-transcript.txt').write_text(script['title']+'\n\n'+ '\n\n'.join(s['title']+'\n'+s['narration'] for s in script['scenes'])+'\n')
        (DEST/f'{stem}-chapters.txt').write_text('\n'.join(stamp(s['start_seconds'])+' '+s['title'] for s in manifest['scenes'])+'\n')
        cards.append(f'<section><h2>{html.escape(script["title"])}</h2><p>{stamp(result["duration_seconds"])} · Coral narration · {result["chapters"]} chapters</p><video controls preload="metadata" src="{html.escape(result["filename"])}"><track kind="subtitles" label="English" srclang="en" src="{stem}.vtt"></video><p><a href="{stem}-transcript.txt">Transcript</a> · <a href="{stem}-chapters.txt">Chapters</a> · <a href="{stem}.srt">SRT captions</a></p></section>')
    for source,name in [(ROOT/'media/production/configuration-reference.html','configuration-reference.html'),(ROOT/'media/production/configuration-reference.json','configuration-reference.json'),(BASE/'deployment-runbook.md','deployment-runbook.md'),(BASE/'ai-threat-sources.json','ai-threat-sources.json')]:
        shutil.copyfile(source,DEST/name)
    (DEST/'index.html').write_text('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SynapCores Sentinel — revised demos</title><style>body{margin:40px auto;padding:0 24px;max-width:1150px;background:#09111f;color:#edf4fc;font:18px/1.5 system-ui}h1{color:#6ed3c3}a{color:#a4c5ff}video{width:100%;border:1px solid #304963;border-radius:12px}section{margin:36px 0}</style><h1>SynapCores Sentinel</h1><p>Protect your server. Deploy a clear policy. Monitor the response.</p><p>Re-recorded with OpenAI Coral · AI-generated narration</p>'+''.join(cards)+'<p><a href="deployment-runbook.md">Deployment runbook</a> · <a href="configuration-reference.html">Complete configuration reference — 178 entries</a></p></html>')
    (DEST/'README.txt').write_text('''SYNAPCORES SENTINEL — REVISED TECHNICAL VIDEO KIT (V2)

These videos have new operator-focused scripts, 38 new OpenAI Coral recordings,
and new actual Linux demonstrations. The earlier videos remain separate.

1. Protect Your Linux Server: attack coverage, practical protection workflow,
   source blocking, configuration, reports, threat feeds, bounded HTTP decoys,
   optional SynapCores triage and fleet reporting.
2. Deploy, Protect and Monitor: install and first-run scan, management allowlist,
   SSH/NGINX sensors, service privileges, dry-run, Linux enforcement, confirmed
   block results, hardening review, remote console and daily reports.

The complete searchable HTML/JSON handout contains all 178 runtime, CLI/help
and environment reference entries. deployment-runbook.md gives the full practical
Ubuntu 24.04 procedure; video command cards are excerpts, not complete installers.

Actual Linux lab: fresh branded build, unprivileged systemd daemon, separate root
helper with CAP_NET_ADMIN, real wrong-password SSH attempts, real NGINX requests
and synthetic decoy logins. Three applied blocks, no enforcement errors. An
allowlisted client kept access; blocked clients recovered after expiry. The lab
uses a 15-second block lifetime; production default is 600 seconds. Its disposable
VM has been removed. No user host firewall or SSH configuration was changed.
Feeds, triage and fleet were disabled in this isolated protection demonstration;
optional capability explanations are not fabricated live connections.

Format: 1920x1080, 24 fps, H.264/AAC MP4, English embedded subtitles, SRT/VTT,
chapter markers and plain-text chapter lists. Volume mastered to -16 LUFS with
true-peak headroom. Captions use scene-local automatic timing rather than forced
word alignment. Open index.html for local playback, or use an MP4 player.

AI urgency follows the primary sources listed in ai-threat-sources.json. No claim
of detecting AI-origin attacks or unlimited DDoS resilience is made. Network
floods that saturate the uplink require upstream capacity/protection. Reactive
log-based blocks can stop subsequent traffic after a triggering request reaches
the application. Keep applications patched and secure SSH separately.

The dashboard currently has no built-in login. Keep it on loopback and use an
approved authenticated SSH tunnel or HTTPS gateway for remote access.

The CTA points to the verified brand homepage, synapcores.com. Before publishing,
put the actual free Sentinel release-download URL into the video description.
No public product-download URL was invented and no video was published here.

No API credentials are included. Original captures, editable scene scripts,
voice WAVs and rendering tools remain in the project's media/revision-v2 folder.
SHA256SUMS covers the delivered files. ZIP contents use a fixed delivery folder.
''')
    # Only the deliberately populated delivery folder goes into the ZIP.
    files=sorted(x for x in DEST.rglob('*') if x.is_file() and x.name!='SHA256SUMS')
    (DEST/'SHA256SUMS').write_text(''.join(hashlib.sha256(x.read_bytes()).hexdigest()+'  '+x.relative_to(DEST).as_posix()+'\n' for x in files))
    bundle=ROOT/'media/synapcores-sentinel-video-kit-v2.zip'
    with zipfile.ZipFile(bundle,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
        for f in sorted(DEST.rglob('*')):
            if f.is_file():archive.write(f,'synapcores-sentinel-videos-v2/'+f.relative_to(DEST).as_posix())
    print(json.dumps({'bundle':str(bundle),'bytes':bundle.stat().st_size,'sha256':hashlib.sha256(bundle.read_bytes()).hexdigest(),'videos':[{k:v[k] for k in ('filename','duration_seconds','chapters')} for v in proof['videos']]},indent=2))

if __name__=='__main__':main()
