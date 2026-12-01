#!/usr/bin/env python3
"""Validate official Kai recordings, current copy, phonetics and source media."""
from pathlib import Path
import array,hashlib,importlib.util,json,math,subprocess,wave
BASE=Path(__file__).resolve().parent;VOICE=BASE/'voice'
spec=importlib.util.spec_from_file_location('fish_v4',BASE/'audio-fish.py');fish=importlib.util.module_from_spec(spec);spec.loader.exec_module(fish)
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def main():
 freeze=json.loads((BASE/'voice-script-freeze.json').read_text());generation=json.loads((VOICE/'fish-generation-results.json').read_text());selection=json.loads((BASE/'voice-selection-reviewed.json').read_text());model=selection['verified_model']
 assert generation['passed'] and generation['completed']==generation['total']==freeze['scene_count']==29
 assert sha(BASE/'audio-fish.py')==freeze['helper_sha256']
 assert sha(BASE/'voice-selection-reviewed.json')==freeze['reviewed_stock_selection_sha256']
 assert freeze['voice_id']==model['id']=='0db6e93af420470b9d9b9a886dbaa954'
 assert model['source']=='voice_design' and model['author']=='Fish Official' and model['licensed'] is False
 old_hashes={x['wav_sha256'] for x in json.loads((BASE.parent/'revision-v3/voice/fish-generation-results.json').read_text())['files']}
 clips=[];summary=[]
 for record in freeze['scripts']:
  path=Path(record['script']);document=json.loads(path.read_text());total=0
  assert sha(path)==record['sha256'],f'Source script changed during generation: {path.name}'
  assert {s['id'] for s in document['scenes']}==set(record['narration_hashes'])
  for scene in document['scenes']:
   ident=scene['id'];text=scene['narration'];narration_hash=hashlib.sha256(text.encode()).hexdigest();assert narration_hash==record['narration_hashes'][ident]
   wav=VOICE/path.stem/(ident+'.wav');mp3=wav.with_suffix('.mp3');meta=json.loads(wav.with_suffix('.fish.json').read_text());direction=record['scene_directions'][ident]
   for key in ['provider','voice_id','model','speed','delivery_profile','brand_pronunciation']:assert meta[key]==freeze[key],f'Setting mismatch {ident}/{key}'
   assert meta['voice_name']=='Kai' and meta['voice_author']=='Fish Official' and meta['voice_source']=='voice_design' and meta['licensed'] is False and meta['user_requested'] is True
   assert meta['direction']==direction and meta['pronunciation_aliases']==fish.PRONUNCIATION_ALIASES
   assert meta['narration_sha256']==narration_hash
   prepared=fish.prepare_spoken(text,direction,freeze['delivery_profile']);assert meta['spoken_text_sha256']==hashlib.sha256(prepared.encode()).hexdigest()
   assert 'Sin ap cores' not in prepared and 'Sinap Cores'==meta['brand_pronunciation']
   assert sha(wav)==meta['wav_sha256'] and sha(mp3)==meta['mp3_sha256']
   assert meta['wav_sha256'] not in old_hashes,f'Reused old voice: {ident}'
   with wave.open(str(wav),'rb') as f:
    assert(f.getframerate(),f.getnchannels(),f.getsampwidth())==(48000,1,2)
    seconds=f.getnframes()/f.getframerate();samples=array.array('h');samples.frombytes(f.readframes(f.getnframes()))
   assert 1<seconds<900 and abs(seconds-meta['duration_seconds'])<.002
   saturated=sum(x in(-32768,32767) for x in samples);assert saturated==0,f'Saturated source samples: {ident}'
   peak=max(abs(x) for x in samples);assert peak>0
   decoded=subprocess.run(['ffmpeg','-hide_banner','-v','error','-nostdin','-threads','2','-i',str(mp3),'-map','0:a:0','-f','null','-'],capture_output=True,text=True,timeout=120)
   assert decoded.returncode==0 and not decoded.stderr.strip(),f'MP3 failed full decode: {ident}'
   clips.append({'video':path.stem,'scene':ident,'duration_seconds':seconds,'sample_peak_dbfs':round(20*math.log10(peak/32768),3),'source_saturated_samples':0,'source_mp3_full_decode':'passed','voice':'Kai','voice_id':meta['voice_id'],'direction':direction,'speed':meta['speed'],'brand_pronunciation':meta['brand_pronunciation'],'narration_sha256':narration_hash,'spoken_text_sha256':meta['spoken_text_sha256'],'wav_sha256':meta['wav_sha256'],'mp3_sha256':meta['mp3_sha256']});total+=seconds
  summary.append({'video':path.stem,'scenes':len(document['scenes']),'audio_seconds':round(total,6),'source_script_sha256':sha(path),'source_frozen_sha_matches':True,'all_current_narration_matches_audio':True})
 proof={'passed':True,'provider':'Fish Audio','voice_name':'Kai','voice_id':freeze['voice_id'],'voice_author':'Fish Official','voice_source':'voice_design','licensed':False,'stock_selection':'Explicit user-requested official designed voice verified from Fish API; no PVC license claim is fabricated.','model':freeze['model'],'speed':freeze['speed'],'delivery_profile':freeze['delivery_profile'],'brand_pronunciation':'Sinap Cores','new_recordings':len(clips),'all_narration_and_spoken_text_hashes_match':True,'all_source_scripts_match_freeze':True,'all_source_pcm_formats':'48kHz mono PCM16','source_saturated_samples':0,'all_source_mp3_full_decode':'passed','old_v3_audio_reused':False,'perceptual_limit':'Input aliases and audio integrity are checked; exact pronunciation and enthusiasm are judged by listening.','mastering':'Final movie audio mastering is separate.','videos':summary,'clips':clips}
 (VOICE/'fish-narration-qa.json').write_text(json.dumps(proof,indent=2)+'\n')
 print(json.dumps({k:proof[k] for k in ['passed','voice_name','voice_author','model','speed','brand_pronunciation','new_recordings','videos']},indent=2))
if __name__=='__main__':main()
