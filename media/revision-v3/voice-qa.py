#!/usr/bin/env python3
"""Validate generated Fish narration against approved voice and current scripts."""
from pathlib import Path
import array,hashlib,json,math,subprocess,wave

BASE=Path(__file__).resolve().parent
VOICE=BASE/'voice'

def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def main():
 freeze=json.loads((BASE/'voice-script-freeze.json').read_text())
 approved=json.loads((BASE/'voice-auditions/fish-voice-1.fish.json').read_text())
 generation=json.loads((VOICE/'fish-generation-results.json').read_text())
 assert generation['passed'] and generation['completed']==generation['total']==29
 clips=[];summary=[]
 for script in freeze['scripts']:
  path=Path(script['script']);document=json.loads(path.read_text());duration=0
  assert {s['id'] for s in document['scenes']}==set(script['narration_hashes'])
  for scene in document['scenes']:
   narration_hash=hashlib.sha256(scene['narration'].encode()).hexdigest()
   assert narration_hash==script['narration_hashes'][scene['id']],f'Changed narration: {scene["id"]}'
   wav=VOICE/path.stem/(scene['id']+'.wav');mp3=wav.with_suffix('.mp3');meta=json.loads(wav.with_suffix('.fish.json').read_text())
   for key in ['provider','voice_id','model','direction','speed']:assert meta[key]==approved[key],f'Voice setting changed: {scene["id"]}/{key}'
   assert meta['narration_sha256']==narration_hash
   assert sha(wav)==meta['wav_sha256'] and sha(mp3)==meta['mp3_sha256']
   with wave.open(str(wav),'rb') as reader:
    assert (reader.getframerate(),reader.getnchannels(),reader.getsampwidth())==(48000,1,2)
    seconds=reader.getnframes()/reader.getframerate()
    assert 1<seconds<900 and abs(seconds-meta['duration_seconds'])<0.002
    samples=array.array('h');samples.frombytes(reader.readframes(reader.getnframes()))
   saturated=sum(v in (-32768,32767) for v in samples)
   assert saturated==0,f'Clipped source samples: {scene["id"]}'
   peak=max(abs(v) for v in samples);assert peak>0
   decode=subprocess.run(['ffmpeg','-hide_banner','-v','error','-nostdin','-i',str(mp3),'-map','0:a:0','-f','null','-'],capture_output=True,text=True,timeout=120)
   assert decode.returncode==0 and not decode.stderr.strip(),f'Audio decode failed: {scene["id"]}'
   clips.append({'video':path.stem,'scene':scene['id'],'duration_seconds':seconds,'sample_rate':48000,'channels':1,'pcm_bits':16,'saturated_pcm_samples':0,'sample_peak_dbfs':round(20*math.log10(peak/32768),3),'mp3_full_decode':'passed','current_narration_sha256':narration_hash,'wav_sha256':meta['wav_sha256'],'mp3_sha256':meta['mp3_sha256']})
   duration+=seconds
  summary.append({'video':path.stem,'scenes':len(document['scenes']),'audio_seconds':round(duration,6),'current_script_sha256':sha(path),'frozen_script_sha256':script['sha256'],'all_current_narration_matches_freeze':True})
 result={'passed':True,'provider':'Fish Audio','voice_name':'Luminous Expressive Female','voice_id':approved['voice_id'],'model':approved['model'],'direction':approved['direction'],'speed':approved['speed'],'new_recordings':len(clips),'all_current_narration_matches_audio':True,'all_audio_hashes_match':True,'all_voice_settings_match_approved_audition':True,'all_mp3_files_full_decode':'passed','source_pcm_saturated_samples':0,'mastering_status':'Raw source recordings; final video mix mastering is separate.','videos':summary,'clips':clips}
 (VOICE/'fish-narration-qa.json').write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps({k:result[k] for k in ['passed','voice_name','model','new_recordings','videos']},indent=2))

if __name__=='__main__':main()
