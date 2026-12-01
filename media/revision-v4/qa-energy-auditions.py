from pathlib import Path
import array,hashlib,json,math,re,subprocess,wave
BASE=Path(__file__).resolve().parent

def run(args,log=None):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=180)
 if log:log.write_text(p.stderr)
 if p.returncode:raise RuntimeError('Local audio QA failed; inspect the local conversion log.')
 return p

def measurements(path,log):
 p=run(['ffmpeg','-hide_banner','-nostdin','-threads','2','-i',path,'-map','0:a:0','-af','loudnorm=I=-16:TP=-3:LRA=11:print_format=json','-f','null','-'],log)
 return json.loads(re.findall(r'\{\s*"input_i".*?\}',p.stderr,re.S)[-1])

proof=json.loads((BASE/'voice-audition-results.json').read_text());results=[]
for result in proof['auditions']:
 wav=Path(result['wav']);mp3=Path(result['mp3']);name=result['take']
 with wave.open(str(wav),'rb') as f:
  assert(f.getframerate(),f.getnchannels(),f.getsampwidth())==(48000,1,2)
  samples=array.array('h');samples.frombytes(f.readframes(f.getnframes()))
 assert sum(v in(-32768,32767) for v in samples)==0
 assert result['wav_sha256']==hashlib.sha256(wav.read_bytes()).hexdigest()
 assert result['mp3_sha256']==hashlib.sha256(mp3.read_bytes()).hexdigest()
 run(['ffmpeg','-v','error','-nostdin','-i',mp3,'-map','0:a:0','-f','null','-'],BASE/'voice-auditions'/f'{name}-decode.log')
 raw=measurements(wav,BASE/'voice-auditions'/f'{name}-raw-loudness.log')
 filt=f'loudnorm=I=-16:TP=-3:LRA=11:measured_I={raw["input_i"]}:measured_TP={raw["input_tp"]}:measured_LRA={raw["input_lra"]}:measured_thresh={raw["input_thresh"]}:offset={raw["target_offset"]}:linear=true'
 preview=BASE/'voice-auditions'/f'{name}-preview.mp3'
 run(['ffmpeg','-hide_banner','-loglevel','error','-nostdin','-y','-i',wav,'-af',filt,'-ar','48000','-c:a','libmp3lame','-b:a','192k',preview],BASE/'voice-auditions'/f'{name}-preview-mastering.log')
 final=measurements(preview,BASE/'voice-auditions'/f'{name}-preview-loudness.log')
 assert abs(float(final['input_i'])+16)<=1 and float(final['input_tp'])<=-.5
 result.update({'source_wav_pcm_decode':'passed','source_mp3_full_decode':'passed','source_saturated_samples':0,'preview_mp3':str(preview),'preview_sha256':hashlib.sha256(preview.read_bytes()).hexdigest(),'preview_measured_lufs':float(final['input_i']),'preview_measured_true_peak_db':float(final['input_tp']),'raw_measured_lufs':float(raw['input_i']),'technical_qa':'passed','perceptual_qa':'Actual pronunciation/enthusiasm require listening; no ASR/perceptual claim is made.'})
 results.append(result)
proof['auditions']=results;proof['technical_qa']='passed';proof['original_fish_sources_preserved']=True;proof['human_listening_required']=True
(BASE/'voice-audition-results.json').write_text(json.dumps(proof,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({'passed':True,'auditions':[{k:r[k] for k in ['take','duration_seconds','preview_mp3','preview_measured_lufs','preview_measured_true_peak_db','brand_pronunciation']} for r in results]},indent=2))
