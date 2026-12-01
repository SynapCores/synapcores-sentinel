#!/usr/bin/env python3
from pathlib import Path
import concurrent.futures,importlib.util,json
BASE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('fish_v4',BASE/'audio-fish.py');fish=importlib.util.module_from_spec(spec);spec.loader.exec_module(fish)
voice='57bdc0132f1d4e658a3e0f418d4d939d'
library=json.loads((BASE/'voice-library-licensed.json').read_text());assert any(v['_id']==voice and v['licensed'] is True for v in library['voices'])
text=(BASE/'voice-audition-script.txt').read_text().strip();key=fish.read_key(Path.home()/'.fishaudio')
takes=[('A-punchy',1.08,'confident, energetic','punchy'),('B-cinematic',1.10,'determined, urgent','cinematic')]
def record(take):
 name,speed,direction,profile=take
 result=fish.synthesize(text,voice,key,BASE/'voice-auditions'/(name+'.wav'),'s2.1-pro-free',speed,direction,profile)
 result.update({'take':name,'voice_name':'Luminous Expressive Female','licensed':True})
 fish.write_json(BASE/'voice-auditions'/(name+'.fish.json'),result)
 return result
results=[]
try:
 with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
  for result in pool.map(record,takes):
   results.append(result);print(json.dumps({k:result[k] for k in ['take','model','speed','direction','duration_seconds','wav','mp3','brand_pronunciation']}),flush=True)
 fish.write_json(BASE/'voice-audition-results.json',{'passed':True,'status':'two energetic takes ready for review','full_video_narration_generated':False,'voice_name':'Luminous Expressive Female','pronunciation':'Sinap Cores','auditions':results})
except fish.SafeFailure as error:
 raise SystemExit(str(error)) from None
