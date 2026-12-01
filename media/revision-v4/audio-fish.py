#!/usr/bin/env python3
"""Fish Audio narration helper. Credentials never enter output or request logs.

The public licensed-voice discovery endpoint and generic reviewed narration are
sent only to api.fish.audio over verified HTTPS. No voice cloning or recording
uploads are implemented. Audio exports are local, and previous editions are never changed.
"""
from __future__ import annotations
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE=Path(__file__).resolve().parent
HOST='https://api.fish.audio'
MODELS=('s2.1-pro','s2.1-pro-free','s2-pro','drama-3')
MAX_AUDIO=25*1024*1024
SOURCES={
 'tts':'https://docs.fish.audio/api-reference/endpoint/openapi-v1/text-to-speech',
 'voices':'https://docs.fish.audio/api-reference/endpoint/model/list-models',
 'direction':'https://docs.fish.audio/features/text-to-speech/drama-3',
}

class SafeFailure(Exception):pass
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs):return None


def digest(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def write_json(path,value):
 Path(path).parent.mkdir(parents=True,exist_ok=True)
 Path(path).write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n')


def read_key(path=None):
 if path is None:
  value=os.environ.get('FISH_API_KEY') or os.environ.get('FISH_AUDIO_API_KEY')
  if not value:raise SafeFailure('Configure FISH_API_KEY or supply --key-file with a private Fish key file. Never paste the key into chat.')
 else:
  path=Path(path).expanduser()
  try:
   info=path.lstat()
   if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:
    raise SafeFailure('The key file must be an owner-controlled regular file with mode0600 or0400.')
   if info.st_size>4096:raise SafeFailure('The key file exceeds the credential size bound.')
   value=path.read_text().strip()
  except OSError:raise SafeFailure('The private key file could not be read.') from None
  # Support a raw key or a single Fish environment assignment, never arbitrary code.
  match=re.fullmatch(r'(?:export\s+)?FISH_(?:AUDIO_)?API_KEY\s*=\s*[\"\']?([^\s\"\']+)[\"\']?',value)
  if match:value=match.group(1)
 if not isinstance(value,str) or not 16<=len(value)<=1024 or any(c.isspace() or ord(c)<33 for c in value):
  raise SafeFailure('The configured Fish credential is not a valid single token.')
 return value


def request(key,path,payload=None,model=None,max_bytes=MAX_AUDIO):
 if path not in ('/model','/v1/tts') and not path.startswith('/model?'):
  raise SafeFailure('Only the official licensed-model discovery and TTS endpoints are supported.')
 headers={'Authorization':'Bearer '+key,'Accept':'application/json' if payload is None else 'audio/*'}
 data=None
 if payload is not None:
  data=json.dumps(payload,ensure_ascii=False).encode()
  headers['Content-Type']='application/json';headers['model']=model
 req=urllib.request.Request(HOST+path,data=data,headers=headers,method='GET' if data is None else 'POST')
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
 # Errors intentionally exclude remote response bodies and authentication objects.
 for attempt in range(3):
  try:
   with opener.open(req,timeout=120) as response:
    body=response.read(max_bytes+1)
    if len(body)>max_bytes:raise SafeFailure('Fish response exceeded the local size bound.')
    if not body:raise SafeFailure('Fish returned an empty response.')
    return body
  except urllib.error.HTTPError as error:
   code=error.code;error.close()
   if code in (429,500,502,503,504) and attempt<2:
    time.sleep(min(2**attempt,4));continue
   raise SafeFailure(f'Fish Audio returned HTTP{code}; credentials and response body were not logged.') from None
  except urllib.error.URLError:
   raise SafeFailure('Fish Audio could not be reached over verified HTTPS; request details were not logged.') from None
 raise SafeFailure('Fish Audio retry bound reached.')


def licensed_voices(key,output):
 query=urllib.parse.urlencode({'licensed':'true','language':'en','page_size':100,'page_number':1,'sort_by':'score'})
 try:data=json.loads(request(key,'/model?'+query,max_bytes=4*1024*1024))
 except (ValueError,UnicodeError):raise SafeFailure('Fish returned an invalid model-list response.') from None
 items=[]
 for item in data.get('items',[]):
  # Require rights-secured public voices; never silently select a community clone.
  if item.get('licensed') is not True or item.get('dmca_taken_down'):continue
  items.append({k:item.get(k) for k in ['_id','title','description','tags','languages','licensed','source']})
 result={'provider':'Fish Audio','endpoint':HOST+'/model','licensed_only':True,'language':'en','voices':items,'docs':SOURCES['voices']}
 write_json(output,result)
 return result


def media_run(args):
 result=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=180)
 if result.returncode:raise SafeFailure('Local audio conversion or validation failed; no remote credentials were included.')
 return result.stdout


PRONUNCIATION_ALIASES={
 'SynapCores':'Sinap Cores',
 'NGINX':'engine X',
 'SSH':'S S H',
 'CPU':'C P U',
 'x86-64':'x eighty-six sixty-four',
 'x86_64':'x eighty-six sixty-four',
 'ARM64':'arm sixty-four',
 'systemd':'system D',
}


def brand_spoken_text(text):
 # Only spoken narration is aliased; original source/captions and literal URLs stay intact.
 parts=re.split(r'(https?://[^\s]+)',text)
 rendered=[]
 for part in parts:
  if not re.match(r'https?://',part):
   for key,value in PRONUNCIATION_ALIASES.items():
    part=re.sub(r'(?<![A-Za-z0-9_])'+re.escape(key)+r'(?![A-Za-z0-9_])',lambda match:value,part,flags=re.I)
  rendered.append(part)
 return ''.join(rendered)


def prepare_spoken(text,direction=None,delivery_profile='punchy'):
 body=brand_spoken_text(text.strip())
 # A line-specific hook has a real performance beat rather than one flat cue.
 hook=re.match(r"^Don[’']t get hacked[!.]",body,re.I)
 if hook:
  rest=body[hook.end():].lstrip()
  lead=('[excited][emphasis] ' if delivery_profile=='punchy' else '[determined][emphasis] ')+'Don’t get hacked! [break] '
  return lead+(f'[{direction}] ' if direction else '[confident, energetic] ')+rest
 return (f'[{direction}] ' if direction else '[confident, energetic] ')+body


def synthesize(text,voice_id,key,output,model='s2.1-pro-free',speed=1.08,direction=None,delivery_profile='punchy'):
 if not re.fullmatch(r'[a-zA-Z0-9_-]{8,128}',voice_id):raise SafeFailure('Voice ID is not a bounded Fish reference identifier.')
 if not isinstance(text,str) or not text.strip() or len(text.encode())>12000:raise SafeFailure('Narration must be nonempty reviewed text within12000UTF8bytes.')
 if model not in MODELS:raise SafeFailure('Choose an explicitly supported Fish model.')
 if not .85<=speed<=1.15:raise SafeFailure('Audition speed must stay in0.85..1.15.')
 if direction and (len(direction)>300 or any(x in direction for x in '[]\n\r')):raise SafeFailure('Direction must be one short plain-language instruction.')
 if delivery_profile not in ('punchy','cinematic'):raise SafeFailure('Unknown reviewed delivery profile.')
 spoken=prepare_spoken(text,direction,delivery_profile)
 payload={'text':spoken,'reference_id':voice_id,'format':'wav','sample_rate':44100,'latency':'normal','temperature':0.7,'top_p':0.7,'normalize':True,'language':'en','prosody':{'speed':speed,'volume':0,'normalize_loudness':True},'condition_on_previous_chunks':True,'pronunciation_dictionary':[{'items':[{'key':key,'value':value,'type':'alias'} for key,value in PRONUNCIATION_ALIASES.items()]}]}
 output=Path(output);output.parent.mkdir(parents=True,exist_ok=True)
 fingerprint=hashlib.sha256(json.dumps({'model':model,'payload':payload},ensure_ascii=False,sort_keys=True).encode()).hexdigest()
 sidecar=output.with_suffix('.fish.json')
 if output.is_file() and sidecar.is_file():
  old=json.loads(sidecar.read_text())
  if old.get('input_fingerprint')==fingerprint and old.get('wav_sha256')==digest(output):return old
 raw=output.with_name('.'+output.stem+'.source.wav')
 try:
  raw.write_bytes(request(key,'/v1/tts',payload,model))
  media_run(['ffmpeg','-hide_banner','-loglevel','error','-nostdin','-y','-i',raw,'-ar','48000','-ac','1','-c:a','pcm_s16le',output])
 finally:
  raw.unlink(missing_ok=True)
 mp3=output.with_suffix('.mp3')
 media_run(['ffmpeg','-hide_banner','-loglevel','error','-nostdin','-y','-i',output,'-c:a','libmp3lame','-b:a','192k',mp3])
 info=json.loads(media_run(['ffprobe','-v','error','-show_streams','-show_format','-of','json',output]))
 duration=float(info['format']['duration']);audio=next(s for s in info['streams'] if s.get('codec_type')=='audio')
 if not 1<duration<900 or audio['sample_rate']!='48000':raise SafeFailure('Fish audio failed duration/sample-rate checks.')
 result={'provider':'Fish Audio','model':model,'voice_id':voice_id,'direction':direction,'speed':speed,'delivery_profile':delivery_profile,'brand_pronunciation':'Sinap Cores','brand_alias_applied':bool(re.search(r'\bSynapCores\b',re.sub(r'https?://\S+','',text),re.I)),'pronunciation_aliases':PRONUNCIATION_ALIASES,'spoken_text_sha256':hashlib.sha256(spoken.encode()).hexdigest(),'duration_seconds':duration,'sample_rate':48000,'channels':1,'format':'PCM16 WAV +192kbps MP3','wav':str(output),'mp3':str(mp3),'wav_sha256':digest(output),'mp3_sha256':digest(mp3),'input_fingerprint':fingerprint,'narration_sha256':hashlib.sha256(text.encode()).hexdigest(),'docs':SOURCES['tts'],'payload_scope':'Reviewed generic narration only. No recordings, screenshots, logs, private configuration or credentials in payload.','synthetic_voice_disclosure':'AI-generated narration'}
 if voice_id in reviewed_stock_voice_ids():
  selected=json.loads((HERE/'voice-selection-reviewed.json').read_text())['verified_model']
  result.update({'voice_name':selected['title'],'voice_author':selected['author'],'voice_source':selected['source'],'licensed':selected['licensed'],'user_requested':True,'reviewed_selection_file':str(HERE/'voice-selection-reviewed.json')})
 write_json(sidecar,result);return result


def reviewed_stock_voice_ids(path=None):
 path=Path(path or HERE/'voice-selection-reviewed.json')
 if not path.is_file():return set()
 data=json.loads(path.read_text());model=data.get('verified_model',{})
 if (data.get('provider')!='Fish Audio' or data.get('selection_status')!='user_requested_official_stock_verified'
     or not data.get('user_requested_name') or model.get('title','').casefold()!=data['user_requested_name'].casefold()
     or model.get('author')!='Fish Official' or model.get('source')!='voice_design'
     or model.get('visibility')!='public' or model.get('dmca_taken_down') is not False
     or not model.get('id') or data.get('api_verification_passed') is not True):
  raise SafeFailure('Reviewed stock selection must match the explicitly requested, verified official Fish voice.')
 return {model['id']}


def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--key-file',type=Path)
 parser.add_argument('--reviewed-voice-selection',type=Path,help='explicit user-requested official voice-design selection verified from Fish API')
 sub=parser.add_subparsers(dest='command',required=True)
 voices=sub.add_parser('voices',help='discover only rights-secured public English voices')
 voices.add_argument('--output',type=Path,default=HERE/'voice-library-licensed.json')
 audition=sub.add_parser('audition',help='generate only short review clips, no full video narration')
 audition.add_argument('--voice-id',action='append',required=True)
 audition.add_argument('--script',type=Path,default=HERE/'voice-audition-script.txt')
 audition.add_argument('--model',choices=MODELS,default='s2.1-pro-free')
 audition.add_argument('--output-dir',type=Path,default=HERE/'voice-auditions')
 audition.add_argument('--direction',default='confident, energetic')
 audition.add_argument('--speed',type=float,default=1.08)
 audition.add_argument('--delivery-profile',choices=('punchy','cinematic'),default='punchy')
 narrate=sub.add_parser('narrate',help='record reviewed scene scripts with one auditioned licensed voice')
 narrate.add_argument('--script',type=Path,action='append',required=True)
 narrate.add_argument('--voice-id',required=True)
 narrate.add_argument('--model',choices=MODELS,default='s2.1-pro-free')
 narrate.add_argument('--output-dir',type=Path,default=HERE/'voice')
 narrate.add_argument('--direction',default='confident, energetic')
 narrate.add_argument('--speed',type=float,default=1.08)
 narrate.add_argument('--delivery-profile',choices=('punchy','cinematic'),default='punchy')
 narrate.add_argument('--jobs',type=int,choices=(1,2),default=2)
 args=parser.parse_args()
 try:
  key=read_key(args.key_file)
  if args.command=='voices':
   result=licensed_voices(key,args.output)
   print(json.dumps({'licensed_voices':len(result['voices']),'saved':str(args.output),'voices':[{'id':x['_id'],'title':x['title'],'tags':x['tags']} for x in result['voices']]},ensure_ascii=False))
  else:
   library=HERE/'voice-library-licensed.json'
   if not library.is_file():raise SafeFailure('Run licensed voice discovery first and review the chosen voice IDs.')
   approved={x['_id'] for x in json.loads(library.read_text())['voices']} | reviewed_stock_voice_ids(args.reviewed_voice_selection)
   selected=args.voice_id if args.command=='audition' else [args.voice_id]
   if not set(selected)<=approved:raise SafeFailure('Every selected voice must appear in the licensed library or an explicitly reviewed official-stock selection.')
   results=[]
   if args.command=='audition':
    if not 1<=len(args.voice_id)<=2:raise SafeFailure('Audition batches are bounded to two voices.')
    text=args.script.read_text().strip()
    if len(text.split())>90:raise SafeFailure('Audition script exceeds90words; review the voice before full recording.')
    for i,voice_id in enumerate(args.voice_id,1):
     result=synthesize(text,voice_id,key,args.output_dir/f'fish-voice-{i}.wav',args.model,args.speed,args.direction,args.delivery_profile)
     results.append(result);print(json.dumps({k:result[k] for k in ['voice_id','model','duration_seconds','wav','mp3']}),flush=True)
    write_json(HERE/'voice-audition-results.json',{'passed':True,'status':'auditions_ready_for_user_review','full_video_narration_generated':False,'auditions':results})
   else:
    tasks=[];seen=set()
    for script in args.script:
     if not re.fullmatch(r'[A-Za-z0-9_-]{1,90}',script.stem):raise SafeFailure('Script basenames must be filename-safe.')
     document=json.loads(script.read_text())
     scenes=document.get('scenes',[])
     if not isinstance(scenes,list) or not 1<=len(scenes)<=180:raise SafeFailure('Each script requires1..180reviewed scenes.')
     for scene in scenes:
      identifier=scene.get('id','');text=scene.get('narration')
      if not re.fullmatch(r'[A-Za-z0-9_-]{1,90}',identifier):raise SafeFailure('Scene IDs must be filename-safe.')
      if not isinstance(text,str) or not text.strip():raise SafeFailure('Every scene needs reviewed narration.')
      name=(script.stem,identifier)
      if name in seen:raise SafeFailure('Duplicate video/scene output path.')
      seen.add(name);tasks.append((script.stem,identifier,text,args.output_dir/script.stem/(identifier+'.wav'),scene.get('voice_direction',args.direction)))
    progress=args.output_dir/'fish-generation-results.json'
    def record(task):
     name,identifier,text,output,direction=task
     result=synthesize(text,args.voice_id,key,output,args.model,args.speed,direction,args.delivery_profile)
     return {'video':name,'scene':identifier,**result}
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
     for future in concurrent.futures.as_completed([pool.submit(record,task) for task in tasks]):
      result=future.result();results.append(result)
      write_json(progress,{'passed':len(results)==len(tasks),'provider':'Fish Audio','voice_id':args.voice_id,'completed':len(results),'total':len(tasks),'files':results})
      print(json.dumps({k:result[k] for k in ['video','scene','duration_seconds','wav']}),flush=True)
 except (SafeFailure,OSError,ValueError,subprocess.TimeoutExpired) as error:
  message=str(error) if isinstance(error,SafeFailure) else 'Local operation failed; private data was not logged.'
  parser.exit(1,message+'\n')
 return 0

if __name__=='__main__':raise SystemExit(main())
