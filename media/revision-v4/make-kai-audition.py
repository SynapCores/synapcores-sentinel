from pathlib import Path
import importlib.util,json,urllib.parse,hashlib
BASE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('fish_v4',BASE/'audio-fish.py');fish=importlib.util.module_from_spec(spec);spec.loader.exec_module(fish)
voice='0db6e93af420470b9d9b9a886dbaa954';key=fish.read_key(Path.home()/'.fishaudio')
try:
 query=urllib.parse.urlencode({'title':'Kai','language':'en','page_size':10,'page_number':1,'sort_by':'score'})
 data=json.loads(fish.request(key,'/model?'+query,max_bytes=4*1024*1024));model=next(x for x in data.get('items',[]) if x.get('_id')==voice)
 author=model.get('author',{}) or {}
 verified={'id':voice,'title':model.get('title'),'author':author.get('nickname'),'author_id':author.get('_id'),'languages':model.get('languages'),'description':model.get('description'),'tags':model.get('tags'),'source':model.get('source'),'licensed':model.get('licensed'),'visibility':model.get('visibility'),'dmca_taken_down':model.get('dmca_taken_down'),'state':model.get('state'),'public_url':'https://fish.audio/m/'+voice+'/'}
 selection={'provider':'Fish Audio','selection_status':'user_requested_official_stock_verified','user_requested_name':'Kai','api_verification_passed':True,'api_source':'https://api.fish.audio/model?title=Kai&language=en','verified_model':verified,'license_note':'The API licensed flag is false and is preserved honestly. This is Fish Official’s voice_design stock voice, explicitly selected by the user by name; no human voice recording or clone was uploaded.'}
 fish.write_json(BASE/'voice-selection-reviewed.json',selection)
 assert voice in fish.reviewed_stock_voice_ids()
 text=(BASE/'voice-audition-script.txt').read_text().strip()
 result=fish.synthesize(text,voice,key,BASE/'voice-auditions/Kai-punchy.wav','s2.1-pro-free',1.08,'confident, energetic','punchy')
 result.update({'take':'Kai-punchy','voice_name':'Kai','voice_author':'Fish Official','voice_source':'voice_design','licensed':verified['licensed'],'user_requested':True,'reviewed_selection_file':str(BASE/'voice-selection-reviewed.json')})
 fish.write_json(BASE/'voice-auditions/Kai-punchy.fish.json',result)
 fish.write_json(BASE/'kai-audition-results.json',{'passed':True,'status':'official Kai pronunciation and delivery probe succeeded','full_video_narration_generated':False,'voice_selection':selection,'audition':result})
 print(json.dumps({k:result[k] for k in ['take','voice_id','voice_name','voice_author','voice_source','licensed','model','speed','duration_seconds','wav','mp3','brand_pronunciation']},ensure_ascii=False,indent=2))
except fish.SafeFailure as error:raise SystemExit(str(error)) from None
except (StopIteration,AssertionError):raise SystemExit('The requested official Kai did not match the verified API selection; no voice was guessed.') from None
