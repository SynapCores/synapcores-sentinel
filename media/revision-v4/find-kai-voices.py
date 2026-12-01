from pathlib import Path
import concurrent.futures,importlib.util,json,re,urllib.parse
BASE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('fish_v4',BASE/'audio-fish.py');fish=importlib.util.module_from_spec(spec);spec.loader.exec_module(fish)
key=fish.read_key(Path.home()/'.fishaudio')
queries=[('licensed_english',{'title':'Kai','licensed':'true','language':'en','page_size':100,'page_number':1,'sort_by':'score'}),('public_english',{'title':'Kai','language':'en','page_size':100,'page_number':1,'sort_by':'score'}),('workspace_owned',{'title':'Kai','self':'true','page_size':100,'page_number':1})]
def fetch(query):
 name,params=query;data=json.loads(fish.request(key,'/model?'+urllib.parse.urlencode(params),max_bytes=4*1024*1024));items=[]
 for x in data.get('items',[]):
  title=x.get('title','')
  if not re.search(r'\bkai\b',title,re.I):continue
  author=x.get('author',{}) or {}
  items.append({'id':x.get('_id'),'title':title,'author':author.get('nickname'),'languages':x.get('languages'),'description':x.get('description'),'tags':x.get('tags'),'source':x.get('source'),'licensed':x.get('licensed'),'visibility':x.get('visibility'),'dmca_taken_down':x.get('dmca_taken_down'),'public_url':'https://fish.audio/m/'+str(x.get('_id'))+'/' if x.get('visibility')=='public' else None,'exact_title':title.strip().casefold()=='kai'})
 return {'query':name,'total_matches':data.get('total'),'returned_items':len(data.get('items',[])),'kai_title_matches':items,'has_more':data.get('has_more')}
try:
 with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:results=list(pool.map(fetch,queries))
 fish.write_json(BASE/'kai-voice-discovery.json',{'provider':'Fish Audio','docs':'https://docs.fish.audio/api-reference/endpoint/model/list-models','purpose':'Resolve the exact user-selected Kai voice; no synthesis or cloning performed.','results':results})
 print(json.dumps({'queries':[{'query':r['query'],'total_matches':r['total_matches'],'kai_titles':[{k:x[k] for k in ['id','title','author','languages','source','licensed','exact_title']} for x in r['kai_title_matches']]} for r in results]},ensure_ascii=False,indent=2))
except fish.SafeFailure as error:raise SystemExit(str(error)) from None
