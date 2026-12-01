#!/usr/bin/env python3
"""Master reviewed narration locally and package compatible MP4 deliverables."""
from pathlib import Path
import argparse, concurrent.futures, functools, hashlib, json, math, re, subprocess
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'media/output'
DEST=ROOT/'media/delivery'
NAMES={'first-run':'synapcores-sentinel-first-run-and-configuration','features':'synapcores-sentinel-features-demo'}

def describe_job(folder):
 folder=Path(folder).resolve();manifest_path=folder/'manifest.json'
 manifest=json.loads(manifest_path.read_text());name=folder.name
 if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,90}',name):raise ValueError('Unsafe video folder name')
 def media_path(value,default):
  path=Path(value or default)
  path=path.resolve() if path.is_absolute() else (folder/path).resolve()
  if path.parent!=folder:raise ValueError('Rendered video and chapter metadata must stay inside their source folder')
  if not path.is_file():raise ValueError('Rendered video or chapter metadata is missing')
  return path
 source=media_path(manifest.get('video'),name+'.mp4')
 chapters=media_path(manifest.get('chapters'),'chapters.ffmetadata')
 scenes=manifest.get('scenes')
 resolution=manifest.get('resolution',[1920,1080])
 if resolution not in ([1920,1080],[1080,1920]):raise ValueError('Only landscape or portrait 1080p sources are supported')
 if not isinstance(scenes,list) or not 1<=len(scenes)<=180:raise ValueError('Source manifest has no valid scene list')
 if not all(isinstance(scene,dict) and isinstance(scene.get('title'),str) for scene in scenes):raise ValueError('Source manifest scene titles are required')
 return {'name':name,'base':NAMES.get(name,'synapcores-sentinel-'+name),'source':source,
         'chapters':chapters,'scenes':scenes,'manifest':manifest_path,'script':manifest.get('script'),'resolution':resolution}

def discover_jobs(source_dir,names=None):
 source_dir=Path(source_dir).resolve()
 if names:
  folders=[]
  for name in names:
   if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,90}',name):raise ValueError('Unsafe selected video name')
   folders.append(source_dir/name)
 else:
  folders=[path.parent for path in source_dir.glob('*/manifest.json')]
  order={name:index for index,name in enumerate(NAMES)}
  folders.sort(key=lambda folder:(order.get(folder.name,len(order)),folder.name))
 if not folders:raise ValueError('No rendered video manifests found in source directory')
 return [describe_job(folder) for folder in folders]

def run(args,log=None):
 p=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=600)
 if log:log.write_text(p.stderr)
 if p.returncode:raise RuntimeError('Media command failed; see local QA log')
 return p

def work(job,destination=DEST,true_peak_db=-1.5):
 if isinstance(job,str):job=describe_job(SOURCE/job)
 name=job['name'];source=job['source'];destination=Path(destination)
 base=job['base'];logs=destination/'qa';logs.mkdir(parents=True,exist_ok=True)
 common=['ffmpeg','-hide_banner','-nostdin','-threads','2','-filter_threads','2']
 first=run([*common,'-i',source,'-map','0:a:0','-af',f'loudnorm=I=-16:TP={true_peak_db}:LRA=11:print_format=json','-f','null','-'],logs/(base+'-loudness-analysis.log'))
 matches=re.findall(r'\{\s*"input_i".*?\}',first.stderr,re.S)
 if not matches:raise RuntimeError('No loudness measurements')
 measured=json.loads(matches[-1])
 for key in ['input_i','input_tp','input_lra','input_thresh','target_offset']:
  if not math.isfinite(float(measured[key])):raise RuntimeError('Invalid audio loudness measurement')
 filt=(f'loudnorm=I=-16:TP={true_peak_db}:LRA=11:measured_I='+measured['input_i']+':measured_TP='+measured['input_tp']+':measured_LRA='+measured['input_lra']+':measured_thresh='+measured['input_thresh']+':offset='+measured['target_offset']+':linear=true:print_format=json')
 final=destination/(base+'.mp4');temporary=destination/(base+'.mastering.mp4')
 run([*common,'-y','-i',source,'-i',job['chapters'],'-map','0:v:0','-map','0:a:0','-map','0:s:0','-map_metadata','1','-map_chapters','1','-c:v','copy','-c:s','copy','-c:a','aac','-b:a','160k','-ar','48000','-af',filt,'-metadata:s:s:0','language=eng','-movie_timescale','1000','-movflags','+faststart',temporary],logs/(base+'-mastering.log'))
 info=run(['ffprobe','-v','error','-show_format','-show_streams','-show_chapters','-of','json',temporary],logs/(base+'-probe.log'))
 data=json.loads(info.stdout);streams=data['streams'];video=next(s for s in streams if s['codec_type']=='video');audio=next(s for s in streams if s['codec_type']=='audio')
 assert (video['codec_name'],video['width'],video['height'])==('h264',*job['resolution'])
 assert audio['codec_name']=='aac' and audio['sample_rate']=='48000'
 assert any(s['codec_name']=='mov_text' for s in streams)
 scenes=job['scenes']
 assert len(data['chapters'])==len(scenes)
 for chapter,scene in zip(data['chapters'],scenes):
  assert chapter.get('tags',{}).get('title')==scene['title'],'Mastered chapter title differs from source manifest'
  if 'start_seconds' in scene:assert abs(float(chapter['start_time'])-scene['start_seconds'])<=0.002,'Mastered chapter seek time differs from source manifest'
 for bad in ['Referenced QT chapter track not found','invalid duration','Application provided duration','Non-monotonic DTS']:
  assert bad not in info.stderr
 run([*common,'-v','error','-i',temporary,'-map','0:v:0','-map','0:a:0','-f','null','-'],logs/(base+'-full-decode.log'))
 mastered_analysis=run([*common,'-i',temporary,'-map','0:a:0','-af','loudnorm=I=-16:TP=-1.5:LRA=11:print_format=json','-f','null','-'],logs/(base+'-mastered-loudness.log'))
 mastered_matches=re.findall(r'\{\s*"input_i".*?\}',mastered_analysis.stderr,re.S)
 if not mastered_matches:raise RuntimeError('No mastered loudness measurements')
 mastered=json.loads(mastered_matches[-1])
 assert abs(float(mastered['input_i'])+16)<=1.0,'Mastered loudness outside target tolerance'
 assert float(mastered['input_tp'])<=-0.5,'Mastered true peak exceeds safety headroom'
 temporary.replace(final)
 result={'video':name,'filename':final.name,'source_manifest':str(job['manifest']),'source_script':job['script'],'duration_seconds':float(data['format']['duration']),'bytes':final.stat().st_size,'sha256':hashlib.sha256(final.read_bytes()).hexdigest(),'resolution':job['resolution'],'fps':video['avg_frame_rate'],'video_codec':'h264','audio_codec':'aac','subtitle_codec':'mov_text','chapters':len(data['chapters']),'full_video_audio_decode':'passed','source_loudness':measured,'mastered_audio_lufs':float(mastered['input_i']),'mastered_true_peak_db':float(mastered['input_tp']),'mastering':{'integrated_target_lufs':-16,'true_peak_target_db':true_peak_db,'method':'two-pass loudnorm, video and captions copied without re-encoding'},'chapter_timescale':1000}
 (logs/(base+'-verification.json')).write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps({k:result[k] for k in ['filename','duration_seconds','bytes','chapters','full_video_audio_decode']}),flush=True)
 return result
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--source-dir',type=Path,default=SOURCE,help='parent of rendered video folders containing manifest.json')
 parser.add_argument('--output-dir',type=Path,help='mastered deliverables; legacy default media/delivery')
 parser.add_argument('--video',action='append',help='select a rendered folder name; repeat for multiple videos')
 parser.add_argument('--jobs',type=int,default=2,choices=(1,2),help='bounded simultaneous mastering jobs')
 parser.add_argument('--true-peak-db',type=float,default=-1.5,help='pre-encoding true-peak ceiling, -9..-1 dBTP; extra headroom can absorb AAC overshoot')
 parser.add_argument('--plan-only',action='store_true',help='validate source paths/manifests and print destinations without encoding or writes')
 args=parser.parse_args();source_dir=args.source_dir.resolve()
 if not math.isfinite(args.true_peak_db) or not -9<=args.true_peak_db<=-1:parser.error('true-peak-db must be finite and in -9..-1 dBTP')
 if source_dir!=SOURCE.resolve() and args.output_dir is None:parser.error('A custom source directory requires an explicit output directory to preserve earlier deliveries')
 destination=(args.output_dir or DEST).resolve()
 if source_dir!=SOURCE.resolve() and destination==DEST.resolve():parser.error('A custom revision must use a separate output directory, not the legacy delivery directory')
 if destination==source_dir:parser.error('Mastering output must be separate from rendered source folders')
 try:
  jobs=discover_jobs(source_dir,args.video)
  if args.plan_only:
   print(json.dumps({'source_dir':str(source_dir),'output_dir':str(destination),'planned_videos':[
       {'name':job['name'],'source':str(job['source']),'chapters':str(job['chapters']),
        'source_manifest':str(job['manifest']),'expected_chapters':len(job['scenes']),
        'destination':str(destination/(job['base']+'.mp4'))} for job in jobs]},indent=2))
   return 0
  destination.mkdir(parents=True,exist_ok=True)
  with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
   results=list(pool.map(functools.partial(work,destination=destination,true_peak_db=args.true_peak_db),jobs))
  (destination/'verification.json').write_text(json.dumps({'passed':True,'videos':results},indent=2)+'\n')
  return 0
 except (OSError,ValueError,RuntimeError,AssertionError,subprocess.TimeoutExpired) as error:
  parser.exit(1,f'Mastering failed: {type(error).__name__}: {error}\n')

if __name__=='__main__':
 raise SystemExit(main())
