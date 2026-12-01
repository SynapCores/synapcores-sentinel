#!/usr/bin/env python3
"""V4 cinematic renderer with explicit directed-narration provenance. Never calls a speech API."""
from pathlib import Path
import argparse, hashlib, importlib.util, json, math, re, subprocess, textwrap, wave
from PIL import Image, ImageDraw, ImageFont, ImageOps, ImageEnhance, ImageFilter

BASE=Path(__file__).resolve().parent
ROOT=BASE.parents[1]
ASSET_ROOT=ROOT/'media/revision-v3/assets'
IVORY='#F3F0E6'; DARK='#111713'; MINT='#6CE0B2'; MUTED='#9DAA9F'
FONT=Path('/System/Library/Fonts/Supplemental/Arial.ttf')
BOLD=Path('/System/Library/Fonts/Supplemental/Arial Bold.ttf')
MONO=Path('/System/Library/Fonts/Menlo.ttc')
if not FONT.exists():
 FONT=Path('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf');BOLD=Path('/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf');MONO=Path('/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf')
SPEC=importlib.util.spec_from_file_location('sentinel_media_validation',ROOT/'media/render-videos.py')
LEGACY=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(LEGACY)


def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def write_json(path,value):Path(path).write_text(json.dumps(value,indent=2,ensure_ascii=False)+'\n')
def run(cmd,log=None,timeout=600):
 p=subprocess.run([str(x) for x in cmd],capture_output=True,timeout=timeout)
 if log:Path(log).write_bytes(p.stderr)
 if p.returncode:raise RuntimeError(f'{Path(str(cmd[0])).name} failed; see {log}')
 return p.stdout

def local(value):
 if not isinstance(value,str) or not value or re.match(r'^[a-z]+://',value,re.I):raise ValueError('Only local source assets are permitted')
 p=Path(value);p=p.resolve() if p.is_absolute() else (ROOT/p).resolve()
 if not p.is_file():raise ValueError(f'Missing local source: {p}')
 return p

def font(size,bold=False,mono=False):return ImageFont.truetype(str(MONO if mono else BOLD if bold else FONT),max(12,round(size)))
def lines_for(draw,text,face,width):
 result=[]
 for paragraph in str(text).split('\n'):
  if not paragraph:result.append('');continue
  current=''
  for token in paragraph.split():
   candidate=(current+' '+token).strip()
   if current and draw.textlength(candidate,font=face)>width:result.append(current);current=token
   else:current=candidate
  result.append(current)
 return result

def text_fit(draw,text,box,size=96,minimum=30,bold=False,mono=False,color=IVORY,spacing=1.08,identifier='',warnings=None):
 x,y,w,h=box
 for chosen in range(round(size),round(minimum)-1,-2):
  f=font(chosen,bold,mono);rows=lines_for(draw,text,f,w);pitch=chosen*spacing
  if len(rows)*pitch<=h and all(draw.textlength(row,font=f)<=w for row in rows):break
 else:
  if warnings is not None:warnings.append(identifier+': text does not fit its safe area')
  f=font(minimum,bold,mono);rows=lines_for(draw,text,f,w);pitch=minimum*spacing
 for row in rows:
  draw.text((x,y),row,font=f,fill=color);y+=pitch
 return y

def load_script(path):
 data=json.loads(path.read_text());scenes=data.get('scenes',[])
 if not 1<=len(scenes)<=100:raise ValueError('Script needs 1..100 scenes')
 seen=set()
 for scene in scenes:
  if not re.fullmatch(r'[A-Za-z0-9_-]+',scene.get('id','')) or scene['id'] in seen:raise ValueError('Scene IDs must be unique and filename safe')
  seen.add(scene['id'])
  if not isinstance(scene.get('narration'),str) or len(scene['narration'])>12000:raise ValueError('Scene narration missing or excessive')
  if not 1<=len(scene.get('shots',[]))<=10:raise ValueError('Scene needs 1..10 shots')
  for shot in scene['shots']:
   if shot.get('kind') not in {'hero','kinetic','terminal','dashboard','code','result','cta'}:raise ValueError('Unsupported shot kind')
   if not math.isfinite(float(shot.get('weight',1))) or float(shot.get('weight',1))<=0:raise ValueError('Shot weight must be positive')
 return data


class Art:
 def __init__(self,size,preview=False,cinematic=False,test_fixture=False):self.w,self.h=size;self.portrait=self.h>self.w;self.preview=preview;self.cinematic=cinematic;self.test_fixture=test_fixture;self.warnings=[]
 def crop_ui(self,image,focus):
  # Each crop is an unchanged region from a genuine screenshot, never a recreated UI.
  named={
   'overview_counters':(.225,.47,.275,.17) if self.portrait else (.08,.36,.84,.30),
   'sensor_health':(.47,.085,.23,.23) if self.portrait else (.08,.035,.84,.29),
   'activity_rules':(.55,.425,.35,.09) if self.portrait else (.075,.05,.84,.73),
  }
  region=named.get(focus,focus if isinstance(focus,(list,tuple)) else None)
  if region:
   if len(region)!=4 or not all(isinstance(n,(int,float)) and math.isfinite(n) for n in region):raise ValueError('UI focus must be four normalized finite values')
   x,y,w,h=region
   if x<0 or y<0 or w<=0 or h<=0 or x+w>1.001 or y+h>1.001:raise ValueError('UI focus exceeds image')
   iw,ih=image.size;image=image.crop((round(x*iw),round(y*ih),round((x+w)*iw),round((y+h)*ih)))
  return image
 def header(self,draw,dark=True,layer=None):
  fg=IVORY if dark else DARK
  x=80 if self.portrait else 100;y=170 if self.portrait else 56
  if layer is not None:
   logo=Image.open(ROOT/'crates/sentinel-report/assets/synapcores-logo.png').convert('RGBA');logo=ImageOps.contain(logo,(60,80),Image.Resampling.LANCZOS)
   draw.rounded_rectangle((x-8,y-12,x+68,y+79),radius=11,fill=IVORY)
   layer.alpha_composite(logo,(round(x+(60-logo.width)/2),round(y-6+(80-logo.height)/2)))
   x+=95
  draw.text((x,y),'SynapCores Sentinel',font=font(37 if self.portrait else 34,True),fill=fg)
  draw.rectangle((x,y+61,x+95,y+67),fill=MINT)
 def footer(self,draw,dark=True,label=None):
  fg=MUTED if dark else '#59665D';x=80 if self.portrait else 100;y=self.h-(315 if self.portrait else 65)
  text='VISUAL PREVIEW · NARRATION PENDING' if self.preview else 'AI-generated narration'
  if self.test_fixture:text='TEST FIXTURE · NOT A RELEASE VIDEO'
  text_fit(draw,label or text,(x,y,self.w-(250 if self.portrait else 200),80 if self.portrait else 42),size=23 if self.portrait else 21,minimum=18,color=fg,identifier='footer',warnings=self.warnings)
 def paint(self,shot,folder,ident):
  if self.cinematic:return self.paint_cinematic(shot,folder,ident)
  kind=shot['kind'];w,h=self.w,self.h;p=self.portrait;dark=kind in {'terminal','code','result','dashboard','cta'}
  base=Image.new('RGB',(w,h),DARK if dark else IVORY);layer=Image.new('RGBA',(w,h),(0,0,0,0));draw=ImageDraw.Draw(layer)
  pad=80 if p else 100;right=w-(175 if p else 100);usable=right-pad
  if kind=='hero':
   key=shot.get('hero_key','server-protection');stem=('short-' if p else 'youtube-')+('install-protect-monitor' if key=='deployment' else 'protect-your-server')+'.png'
   path=ASSET_ROOT/stem
   if not path.is_file():raise ValueError(f'Hero asset missing: {path}')
   base=ImageOps.fit(Image.open(path).convert('RGB'),(w,h),method=Image.Resampling.LANCZOS)
   # Existing hero already contains its final title and brand; don't overlay conflicting words.
   strip=Image.new('RGBA',(w,75),(17,23,19,205));layer.alpha_composite(strip,(0,h-75))
   draw.text((pad,h-57),'VISUAL PREVIEW · NARRATION PENDING' if self.preview else 'AI-generated narration',font=font(21),fill=IVORY)
  else:
   self.header(draw,dark,layer)
   headline=shot.get('headline','');fg=IVORY if dark else DARK
   if kind in {'kinetic','cta'} or (kind=='result' and not shot.get('source_path')):
    top=390 if p else 295;boxh=550 if p else 360
    text_fit(draw,headline,(pad,top,usable,boxh),size=110 if p else 138,minimum=70 if p else 74,bold=True,color=fg,spacing=1.05,identifier=ident+' headline',warnings=self.warnings)
    sub=shot.get('subline','')
    if sub:text_fit(draw,sub,(pad,1010 if p else 724,usable,220 if p else 145),size=44 if p else 45,minimum=30,color=MINT if dark else '#345C48',identifier=ident+' subline',warnings=self.warnings)
    if kind=='cta':
     line=shot.get('platform_line','Linux x86-64 + ARM64')
     text_fit(draw,line,(pad,1300 if p else 900,usable,135 if p else 55),size=31,minimum=24,color=MUTED,identifier=ident+' platform',warnings=self.warnings)
   elif kind=='dashboard':
    text_fit(draw,headline,(pad,290 if p else 155,usable,270 if p else 115),size=80 if p else 74,minimum=53 if p else 42,bold=True,color=fg,identifier=ident+' headline',warnings=self.warnings)
    source=local(shot['source_path']);pic=self.crop_ui(Image.open(source).convert('RGB'),shot.get('focus'))
    # Portrait is composed around a readable crop, rather than a letterboxed desktop.
    box=(pad,660,right,1260) if p else (70,320,w-70,900)
    fitted=ImageOps.contain(pic,(box[2]-box[0],box[3]-box[1]),Image.Resampling.LANCZOS)
    base.paste(fitted,(round(box[0]+(box[2]-box[0]-fitted.width)/2),round(box[1]+(box[3]-box[1]-fitted.height)/2)))
    label=shot.get('capture_label','Recorded Linux lab · genuine dashboard crop')
    text_fit(draw,label,(pad,1330 if p else 934,usable,130 if p else 50),size=28 if p else 23,minimum=21,color=MINT,identifier=ident+' capture label',warnings=self.warnings)
   else:
    text_fit(draw,headline,(pad,290 if p else 155,usable,270 if p else 120),size=82 if p else 78,minimum=50 if p else 45,bold=True,color=fg,identifier=ident+' headline',warnings=self.warnings)
    label=shot.get('code_label','OPERATOR COMMAND EXCERPT') if kind=='code' else shot.get('capture_label','Recorded Linux CLI · selected output')
    labely=585 if p else 314
    text_fit(draw,label,(pad,labely,usable,100 if p else 55),size=25 if p else 23,minimum=20,color=MINT,identifier=ident+' source label',warnings=self.warnings)
    if kind=='code':body=shot.get('code','')
    else:
     source=local(shot['source_path']);body=shot.get('excerpt') or source.read_text(errors='replace')
     # Full source remains available; a recorded long console is an excerpt on screen.
     body=body.strip();rows=body.splitlines()
     if len(rows)>10:body='\n'.join(rows[:9])+ '\n…'
    body=re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]','',str(body)).expandtabs(4)
    bodybox=(pad,735,usable,650) if p else (pad,430,usable,480)
    text_fit(draw,body,bodybox,size=41 if p else 43,minimum=27 if p else 28,mono=True,color=IVORY,spacing=1.26,identifier=ident+' terminal',warnings=self.warnings)
   if shot.get('source_note'):text_fit(draw,shot['source_note'],(pad,1450 if p else 966,usable,80 if p else 35),size=20,minimum=18,color=MUTED,identifier=ident+' credit',warnings=self.warnings)
   self.footer(draw,dark)
  folder.mkdir(parents=True,exist_ok=True);bg=folder/(ident+'-background.png');fgpath=folder/(ident+'-type.png');frame=folder/(ident+'.png')
  base.save(bg,compress_level=2);layer.save(fgpath,compress_level=2);Image.alpha_composite(base.convert('RGBA'),layer).convert('RGB').save(frame,compress_level=2)
  return bg,fgpath,frame
 def paint_cinematic(self,shot,folder,ident):
  w,h=self.w,self.h;p=self.portrait;kind=shot['kind'];pad=80 if p else 100;right=w-(175 if p else 100);usable=right-pad
  source=ASSET_ROOT/('cinematic-server-portrait.png' if p else 'cinematic-server-landscape.png')
  macro=ASSET_ROOT/'cinematic-server-macro.png'
  if macro.exists() and kind not in {'hero','cta'} and int(ident.rsplit('-',1)[-1])%2==0:source=macro
  if not source.exists():source=ASSET_ROOT/('short-install-protect-monitor.png' if p else 'youtube-install-protect-monitor.png')
  photo=Image.open(source).convert('RGB')
  if 'cinematic' not in source.name:photo=photo.crop((round(photo.width*.55),0,photo.width,photo.height))
  base=ImageOps.fit(photo,(w,h),method=Image.Resampling.LANCZOS)
  base=ImageEnhance.Brightness(base).enhance(.82 if kind in {'hero','kinetic','cta'} else .37)
  shade=Image.new('RGBA',(w,h),(0,0,0,0));sd=ImageDraw.Draw(shade)
  for x in range(w):
   alpha=round(130*(1-x/w)**1.7);sd.line((x,0,x,h),fill=(7,13,11,alpha))
  base=Image.alpha_composite(base.convert('RGBA'),shade).convert('RGB')
  layer=Image.new('RGBA',(w,h),(0,0,0,0));draw=ImageDraw.Draw(layer);self.header(draw,True,layer)
  headline=shot.get('headline','')
  plain=kind in {'hero','kinetic','cta'} or (kind=='result' and not shot.get('source_path'))
  if plain:
   top=420 if p else 550;titlewidth=usable if p else min(1000,usable)
   text_fit(draw,headline,(pad,top,titlewidth,510 if p else 280),size=100 if p else 105,minimum=65 if p else 66,bold=True,color=IVORY,identifier=ident+' cinematic title',warnings=self.warnings)
   if shot.get('subline'):text_fit(draw,shot['subline'],(pad,1050 if p else 870,titlewidth,170 if p else 100),size=40 if p else 37,minimum=28,color=MINT,identifier=ident+' subline',warnings=self.warnings)
   if kind=='cta':text_fit(draw,shot.get('platform_line','Linux x86-64 + ARM64'),(pad,1320 if p else 970,usable,100 if p else 45),size=28,minimum=21,color=IVORY,identifier=ident+' platform',warnings=self.warnings)
  else:
   text_fit(draw,headline,(pad,290 if p else 147,usable,235 if p else 110),size=78 if p else 73,minimum=49 if p else 45,bold=True,color=IVORY,identifier=ident+' title',warnings=self.warnings)
   box=(pad-10,590,right+10,1410) if p else (115,310,w-115,915)
   shadow=Image.new('RGBA',(w,h),(0,0,0,0));shd=ImageDraw.Draw(shadow);shd.rounded_rectangle((box[0]+10,box[1]+20,box[2]+10,box[3]+20),radius=24,fill=(0,0,0,185));layer.alpha_composite(shadow.filter(ImageFilter.GaussianBlur(18)))
   draw.rounded_rectangle(box,radius=23,fill=(12,21,18,232),outline=(120,175,151,125),width=2)
   if kind=='dashboard':
    source=local(shot['source_path']);pic=self.crop_ui(Image.open(source).convert('RGB'),shot.get('focus'))
    fitted=ImageOps.contain(pic,(box[2]-box[0]-28,box[3]-box[1]-100),Image.Resampling.LANCZOS)
    layer.alpha_composite(fitted.convert('RGBA'),(round(box[0]+(box[2]-box[0]-fitted.width)/2),round(box[1]+60+(box[3]-box[1]-100-fitted.height)/2)))
    label=shot.get('capture_label','Recorded Linux lab · genuine dashboard crop')
   else:
    if kind=='code':body=str(shot.get('code',''));label=shot.get('code_label','OPERATOR COMMAND EXCERPT')
    else:
     source=local(shot['source_path']);body=str(shot.get('excerpt') or source.read_text(errors='replace'));label=shot.get('capture_label','Recorded Linux CLI · selected output')
     if len(body.strip().splitlines())>10:body='\n'.join(body.strip().splitlines()[:9])+'\n…'
    body=re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]','',body).expandtabs(4)
    text_fit(draw,body,(box[0]+34,box[1]+115,box[2]-box[0]-68,box[3]-box[1]-150),size=39 if p else 42,minimum=26 if p else 28,mono=True,color=IVORY,spacing=1.27,identifier=ident+' terminal',warnings=self.warnings)
   text_fit(draw,label,(box[0]+30,box[1]+25,box[2]-box[0]-60,90 if p else 60),size=23 if p else 23,minimum=18,color=MINT,identifier=ident+' label',warnings=self.warnings)
  if shot.get('source_note'):text_fit(draw,shot['source_note'],(pad,1465 if p else 982,usable,70 if p else 32),size=18,minimum=16,color=MUTED,identifier=ident+' source credit',warnings=self.warnings)
  self.footer(draw,True)
  folder.mkdir(parents=True,exist_ok=True);bg=folder/(ident+'-background.png');fg=folder/(ident+'-type.png');frame=folder/(ident+'.png')
  base.save(bg,compress_level=2);layer.save(fg,compress_level=2);Image.alpha_composite(base.convert('RGBA'),layer).convert('RGB').save(frame,compress_level=2)
  return bg,fg,frame


def clock(seconds):
 ms=max(0,round(seconds*1000));hours,ms=divmod(ms,3600000);minutes,ms=divmod(ms,60000);sec,ms=divmod(ms,1000)
 return f'{hours:02d}:{minutes:02d}:{sec:02d},{ms:03d}'

def cue_text(text,limit=62):
 chunks=[];words=[]
 for word in text.split():
  if words and len(' '.join(words+[word]))>limit:chunks.append(' '.join(words));words=[]
  words.append(word)
 if words:chunks.append(' '.join(words))
 return chunks

def portrait_caption_chunks(text):
 """Group every spoken word into at most two measured lines, without truncation."""
 draw=ImageDraw.Draw(Image.new('RGB',(1,1)));face=font(48,True);blocks=[];rows=[];line=''
 for word in text.split():
  if draw.textlength(word,font=face)>805:raise ValueError('A narration token exceeds the portrait caption width')
  candidate=(line+' '+word).strip()
  if line and draw.textlength(candidate,font=face)>805:
   rows.append(line);line=word
   if len(rows)==2:blocks.append('\n'.join(rows));rows=[]
  else:line=candidate
 if line:rows.append(line)
 if rows:blocks.append('\n'.join(rows))
 if ' '.join(' '.join(block.split()) for block in blocks)!=' '.join(text.split()):raise ValueError('Portrait caption segmentation lost narration text')
 return blocks

def ass_time(seconds):
 ticks=max(0,round(seconds*100));hours,ticks=divmod(ticks,360000);minutes,ticks=divmod(ticks,6000);sec,ticks=divmod(ticks,100)
 return f'{hours}:{minutes:02d}:{sec:02d}.{ticks:02d}'

def caption_ass(cues,path):
 header='''[Script Info]
ScriptType: v4.00+
PlayResX: 1080
PlayResY: 1920
WrapStyle: 0
[V4+ Styles]
Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding
Style: Default,Arial,48,&H00E6F0F3,&H00E6F0F3,&H00131711,&H80131711,-1,0,0,0,100,100,0,0,1,3,0,2,80,175,315,1
[Events]
Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text
'''
 rows=[]
 for start,end,text in cues:
  text=text.replace('{','').replace('}','').replace('\\','').replace('\n',r'\N')
  rows.append(f'Dialogue: 0,{ass_time(start)},{ass_time(end)},Default,,0,0,0,,{text}')
 path.write_text(header+'\n'.join(rows)+'\n')

def dissolve_clip(old_clip,new_frame,body_frames,count,output,fps,size,log):
 ending=output.with_suffix('.png')
 run(['ffmpeg','-hide_banner','-loglevel','error','-nostdin','-y','-threads','2','-i',old_clip,'-vf',f'select=eq(n\\,{body_frames-1})','-frames:v','1',ending],log.with_suffix('.extract.log'))
 old=Image.open(ending).convert('RGB');new=Image.open(new_frame).convert('RGB') if new_frame else old
 cmd=['ffmpeg','-hide_banner','-loglevel','error','-nostdin','-y','-f','rawvideo','-pix_fmt','rgb24','-s',f'{size[0]}x{size[1]}','-r',str(fps),'-i','pipe:0','-an','-frames:v',str(count),'-c:v','libx264','-preset','veryfast','-crf','20','-pix_fmt','yuv420p','-threads','2',str(output)]
 process=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
 try:
  for index in range(count):process.stdin.write(Image.blend(old,new,(index+1)/count).tobytes())
  process.stdin.close();process.stdin=None;_,stderr=process.communicate(timeout=180)
 except BaseException:
  process.kill();process.wait();raise
 log.write_bytes(stderr)
 if process.returncode:raise RuntimeError('Cinematic dissolve failed; see local log')

def caption_alpha_track(cues,folder,fps,total_frames):
 """Render short native alpha strips, requiring neither libass nor an external font service."""
 assets=folder/'caption-strips';assets.mkdir(exist_ok=True)
 blank=assets/'blank.png';Image.new('RGBA',(825,180),(0,0,0,0)).save(blank)
 schedule=[];cursor=0
 for index,(start,end,text) in enumerate(cues):
  first=max(cursor,round(start*fps));last=min(total_frames,max(first+1,round(end*fps)))
  if first>cursor:schedule.append((blank,first-cursor))
  if last<=first:continue
  strip=Image.new('RGBA',(825,180),(0,0,0,0));draw=ImageDraw.Draw(strip);face=font(48,True);lines=text.splitlines()
  if len(lines)>2:raise ValueError('Portrait open captions must fit two lines')
  y=round((180-len(lines)*60)/2)
  for line in lines:
   width=draw.textlength(line,font=face)
   if width>805:raise ValueError('Portrait caption exceeds horizontal safe area')
   draw.text((round((825-width)/2),y),line,font=face,fill=IVORY,stroke_width=4,stroke_fill=DARK);y+=60
  path=assets/f'{index+1:04d}.png';strip.save(path);schedule.append((path,last-first));cursor=last
 if cursor<total_frames:schedule.append((blank,total_frames-cursor))
 listing=folder/'caption-strips-concat.txt';listing.write_text(''.join(f"file '{path}'\noption framerate {fps}\nduration {count/fps:.9f}\n" for path,count in schedule)+f"file '{blank}'\noption framerate {fps}\n")
 movie=folder/'caption-alpha.mov'
 run(['ffmpeg','-hide_banner','-loglevel','error','-nostdin','-y','-f','concat','-safe','0','-i',listing,'-vf',f'fps={fps}','-frames:v',total_frames,'-c:v','qtrle','-pix_fmt','argb','-an',movie],folder/'logs/caption-alpha.log')
 return movie

def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--script',type=Path,required=True);ap.add_argument('--output-dir',type=Path,default=BASE/'output');ap.add_argument('--voice-dir',type=Path,default=BASE/'voice');ap.add_argument('--preview-only',action='store_true');ap.add_argument('--preview-seconds',type=float,default=20);ap.add_argument('--frames-only',action='store_true');ap.add_argument('--fps',type=int,default=24);ap.add_argument('--preview-audio',type=Path);ap.add_argument('--cinematic',action='store_true',help='full-bleed studio imagery, moving light and real product close-ups');ap.add_argument('--test-fixture',action='store_true',help='mark an offline synthetic-WAV integration fixture; never a release deliverable')
 args=ap.parse_args()
 if not 1<=args.fps<=60 or not 3<=args.preview_seconds<=120:ap.error('fps1..60 and preview-seconds3..120 required')
 if args.preview_audio and not args.preview_only:ap.error('preview-audio is only for a labeled preview')
 if not args.preview_only and not args.frames_only and args.preview_audio:ap.error('Final films use per-scene supplied WAV files')
 script=args.script.resolve();doc=load_script(script);name=script.stem;portrait=doc.get('format')=='9:16';size=(1080,1920) if portrait else (1920,1080);w,h=size
 folder=args.output_dir.resolve()/name;folder.mkdir(parents=True,exist_ok=True)
 for x in ('frames','clips','logs'):(folder/x).mkdir(exist_ok=True)
 art=Art(size,args.preview_only and not args.preview_audio,args.cinematic,args.test_fixture);manifest={'schema_version':4,'title':doc['title'],'script':str(script),'script_sha256':sha(script),'resolution':list(size),'fps':args.fps,'preview':args.preview_only,'cinematic':args.cinematic,'test_fixture':args.test_fixture,'status':'rendering','scenes':[],'shots':[],'warnings':[]}
 offset=0.;clips=[];clip_specs=[];frames=[];audio_sections=[];captions=[];open_cues=[];frame_budget=round(args.preview_seconds*args.fps) if args.preview_only else None
 if args.cinematic and not args.frames_only:
  lw=round(w*.28);light=Image.new('RGBA',(lw,h),(0,0,0,0));ld=ImageDraw.Draw(light)
  for lx in range(lw):ld.line((lx,0,lx,h),fill=(130,230,200,round(24*math.sin(math.pi*lx/max(1,lw-1))**2)))
  lightpath=folder/'frames/cinematic-light.png';light.save(lightpath,compress_level=2)
 for si,scene in enumerate(doc['scenes']):
  if args.preview_only:
   samples=None;scene_frames=max(len(scene['shots']),round(max(8,len(scene['narration'].split())/140*60)*args.fps))
  elif args.frames_only:samples=None;scene_frames=len(scene['shots'])*args.fps*6
  else:
   audio=args.voice_dir.resolve()/name/(scene['id']+'.wav')
   if not audio.is_file():raise ValueError(f'Missing supplied Fish narration WAV: {audio}')
   sidecar=audio.with_suffix('.fish.json')
   if not sidecar.is_file():raise ValueError('Fish narration provenance sidecar is missing')
   voice_meta=json.loads(sidecar.read_text())
   if bool(voice_meta.get('fixture'))!=args.test_fixture:raise ValueError('Synthetic audio fixtures require explicit test-fixture mode; release narration must be real')
   if voice_meta.get('provider')!='Fish Audio' or voice_meta.get('wav_sha256')!=sha(audio) or voice_meta.get('narration_sha256')!=hashlib.sha256(scene['narration'].encode()).hexdigest():raise ValueError('Narration does not match the reviewed scene or its Fish audio hash')
   if not args.test_fixture and (voice_meta.get('brand_pronunciation')!='Sinap Cores' or voice_meta.get('delivery_profile') not in {'punchy','cinematic'}):raise ValueError('V4 requires fresh directed narration with the Sinap Cores pronunciation; V3 recordings are not a substitute')
   voice_identity={key:voice_meta.get(key) for key in ('provider','model','voice_id','brand_pronunciation','delivery_profile')}
   if manifest.get('voice') and manifest['voice']!=voice_identity:raise ValueError('A film must use one selected voice/model throughout')
   manifest['voice']=voice_identity
   with wave.open(str(audio),'rb') as source:
    if (source.getnchannels(),source.getsampwidth(),source.getframerate())!=(1,2,48000):raise ValueError('Narration must be48kHzmonoPCM16WAV')
    samples=source.readframes(source.getnframes());duration=len(samples)/96000
   scene_frames=math.ceil((duration+float(doc.get('scene_gap_seconds',.1)))*args.fps)
   gap_samples=round(scene_frames/args.fps*48000)-len(samples)//2
   audio_sections.append(samples+b'\0\0'*gap_samples)
  if frame_budget is not None:scene_frames=min(scene_frames,frame_budget-round(offset*args.fps))
  if scene_frames<=0:break
  weights=[float(s.get('weight',1)) for s in scene['shots']];alloc=[];previous=0
  for index,weight in enumerate(weights):
   boundary=round(scene_frames*sum(weights[:index+1])/sum(weights));alloc.append(boundary-previous);previous=boundary
  scene_start=offset
  for sj,(shot,nframes) in enumerate(zip(scene['shots'],alloc)):
   if nframes<=0:continue
   ident=f'{si+1:02d}-{scene["id"]}-{sj+1:02d}';bg,fg,frame=art.paint(shot,folder/'frames',ident);frames.append(frame);seconds=nframes/args.fps
   item={'id':ident,'kind':shot['kind'],'headline':shot.get('headline'),'start_seconds':round(offset,6),'duration_seconds':seconds,'frame':str(frame),'frame_sha256':sha(frame),'source_path':shot.get('source_path'),'capture_label':shot.get('capture_label')}
   if args.cinematic:
    macro=ASSET_ROOT/'cinematic-server-macro.png';selected=macro if macro.exists() and shot['kind'] not in {'hero','cta'} and (sj+1)%2==0 else ASSET_ROOT/('cinematic-server-portrait.png' if portrait else 'cinematic-server-landscape.png')
    item['studio_background']=str(selected);item['studio_background_sha256']=sha(selected)
   if not args.frames_only:
    clip=folder/'clips'/(ident+'.mp4');denom=max(1,nframes-1)
    reserve=min(round(.20*args.fps),nframes-1) if args.cinematic else 0;body_frames=nframes-reserve
    zoom=.055 if args.cinematic else .018
    filt=f"[0:v]zoompan=z='1+{zoom}*min(on/{denom},1)':x='(iw-iw/zoom)*(0.35+0.25*on/{denom})':y='ih/2-ih/zoom/2':d=1:s={w}x{h}:fps={args.fps}[bg];"
    cmd=['ffmpeg','-hide_banner','-loglevel','error','-nostdin','-y','-threads','2','-filter_complex_threads','2','-loop','1','-framerate',args.fps,'-i',bg,'-loop','1','-framerate',args.fps,'-i',fg]
    if args.cinematic:
     cmd+=['-loop','1','-framerate',args.fps,'-i',lightpath];filt+=f"[bg][2:v]overlay=x='-overlay_w+(main_w+overlay_w)*t/{max(seconds,.1)}':y=0:shortest=1[lit];[lit][1:v]overlay=x=0:y=0:shortest=1,format=yuv420p[v]"
    else:filt+="[bg][1:v]overlay=x=0:y='if(lt(t,0.24),28*pow(1-t/0.24,3),0)':shortest=1,format=yuv420p[v]"
    cmd+=['-filter_complex',filt,'-map','[v]','-an','-frames:v',body_frames,'-c:v','libx264','-preset','veryfast','-crf','20','-threads','2','-movflags','+faststart',clip]
    run(cmd,folder/'logs'/(ident+'.log'),max(180,seconds*10))
    clips.append(clip);clip_specs.append({'clip':clip,'frame':frame,'body_frames':body_frames,'reserve':reserve});item['clip']=str(clip)
   manifest['shots'].append(item);offset+=seconds
  actual=offset-scene_start;scene_item={'id':scene['id'],'title':scene['title'],'start_seconds':round(scene_start,6),'end_seconds':round(offset,6),'duration_seconds':actual,'narration':scene['narration']}
  if not args.preview_only and not args.frames_only:scene_item.update({'audio':str(audio),'audio_sha256':sha(audio),'audio_duration_seconds':duration,'narration_sha256':hashlib.sha256(scene['narration'].encode()).hexdigest()})
  manifest['scenes'].append(scene_item)
  if not args.preview_only and not args.frames_only:
   chunks=portrait_caption_chunks(scene['narration']) if portrait else cue_text(scene['narration'],76);cursor=scene_start;letters=sum(len(c) for c in chunks)
   for chunk in chunks:
    end=cursor+duration*len(chunk)/max(letters,1);wrapped=chunk if portrait else '\n'.join(textwrap.wrap(chunk,44));captions.append(f'{len(captions)+1}\n{clock(cursor)} --> {clock(end)}\n'+wrapped+'\n');open_cues.append((cursor,end,wrapped));cursor=end
  print(f'{name}: scene {si+1}/{len(doc["scenes"])} ready',flush=True)
  if args.preview_only and offset>=args.preview_seconds-.01:break
 manifest['warnings']=art.warnings
 # Readable contact sheets are checks, not substitutes for inspecting the full frames.
 tw,th=(270,480) if portrait else (480,270);columns=4;rows=math.ceil(len(frames)/columns);sheet=Image.new('RGB',(tw*columns,(th+35)*rows),DARK);d=ImageDraw.Draw(sheet)
 for i,f in enumerate(frames):
  thumb=Image.open(f).resize((tw,th),Image.Resampling.LANCZOS);x=i%columns*tw;y=i//columns*(th+35);sheet.paste(thumb,(x,y));d.text((x+8,y+th+6),f.stem,font=font(17),fill=IVORY)
 sheet.save(folder/'contact-sheet.jpg',quality=92)
 if art.warnings:write_json(folder/'manifest.json',manifest);raise ValueError('Text overflow found; inspect manifest warnings before rendering delivery')
 if args.frames_only:
  if sha(script)!=manifest['script_sha256']:raise ValueError('Script changed during frame review')
  manifest['status']='frames_ready';write_json(folder/'manifest.json',manifest);return
 if args.cinematic:
  assembled=[]
  for index,spec in enumerate(clip_specs):
   assembled.append(spec['clip'])
   if spec['reserve']:
    transition=folder/'clips'/(spec['clip'].stem+'-dissolve.mp4');nextframe=clip_specs[index+1]['frame'] if index+1<len(clip_specs) else None
    dissolve_clip(spec['clip'],nextframe,spec['body_frames'],spec['reserve'],transition,args.fps,size,folder/'logs'/(transition.stem+'.log'));assembled.append(transition)
  clips=assembled;manifest['editing']={'camera_push':True,'foreground_parallax':True,'moving_light':True,'soft_dissolve_seconds':round(.2*args.fps)/args.fps}
 concat=folder/'video-concat.txt';concat.write_text(''.join("file 'clips/"+c.name+"'\n" for c in clips));video=folder/'video-only.mp4'
 # Absolute clip paths are generated locally, never supplied by the script.
 concat.write_text(''.join("file '"+str(c)+"'\n" for c in clips))
 run(['ffmpeg','-hide_banner','-loglevel','error','-nostdin','-y','-f','concat','-safe','0','-i',concat,'-map','0:v:0','-c:v','copy','-an','-movie_timescale','1000',video],folder/'logs/video-concat.log')
 chapters=folder/'chapters.ffmetadata';chapters.write_text(';FFMETADATA1\ntitle='+LEGACY.metadata_escape(doc['title'])+'\n'+''.join(f'[CHAPTER]\nTIMEBASE=1/1000\nSTART={round(s["start_seconds"]*1000)}\nEND={round(s["end_seconds"]*1000)}\ntitle={LEGACY.metadata_escape(s["title"])}\n' for s in manifest['scenes']))
 srt=folder/'captions.srt';srt.write_text('\n'.join(captions))
 final=folder/(name+('-STYLE-PREVIEW.mp4' if args.preview_only else '.mp4'))
 if args.preview_only:
  cmd=['ffmpeg','-hide_banner','-loglevel','error','-nostdin','-y','-i',video]
  if args.preview_audio:cmd+=['-i',args.preview_audio.resolve(),'-map','0:v:0','-map','1:a:0','-af','apad','-c:a','aac','-b:a','160k','-ar','48000']
  else:cmd+=['-map','0:v:0','-an']
  cmd+=['-t',offset,'-c:v','copy','-movie_timescale','1000','-movflags','+faststart',final]
  run(cmd,folder/'logs/preview-mux.log');manifest['status']='style_preview_voice_audition' if args.preview_audio else 'visual_style_preview_narration_pending'
 else:
  merged=folder/'narration-concat.wav'
  with wave.open(str(merged),'wb') as stream:
   stream.setnchannels(1);stream.setsampwidth(2);stream.setframerate(48000)
   for audio in audio_sections:stream.writeframesraw(audio)
  command=['ffmpeg','-hide_banner','-loglevel','error','-nostdin','-y','-threads','2','-filter_threads','2','-filter_complex_threads','2','-i',video,'-i',merged,'-i',srt,'-i',chapters]
  if portrait:
   alpha=caption_alpha_track(open_cues,folder,args.fps,round(offset*args.fps))
   command+=['-i',alpha,'-filter_complex','[0:v][4:v]overlay=80:1425:shortest=1,format=yuv420p[v]','-map','[v]','-map','1:a:0','-map','2:0','-map_metadata','3','-map_chapters','3','-c:v','libx264','-preset','veryfast','-crf','20','-threads','2'];manifest['portrait_open_captions']=True
  else:command+=['-map','0:v:0','-map','1:a:0','-map','2:0','-map_metadata','3','-map_chapters','3','-c:v','copy']
  command+=['-c:a','aac','-b:a','160k','-ar','48000','-ac','2','-c:s','mov_text','-metadata:s:s:0','language=eng','-movie_timescale','1000','-movflags','+faststart',final]
  run(command,folder/'logs/final-mux.log')
  manifest['status']='test_fixture_only' if args.test_fixture else 'rendered_requires_final_audio_mastering';manifest['captions']=str(srt);manifest['chapters']=str(chapters)
  manifest['chapter_validation']=LEGACY.validate_chapters(final,manifest['scenes'],folder/'logs')
 info=LEGACY.probe(final);v=next(s for s in info['streams'] if s['codec_type']=='video');assert (v['codec_name'],v['width'],v['height'])==('h264',w,h)
 run(['ffmpeg','-hide_banner','-loglevel','warning','-nostdin','-threads','2','-i',final,'-map','0:v:0','-map','0:a:0?','-f','null','-'],folder/'logs/full-decode.log')
 if (folder/'logs/full-decode.log').read_text().strip():raise ValueError('Mapped audiovisual decode emitted diagnostics')
 if sha(script)!=manifest['script_sha256']:raise ValueError('Script changed while the film was rendering; rerender the current revision')
 manifest.update({'video':str(final),'video_sha256':sha(final),'duration_seconds':info['duration_seconds'],'full_audio_video_decode':'passed','contact_sheet':str(folder/'contact-sheet.jpg')});write_json(folder/'manifest.json',manifest);print(str(final),flush=True)

if __name__=='__main__':
 try:main()
 except (OSError,ValueError,RuntimeError,AssertionError,subprocess.TimeoutExpired) as error:raise SystemExit(f'Render failed: {type(error).__name__}: {error}')
