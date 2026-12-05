#!/usr/bin/env python3
"""Package selected Sentinel targets from the exact validated source revision.

Only explicit public project files enter archives. Runtime state, credentials,
media, Cargo caches and build directories are excluded.
"""
from pathlib import Path
import argparse, gzip, hashlib, json, re, shutil, struct, subprocess, tarfile, tempfile

ROOT=Path(__file__).resolve().parents[1]
BINARIES=('sentineld','sentinelctl','sentinel-enforcer')
TARGETS={'linux-x86_64':62,'linux-aarch64':183,'macos-arm64':'arm64'}
PUBLIC=('Cargo.toml','Cargo.lock','README.md','LICENSE','deny.toml','.github','config','deploy','docs','scripts','crates','tests')

def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def git(*args):
    return subprocess.check_output(['git',*args],cwd=ROOT)
def public_files():
    # An ignored operational receipt or a new credential under docs/ is not public
    # source. Only committed, explicitly selected project paths enter downloads.
    result=[]
    for raw in git('ls-files','-z','--',*PUBLIC).split(b'\0'):
        if not raw:continue
        relative=Path(raw.decode())
        if relative.is_absolute() or '..' in relative.parts:raise ValueError('Unsafe tracked source path')
        f=ROOT/relative
        if not f.is_file() or f.is_symlink():raise ValueError(f'Not a regular source file: {relative}')
        result.append(f)
    return sorted(set(result))
def source_description():
    # Refuse to bind a package to HEAD while copying modified working-tree bytes.
    if git('status','--porcelain','--untracked-files=no','--',*PUBLIC).strip():
        raise ValueError('Commit release source changes before packaging')
    files=public_files()
    names={f.relative_to(ROOT).as_posix() for f in files}
    for name in ('Cargo.toml','Cargo.lock','LICENSE','tests/test_ai_evaluation.py','tests/fixtures/ai-triage-corpus.json'):
        if name not in names:raise ValueError(f'Required release source missing: {name}')
    manifest=[{'path':f.relative_to(ROOT).as_posix(),'sha256':sha(f),'executable':bool(f.stat().st_mode&0o111)} for f in files]
    digest=hashlib.sha256(json.dumps(manifest,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return {'commit':git('rev-parse','HEAD').decode().strip(),'tree':git('rev-parse','HEAD^{tree}').decode().strip(),'sha256':digest,'file_count':len(files)}
def validate_source(proof,version,source):
    if proof.get('passed') is not True:raise ValueError('Validation has not passed')
    if proof.get('version')!=version:raise ValueError('Validation version differs from release version')
    if proof.get('source')!=source:raise ValueError('Validation source differs from the committed release source')
def inspect_binary(path,target):
    data=path.read_bytes()
    if target.startswith('linux-'):
        if data[:6]!=b'\x7fELF\x02\x01' or struct.unpack('<H',data[18:20])[0]!=TARGETS[target]:raise ValueError(f'{target}: wrong ELF architecture for {path.name}')
        symbols=sorted({v.decode() for v in re.findall(rb'GLIBC_(\d+\.\d+(?:\.\d+)?)',data)},key=lambda s:tuple(map(int,s.split('.'))))
        if symbols and tuple(map(int,symbols[-1].split('.')))>(2,35):raise ValueError(f'{target}/{path.name}: exceeds glibc2.35 baseline')
        return {'format':'ELF64 little-endian','machine':TARGETS[target],'highest_glibc_symbol':symbols[-1] if symbols else None}
    if data[:4]!=b'\xcf\xfa\xed\xfe' or struct.unpack('<I',data[4:8])[0]!=0x0100000c:raise ValueError(f'{target}: wrong Mach-O architecture for {path.name}')
    return {'format':'Mach-O 64-bit','machine':'arm64'}
def checksum_tree(folder):
    (folder/'SHA256SUMS').write_text(''.join(f'{sha(f)}  {f.relative_to(folder).as_posix()}\n' for f in sorted(folder.rglob('*')) if f.is_file() and f.name!='SHA256SUMS'))
def archive(folder,path):
    temporary=path.with_suffix(path.suffix+'.new')
    with temporary.open('wb') as raw,gzip.GzipFile(filename='',mode='wb',fileobj=raw,mtime=0) as zipped,tarfile.open(mode='w',fileobj=zipped) as output:
        for f in [folder,*sorted(folder.rglob('*'))]:
            info=output.gettarinfo(str(f),arcname=str(f.relative_to(folder.parent)));info.uid=info.gid=0;info.uname=info.gname='';info.mtime=0
            if f.is_file():
                with f.open('rb') as source:output.addfile(info,source)
            else:output.addfile(info)
    temporary.replace(path)
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifacts-dir',type=Path,help='one folder per selected target, each containing all three programs')
    parser.add_argument('--validation',type=Path,help='fresh source/version-bound JSON with matching binary SHA256 records')
    parser.add_argument('--targets',nargs='+',choices=tuple(TARGETS),default=list(TARGETS),help='targets to package; source archive is always included')
    parser.add_argument('--describe-source',action='store_true',help='print the committed release source identity before building')
    parser.add_argument('--output-dir',type=Path,default=ROOT/'dist')
    args=parser.parse_args()
    version=re.search(r'^version\s*=\s*"([^"]+)"',(ROOT/'Cargo.toml').read_text(),re.M).group(1)
    source=source_description()
    if args.describe_source:
        print(json.dumps({'version':version,'source':source},indent=2));return
    if not args.artifacts_dir or not args.validation:parser.error('--artifacts-dir and --validation are required for packaging')
    proof=json.loads(args.validation.read_text());validate_source(proof,version,source)
    targets=list(dict.fromkeys(args.targets))
    files=public_files()
    outputs=[];args.output_dir.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='sentinel-packages-') as temporary:
        work=Path(temporary)
        for target in targets:
            validated=proof.get('targets',{}).get(target,{})
            if validated.get('passed') is not True:raise ValueError(f'{target}: no successful validation')
            if validated.get('version')!=version or validated.get('source_commit')!=source['commit']:raise ValueError(f'{target}: stale build identity')
            folder=work/f'sentineld-{version}-{target}';(folder/'bin').mkdir(parents=True)
            meta={'version':version,'target':target,'source':source,'binaries':{},'validation':validated}
            for name in BINARIES:
                binary_source=args.artifacts_dir/target/name
                digest=sha(binary_source)
                if digest!=validated.get('binaries',{}).get(name):raise ValueError(f'{target}/{name}: differs from validated binary')
                info=inspect_binary(binary_source,target);meta['binaries'][name]={'sha256':digest,**info}
                shutil.copyfile(binary_source,folder/'bin'/name);(folder/'bin'/name).chmod(0o755)
            for source_file in files:
                relative=source_file.relative_to(ROOT)
                if relative.parts[0] in ('config','deploy','docs','scripts','tests'):
                    dest=folder/relative;dest.parent.mkdir(parents=True,exist_ok=True)
                    shutil.copyfile(source_file,dest);dest.chmod(0o755 if source_file.stat().st_mode&0o111 else 0o644)
            shutil.copyfile(ROOT/'README.md',folder/'README.md')
            if (ROOT/'LICENSE').is_file():shutil.copyfile(ROOT/'LICENSE',folder/'LICENSE')
            (folder/'BUILD-INFO.json').write_text(json.dumps(meta,indent=2)+'\n')
            (folder/'README.txt').write_text(f'SynapCores Sentinel {version} — {target}\n\nThree ready-to-run programs are in bin/. Verify SHA256SUMS before installation.\nSee docs/INSTALL.md for binary installation and docs/DEPLOYMENT_RUNBOOK.md for the full Linux service configuration.\nmacOS supports monitoring, discovery, reports and decoys; nftables enforcement requires Linux.\nThe first run is dry-run. Host hardening requires explicit approval.\nThe dashboard has no built-in login; keep it private and use authenticated remote access.\n')
            checksum_tree(folder);dest=args.output_dir/(folder.name+'.tar.gz');archive(folder,dest);outputs.append(dest)
        folder=work/f'sentineld-{version}-source';folder.mkdir()
        for f in files:
            dest=folder/f.relative_to(ROOT);dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(f,dest);dest.chmod(0o755 if f.stat().st_mode&0o111 else 0o644)
        (folder/'BUILD-INFO.json').write_text(json.dumps({'version':version,'source':source},indent=2)+'\n')
        checksum_tree(folder);dest=args.output_dir/(folder.name+'.tar.gz');archive(folder,dest);outputs.append(dest)
    if source_description()!=source:raise ValueError('Source changed during packaging; discard generated archives')
    all_archives=sorted(args.output_dir.glob('sentineld-*.tar.gz'))
    for f in outputs:
        f.with_name(f.name+'.sha256').write_text(f'{sha(f)}  {f.name}\n')
    (args.output_dir/'SHA256SUMS').write_text(''.join(f'{sha(f)}  {f.name}\n' for f in all_archives))
    print(json.dumps({'version':version,'source':source,'targets':targets,'archives':[{'file':f.name,'sha256':sha(f),'bytes':f.stat().st_size} for f in outputs]},indent=2))
if __name__=='__main__':main()
