#!/usr/bin/env python3
"""Install a versioned, user-owned offline KPI reader. No daemon or environment edits.

Default --check is read-only. No pip, sudo, shell, service or network operation.
"""
import argparse,hashlib,json,os,pathlib,stat,sys
ROOT=pathlib.Path(__file__).resolve().parents[2]
FILES=('scripts/assurance/__init__.py','scripts/assurance/model.py','scripts/assurance/store.py',
       'scripts/layer3/analyze_native_evidence.py','scripts/layer3/protocol_kpi.py',
       'scripts/layer3/integration_qualification.py','scripts/layer3/native_integration.py','scripts/layer3/oai_ue_launch.py')

def safe_path(path):
 for f in (path,*path.parents):
  if f.is_symlink():raise ValueError('Symlink installation path')
  if f.exists():
   s=f.stat()
   if not stat.S_ISDIR(s.st_mode) or s.st_uid not in (0,os.getuid()):raise ValueError('Unexpected installation owner/type')
   if s.st_mode&0o022 and not (s.st_uid==0 and s.st_mode&stat.S_ISVTX):raise ValueError('Writable installation ancestor')

def inputs():
 if sys.version_info<(3,10):raise RuntimeError('Python 3.10+ required')
 content={}
 for rel in FILES:
  f=ROOT/rel
  if f.is_symlink() or any(x.is_symlink() for x in f.parents):raise ValueError('Source symlink')
  with f.open('rb') as src:b=src.read(131073)
  if len(b)>131072:raise ValueError('Source bound')
  compile(b,str(f),'exec');content[rel]=b
 return content

def reconcile(prefix,*,install=False):
 prefix=pathlib.Path(prefix).expanduser().absolute();safe_path(prefix);content=inputs()
 manifest=json.dumps({'schema':1,'scope':'offline retained-native KPI analysis only','files':{k:hashlib.sha256(v).hexdigest() for k,v in content.items()}},sort_keys=True,separators=(',',':')).encode()
 digest=hashlib.sha256(manifest).hexdigest();target=prefix/digest
 launcher=('''#!/usr/bin/env -S /usr/bin/python3 -I -S
import hashlib,json,os,pathlib,stat,sys
root=pathlib.Path(__file__).parent
for p in (root,*root.parents):
 if p.is_symlink():raise RuntimeError('INSTALL_PATH_CHANGED')
 s=p.stat()
 if s.st_uid not in (0,os.getuid()) or (s.st_mode&0o022 and not (s.st_uid==0 and s.st_mode&stat.S_ISVTX)):raise RuntimeError('INSTALL_PERMISSIONS_CHANGED')
raw=(root/'manifest.json').read_bytes()
if hashlib.sha256(raw).hexdigest()!=EXPECTED:raise RuntimeError('INSTALL_MANIFEST_CHANGED')
m=json.loads(raw)
for rel,expected in m['files'].items():
 p=root/rel;s=p.lstat()
 if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode&0o077 or hashlib.sha256(p.read_bytes()).hexdigest()!=expected:raise RuntimeError('INSTALL_SOURCE_CHANGED')
if sys.argv[1:]==['--version']:
 print(json.dumps({'installation':EXPECTED,'scope':m['scope'],'python':sys.version.split()[0]}));raise SystemExit(0)
os.execv('/usr/bin/python3',['/usr/bin/python3','-I','-S','-B',str(root/'scripts/layer3/analyze_native_evidence.py')]+sys.argv[1:])
''').replace('raw=(root/',"EXPECTED="+repr(digest)+"\nraw=(root/").encode()
 expected={**content,'manifest.json':manifest,'l3-native-kpi':launcher}
 if target.exists():
  safe_path(target)
  for rel,b in expected.items():
   f=target/rel
   if f.is_symlink() or not f.is_file() or f.read_bytes()!=b or f.stat().st_mode&0o077:raise ValueError('Existing installation collision/drift')
  status='INSTALLED_VERIFIED'
 elif install:
  prefix.mkdir(parents=True,mode=0o700,exist_ok=True);safe_path(prefix);target.mkdir(mode=0o700)
  for rel,b in expected.items():
   f=target/rel;f.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
   fd=os.open(f,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o700 if rel=='l3-native-kpi' else 0o600)
   with os.fdopen(fd,'wb') as dst:dst.write(b)
  for directory in target.rglob('*'):
   if directory.is_dir():directory.chmod(0o700)
  status='INSTALLED'
 else:status='NOT_INSTALLED'
 return {'status':status,'source_manifest_sha256':digest,'path':str(target),'command':str(target/'l3-native-kpi'),'python':sys.version.split()[0],'dependencies':'Python standard library only','daemon_started':False,'shared_changes':False}

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--install',action='store_true');p.add_argument('--prefix',default=str(pathlib.Path.home()/'.local/share/l3-offline-tools'));a=p.parse_args();print(json.dumps(reconcile(a.prefix,install=a.install),indent=2))
if __name__=='__main__':main()
