#!/usr/bin/env python3
"""R41 persistent observe-only scheduler, reusing the qualified Dell collector.
No Kubernetes/OSM mutations, autonomous recovery, live audit pruning or reboot.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

ROOT=Path('/home/administrator/rajdeep/dell-fresh-installer')
HOME=Path.home()
NAME='l3-assurance-canary-v1'
SERVICE=NAME+'.service'; TIMER=NAME+'.timer'
STATE=HOME/'.local/state'/NAME
RUNTIME=ROOT/'.runtime'; JOURNAL=RUNTIME/'assurance.sqlite'
ORIGINAL=HOME/'.local/libexec'/(NAME+'.py')
LAUNCHER=HOME/'.local/libexec/r41-permanent-monitor.py'
UNITS=HOME/'.config/systemd/user'
DROP=UNITS/(SERVICE+'.d')
NORMAL=DROP/'90-r41-normal.conf'; OVERRIDE=DROP/'95-r41-permanent.conf'
AUTH=STATE/'permanent.json'; STOP=STATE/'STOP'; LATCH=STATE/'PERMANENT_STOP'
STATUS=STATE/'permanent-latest.json'; BACKUPS=STATE/'permanent-backups'
MANIFEST=HOME/'rajdeep/r41-qualified-github-sync/docs/layer3/R41_QUALIFIED_SOURCE_SHA256.json'
BASE_COMMIT='4014cf4f3fddb48813262293696aba5fb9694948'
MANIFEST_BLOB='0a70c2f8f92d467edbc90f53020a63847c9ec6c8'
ORIGINAL_SHA='dd20a98938f67bc1a3e3670cd78c58c8411e915abcef20c298595c6ad3821a3c'
ENDPOINT='http://10.108.32.40:9093'
GIB=1024**3; WARN=256*1024**2; HARD=GIB; MIN_FREE=10*GIB
GOV={'mode':'OBSERVE_ONLY','emergency_stop':False}
ADMISSION={'mode':'NORMAL','accepted':3,'rejected':0,'execution_allowed':False,'recovery_executor':'DISABLED'}
NORMAL_BYTES=b'[Service]\nEnvironment=R41_COLLECTOR_NORMAL=1\nEnvironment=R41_COLLECTOR_PERSIST_TRIAL=0\nEnvironment=R41_COLLECTOR_SHADOW=0\n'
SNAPSHOT=re.compile(r'snapshot-\d{8}T\d{6}Z\Z')

class SafetyError(RuntimeError): pass

def require(condition, code):
    if not condition: raise SafetyError(code)

def sha(data): return hashlib.sha256(data).hexdigest()
def file_sha(path):
    with path.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def safe(path, *, directory=False, private=False):
    require(not path.is_symlink() and (path.is_dir() if directory else path.is_file()),'UNSAFE_PATH:'+path.name)
    st=path.stat()
    require(st.st_uid==os.getuid() and not st.st_mode & (0o077 if private else 0o022),'UNSAFE_OWNER_MODE:'+path.name)
    if not directory: require(st.st_nlink==1,'UNSAFE_HARDLINK:'+path.name)
    return path

def atomic(path,data):
    require(not path.is_symlink(),'SYMLINK_TARGET')
    fd,tmp=tempfile.mkstemp(prefix='.r41-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
        dfd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def put(path,value): atomic(path,(json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+'\n').encode())
def read(path): return json.loads(safe(path,private=True).read_bytes())

def systemctl(*args,check=True):
    result=subprocess.run(['systemctl','--user','--no-pager',*args],capture_output=True,text=True,timeout=125)
    if check: require(result.returncode==0,'SYSTEMCTL_FAILED:'+args[0])
    return result.stdout.strip()

def quiesce():
    systemctl('stop',TIMER)
    deadline=time.monotonic()+120
    while systemctl('is-active',SERVICE,check=False) not in ('inactive','failed'):
        require(time.monotonic()<deadline,'SERVICE_DID_NOT_QUIESCE')
        time.sleep(1)

def original_namespace():
    raw=safe(ORIGINAL).read_bytes(); require(sha(raw)==ORIGINAL_SHA,'ORIGINAL_LAUNCHER_DRIFT')
    ns={'__name__':'r41_reviewed_canary','__file__':str(ORIGINAL)}
    exec(compile(raw,str(ORIGINAL),'exec'),ns)
    require(ns['REPO']==ROOT and ns['ENDPOINT']==ENDPOINT,'ORIGINAL_BINDING_DRIFT')
    return ns

def verify_manifest(raw):
    require(hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==MANIFEST_BLOB,'QUALIFIED_MANIFEST_DRIFT')
    pins=json.loads(raw); require(len(pins)==204,'PIN_COUNT')
    for name,expected in pins.items():
        p=ROOT/name
        require(p.resolve().is_relative_to(ROOT) and p.resolve()==p and p.is_file(),'PIN_PATH:'+name)
        require(file_sha(p)==expected,'SOURCE_DRIFT:'+name)
    return pins

def load_config():
    sys.path[:0]=[str(ROOT/'scripts'),str(ROOT/'ran-selector'),str(ROOT)]
    os.environ['PYTHONPATH']=os.pathsep.join((str(ROOT/'scripts'),str(ROOT/'ran-selector'),str(ROOT)))
    os.environ['P0_RUNTIME_CONFIG']=str(RUNTIME/'dashboard-service.json')
    os.environ.update(R41_COLLECTOR_NORMAL='1',R41_COLLECTOR_PERSIST_TRIAL='0',R41_COLLECTOR_SHADOW='0')
    os.environ.pop('R41_HISTORICAL_F1_HANDOFF',None)
    from runtime_config import load_config as loader
    cfg=loader(require=('kubernetes','osm'))
    require(Path(cfg['REPO_ROOT'])==ROOT and Path(cfg['RUNTIME_DIR'])==RUNTIME,'RUNTIME_BINDING_DRIFT')
    return cfg

def capacity(journal=JOURNAL, backup_dir=STATE):
    safe(journal); total=0
    for suffix in ('','-wal','-shm','-journal'):
        p=Path(str(journal)+suffix)
        if p.exists() or p.is_symlink(): total+=safe(p).stat().st_size
    require(total<HARD,'JOURNAL_HARD_LIMIT')
    require(shutil.disk_usage(journal.parent).free>=MIN_FREE,'RUNTIME_DISK_FLOOR')
    require(shutil.disk_usage(backup_dir).free>=MIN_FREE,'BACKUP_DISK_FLOOR')
    return {'journal_bytes':total,'warning':total>=WARN}

def verify_journal(store, journal=JOURNAL):
    with store.read() as db:
        require(db.execute('PRAGMA quick_check').fetchone()[0]=='ok','SQLITE_INTEGRITY')
        require(store.get(db,'control','governance',None)==GOV,'GOVERNANCE_BLOCKED')
        require(not store.all(db,'execution'),'EXECUTION_RECORD_PRESENT')
        require(all(a.get('execution_status')=='DISABLED' for a in store.all(db,'action')),'EXECUTOR_NOT_DISABLED')
    require(store.verify_audit(),'AUDIT_INTEGRITY')

def classify(report):
    require(report.get('mode')=='OBSERVE_ONLY' and report.get('executor')=='DISABLED','SCHEDULER_GOVERNANCE')
    if report.get('status')=='SKIPPED_PRESSURE': return 'SKIPPED_PRESSURE'
    cycles=report.get('cycles',[])
    require(len(cycles)==1,'SCHEDULER_CYCLE_MISSING')
    c=cycles[0]; r=c.get('process',{}).get('r41_collection',{}); a=r.get('admission',{})
    require(isinstance(a,dict) and a.get('mode')=='NORMAL' and a.get('execution_allowed') is False and a.get('recovery_executor')=='DISABLED','ADMISSION_GOVERNANCE')
    if report.get('status')=='SUCCESS' and c.get('status')=='LIVE':
        require(r.get('status')=='SAMPLED' and a==ADMISSION,'FALSE_SUCCESS')
        return 'COMPLETE'
    if report.get('status')=='FAILED' and c.get('status')=='SOURCE_UNAVAILABLE':
        require(type(a.get('accepted')) is int and 0<=a['accepted']<=3 and type(a.get('rejected')) is int and a['rejected']>=0,'ADMISSION_COUNTS_INVALID')
        return 'DEGRADED'
    raise SafetyError('UNQUALIFIED_PROCESS_FAILURE')

def snapshot_metadata(folder):
    safe(folder,directory=True,private=True)
    require(SNAPSHOT.fullmatch(folder.name) is not None,'BACKUP_NAME')
    require({p.name for p in folder.iterdir()}=={'assurance.sqlite','receipt.json'},'BACKUP_CONTENTS')
    p=safe(folder/'assurance.sqlite',private=True); d=read(folder/'receipt.json')
    require(d.get('schema')==1 and d.get('audit_verified') is True and d.get('bytes')==p.stat().st_size and type(d.get('created_at')) in (float,int) and 0<d['created_at']<=time.time()+5,'BACKUP_METADATA')
    require(re.fullmatch('[0-9a-f]{64}',d.get('sha256','')) is not None,'BACKUP_HASH_FORMAT')
    return d

def snapshots(directory):
    return sorted((p for p in directory.iterdir() if SNAPSHOT.fullmatch(p.name)), key=lambda p:p.name)

def daily_backup(store_class, journal=JOURNAL, directory=BACKUPS):
    directory.mkdir(mode=0o700,exist_ok=True); safe(directory,directory=True,private=True)
    old=snapshots(directory)
    if old:
        latest=snapshot_metadata(old[-1])
        if time.time()-latest['created_at']<86400: return {'status':'NOT_DUE','latest':old[-1].name}
    require(shutil.disk_usage(directory).free>=MIN_FREE+journal.stat().st_size,'BACKUP_CAPACITY')
    started=time.monotonic(); stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    final=directory/('snapshot-'+stamp); require(not final.exists() and not final.is_symlink(),'BACKUP_COLLISION')
    tmp=Path(tempfile.mkdtemp(prefix='.pending-',dir=directory)); dest=tmp/'assurance.sqlite'
    try:
        def progress(status,remaining,total):
            require(time.monotonic()-started<20,'BACKUP_DEADLINE')
        with sqlite3.connect(journal.as_uri()+'?mode=ro',uri=True,timeout=3) as src:
            with sqlite3.connect(dest) as dst: src.backup(dst,pages=256,progress=progress,sleep=.05)
        os.chmod(dest,0o600)
        with sqlite3.connect(dest.as_uri()+'?mode=ro',uri=True) as db:
            require(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok','BACKUP_SQLITE_INTEGRITY')
            head=db.execute('SELECT seq,hash FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
        require(head is not None and store_class(dest).verify_audit(),'BACKUP_AUDIT_INTEGRITY')
        d={'schema':1,'created_at':time.time(),'bytes':dest.stat().st_size,'sha256':file_sha(dest),'head_sequence':head[0],'head_hash':head[1],'audit_verified':True}
        with dest.open('rb') as f: os.fsync(f.fileno())
        put(tmp/'receipt.json',d); os.rename(tmp,final)
        dfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        if tmp.exists():
            # Only files created by this invocation; never touch prior snapshots.
            for p in (dest,tmp/'receipt.json'):
                if p.is_file() and not p.is_symlink(): p.unlink()
            if not any(tmp.iterdir()): tmp.rmdir()
    # Retention is confined to this new backup directory, not manual backups.
    for p in snapshots(directory)[:-7]:
        meta=snapshot_metadata(p)
        require(file_sha(p/'assurance.sqlite')==meta['sha256'],'OLD_BACKUP_HASH_MISMATCH')
        with sqlite3.connect((final/'assurance.sqlite').as_uri()+'?mode=ro',uri=True) as db:
            ancestor=db.execute('SELECT hash FROM audit WHERE seq=?',(meta['head_sequence'],)).fetchone()
            require(ancestor is not None and ancestor[0]==meta['head_hash'],'OLD_BACKUP_AUDIT_NOT_PRESERVED')
        (p/'assurance.sqlite').unlink(); (p/'receipt.json').unlink(); p.rmdir()
    return {'status':'VERIFIED','snapshot':final.name,**d}

def authorization():
    d=read(AUTH)
    require(d=={'schema':1,'purpose':'PERSISTENT_OBSERVE_ONLY_RESEARCH','repo':str(ROOT),'endpoint':ENDPOINT,'base_commit':BASE_COMMIT,'executor':'DISABLED'},'AUTHORIZATION_INVALID')
    require(not STOP.exists() and not STOP.is_symlink() and not LATCH.exists() and not LATCH.is_symlink(),'OPERATOR_OR_SAFETY_STOP')
    return d

def tick():
    result={'at':time.time(),'status':'STOPPED_SAFETY','governance':'OBSERVE_ONLY','recovery_executor':'DISABLED'}
    try:
        authorization(); verify_manifest(safe(STATE/'qualified-source.json',private=True).read_bytes())
        cfg=load_config()
        from assurance.store import Store
        from assurance.scheduled import activate
        from assurance.locking import exclusive
        resource.setrlimit(resource.RLIMIT_CPU,(30,30))
        with exclusive(STATE/'.r41-permanent.lock'):
            result['capacity']=capacity(); store=Store(JOURNAL); verify_journal(store)
            report=activate(cfg,ENDPOINT)
            result['collection_status']=classify(report)
            verify_journal(store); result['capacity']=capacity()
            result['backup']={'status':'DEFERRED_PRESSURE'} if result['collection_status']=='SKIPPED_PRESSURE' else daily_backup(Store)
            authorization(); result['status']=result['collection_status']
            result['audit_verified']=True; result['finished_at']=time.time()
            put(STATUS,result)
        print(json.dumps(result,sort_keys=True),flush=True); return 0
    except Exception as error:
        result['status']='STOPPED_SAFETY'
        result['reason']=str(error) if isinstance(error,SafetyError) else type(error).__name__
        result['finished_at']=time.time()
        try: put(LATCH,{'at':time.time(),'reason':result['reason']}); put(STATUS,result)
        except Exception: pass
        try: systemctl('disable','--now',TIMER)
        except Exception: pass
        print(json.dumps(result,sort_keys=True),flush=True); return 1

def install():
    require(os.geteuid()!=0 and Path.cwd()==ROOT,'RUN_FROM_DELL_REPO_AS_USER')
    safe(STATE,directory=True,private=True); safe(DROP,directory=True)
    ns=original_namespace()
    for name,content in zip((SERVICE,TIMER),ns['render_units']()):
        require(safe(UNITS/name).read_bytes()==content.encode(),'BASE_UNIT_DRIFT')
        require(systemctl('show',name,'-p','FragmentPath','--value')==str(UNITS/name),'UNIT_PATH_DRIFT')
    require(safe(NORMAL).read_bytes()==NORMAL_BYTES,'NORMAL_OVERRIDE_DRIFT')
    require(systemctl('show',SERVICE,'-p','DropInPaths','--value')==str(NORMAL),'UNEXPECTED_SERVICE_OVERRIDE')
    require(not systemctl('show',TIMER,'-p','DropInPaths','--value'),'UNEXPECTED_TIMER_OVERRIDE')
    for p in (AUTH,OVERRIDE,LAUNCHER,LATCH,STOP,STATE/'qualified-source.json'):
        require(not p.exists() and not p.is_symlink(),'EXISTING_STATE:'+p.name)
    raw=safe(MANIFEST).read_bytes(); verify_manifest(raw)
    load_config(); from assurance.store import Store
    capacity(); verify_journal(Store(JOURNAL))
    quiesce()
    created=[]
    try:
        atomic(LAUNCHER,Path(__file__).read_bytes()); created.append(LAUNCHER)
        atomic(STATE/'qualified-source.json',raw); created.append(STATE/'qualified-source.json')
        put(AUTH,{'schema':1,'purpose':'PERSISTENT_OBSERVE_ONLY_RESEARCH','repo':str(ROOT),'endpoint':ENDPOINT,'base_commit':BASE_COMMIT,'executor':'DISABLED'}); created.append(AUTH)
        atomic(OVERRIDE,(f'[Unit]\nConditionPathExists={AUTH}\n[Service]\nExecStart=\nExecStart=/usr/bin/python3 -B {LAUNCHER} --tick\n').encode()); created.append(OVERRIDE)
        systemctl('daemon-reload'); systemctl('reset-failed',SERVICE,check=False)
        started=time.time(); systemctl('start',SERVICE)
        d=read(STATUS); require(d.get('at',0)>=started and d.get('status')=='COMPLETE' and d.get('backup',{}).get('status')=='VERIFIED','FIRST_PERMANENT_TICK_NOT_QUALIFIED')
        print('R41_PERMANENT_MANUAL_TICK=PASS',flush=True)
        previous=systemctl('show',TIMER,'-p','LastTriggerUSecMonotonic','--value')
        started=time.time(); systemctl('enable','--now',TIMER)
        deadline=time.monotonic()+180
        while time.monotonic()<deadline:
            require(systemctl('is-active',TIMER,check=False)=='active','TIMER_STOPPED')
            d=read(STATUS)
            if d.get('at',0)>=started and systemctl('show',TIMER,'-p','LastTriggerUSecMonotonic','--value')!=previous:
                require(d.get('status')=='COMPLETE','AUTOMATIC_TICK_NOT_COMPLETE')
                print(json.dumps({'status':'R41_PERMANENT_SCHEDULER_PASS','timer':'active','backup':d.get('backup'),'recovery_executor':'DISABLED','reboot_persistence':'NOT_QUALIFIED'},indent=2),flush=True)
                return
            time.sleep(2)
        raise SafetyError('AUTOMATIC_TICK_TIMEOUT')
    except BaseException:
        systemctl('disable','--now',TIMER,check=False); quiesce()
        # Preserve evidence and any safety latch; only undo new activation files.
        for p in reversed(created):
            if p.is_file() and not p.is_symlink(): p.unlink()
        systemctl('daemon-reload')
        print('MIGRATION_ROLLBACK; OLD_TIMER_STOPPED; JOURNAL_PRESERVED',flush=True)
        raise

class Tests(unittest.TestCase):
    def report(self,status='SUCCESS',cycle='LIVE',admission=None,shadow='SAMPLED'):
        return {'mode':'OBSERVE_ONLY','executor':'DISABLED','status':status,'cycles':[{'status':cycle,'process':{'r41_collection':{'status':shadow,'admission':dict(ADMISSION if admission is None else admission)}}}]}
    def test_complete(self): self.assertEqual(classify(self.report()),'COMPLETE')
    def test_partial(self): self.assertEqual(classify(self.report('FAILED','SOURCE_UNAVAILABLE',dict(ADMISSION,accepted=1),'SOURCE_UNAVAILABLE')),'DEGRADED')
    def test_false_success(self):
        with self.assertRaises(SafetyError): classify(self.report(admission=dict(ADMISSION,accepted=1)))
    def test_execution(self):
        with self.assertRaises(SafetyError): classify(self.report('FAILED','SOURCE_UNAVAILABLE',dict(ADMISSION,execution_allowed=True)))
    def test_process_failure(self):
        with self.assertRaises(SafetyError): classify(self.report('FAILED','BOUNDED_PROCESS_FAILED'))
    def test_pressure(self): self.assertEqual(classify({'mode':'OBSERVE_ONLY','executor':'DISABLED','status':'SKIPPED_PRESSURE'}),'SKIPPED_PRESSURE')
    def test_atomic(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'x'; put(p,{'x':1}); self.assertEqual(read(p),{'x':1}); self.assertEqual(p.stat().st_mode&0o777,0o600)
    def test_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'x'; put(p,{}); q=Path(d)/'y'; q.symlink_to(p)
            with self.assertRaises(SafetyError): read(q)
    def test_backup(self):
        class FakeStore:
            def __init__(self,p): self.p=p
            def verify_audit(self): return True
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'live.sqlite'; directory=Path(d)/'backups'
            with sqlite3.connect(p) as db:
                db.execute('CREATE TABLE audit(seq INTEGER,hash TEXT)'); db.execute("INSERT INTO audit VALUES(1,'abc')")
            with patch(__name__+'.MIN_FREE',0):
                result=daily_backup(FakeStore,p,directory); self.assertEqual(result['status'],'VERIFIED')
                self.assertEqual(daily_backup(FakeStore,p,directory)['status'],'NOT_DUE')
                meta=snapshot_metadata(snapshots(directory)[0]); self.assertEqual(meta['head_sequence'],1)
                self.assertEqual(file_sha(snapshots(directory)[0]/'assurance.sqlite'),meta['sha256'])
    def test_bad_counts(self):
        with self.assertRaises(SafetyError): classify(self.report('FAILED','SOURCE_UNAVAILABLE',dict(ADMISSION,accepted=-1)))
    def test_governance(self):
        r=self.report(); r['executor']='ENABLED'
        with self.assertRaises(SafetyError): classify(r)
    def test_capacity(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'db'; p.write_bytes(b'x')
            with patch(__name__+'.MIN_FREE',0),patch(__name__+'.HARD',1):
                with self.assertRaises(SafetyError): capacity(p,Path(d))

if __name__=='__main__':
    os.umask(0o077)
    ap=argparse.ArgumentParser(description=__doc__); group=ap.add_mutually_exclusive_group(required=True)
    group.add_argument('--self-test',action='store_true'); group.add_argument('--tick',action='store_true'); group.add_argument('--install',choices=['ENABLE_PERSISTENT_OBSERVE_ONLY'])
    args=ap.parse_args()
    if args.self_test: raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful())
    if args.tick: raise SystemExit(tick())
    install()
