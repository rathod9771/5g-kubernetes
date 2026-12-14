#!/usr/bin/env python3
"""Native DU failure / real incident / supervised rollback in disposable CI only.
No production executor, no Dell credentials, no UE restoration claim.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import tempfile

ROOT = Path(__file__).resolve().parents[2]
STAGED = ROOT / 'r41-native-planner'
NS = 'oran-srsran-live'
BRANCH = 'experiment/l3-five-native-du-20261214'
RAN = 'r41-isolated-ran'
CORE_SERVICE = 'r41-isolated-core'
FAULT_COMMAND = ['srsdu', '-c', '/r41-deliberate-missing-config.yaml']
LABELS = ('qualification-nrf', 'qualification-amf', 'srsran-cu', 'srsran-du')
ROLES = {'du': ('srsran-du-', 'du'), 'cu': ('srsran-cu-', 'cu'), 'amf': ('qualification-amf-', 'amf')}


def require(ok, code):
    if not ok:
        raise RuntimeError(code)


def require_runner(env):
    require(env.get('GITHUB_ACTIONS') == 'true' and env.get('RUNNER_ENVIRONMENT') == 'github-hosted', 'NOT_GITHUB_HOSTED')
    require(env.get('GITHUB_REF') == 'refs/heads/'+BRANCH and env.get('KUBECONFIG') == '/tmp/oran-ci-kubeconfig', 'WRONG_ISOLATED_REF_OR_KUBECONFIG')
    require(env.get('GITHUB_REPOSITORY') == 'rathod9771/5g-kubernetes', 'WRONG_REPOSITORY')


def verify_source():
    manifest=json.loads((STAGED/'sha256.json').read_text())
    require(isinstance(manifest,dict) and len(manifest)>10, 'SOURCE_MANIFEST')
    for rel, sha in manifest.items():
        p=STAGED/rel
        require(p.resolve().is_relative_to(STAGED.resolve()) and p.is_file() and not p.is_symlink(), 'SOURCE_FILE')
        require(hashlib.sha256(p.read_bytes()).hexdigest()==sha,'SOURCE_DRIFT')
    sys.path.insert(0,str(STAGED))


def ready(p):
    return (not p['metadata'].get('deletionTimestamp') and any(c.get('type')=='Ready' and c.get('status')=='True' for c in p['status'].get('conditions',[])))


def one(pods,label):
    found=[p for p in pods['items'] if p['metadata'].get('labels',{}).get('app')==label and not p['metadata'].get('deletionTimestamp')]
    require(len(found)==1,'ROLE_AMBIGUOUS')
    return found[0]


def application(p, cname):
    rows=[c for c in p['status'].get('containerStatuses',[]) if c.get('name')==cname]
    require(len(rows)==1,'APPLICATION_STATUS_UNAVAILABLE')
    return rows[0]


def runtime_id(p,cname):
    return (p['metadata']['uid'], application(p,cname)['containerID'], application(p,cname)['imageID'])


def native_exit(p):
    rows=[c for c in p['status'].get('containerStatuses',[]) if c.get('name')=='du']
    require(len(rows)<=1,'DUPLICATE_DU_STATUS')
    if not rows:return False
    c=rows[0]
    term=c.get('lastState',{}).get('terminated') or c.get('state',{}).get('terminated') or {}
    conditions=[x.get('status') for x in p['status'].get('conditions',[]) if x.get('type')=='Ready']
    return (not p['metadata'].get('deletionTimestamp') and conditions==['False'] and c.get('ready') is False
            and type(term.get('exitCode')) is int and term['exitCode']!=0
            and c.get('state',{}).get('waiting',{}).get('reason')=='CrashLoopBackOff')


def fault_event(p, cluster, at, cu_rows):
    # Only actual observations qualify; absence on the one staged CU is not universal link proof.
    require(p['metadata'].get('namespace')==NS and p['metadata'].get('labels',{}).get('osm.etsi.org/ns-id')==RAN, 'DU_SCOPE')
    require(native_exit(p) and cu_rows is not None and not any(row['local_port']==38472 for row,_ in cu_rows),'DU_FAULT_NOT_CORROBORATED')
    return {'alarm_type':'DUUnavailable','cluster':cluster,'namespace':NS,'resource':p['metadata']['name'],
            'service':RAN,'node':p['spec']['nodeName'],'timestamp':at,'source':'isolated-native-k8s-sctp',
            'observations':{'resource_uid':p['metadata']['uid'],'pod_ready':False,'f1_association':False}}



class FaultWindow:
    """Only uninterrupted qualified samples count; each interrupted window has its own journal."""
    def __init__(self, directory, catalog, clock):
        self.directory=Path(directory); self.catalog=catalog; self.clock=clock
        self.first=None; self.prev=None; self.engine=None; self.journal=None; self.windows=0

    def reset(self, reason):
        if self.first is not None:
            print('FAULT_WINDOW_RESET='+reason,flush=True)
        self.first=self.prev=self.engine=self.journal=None

    def ingest(self, event, pods, nodes, at):
        from scripts.assurance.engine import Engine
        from scripts.assurance.store import Store
        require(event['timestamp']==at,'FAULT_SAMPLE_TIMESTAMP')
        if self.prev is not None and not 1<=at-self.prev[2]<=min(45,self.catalog['DUUnavailable']['max_gap']):
            self.reset('SAMPLE_GAP')
        if self.first is None:
            self.windows+=1
            self.journal=self.directory/f'incident-window-{self.windows}.sqlite'
            self.engine=Engine(Store(self.journal),self.catalog,self.clock)
            self.engine.control('OBSERVE_ONLY',emergency_stop=False)
            self.first=at
        previous=self.prev
        self.engine.ingest(event)
        self.prev=(pods,nodes,at)
        return previous, previous is not None and at-self.first>=self.catalog['DUUnavailable']['persistence']


def sample_gate(before, after, rows):
    if not native_exit(before):return 'FIRST_DU_STATUS_NOT_CRASH_LOOP'
    if not native_exit(after):return 'SECOND_DU_STATUS_NOT_CRASH_LOOP'
    if rows is None:return 'SCTP_TABLE_INVALID'
    if any(r['local_port']==38472 for r,_ in rows):return 'F1_ROW_PRESENT'
    return 'QUALIFIED'


def wire_frames(native,pcap,proto,request,response,client,server,service):
    import ipaddress
    client,server,service=map(lambda x:str(ipaddress.IPv4Address(x)),(client,server,service))
    def frames(name,expr):
        raw=native.sh('tshark','-n','-r',str(pcap),'-Y',f'{proto}.{name}_element && ({expr})','-T','fields','-e','frame.number',timeout=30)
        return sorted(set(int(x) for x in raw.splitlines() if x.strip()))
    fwd=f'ip.src=={client} && (ip.dst=={server} || ip.dst=={service})'
    rev=f'(ip.src=={server} || ip.src=={service}) && ip.dst=={client}'
    failure='F1SetupFailure' if proto=='f1ap' else 'NGSetupFailure'
    a,b,c=frames(request,fwd),frames(response,rev),frames(failure,rev)
    require(a and b and not c and min(a)<min(b),'WIRE_SETUP_NOT_QUALIFIED')
    return {'request_frames':len(a),'response_frames':len(b),'failure_frames':len(c)}


@contextlib.contextmanager
def capture(native,path,pid):
    # Same isolated-node capture method as the previously successful workflow.
    with path.open('wb') as stream, path.with_suffix('.log').open('w') as log:
        p=subprocess.Popen(['sudo','-n','nsenter','-t',pid,'-n','tcpdump','-i','any','-s','0','-U','-w','-','sctp port 38412 or sctp port 38472'],stdout=stream,stderr=log)
        try:
            time.sleep(3)
            require(p.poll() is None,'CAPTURE_START_FAILED')
            yield
            require(p.poll() is None,'CAPTURE_STOPPED')
        finally:
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=8)
                except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
    require(path.stat().st_size>24,'CAPTURE_EMPTY')


def main():
    require_runner(os.environ)
    verify_source()
    import oran_k8s_srsran_signaling as native
    from scripts.assurance import l3_r41_five_recovery as five, l3_r41_3a_container_evidence as container_evidence
    from scripts.assurance import l3_r41_five_safety as safety
    from scripts.assurance.l3_r41_3b_transport_evidence import parse
    from scripts.assurance.engine import Engine
    from scripts.assurance.store import Store
    from scripts.assurance.catalog import load_catalog
    # Scope adaptation only in this isolated test process. Actual Pod UIDs/names/status remain unchanged.
    five.NS=container_evidence.NS=NS
    five.TARGETS=container_evidence.TARGETS=ROLES
    require(native.NS==NS and native.CTX=='kind-oran-ci','NATIVE_HARNESS_SCOPE')
    require(native.sh('kubectl','config','current-context').strip()==native.CTX and native.sh('kind','get','clusters').splitlines()==['oran-ci'],'WRONG_CLUSTER')
    from urllib.parse import urlsplit
    cfg=json.loads(native.sh('kubectl','config','view','--minify','-o','json'))
    require(len(cfg.get('clusters',[]))==1 and cfg['clusters'][0].get('name')==native.CTX and urlsplit(cfg['clusters'][0]['cluster']['server']).hostname in ('127.0.0.1','localhost','::1'),'KUBECONFIG_NOT_LOCAL_KIND')
    pid=native.sh('docker','inspect','--format','{{.State.Pid}}','oran-ci-control-plane').strip()
    require(pid.isdecimal() and int(pid)>1,'NODE_PID')
    nns=native.sh('sudo','-n','stat','-Lc','%i','/proc/'+pid+'/ns/net').strip()
    hns=native.sh('sudo','-n','stat','-Lc','%i','/proc/1/ns/net').strip()
    require(nns.isdecimal() and nns!=hns,'NODE_NOT_ISOLATED')
    native.kub('create','namespace',NS)
    out=Path(os.environ['RUNNER_TEMP']); receipt=out/'r41-five-native-du-receipt.json'
    def pods(): return json.loads(native.kub('get','pods','-o','json'))
    def nodes(): return json.loads(native.sh('kubectl','--context',native.CTX,'get','nodes','-o','json'))
    def service_ip(name): return json.loads(native.kub('get','svc',name,'-o','json'))['spec']['clusterIP']
    def label(app,service):
        p=native.pod_for(app)
        native.kub('label','pod',p['metadata']['name'],'osm.etsi.org/ns-id='+service,'--overwrite')
    def stable_core_cu(reference):
        p=pods()
        require(all(ready(one(p,l)) and runtime_id(one(p,l),c)==reference[l] for l,c in [('qualification-nrf','nrf'),('qualification-amf','amf'),('srsran-cu','cu')]),'CORE_OR_CU_DRIFT')
    def patch_du(expected,new,uid):
        patch=[{'op':'test','path':'/metadata/uid','value':uid},{'op':'test','path':'/spec/template/spec/containers/0/name','value':'du'},{'op':'test','path':'/spec/template/spec/containers/0/command','value':expected},{'op':'replace','path':'/spec/template/spec/containers/0/command','value':new}]
        native.kub('patch','deployment','srsran-du','--type=json','-p',json.dumps(patch))
    with tempfile.TemporaryDirectory(prefix='r41-native-du-',dir=out) as td:
        td=Path(td); base=td/'baseline.pcap'; restored=td/'restored.pcap'
        nrf=native.service('qualification-nrf','qualification-nrf',7777,'TCP')
        amf_svc=native.service('amf-ngap-stable','qualification-amf',38412,'SCTP')
        native.core('nrf'); native.core('amf',nrf);time.sleep(5);native.demand(LABELS[:2])
        with capture(native,base,pid):
            for role,image in [('cu',native.CU),('du',native.DU)]:
                extra=['--post-renderer',str(ROOT/'scripts/experiments/oran_k8s_srsran_signal_renderer.py')] if role=='cu' else []
                if extra:Path(extra[1]).chmod(0o755)
                native.helm('install','srsran-'+role,str(ROOT/'helm/srsran-oran'/role),'--set-string','image.reference='+image,'--set-string','image.pullPolicy=Never',*extra,'--wait','--timeout','120s')
                native.wait_pod('srsran-'+role)
            time.sleep(15);native.demand(LABELS)
        for l,s in [('srsran-cu',RAN),('srsran-du',RAN),('qualification-amf',CORE_SERVICE)]:label(l,s)
        p=pods(); ips={l:one(p,l)['status']['podIP'] for l in LABELS}; cu_svc=service_ip('srsran-cu')
        baseline={'f1ap':wire_frames(native,base,'f1ap','F1SetupRequest','F1SetupResponse',ips['srsran-du'],ips['srsran-cu'],cu_svc),'ngap':wire_frames(native,base,'ngap','NGSetupRequest','NGSetupResponse',ips['srsran-cu'],ips['qualification-amf'],amf_svc)}
        refs={l:runtime_id(one(p,l),c) for l,c in [('qualification-nrf','nrf'),('qualification-amf','amf'),('srsran-cu','cu')]}
        baseline_du=one(p,'srsran-du')
        native.kub('exec',baseline_du['metadata']['name'],'-c','du','--','sh','-ec','command -v srsdu >/dev/null; test ! -e /r41-deliberate-missing-config.yaml',timeout=12)
        baseline_uid=baseline_du['metadata']['uid']
        dep=json.loads(native.kub('get','deployment','srsran-du','-o','json')); uid=dep['metadata']['uid']; original=dep['spec']['template']['spec']['containers'][0]['command']
        require(original==['bash','/mnt/srsran/du-init.sh'],'UNEXPECTED_ORIGINAL_COMMAND')
        # Default RollingUpdate may preserve the healthy DU indefinitely; only in this disposable cluster.
        strategy=dep['spec']['strategy']
        native.kub('patch','deployment','srsran-du','--type=json','-p',json.dumps([{'op':'test','path':'/metadata/uid','value':uid},{'op':'test','path':'/spec/strategy','value':strategy},{'op':'replace','path':'/spec/strategy','value':{'type':'Recreate'}}]))
        window=FaultWindow(td,load_catalog(),time.time)
        cluster=json.loads(native.sh('kubectl','--context',native.CTX,'get','namespace','kube-system','-o','json'))['metadata']['uid']
        patched=False
        try:
            patch_du(original,FAULT_COMMAND,uid);patched=True
            start=time.monotonic(); fault_uid=None; result=None
            while time.monotonic()-start<420:
                # Do not ingest until only the new failing pod remains.
                p=pods(); du=[x for x in p['items'] if x['metadata'].get('labels',{}).get('app')=='srsran-du']
                if len(du)!=1 or du[0]['metadata'].get('deletionTimestamp') or du[0]['metadata']['uid']==baseline_uid:
                    window.reset('ROLE_ABSENT_OR_AMBIGUOUS');time.sleep(5);continue
                d=du[0]
                if fault_uid is None:
                    fault_uid=d['metadata']['uid'];label('srsran-du',RAN);time.sleep(2);continue
                require(d['metadata']['uid']==fault_uid,'FAULT_POD_REPLACED')
                stable_core_cu(refs)
                cu=one(p,'srsran-cu')
                raw=native.kub('exec',cu['metadata']['name'],'-c','cu','--','cat','/proc/net/sctp/assocs',timeout=12)
                rows=parse(raw);require(rows is not None,'SCTP_TABLE_INVALID')
                n=nodes(); q=pods(); at=time.time()
                stable_core_cu(refs); dq=one(q,'srsran-du')
                require(dq['metadata']['uid']==fault_uid,'FAULT_POD_DRIFT')
                gate=sample_gate(d,dq,rows)
                print('FAULT_SAMPLE='+json.dumps({'gate':gate,'elapsed_seconds':round(time.monotonic()-start,1)}),flush=True)
                if gate!='QUALIFIED':
                    window.reset(gate);time.sleep(5);continue
                event=fault_event(dq,cluster,at,rows)
                prev,persistent=window.ingest(event,q,n,at)
                if persistent:
                    evidence=five.current_evidence(prev[0],q,prev[1],n,prev[2],at,time.time())
                    result=safety.review_with_safety(safety.read_snapshot(window.journal),evidence,now=time.time(),cluster=cluster,service=RAN,core_service=CORE_SERVICE,origin='LOCAL_READ_ONLY_COLLECTION')
                    ds=result['decisions'];require(len(ds)==1 and ds[0]['scenario']=='du_failure' and ds[0]['current_pod_bound'] and ds[0]['candidate_cause']=='DU_CRASH_LOOP' and ds[0]['proposed_action']=='INVESTIGATE_DU_CRASH_LOOP' and not ds[0]['safety_review']['execution_allowed'],'PLANNER_DU_DECISION_NOT_QUALIFIED')
                    break
                time.sleep(5)
            require(result is not None,'FAULT_PERSISTENCE_OR_DECISION_NOT_OBSERVED')
            print('NATIVE_DU_DECISION='+json.dumps(result['decisions'][0]),flush=True)
            with capture(native,restored,pid):
                patch_du(FAULT_COMMAND,original,uid);patched=False
                native.kub('rollout','status','deployment/srsran-du','--timeout=150s',timeout=165)
                native.wait_pod('srsran-du');time.sleep(20);stable_core_cu(refs)
            d=native.pod_for('srsran-du');require(ready(d) and d['metadata']['uid'] not in (baseline_uid,fault_uid) and application(d,'du')['restartCount']==0,'RESTORATION_POD_NOT_STABLE')
            restore=wire_frames(native,restored,'f1ap','F1SetupRequest','F1SetupResponse',d['status']['podIP'],ips['srsran-cu'],cu_svc)
            # Existing incident refers to old failing UID; never clear it using replacement UID.
            receipt.write_text(json.dumps({'status':'NATIVE_DU_CRASH_LOOP_DECISION_AND_SUPERVISED_SIGNALING_ROLLBACK_PASS','scenario':'du_failure','fault':'DELIBERATE_NATIVE_MISSING_CONFIG_STARTUP_FAILURE','source_sha':os.environ['GITHUB_SHA'],'planner_source_manifest_sha256':hashlib.sha256((STAGED/'sha256.json').read_bytes()).hexdigest(),'baseline':baseline,'fault_persistence_seconds':round(at-window.first,2),'fault_windows_started':window.windows,'planner_decision':result['decisions'][0],'restored_f1ap':restore,'core_cu_continuity':True,'replacement_uid_distinct':True,'new_du_restart_count':0,'rollback':'TEST_HARNESS_SUPERVISED_COMMAND_RESTORE_NOT_EXECUTOR','full_ue_cell_service_verified':False,'current_dell_incident_qualified':False,'production_execution_eligible':False,'recovery_executor':'DISABLED'},indent=2)+'\n')
            print(receipt.read_text(),flush=True)
        finally:
            if patched:patch_du(FAULT_COMMAND,original,uid)
    # Workflow always destroys its own disposable kind cluster.

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--run-isolated-native-du',action='store_true',required=True);p.parse_args();main()
