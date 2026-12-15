#!/usr/bin/env python3
"""Native NGAP Service target mismatch, incident decision, supervised rollback.
Only the disposable GitHub-hosted kind cluster. Never an autonomous executor.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
import r41_five_native_cu as common

NS=common.NS
PORT=38412
BAD=38413
RAN=common.RAN
CORE=common.CORE_SERVICE
require=common.require

def socket_ports(raw):
    lines=[l.split() for l in raw.splitlines() if l.strip()]
    require(bool(lines) and 'LPORT' in lines[0] and len(lines)<=257,'SCTP_ENDPOINT_HEADER')
    idx=lines[0].index('LPORT')
    out=[]
    for row in lines[1:]:
        require(len(row)>idx and row[idx].isdigit() and 1<=int(row[idx])<=65535,'SCTP_ENDPOINT_ROW')
        out.append(int(row[idx]))
    return sorted(set(out))

def mapping(svc,slices,amf):
    m=svc['metadata']; spec=svc['spec']; pod=amf['metadata']
    require(m['name']=='amf-ngap-stable' and m['namespace']==NS and spec.get('selector')=={'app':'qualification-amf'},'SERVICE_SCOPE')
    pp=[(i,p) for i,p in enumerate(spec['ports']) if p.get('name')=='transport']
    require(len(pp)==1,'NGAP_SERVICE_PORT')
    idx,p=pp[0]
    require(p.get('protocol')=='SCTP' and p.get('port')==PORT and type(p.get('targetPort')) is int,'NGAP_SERVICE_CONTRACT')
    require(len(slices['items'])==1,'ENDPOINT_SLICE_COUNT')
    es=slices['items'][0]
    require(es['metadata'].get('labels',{}).get('kubernetes.io/service-name')==m['name'],'ENDPOINT_SLICE_SERVICE')
    require(any(o.get('kind')=='Service' and o.get('uid')==m['uid'] for o in es['metadata'].get('ownerReferences',[])),'ENDPOINT_SLICE_OWNER')
    ports=[x for x in es['ports'] if x.get('name')=='transport' and x.get('protocol')=='SCTP']
    require(len(ports)==1 and type(ports[0].get('port')) is int,'ENDPOINT_SLICE_PORT')
    require(len(es['endpoints'])==1,'ENDPOINT_COUNT')
    ep=es['endpoints'][0]; ref=ep.get('targetRef',{})
    require(ep.get('conditions',{}).get('ready') is True and not ep.get('conditions',{}).get('terminating')
            and ref.get('kind')=='Pod' and all(ref.get(k)==pod.get(k) for k in ('uid','name','namespace'))
            and ep.get('addresses')==[amf['status']['podIP']],'ENDPOINT_POD_BINDING')
    return {'index':idx,'uid':m['uid'],'ip':spec['clusterIP'],'target':p['targetPort'],'backend':ports[0]['port']}

def no_ngap(cu,amf):
    return (cu is not None and amf is not None and
            not any(r['remote_port'] in (PORT,BAD) and state==3 for r,state in cu)
            and not any(r['local_port'] in (PORT,BAD) and state==3 for r,state in amf))

@contextlib.contextmanager
def fault_capture(path,pid):
    with path.open('wb') as stream, path.with_suffix('.log').open('w') as log:
        proc=subprocess.Popen(['sudo','-n','nsenter','-t',pid,'-n','tcpdump','-i','any','-s','0','-U','-w','-',
                               'sctp port 38412 or sctp port 38413'],stdout=stream,stderr=log)
        try:
            time.sleep(3);require(proc.poll() is None,'CAPTURE_START_FAILED');yield
            require(proc.poll() is None,'CAPTURE_STOPPED')
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:proc.wait(timeout=8)
                except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
    require(24<path.stat().st_size<=64*1024*1024,'FAULT_CAPTURE_BOUND')

def init_count(native,pcap,du_ip,cu_ip,target):
    from ipaddress import IPv4Address
    du_ip=str(IPv4Address(du_ip));cu_ip=str(IPv4Address(cu_ip))
    require(type(target) is int and 1<=target<=65535,'INIT_TARGET')
    filt=f'ip.src=={du_ip} && ip.dst=={cu_ip} && sctp.dstport=={target} && sctp.chunk_type==1'
    raw=native.sh('tshark','-n','-r',str(pcap),'-Y',filt,'-T','fields','-e','frame.number',timeout=30)
    return len(set(int(x) for x in raw.splitlines() if x.strip()))

def main():
    common.require_runner(os.environ);common.verify_source()
    import oran_k8s_srsran_signaling as native
    from scripts.assurance import l3_r41_five_recovery as five, l3_r41_3a_container_evidence as containers
    from scripts.assurance import l3_r41_five_ngap_path as path_rule, l3_r41_five_safety as safety
    from scripts.assurance.l3_r41_3b_transport_evidence import parse
    from scripts.assurance.engine import Engine
    from scripts.assurance.store import Store
    from scripts.assurance.catalog import load_catalog
    five.NS=containers.NS=NS;five.TARGETS=containers.TARGETS=common.ROLES
    require(native.NS==NS and native.CTX=='kind-oran-ci','NATIVE_SCOPE')
    require(native.sh('kubectl','config','current-context').strip()==native.CTX
            and native.sh('kind','get','clusters').splitlines()==['oran-ci'],'WRONG_CLUSTER')
    cfg=json.loads(native.sh('kubectl','config','view','--minify','-o','json'))
    require(len(cfg.get('clusters',[]))==1 and cfg['clusters'][0]['name']==native.CTX
            and urlsplit(cfg['clusters'][0]['cluster']['server']).hostname in ('127.0.0.1','localhost','::1'),'NOT_LOCAL_KIND')
    pid=native.sh('docker','inspect','--format','{{.State.Pid}}','oran-ci-control-plane').strip()
    require(pid.isdecimal() and int(pid)>1,'NODE_PID')
    nns=native.sh('sudo','-n','stat','-Lc','%i','/proc/'+pid+'/ns/net').strip()
    hns=native.sh('sudo','-n','stat','-Lc','%i','/proc/1/ns/net').strip()
    require(nns.isdecimal() and nns!=hns,'NODE_NOT_ISOLATED')
    native.kub('create','namespace',NS)
    out=Path(os.environ['RUNNER_TEMP']);receipt=out/'r41-five-native-ngap-receipt.json'
    def pods():return json.loads(native.kub('get','pods','-o','json'))
    def nodes():return json.loads(native.sh('kubectl','--context',native.CTX,'get','nodes','-o','json'))
    def service():return json.loads(native.kub('get','svc','amf-ngap-stable','-o','json'))
    def path(amf):return mapping(service(),json.loads(native.kub('get','endpointslices','-l','kubernetes.io/service-name=amf-ngap-stable','-o','json')),amf)
    def listeners(amf):return socket_ports(native.kub('exec',amf['metadata']['name'],'-c','amf','--','cat','/proc/net/sctp/eps',timeout=12))
    def label(app,s):
        p=native.pod_for(app);native.kub('label','pod',p['metadata']['name'],'osm.etsi.org/ns-id='+s,'--overwrite')
    def scale(role,old,new):
        require(role in ('cu','du'),'SCALE_ROLE')
        native.kub('scale','deployment','srsran-'+role,'--current-replicas='+str(old),'--replicas='+str(new))
    def absent(role):
        end=time.monotonic()+90
        while time.monotonic()<end:
            if not any(x['metadata'].get('labels',{}).get('app')=='srsran-'+role for x in pods()['items']):return
            time.sleep(2)
        raise RuntimeError('ROLE_SCALE_DOWN_TIMEOUT')
    def patch_port(original,old,new):
        idx=original['index'];key=f'/spec/ports/{idx}'
        patch=[{'op':'test','path':'/metadata/uid','value':original['uid']},
               {'op':'test','path':key+'/name','value':'transport'},
               {'op':'test','path':key+'/protocol','value':'SCTP'},
               {'op':'test','path':key+'/targetPort','value':old},
               {'op':'replace','path':key+'/targetPort','value':new}]
        native.kub('patch','svc','amf-ngap-stable','--type=json','-p',json.dumps(patch))
    def wait_mapping(amf,target):
        end=time.monotonic()+60
        while time.monotonic()<end:
            try:
                m=path(amf)
                if m['target']==m['backend']==target:return m
            except (RuntimeError,KeyError,ValueError):pass
            time.sleep(2)
        raise RuntimeError('ENDPOINT_SLICE_CONVERGENCE_TIMEOUT')
    with tempfile.TemporaryDirectory(prefix='r41-ngap-',dir=out) as temp:
        td=Path(temp);baseline_file=td/'baseline.pcap';fault_file=td/'fault.pcap';restore_file=td/'restore.pcap'
        nrf=native.service('qualification-nrf','qualification-nrf',7777,'TCP')
        amf_svc=native.service('amf-ngap-stable','qualification-amf',38412,'SCTP')
        native.core('nrf');native.core('amf',nrf);time.sleep(5);native.demand(common.LABELS[:2])
        with common.capture(native,baseline_file,pid):
            for role,image in [('cu',native.CU),('du',native.DU)]:
                extra=['--post-renderer',str(common.ROOT/'scripts/experiments/oran_k8s_srsran_signal_renderer.py')] if role=='cu' else []
                if extra:Path(extra[1]).chmod(0o755)
                native.helm('install','srsran-'+role,str(common.ROOT/'helm/srsran-oran'/role),'--set-string','image.reference='+image,'--set-string','image.pullPolicy=Never',*extra,'--wait','--timeout','120s')
                native.wait_pod('srsran-'+role)
            time.sleep(15);native.demand(common.LABELS)
        for app,s in [('srsran-cu',RAN),('srsran-du',RAN),('qualification-amf',CORE)]:label(app,s)
        p=pods();cu=common.one(p,'srsran-cu');du=common.one(p,'srsran-du');amf=common.one(p,'qualification-amf')
        original=wait_mapping(amf,PORT)
        require(PORT in listeners(amf) and BAD not in listeners(amf),'BASELINE_SOCKET_PORTS')
        cu_svc=json.loads(native.kub('get','svc','srsran-cu','-o','json'))['spec']['clusterIP']
        baseline={'f1ap':common.wire_frames(native,baseline_file,'f1ap','F1SetupRequest','F1SetupResponse',du['status']['podIP'],cu['status']['podIP'],cu_svc),
                  'ngap':common.wire_frames(native,baseline_file,'ngap','NGSetupRequest','NGSetupResponse',cu['status']['podIP'],amf['status']['podIP'],original['ip'])}
        require(any(r['remote_port']==PORT and st==3 for r,st in common.peer_table(native,cu,parse))
                and any(r['local_port']==PORT and st==3 for r,st in common.peer_table(native,amf,parse)),'BASELINE_NGAP_NOT_ESTABLISHED')
        refs={a:common.runtime_id(common.one(p,a),c) for a,c in [('qualification-nrf','nrf'),('qualification-amf','amf')]}
        def stable():
            p=pods()
            require(all(common.ready(common.one(p,a)) and common.runtime_id(common.one(p,a),c)==refs[a] for a,c in [('qualification-nrf','nrf'),('qualification-amf','amf')]),'CORE_DRIFT')
        catalog=load_catalog();policy=catalog['NGAPAssociationLost'];cluster=json.loads(native.sh('kubectl','--context',native.CTX,'get','namespace','kube-system','-o','json'))['metadata']['uid']
        old_uid=cu['metadata']['uid'];old_du_uid=du['metadata']['uid'];bad_uid=None;bad_ip=None;cu_scaled=False;du_scaled=False;patched=False;first=None;prev=None;engine=None;last=None;record=None;windows=0
        try:
            # Deliberately keep the dependent DU out of the fault phase: this
            # qualifies NGAP transport, not uninterrupted F1 service.
            scale('du',1,0);du_scaled=True;absent('du')
            scale('cu',1,0);cu_scaled=True;absent('cu')
            with fault_capture(fault_file,pid):
                patch_port(original,PORT,BAD);patched=True;wait_mapping(amf,BAD);scale('cu',0,1);cu_scaled=False
                deadline=time.monotonic()+420
                while time.monotonic()<deadline:
                    try:
                        p=pods();c=common.one(p,'srsran-cu');a=common.one(p,'qualification-amf')
                        require(c['metadata']['uid']!=old_uid,'OLD_CU_NOT_REPLACED')
                        if bad_uid is None:
                            bad_uid=c['metadata']['uid'];label('srsran-cu',RAN);time.sleep(2);continue
                        require(c['metadata']['uid']==bad_uid,'FAULT_CU_UID_DRIFT')
                        require(not any(x['metadata'].get('labels',{}).get('app')=='srsran-du' for x in p['items']),'DEPENDENT_DU_PRESENT')
                        stable();m=path(a);ls=listeners(a)
                        require(m['uid']==original['uid'] and m['ip']==original['ip'] and path_rule.target_mismatch(m['target'],m['backend'],ls),'PATH_MISMATCH_NOT_CORROBORATED')
                        require(no_ngap(common.peer_table(native,c,parse),common.peer_table(native,a,parse)),'NGAP_STILL_ESTABLISHED')
                        n=nodes();q=pods();at=time.time();cq=common.one(q,'srsran-cu');aq=common.one(q,'qualification-amf')
                        require(cq['metadata']['uid']==bad_uid and cq['status'].get('podIP')==c['status'].get('podIP')
                                and aq['metadata']['uid']==a['metadata']['uid'] and aq['status'].get('podIP')==a['status'].get('podIP'),'PEER_DRIFT')
                        require(m==path(aq) and ls==listeners(aq),'PATH_CHANGED_DURING_SAMPLE')
                        ready=[x.get('status') for x in cq['status'].get('conditions',[]) if x.get('type')=='Ready']
                        require(ready in (['True'],['False']),'CU_READY_UNKNOWN')
                        require(cq['metadata'].get('labels',{}).get('osm.etsi.org/ns-id')==RAN,'CU_SERVICE_UNBOUND')
                        stable()
                    except (RuntimeError,KeyError,ValueError,TypeError,subprocess.TimeoutExpired) as exc:
                        print('NGAP_SAMPLE_BLOCKED='+type(exc).__name__+':'+str(exc)[:160],flush=True)
                        first=prev=engine=None;time.sleep(5);continue
                    if prev is not None and not 1<=at-prev[2]<=min(45,policy['max_gap']):
                        first=prev=engine=None
                    if first is None:
                        windows+=1;journal=td/f'incident-{windows}.sqlite';engine=Engine(Store(journal),catalog,time.time);engine.control('OBSERVE_ONLY',emergency_stop=False);first=at
                    alarm=engine.ingest({'alarm_type':'NGAPAssociationLost','cluster':cluster,'namespace':NS,'service':RAN,
                        'resource':bad_uid+'/n2/'+aq['metadata']['uid'],'node':cq['spec']['nodeName'],'timestamp':at,'source':'isolated-ngap-service-path',
                        'observations':{'resource_uid':bad_uid,'ngap_association':False,'pod_ready':ready==['True']}})
                    print('NGAP_QUALIFIED_SAMPLE='+str(round(at-first,2)),flush=True)
                    if prev is not None and at-first>=policy['persistence']:
                        ev=five.current_evidence(prev[0],q,prev[1],n,prev[2],at,time.time())
                        bad_ip=cq['status']['podIP'];last=at
                        record={'cu_uid':bad_uid,'amf_uid':aq['metadata']['uid'],'target':m['target'],'backend':m['backend'],'listeners':ls,
                                'attempt_frames':0,'first_at':first,'last_at':last,'samples':alarm['samples'],'association_absent':True}
                        break
                    prev=(q,n,at);time.sleep(5)
            require(record is not None,'NGAP_PERSISTENCE_NOT_QUALIFIED')
            record['attempt_frames']=init_count(native,fault_file,bad_ip,amf['status']['podIP'],record['target'])
            require(record['attempt_frames']>0,'NO_NATIVE_INIT_TO_MISMAPPED_BACKEND')
            result=path_rule.review_path(safety.read_snapshot(journal),ev,record,now=time.time(),cluster=cluster,service=RAN,core_service=CORE)
            ds=result['decisions'];print('NGAP_DECISIONS='+json.dumps(ds),flush=True)
            require(len(ds)==1 and result['ngap_path_hypotheses']==1 and ds[0]['candidate_cause']=='NGAP_SERVICE_TARGET_MISMATCH'
                    and ds[0]['protocol_status']=='UNKNOWN' and ds[0]['safety_review']['execution_allowed'] is False,'NGAP_DECISION_NOT_QUALIFIED')
            with common.capture(native,restore_file,pid):
                scale('cu',1,0);cu_scaled=True;absent('cu');patch_port(original,BAD,PORT);patched=False;wait_mapping(amf,PORT)
                scale('cu',0,1);cu_scaled=False;native.kub('rollout','status','deployment/srsran-cu','--timeout=150s',timeout=165)
                native.wait_pod('srsran-cu');time.sleep(10)
                scale('du',0,1);du_scaled=False;native.kub('rollout','status','deployment/srsran-du','--timeout=150s',timeout=165)
                native.wait_pod('srsran-du');time.sleep(20);stable()
            c=native.pod_for('srsran-cu');d=native.pod_for('srsran-du')
            require(common.ready(c) and c['metadata']['uid'] not in (old_uid,bad_uid)
                    and common.application(c,'cu')['restartCount']==0,'RESTORED_CU_NOT_STABLE')
            require(common.ready(d) and d['metadata']['uid']!=old_du_uid and common.application(d,'du')['restartCount']==0,'RESTORED_DU_NOT_STABLE')
            restored={'ngap':common.wire_frames(native,restore_file,'ngap','NGSetupRequest','NGSetupResponse',c['status']['podIP'],amf['status']['podIP'],original['ip']),
                      'f1ap':common.wire_frames(native,restore_file,'f1ap','F1SetupRequest','F1SetupResponse',d['status']['podIP'],c['status']['podIP'],cu_svc)}
            cr=common.peer_table(native,c,parse);ar=common.peer_table(native,amf,parse);dr=common.peer_table(native,d,parse)
            require(any(r['remote_port']==PORT and st==3 for r,st in cr)
                    and any(r['local_port']==PORT and st==3 for r,st in ar),'RESTORED_NGAP_NOT_ESTABLISHED')
            require(any(r['remote_port']==38472 and st==3 for r,st in dr)
                    and any(r['local_port']==38472 and st==3 for r,st in cr),'RESTORED_F1_NOT_ESTABLISHED')
            data={'status':'NATIVE_NGAP_SERVICE_TARGET_DECISION_AND_SUPERVISED_SIGNALING_ROLLBACK_PASS','scenario':'ngap_loss','source_sha':os.environ['GITHUB_SHA'],
                  'planner_source_manifest_sha256':hashlib.sha256((common.STAGED/'sha256.json').read_bytes()).hexdigest(),'baseline':baseline,'fault_persistence_seconds':round(last-first,2),
                  'fault_windows_started':windows,'native_init_frames_to_mismapped_backend':record['attempt_frames'],'planner_decision':ds[0],
                  'restored':restored,'nrf_amf_runtime_continuity':True,'dependent_du_intentionally_scaled_down':True,'restored_cu_du_restart_counts':[0,0],
                  'rollback':'TEST_HARNESS_SUPERVISED_N2_SERVICE_TARGET_RESTORE_AND_CU_DU_REPLACEMENT_NOT_EXECUTOR',
                  'setup_failure_authenticated':False,'full_ue_registration_service_verified':False,'current_dell_incident_qualified':False,'production_execution_eligible':False,'recovery_executor':'DISABLED'}
            receipt.write_text(json.dumps(data,indent=2)+'\n');print(receipt.read_text(),flush=True)
        finally:
            if patched:patch_port(original,BAD,PORT)
            if cu_scaled:scale('cu',0,1)
            if du_scaled:scale('du',0,1)

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--run-isolated-native-ngap',action='store_true',required=True);p.parse_args();main()
