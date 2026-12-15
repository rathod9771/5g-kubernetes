"""One-build native acceptance for the five selected mechanisms plus Setup rejection.
Actual UE baseline, fault, and fresh UE restoration for each phase. The only
approval-executor experiment is a one-shot, cause-bound DU command rollback.
No real operator approval or production recovery is asserted.
"""
import contextlib,hashlib,json,os,re,secrets,subprocess,tempfile,time
from pathlib import Path
from urllib.parse import urlsplit
import yaml
import r41_final_wire as wire
import r41_final_approval as auth
import r41_five_native_du as du_helper
import r41_five_native_cu as cu_helper

RAN='r41-isolated-ran';CORE='r41-isolated-core'
BAD_DU=['srsdu','-c','/r41-deliberate-missing-config.yaml']
BAD_CU=['srscu','-c','/r41-deliberate-missing-config.yaml']
ALL=('du_failure','cu_failure','f1_loss','ngap_loss','amf_unavailable','f1_setup_reject','ngap_setup_reject')

def require(ok,code):
    if not ok:raise RuntimeError(code)


def amf_fault_script(original):
    """A Pod sandbox retains persistent TUN devices across container exits."""
    tun='ip tuntap add dev ogstun mode tun\nip addr add 10.45.0.1/16 dev ogstun'
    require(original.count(tun)==1,'CORE_TUN_ANCHOR')
    restart_safe='if ip link show dev ogstun >/dev/null 2>&1; then\n  ip tuntap show | grep -Eq "^ogstun: tun( |$)" || exit 98\nelse\n  ip tuntap add dev ogstun mode tun\nfi\nip addr replace 10.45.0.1/16 dev ogstun'
    anchor='  /opt/open5gs/bin/open5gs-${nf}d -c /tmp/core-config/$nf.yaml > /tmp/stage4k-log/$nf.log 2>&1 &'
    require(original.count(anchor)==1,'CORE_START_ANCHOR')
    injection='  if [ "$nf" = amf ]; then\n    test ! -e /r41-deliberate-missing-config.yaml\n    set +e\n    /opt/open5gs/bin/open5gs-amfd -c /r41-deliberate-missing-config.yaml >/tmp/stage4k-log/amf.log 2>&1\n    rc=$?\n    set -e\n    test "$rc" -ne 0 || exit 99\n    printf "R41_AMF_NATIVE_EXIT=%s\\n" "$rc" | tee /dev/termination-log\n    exit "$rc"\n  fi\n'
    return original.replace(tun,restart_safe).replace(anchor,injection+anchor)


def amf_exit_marker(p):
    """Bind evidence to the last terminated instance, not whichever log is latest."""
    c=du_helper.application(p,'qualification-core')
    t=c.get('lastState',{}).get('terminated',{})
    code=t.get('exitCode')
    if (p['metadata'].get('deletionTimestamp') or du_helper.ready(p) or c.get('ready') is not False
            or c.get('state',{}).get('waiting',{}).get('reason')!='CrashLoopBackOff'
            or t.get('reason')!='Error' or type(code) is not int or not 1<=code<=255
            or not isinstance(t.get('message'),str) or t['message'].strip()!=f'R41_AMF_NATIVE_EXIT={code}'):
        return None
    return code

@contextlib.contextmanager
def capture(path,pid,expression,*,netns=None):
    with path.open('wb') as f,path.with_suffix('.log').open('w') as log:
        entry=['--net='+netns] if netns is not None else ['-t',pid,'-n']
        interface='eth0' if netns is not None else 'any'
        p=subprocess.Popen(['sudo','-n','nsenter',*entry,'tcpdump','-i',interface,'-p','-s','0','-U','-w','-',expression],stdout=f,stderr=log)
        try:
            time.sleep(2);require(p.poll() is None,'CAPTURE_START');yield;require(p.poll() is None,'CAPTURE_STOPPED')
        finally:
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=8)
                except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
    require(24<path.stat().st_size<=128*1024*1024,'CAPTURE_BOUND')

def qualify(k,frozen,labels,pid,out):
    du_helper.require_runner(os.environ);du_helper.verify_source()
    from scripts.assurance import l3_r41_five_recovery as five,l3_r41_3a_container_evidence as containers,l3_r41_five_safety as safety
    from scripts.assurance.catalog import load_catalog
    from scripts.assurance.l3_r41_3b_transport_evidence import parse
    require(k.NS=='oran-srsran-ue-ci' and k.CTX=='kind-oran-ci','WRONG_SCOPE')
    require(k.sh('kubectl','config','current-context').strip()==k.CTX and k.sh('kind','get','clusters').splitlines()==['oran-ci'],'WRONG_CLUSTER')
    cfg=json.loads(k.sh('kubectl','config','view','--minify','-o','json'))
    require(len(cfg['clusters'])==1 and cfg['clusters'][0]['name']==k.CTX and urlsplit(cfg['clusters'][0]['cluster']['server']).hostname in ('127.0.0.1','localhost','::1'),'NOT_LOCAL_KIND')
    require(pid.isdecimal() and int(pid)>1 and k.sh('docker','inspect','--format','{{.State.Pid}}','oran-ci-control-plane').strip()==pid,'NODE_IDENTITY')
    require(k.sh('sudo','-n','stat','-Lc','%i','/proc/'+pid+'/ns/net').strip()!=k.sh('sudo','-n','stat','-Lc','%i','/proc/1/ns/net').strip(),'NOT_ISOLATED_NETNS')
    cluster=json.loads(k.sh('kubectl','--context',k.CTX,'get','namespace','kube-system','-o','json'))['metadata']['uid']
    nsuid=json.loads(k.sh('kubectl','--context',k.CTX,'get','namespace',k.NS,'-o','json'))['metadata']['uid']
    du_helper.NS=cu_helper.NS=five.NS=containers.NS=k.NS
    # In this full-core harness AMF is inside the composite core container.
    # Map only the identity for DU decision scope; never claim AMF-only process
    # isolation or use this mapping to infer an AMF-specific root cause.
    roles={'du':('srsran-du-','du'),'cu':('srsran-cu-','cu'),'amf':('qualification-core-','qualification-core')}
    five.TARGETS=containers.TARGETS=roles
    def get(kind,name):return json.loads(k.kub('get',kind,name,'-o','json'))
    def pods():return json.loads(k.kub('get','pods','-o','json'))
    def nodes():return json.loads(k.sh('kubectl','--context',k.CTX,'get','nodes','-o','json'))
    def pod(name):return k.pod_for(name)
    def uid(name):return pod(name)['metadata']['uid']
    def ip(name):return pod(name)['status']['podIP']
    def runtime(name):
        p=pod(name);return (p['metadata']['uid'],tuple(sorted((c['name'],c.get('containerID'),c.get('imageID'),c.get('restartCount')) for c in p['status']['containerStatuses'])))
    def label(name,service):k.kub('label','pod',pod(name)['metadata']['name'],'osm.etsi.org/ns-id='+service,'--overwrite')
    def tag_roles():
        for n,s in [('srsran-cu',RAN),('srsran-du',RAN),('qualification-core',CORE)]:label(n,s)
    def guard():
        du_helper.require_runner(os.environ)
        require(json.loads(k.sh('kubectl','--context',k.CTX,'get','namespace',k.NS,'-o','json'))['metadata']['uid']==nsuid,'NAMESPACE_DRIFT')
        require(k.sh('kubectl','config','current-context').strip()==k.CTX,'CONTEXT_DRIFT')
    def scale(name,old,new):
        guard();require(name in ('srsran-du','srsran-cu','qualification-core'),'SCALE_SCOPE')
        k.kub('scale','deployment',name,'--current-replicas='+str(old),'--replicas='+str(new))
        if new==0:
            end=time.monotonic()+90
            while time.monotonic()<end:
                if not any(p['metadata'].get('labels',{}).get('app')==name for p in pods()['items']):return
                time.sleep(2)
            raise RuntimeError('SCALE_DOWN_TIMEOUT:'+name)
    def wait_ip(name):
        end=time.monotonic()+90
        while time.monotonic()<end:
            try:
                p=pod(name)
                if p['status'].get('podIP') and not p['metadata'].get('deletionTimestamp'):return p
            except (RuntimeError,KeyError):pass
            time.sleep(2)
        raise RuntimeError('POD_IP_TIMEOUT:'+name)
    def patch_value(kind,name,path,old,new,expected_uid=None):
        guard();obj=get(kind,name);m=obj['metadata']
        if expected_uid is not None:require(m['uid']==expected_uid,'PATCH_UID_DRIFT')
        ops=[{'op':'test','path':'/metadata/uid','value':m['uid']},{'op':'test','path':'/metadata/resourceVersion','value':m['resourceVersion']},{'op':'test','path':path,'value':old},{'op':'replace','path':path,'value':new}]
        k.kub('patch',kind,name,'--type=json','-p',json.dumps(ops))
    def command(name):return get('deployment',name)['spec']['template']['spec']['containers'][0]['command']
    def patch_command(name,old,new,expected_uid=None):patch_value('deployment',name,'/spec/template/spec/containers/0/command',old,new,expected_uid)
    def recreate(name):
        d=get('deployment',name);old=d['spec']['strategy']
        if old!={'type':'Recreate'}:patch_value('deployment',name,'/spec/strategy',old,{'type':'Recreate'},d['metadata']['uid'])
    def wait_ready(name):
        k.kub('rollout','status','deployment/'+name,'--timeout=150s',timeout=165);k.wait_pod(name)
    def core_ready():
        wait_ready('qualification-core');end=time.monotonic()+90
        nfs=('nrf','scp','ausf','udm','udr','nssf','pcf','bsf','smf','upf','amf')
        while time.monotonic()<end:
            raw=k.kub('exec','deployment/qualification-core','--','/bin/sh','-c','cat /proc/[0-9]*/comm 2>/dev/null || true',check=False)
            if all('open5gs-'+n+'d' in raw.splitlines() for n in nfs):return
            time.sleep(2)
        raise RuntimeError('FULL_CORE_NOT_READY')
    def frames(path,expr):
        raw=k.sh('tshark','-n','-r',str(path),'-d','udp.port==38472,gtp','-Y',expr,'-T','fields','-e','frame.number',timeout=45)
        return sorted(set(map(int,raw.splitlines())))
    def server_capture_scope(name):
        """Bind capture to the exact server Pod sandbox and its single eth0."""
        guard()
        require(name in ('srsran-cu','qualification-core'),'SERVER_CAPTURE_ROLE')
        p=pod(name);m=p['metadata']
        require(not m.get('deletionTimestamp') and du_helper.ready(p),'SERVER_CAPTURE_NOT_READY')
        def cri(*args):return k.sh('docker','exec','oran-ci-control-plane','crictl',*args,timeout=12)
        matches=[x for x in json.loads(cri('pods','--namespace',k.NS,'--name',m['name'],'-o','json'))['items']
                 if x.get('state')=='SANDBOX_READY' and all(x.get('metadata',{}).get(key)==m.get(key) for key in ('uid','name','namespace'))]
        require(len(matches)==1,'SERVER_SANDBOX_AMBIGUOUS')
        sid=matches[0]['id'];require(re.fullmatch(r'[0-9a-f]{64}',sid) is not None,'SERVER_SANDBOX_ID')
        identity=cu_helper.sandbox_identity(json.loads(cri('inspectp',sid)),p)
        require(identity[0]==sid,'SERVER_SANDBOX_DRIFT')
        require(k.sh('docker','inspect','--format','{{.State.Pid}}','oran-ci-control-plane').strip()==pid,'NODE_PID_DRIFT')
        inside='/proc/'+str(identity[1])+'/ns/net'
        path='/proc/'+pid+'/root'+inside
        inode=k.sh('sudo','-n','stat','-Lc','%i',path).strip()
        expected=k.sh('docker','exec','oran-ci-control-plane','stat','-Lc','%i',inside).strip()
        node=k.sh('sudo','-n','stat','-Lc','%i','/proc/'+pid+'/ns/net').strip()
        host=k.sh('sudo','-n','stat','-Lc','%i','/proc/1/ns/net').strip()
        require(inode.isdecimal() and inode==expected and inode not in (node,host),'SERVER_NETNS_IDENTITY')
        links=json.loads(k.sh('sudo','-n','nsenter','--net='+path,'ip','-j','addr','show','dev','eth0'))
        require(len(links)==1 and links[0].get('ifname')=='eth0' and
                [a.get('local') for a in links[0].get('addr_info',[]) if a.get('family')=='inet']==[identity[2]],'SERVER_ETH0_IP')
        return (m['uid'],identity,path,inode)
    def native_rejection(path,proto,c,s,start,end):
        # A single receiving interface removes Service DNAT duplicates.
        # Retain bounded synthetic CI control-plane capture for independent
        # offline decoding even when the decoder cannot qualify the exchange.
        require(24<path.stat().st_size<=2*1024*1024,'SETUP_CAPTURE_ARTIFACT_BOUND')
        import shutil
        shutil.copyfile(path,out/('r41-final-'+proto+'-setup-control.pcap'))
        raw=k.sh('tshark','-2','-n','-r',str(path),'-Y',f'sctp && ((ip.src=={c} && ip.dst=={s}) || (ip.src=={s} && ip.dst=={c}))',*wire.field_args(),timeout=45)
        require(len(raw.encode())<=8*1024*1024,'WIRE_METADATA_BOUND')
        # Export only selected protocol metadata, never full packet payloads.
        metadata=out/('r41-final-'+proto+'-setup-metadata.tsv')
        metadata.write_text('\t'.join(wire.FIELDS)+'\n'+raw)
        context={'protocol':proto,'client':c,'server':s,'start':start,'end':end,
                 'capture_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
                 'metadata_sha256':hashlib.sha256(metadata.read_bytes()).hexdigest()}
        try:result=wire.decode(raw.splitlines(),proto,c,s,start=start,end=end)
        except ValueError as exc:result={'status':'WIRE_INCONCLUSIVE','reason':str(exc),'qualified_rejections':[]}
        qualified=wire.expected_rejection(proto,result)
        diagnostic={**context,'decoder':result,'expected_cause_qualified':qualified}
        (out/('r41-final-'+proto+'-setup-context.json')).write_text(json.dumps(diagnostic,indent=2)+'\n')
        print('SETUP_WIRE_RESULT='+json.dumps(diagnostic),flush=True)
        # Actual Cause is authoritative; do not infer the PLMN validator ran
        # when the earlier CU admission check sent protocol Cause 3.
        return {'status':result['status'],'rejections':result['qualified_rejections'],
                'expected_cause_qualified':qualified,'capture_sha256':context['capture_sha256'],
                'metadata_sha256':context['metadata_sha256'],'cryptographic_peer_authentication':False}

    def path_mapping(svc,server,port,bad):
        obj=get('svc',svc);spec=obj['spec'];p=pod(server);m=p['metadata'];matches=[(i,v) for i,v in enumerate(spec['ports']) if v['port']==port and v.get('protocol')=='SCTP']
        require(len(matches)==1,'SERVICE_PORT_AMBIGUOUS');idx,v=matches[0]
        require(spec.get('selector') and all(m['labels'].get(key)==value for key,value in spec['selector'].items()),'SERVICE_SELECTOR')
        require(v.get('targetPort')==bad,'SERVICE_TARGET')
        es=json.loads(k.kub('get','endpointslices','-l','kubernetes.io/service-name='+svc,'-o','json'))['items'];require(len(es)==1,'SLICE_COUNT')
        e=es[0];require(any(o.get('kind')=='Service' and o.get('uid')==obj['metadata']['uid'] for o in e['metadata'].get('ownerReferences',[])),'SLICE_OWNER')
        pp=[x for x in e['ports'] if x.get('name')==v.get('name') and x.get('protocol')=='SCTP'];require(len(pp)==1 and pp[0].get('port')==bad,'SLICE_TARGET')
        ep=e['endpoints'];require(len(ep)==1 and ep[0].get('conditions',{}).get('ready') is True and not ep[0].get('conditions',{}).get('terminating') and ep[0].get('targetRef',{}).get('uid')==m['uid'] and ep[0].get('addresses')==[p['status']['podIP']],'SLICE_BACKEND')
        cname='cu' if server=='srsran-cu' else 'qualification-core'
        from r41_five_native_f1 import socket_ports
        ls=socket_ports(k.kub('exec',m['name'],'-c',cname,'--','cat','/proc/net/sctp/eps',timeout=12))
        require(port in ls and bad not in ls,'LISTENER_MISMATCH_NOT_OBSERVED')
        return idx,obj['metadata']['uid']
    def service_port(svc,port):
        obj=get('svc',svc);m=[(i,p) for i,p in enumerate(obj['spec']['ports']) if p['port']==port and p.get('protocol')=='SCTP'];require(len(m)==1 and m[0][1].get('targetPort')==port,'ORIGINAL_TARGET');return m[0][0],obj['metadata']['uid']
    def wait_mapping(svc,server,port,bad):
        end=time.monotonic()+45
        while time.monotonic()<end:
            try:return path_mapping(svc,server,port,bad)
            except (RuntimeError,KeyError,ValueError):time.sleep(2)
        raise RuntimeError('MAPPING_NOT_CONVERGED')
    def verify_loss(client,server,port,alternate=None):
        a=cu_helper.peer_table(k,pod(client),parse);b=cu_helper.peer_table(k,pod(server),parse)
        require(not any(r['remote_port'] in (port,alternate) and st==3 for r,st in a) and not any(r['local_port'] in (port,alternate) and st==3 for r,st in b),'ASSOCIATION_STILL_ESTABLISHED')
    def wait_crash(name,cname):
        end=time.monotonic()+180
        while time.monotonic()<end:
            try:
                p=pod(name);c=du_helper.application(p,cname);t=c.get('lastState',{}).get('terminated') or c.get('state',{}).get('terminated') or {}
                if not du_helper.ready(p) and c.get('ready') is False and type(t.get('exitCode')) is int and t['exitCode']!=0 and c.get('state',{}).get('waiting',{}).get('reason')=='CrashLoopBackOff':return p
            except (RuntimeError,KeyError):pass
            time.sleep(2)
        raise RuntimeError('NATIVE_CRASH_NOT_OBSERVED:'+name)
    def du_incident(td):
        win=du_helper.FaultWindow(td,load_catalog(),time.time);bad=wait_ip('srsran-du');bid=bad['metadata']['uid'];label('srsran-du',RAN)
        deadline=time.monotonic()+420
        while time.monotonic()<deadline:
            p=pods();d=du_helper.one(p,'srsran-du');require(d['metadata']['uid']==bid,'FAULT_DU_UID_DRIFT')
            raw=cu_helper.peer_table(k,du_helper.one(p,'srsran-cu'),parse);n=nodes();q=pods();at=time.time();dq=du_helper.one(q,'srsran-du')
            if dq['metadata']['uid']!=bid or du_helper.sample_gate(d,dq,raw)!='QUALIFIED':win.reset('AMBIGUOUS_SAMPLE');time.sleep(5);continue
            event=du_helper.fault_event(dq,cluster,at,raw);prev,persistent=win.ingest(event,q,n,at)
            if persistent:
                ev=five.current_evidence(prev[0],q,prev[1],n,prev[2],at,time.time());snap=safety.read_snapshot(win.journal)
                r=safety.review_with_safety(snap,ev,now=time.time(),cluster=cluster,service=RAN,core_service=CORE,origin='LOCAL_READ_ONLY_COLLECTION');ds=r['decisions']
                if len(ds)==1 and ds[0]['current_pod_bound'] and ds[0]['candidate_cause']=='DU_CRASH_LOOP' and ds[0]['proposed_action']=='INVESTIGATE_DU_CRASH_LOOP' and ds[0]['safety_review']['execution_allowed'] is False:
                    return ds[0],snap['alarm'][0]['incident_id'],bid,round(at-win.first,2)
            time.sleep(5)
        raise RuntimeError('DU_INCIDENT_NOT_QUALIFIED')
    def restore_proof(path,prior,changed):
        k.demand(labels);now={x:runtime(x) for x in labels}
        require(all(now[x][0]!=prior[x][0] for x in changed),'RESTORE_UID_NOT_FRESH')
        require(all(now[x]==prior[x] for x in labels if x not in changed),'UNEXPECTED_PEER_RUNTIME_CHANGE')
        c,d,a=ip('srsran-cu'),ip('srsran-du'),ip('qualification-core');counts={}
        for name,src,dst,port in [('f1u_ul',d,c,38472),('f1u_dl',c,d,38472),('ngu_ul',c,a,2152),('ngu_dl',a,c,2152)]:
            observed=frames(path,f'gtp.message==255 && gtp.teid!=0 && ip.src=={src} && ip.dst=={dst} && udp.dstport=={port}');require(observed,'G_PDU_DIRECTION_MISSING:'+name);counts[name]=len(observed)
        cu_svc=get('svc','srsran-cu')['spec']['clusterIP'];amf_svc=get('svc','amf-ngap-stable')['spec']['clusterIP']
        f1=du_helper.wire_frames(k,path,'f1ap','F1SetupRequest','F1SetupResponse',d,c,cu_svc)
        ng=du_helper.wire_frames(k,path,'ngap','NGSetupRequest','NGSetupResponse',c,a,amf_svc) if 'srsran-cu' in changed else None
        return {'fresh_ue_registration':True,'fresh_pdu_session':True,'ue_tun_ipv4':True,'icmp':[4,4],'G_PDU_counts':counts,'fresh_f1_setup':f1,'fresh_ng_setup':ng,'unchanged_peer_runtime':True,'capture_sha256':hashlib.sha256(path.read_bytes()).hexdigest()}
    def ue_check():
        deadline=time.monotonic()+180
        while time.monotonic()<deadline:
            k.demand(labels);raw=k.kub('logs','deployment/srsran-du','-c','ue',check=False)
            if frozen.REG.search(raw) and frozen.PDU.search(raw):break
            time.sleep(2)
        else:raise RuntimeError('FRESH_UE_NAS_PDU_TIMEOUT')
        tun=k.kub('exec','deployment/srsran-du','-c','ue','--','ip','-o','-4','addr','show','dev','oaitun_ue1')
        require(re.search(r'\binet 10\.45\.\d+\.\d+/',tun),'UE_TUN_MISSING')
        ping=k.kub('exec','deployment/srsran-du','-c','ue','--','ping','-I','oaitun_ue1','-c','4','-W','2','10.45.0.1')
        require(re.search(r'4 packets transmitted,\s*4 (?:packets )?received',ping) and '0% packet loss' in ping,'UE_PING_FAILED');time.sleep(2)
    def restore_ran(roles):
        if 'srsran-cu' in roles:scale('srsran-cu',0,1);wait_ready('srsran-cu');time.sleep(8)
        scale('srsran-du',0,1);wait_ready('srsran-du')
    selected=os.environ.get('R41_FINAL_PHASES',','.join(ALL)).split(',')
    require(selected and len(set(selected))==len(selected) and all(x in ALL for x in selected),'PHASE_SCOPE')
    report={'status':'INCOMPLETE','source_sha':os.environ['GITHUB_SHA'],'selected_phases':selected,'phases':{},'production_execution_eligible':False,'recovery_executor':'DISABLED','real_operator_approval':False}
    target=out/'r41-five-final-acceptance.json'
    def save():target.write_text(json.dumps(report,indent=2)+'\n');print('FINAL_ACCEPTANCE='+json.dumps(report),flush=True)
    tag_roles();k.demand(labels)
    with tempfile.TemporaryDirectory(prefix='r41-final-',dir=out) as tmp:
        td=Path(tmp)
        for phase in selected:
            print('BEGIN_PHASE='+phase,flush=True);guard();k.demand(labels);prior={x:runtime(x) for x in labels};fault=td/(phase+'-fault.pcap');restored=td/(phase+'-restored.pcap');proof={};changed={'srsran-du'};ledger=approval=plan=None
            # All mutations below are scoped to the disposable CI namespace.
            # On any failed assertion the workflow destroys its own cluster;
            # it never retries an ambiguous approved execution.
            if phase=='du_failure':
                name='srsran-du';original=command(name);require(original==['bash','/mnt/srsran/du-init.sh'],'DU_COMMAND_DRIFT');recreate(name)
                scale(name,1,0);patch_command(name,original,BAD_DU);scale(name,0,1)
                decision,incident,baduid,persistence=du_incident(td);dep=get('deployment',name)
                plan={'incident_id':incident,'alarm_ref':decision['alarm_ref'],'cluster_uid':cluster,'namespace_uid':nsuid,'service':RAN,'target_uid':baduid,'deployment_uid':dep['metadata']['uid'],'scenario':'du_failure','cause':decision['candidate_cause'],'recommendation':decision['proposed_action'],'operation':'RESTORE_ISOLATED_DU_COMMAND','before':BAD_DU,'after':original,'source_sha':os.environ['GITHUB_SHA']}
                key=secrets.token_bytes(32);ledger=auth.Ledger(td/'approval.sqlite',key);approval=auth.sign(plan,key,now=time.time(),nonce=secrets.token_hex(16))
                def current():return {**plan,'target_uid':uid(name),'deployment_uid':get('deployment',name)['metadata']['uid'],'before':command(name)}
                for candidate,actual,clock,iso,stop in [({**approval,'mac':'bad'},current(),time.time(),True,False),(approval,{**current(),'target_uid':'wrong'},time.time(),True,False),(approval,current(),approval['expires_at']+1,True,False),(approval,current(),time.time(),False,False),(approval,current(),time.time(),True,True)]:
                    try:ledger.claim(plan,candidate,actual,now=clock,isolated=iso,emergency_stop=stop)
                    except PermissionError:pass
                    else:raise RuntimeError('NEGATIVE_APPROVAL_CONTROL_ACCEPTED')
                require(ledger.status(approval)=='NOT_CLAIMED','NEGATIVE_CONTROL_SIDE_EFFECT')
                with capture(restored,pid,'sctp port 38412 or sctp port 38472 or udp port 2152 or udp port 38472'):
                    guard();ledger.claim(plan,approval,current(),now=time.time(),isolated=True,emergency_stop=False)
                    try:ledger.claim(plan,approval,current(),now=time.time(),isolated=True,emergency_stop=False)
                    except PermissionError:pass
                    else:raise RuntimeError('IMMEDIATE_REPLAY_ACCEPTED')
                    require(ledger.status(approval)=='EXECUTING','REPLAY_STATE_DRIFT')
                    try:patch_command(name,BAD_DU,original,plan['deployment_uid']);ledger.transition(approval,plan,'EXECUTING','APPLIED')
                    except Exception:ledger.transition(approval,plan,'EXECUTING','AMBIGUOUS');raise
                    try:
                        wait_ready(name);require(uid(name)!=baduid,'FAULT_UID_NOT_REPLACED');ue_check()
                    except Exception:
                        ledger.transition(approval,plan,'APPLIED','AMBIGUOUS');raise
                try:ledger.claim(plan,approval,current(),now=time.time(),isolated=True,emergency_stop=False)
                except PermissionError:pass
                else:raise RuntimeError('REPLAY_ACCEPTED')
                proof={'fault':'NATIVE_DU_CRASH_LOOP','decision':decision,'persistence_seconds':persistence,'approval_plan_sha256':auth.digest(plan),'approval_issuer':'EPHEMERAL_CI_TEST_AUTHORITY','negative_approval_controls':5,'replay_blocked':True,'production_validator_blocked':True}
            elif phase=='cu_failure':
                changed.add('srsran-cu');name='srsran-cu';original=command(name);require(original==['bash','/mnt/srsran/cu-init.sh'],'CU_COMMAND_DRIFT')
                scale('srsran-du',1,0);scale(name,1,0);patch_command(name,original,BAD_CU);scale(name,0,1)
                p=wait_crash(name,'cu');require(p['metadata']['uid']!=prior[name][0],'CU_FAULT_UID');verify_loss(name,'qualification-core',38412)
                scale(name,1,0);patch_command(name,BAD_CU,original)
                with capture(restored,pid,'sctp port 38412 or sctp port 38472 or udp port 2152 or udp port 38472'):restore_ran(changed);ue_check()
                proof={'fault':'NATIVE_CU_CRASH_LOOP','ngap_loss_observed':True}
            elif phase in ('f1_loss','ngap_loss'):
                f1=phase=='f1_loss';client='srsran-du' if f1 else 'srsran-cu';server='srsran-cu' if f1 else 'qualification-core';svc='srsran-cu' if f1 else 'amf-ngap-stable';port=38472 if f1 else 38412;bad=port+1
                scale('srsran-du',1,0)
                if not f1:changed.add('srsran-cu');scale('srsran-cu',1,0)
                idx,sid=service_port(svc,port);path=f'/spec/ports/{idx}/targetPort';patch_value('svc',svc,path,port,bad,sid);wait_mapping(svc,server,port,bad)
                with capture(fault,pid,f'sctp port {port} or sctp port {bad}'):
                    scale(client,0,1);p=wait_ip(client);time.sleep(25);require(uid(client)==p['metadata']['uid'],'FAULT_CLIENT_DRIFT');wait_mapping(svc,server,port,bad);verify_loss(client,server,port,bad)
                init=frames(fault,f'ip.src=={p["status"]["podIP"]} && ip.dst=={ip(server)} && sctp.dstport=={bad} && sctp.chunk_type==1');require(init,'NO_NATIVE_INIT_TO_BAD_TARGET')
                scale(client,1,0);patch_value('svc',svc,path,bad,port,sid)
                with capture(restored,pid,'sctp port 38412 or sctp port 38472 or udp port 2152 or udp port 38472'):restore_ran(changed);ue_check()
                proof={'fault':'NATIVE_SERVICE_TARGET_MISMATCH','native_init_frames':len(init),'bad_target':bad,'native_association_loss':True}
            elif phase=='amf_unavailable':
                changed.update(('srsran-cu','qualification-core'));name='qualification-core';cm=get('configmap',name);original=cm['data']['start.sh'];sid=cm['metadata']['uid']
                bad=amf_fault_script(original)
                app=get('deployment',name)['spec']['template']['spec']['containers'][0]
                require(app['name']==name and app.get('terminationMessagePath','/dev/termination-log')=='/dev/termination-log' and app.get('terminationMessagePolicy','File')=='File','CORE_TERMINATION_MESSAGE_CONTRACT')
                scale('srsran-du',1,0);scale('srsran-cu',1,0);scale(name,1,0);patch_value('configmap',name,'/data/start.sh',original,bad,sid);scale(name,0,1)
                fault_pod=wait_ip(name);fault_uid=fault_pod['metadata']['uid'];deadline=time.monotonic()+180;code=None
                while time.monotonic()<deadline:
                    p=pod(name);require(p['metadata']['uid']==fault_uid,'AMF_FAULT_UID_DRIFT')
                    code=amf_exit_marker(p)
                    if code is not None:break
                    time.sleep(2)
                require(code is not None,'AMF_NATIVE_TERMINATION_MESSAGE_NOT_CORROBORATED')
                print('AMF_NATIVE_EXIT_BOUND='+str(code),flush=True)
                scale(name,1,0);patch_value('configmap',name,'/data/start.sh',bad,original,sid)
                with capture(restored,pid,'sctp port 38412 or sctp port 38472 or udp port 2152 or udp port 38472'):
                    scale(name,0,1);core_ready();restore_ran(changed);ue_check()
                proof={'fault':'AMF_TRIGGERED_COMPOSITE_CORE_STARTUP_FAILURE','amf_native_nonzero_exit':True,'amf_exit_code':code,'termination_message_bound':True,'composite_core_replacement':True,'protected_amf_executor_authorized':False}
            else:
                f1=phase=='f1_setup_reject';role='du' if f1 else 'cu';client='srsran-'+role;server='srsran-cu' if f1 else 'qualification-core';cm=client+'-config';key=role+'.yml';obj=get('configmap',cm);original=obj['data'][key];cfg=yaml.safe_load(original);sid=obj['metadata']['uid']
                scale('srsran-du',1,0)
                if not f1:changed.add('srsran-cu');scale('srsran-cu',1,0)
                if f1:require(str(cfg['cell_cfg']['plmn'])=='20893','DU_PLMN_DRIFT');cfg['cell_cfg']['plmn']='00101'
                else:
                    entries=[x for a in cfg['cu_cp']['amf']['supported_tracking_areas'] for x in a['plmn_list']];require(entries and all(str(x['plmn'])=='20893' for x in entries),'CU_PLMN_DRIFT')
                    for x in entries:x['plmn']='00101'
                bad=yaml.safe_dump(cfg,sort_keys=False);path='/data/'+key;patch_value('configmap',cm,path,original,bad,sid)
                server_scope=server_capture_scope(server)
                start=time.time()
                with capture(fault,pid,'sctp port 38472' if f1 else 'sctp port 38412',netns=server_scope[2]):
                    scale(client,0,1);p=wait_ip(client);time.sleep(30);require(uid(client)==p['metadata']['uid'],'REJECTION_CLIENT_UID_DRIFT')
                end=time.time();require(server_capture_scope(server)==server_scope,'SERVER_CAPTURE_SCOPE_DRIFT')
                try:proof=native_rejection(fault,'f1ap' if f1 else 'ngap',p['status']['podIP'],ip(server),start,end)
                except (RuntimeError,ValueError,subprocess.TimeoutExpired) as exc:
                    proof={'status':'WIRE_INCONCLUSIVE','expected_cause_qualified':False,'error_class':type(exc).__name__}
                    print('SETUP_WIRE_COLLECTION_BLOCKED='+type(exc).__name__+':'+str(exc)[:160],flush=True)
                # Even if wire qualification fails, restore the exact baseline
                # before attempting the independent second Setup phase.
                scale(client,1,0);patch_value('configmap',cm,path,bad,original,sid)
                with capture(restored,pid,'sctp port 38412 or sctp port 38472 or udp port 2152 or udp port 38472'):restore_ran(changed);ue_check()
            try:service=restore_proof(restored,prior,changed)
            except Exception:
                if ledger:ledger.transition(approval,plan,'APPLIED','AMBIGUOUS')
                raise
            if ledger:ledger.transition(approval,plan,'APPLIED','VERIFIED');proof['isolated_execution_status']=ledger.status(approval)
            passed=phase not in ALL[5:] or proof.get('expected_cause_qualified') is True
            report['phases'][phase]={'fault_evidence':proof,'restoration':service,'status':'PASS' if passed else 'FAIL'};save();tag_roles()
        def passed(x):return report['phases'].get(x,{}).get('status')=='PASS'
        report['status']='ALL_SELECTED_PHASES_PASS' if all(passed(x) for x in selected) else 'INCOMPLETE'
        report['five_family_ue_restoration_qualified']=all(passed(x) for x in ALL[:5])
        report['both_setup_rejections_wire_correlated']=all(passed(x) for x in ALL[5:])
        report['cause_specific_isolated_du_approval_qualified']=passed('du_failure');save()
        require(report['status']=='ALL_SELECTED_PHASES_PASS','ONE_OR_MORE_SETUP_EVIDENCE_GATES_FAILED')
