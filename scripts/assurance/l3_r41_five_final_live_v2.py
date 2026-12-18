"""Integrated five-family incident and native transport read-only review.
No historical receipt is promoted to live proof; no workload or journal mutation.
"""
import argparse,json,os,socket,subprocess,sys,time,re,shutil,ipaddress
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from . import l3_r41_five_recovery as five,l3_r41_five_safety as safety
from . import l3_r41_3b_transport_evidence as transport
from . import l3_r41_3b1a_path_diagnostics as paths
from . import l3_r41_3b1b_conntrack as nat
from . import l3_r41_five_wire_v2 as wire
ROOT=five.ROOT; NS=five.NS; CTX=five.EXPECTED_CONTEXT

EDGE={'f1_loss':'f1c','ngap_loss':'n2'}

def peer_scope(name,evidence,network,service,core_service):
    """Require the exact identities from the evaluated network bracket."""
    if (not isinstance(network,dict) or network.get('table_collection_complete') is not True
            or network.get('input_origin')!='LOCAL_READ_ONLY_COLLECTION'
            or network.get('local_node_binding_qualified') is not True):return False
    c,s=five.PEERS[name];x,y=evidence.get(c,{}),evidence.get(s,{})
    bindings=network.get('bound_peer_uids',{})
    return bool(five.known(x.get('uid')) and five.known(y.get('uid')) and x['uid']!=y['uid']
                and bindings.get(c)==x['uid'] and bindings.get(s)==y['uid']
                and five.known(service) and five.known(core_service if s=='amf' else service)
                and x.get('service')==service and y.get('service')==(core_service if s=='amf' else service))

def alarm_scope(a,snapshot,report,*,cluster,service,now):
    return bool(report['governance_observe_only_clear'] and five.known(service) and five.known(cluster)
                and a.get('cluster')==cluster and a.get('namespace')==NS and a.get('service')==service
                and a.get('inhibited_by') is None
                and not five.condition_gates(a,now,five.load_catalog())
                and not five.incident_gates(a,five.index(snapshot['incident'],'incident_id')))

def edge_scope(a,name,evidence):
    c,s=five.PEERS[name];x,y=evidence.get(c,{}),evidence.get(s,{})
    return bool(five.known(x.get('uid')) and five.known(y.get('uid')) and
                a.get('resource')==x['uid']+'/'+EDGE[name]+'/'+y['uid'] and
                five.obs(a).get('resource_uid')==x['uid'])

def qualify_context(report,snapshot,evidence,network,*,cluster,service,core_service,now):
    alarms={five.digest(a['alarm_id']):a for a in snapshot['alarm']}
    by={p['scenario']:p for p in network.get('paths',[])} if network else {}
    count=0
    for d in report['decisions']:
        scenario=d['scenario'];a=alarms[d['alarm_ref']]
        related={'du_failure':('f1_loss',),'cu_failure':('f1_loss','ngap_loss'),
                 'f1_loss':('f1_loss',),'ngap_loss':('ngap_loss',),'amf_unavailable':('ngap_loss',)}[scenario]
        valid=alarm_scope(a,snapshot,report,cluster=cluster,service=core_service if scenario=='amf_unavailable' else service,now=now)
        out=[]
        for p in related:
            bound=valid and peer_scope(p,evidence,network,service,core_service)
            bound=bound and (edge_scope(a,p,evidence) if scenario in five.PEERS else d['current_pod_bound'])
            path=by.get(p,{}) if bound else {}
            status=path.get('nat_status','NOT_QUALIFIED')
            established=status=='CONNTRACK_DNAT_TUPLE_MATCH_OBSERVED_TWICE' and path.get('nat_mapping_verified_in_sampled_conntrack') is True
            direct=path.get('api_transport_status')=='DIRECT_TRANSPORT_ROWS_OBSERVED_TWICE'
            conflict=bool((established or direct) and five.obs(a).get('f1_association' if p=='f1_loss' else 'ngap_association') is False)
            out.append({'scenario':p,'incident_peer_scope_bound':bool(bound),'transport_observation':path.get('api_transport_status','NOT_OBSERVABLE'),'sampled_nat_observation':status,'setup_outcome':'NOT_AUTHENTICATED','association_loss_contradicted_by_current_sample':conflict})
            if bound:count+=1
        d['live_transport_context']=out
        if any(x['association_loss_contradicted_by_current_sample'] for x in out):
            d['blockers']=sorted(set(d['blockers']+['CURRENT_TRANSPORT_ESTABLISHED_RECHECK_INCIDENT']))
    report.update(schema='l3-r41-five-final-live-v2',transport_collection=network or {'status':'NOT_OBSERVABLE'},
                  incident_transport_context_count=count,current_dell_incident_qualified=False,
                  production_execution_eligible=False,execution_allowed=False)
    return report

# Local reads only. Fixed executable search directories, exact CRI socket,
# bounded commands, no traffic generation, no payload artifact on Dell.
def root_read(tool,*args,timeout=4):
    binary=shutil.which(tool,path='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin')
    if binary is None:raise ValueError('LOCAL_TOOL_UNAVAILABLE')
    p=subprocess.run(['/usr/bin/sudo','-n','--',binary,*args],stdin=subprocess.DEVNULL,
                     stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
    if p.returncode or len(p.stdout)>1024*1024:raise ValueError('LOCAL_READ_FAILED_OR_BOUND')
    return p.stdout.decode('utf8','strict')

def sandbox_identity(info,role):
    st=info['status'];m=st['metadata'];pid=info['info']['pid'];sid=st['id']
    if not (m.get('uid')==role['uid'] and m.get('name')==role['name'] and m.get('namespace')==NS
            and st.get('state')=='SANDBOX_READY' and st.get('network',{}).get('ip')==role['ip']
            and type(pid) is int and pid>1 and re.fullmatch(r'[0-9a-f]{64}',sid)):
        raise ValueError('SERVER_SANDBOX_UNBOUND')
    return sid,pid,role['ip']

def server_scope(role):
    if role.get('state')!='running':raise ValueError('SERVER_NOT_RUNNING')
    def cri(*args):return json.loads(root_read('crictl','--runtime-endpoint','unix:///run/containerd/containerd.sock',*args))
    items=cri('pods','--namespace',NS,'--name',role['name'],'-o','json')['items']
    matches=[p for p in items if p.get('state')=='SANDBOX_READY' and all(p.get('metadata',{}).get(k)==v for k,v in [('uid',role['uid']),('name',role['name']),('namespace',NS)])]
    if len(matches)!=1:raise ValueError('SERVER_SANDBOX_AMBIGUOUS')
    sid=matches[0]['id']
    if not isinstance(sid,str) or not re.fullmatch(r'[0-9a-f]{64}',sid):raise ValueError('SERVER_SANDBOX_ID')
    identity=sandbox_identity(cri('inspectp',sid),role)
    if identity[0]!=sid:raise ValueError('SERVER_SANDBOX_DRIFT')
    path='/proc/'+str(identity[1])+'/ns/net'
    inode=root_read('stat','-Lc','%i',path).strip();host=root_read('stat','-Lc','%i','/proc/1/ns/net').strip()
    if not inode.isdecimal() or inode==host:raise ValueError('SERVER_NETNS_UNBOUND')
    links=json.loads(root_read('nsenter','--net='+path,'ip','-j','addr','show','dev','eth0'))
    if len(links)!=1 or links[0].get('ifname')!='eth0' or [a.get('local') for a in links[0].get('addr_info',[]) if a.get('family')=='inet']!=[role['ip']]:raise ValueError('SERVER_ETH0_UNBOUND')
    return identity,path,inode

def passive_one(bound,name):
    c,s=five.PEERS[name];proto='f1ap' if name=='f1_loss' else 'ngap';port=38472 if name=='f1_loss' else 38412
    try:
        client,server=(str(ipaddress.IPv4Address(bound[r]['ip'])) for r in (c,s))
        before=server_scope(bound[s]);start=time.time()
        raw=root_read('nsenter','--net='+before[1],'tshark','-n','-p','-i','eth0','-a','duration:8','-c','200','-f',f'sctp port {port} and host {client} and host {server}',*wire.field_args(),timeout=14)
        end=time.time()
        if server_scope(bound[s])!=before:raise ValueError('SERVER_CAPTURE_SCOPE_DRIFT')
        result=wire.decode(raw.splitlines(),proto,client,server,start=start,end=end)
        return dict(result,client_uid=bound[c]['uid'],server_uid=bound[s]['uid'],capture_scope='BOUND_LOCAL_SERVER_ETH0')
    except (OSError,ValueError,KeyError,TypeError,subprocess.TimeoutExpired):
        return {'status':'PASSIVE_CAPTURE_UNAVAILABLE_OR_INCONCLUSIVE','qualified_rejections':[]}

def passive_wire(bound,selected):
    if not selected:return {}
    with ThreadPoolExecutor(max_workers=2) as pool:
        values=list(pool.map(lambda name:passive_one(bound,name),selected))
    return dict(zip(selected,values))

def bind_rejections(report,snapshot,evidence,observed,network,*,now,cluster,service,core_service):
    """Context and recommendations only. Never clear alarms or authorize action."""
    alarms={five.digest(a['alarm_id']):a for a in snapshot['alarm']};count=0;exchanges=0
    for d in report['decisions']:
        name=d['scenario'];o=observed.get(name,{})
        if name not in five.PEERS or o.get('status')!='WIRE_CORRELATED_SETUP_REJECTION' or o.get('capture_scope')!='BOUND_LOCAL_SERVER_ETH0':continue
        a=alarms[d['alarm_ref']];c,s=five.PEERS[name];x,y=evidence.get(c,{}),evidence.get(s,{})
        if not (alarm_scope(a,snapshot,report,cluster=cluster,service=service,now=now)
                and peer_scope(name,evidence,network,service,core_service) and edge_scope(a,name,evidence)
                and o.get('client_uid')==x['uid'] and o.get('server_uid')==y['uid']):continue
        proto='f1ap' if name=='f1_loss' else 'ngap'
        rows=o.get('qualified_rejections',[])
        if not isinstance(rows,list) or not 1<=len(rows)<=200:continue
        fresh=[r for r in rows if r.get('protocol')==proto and five.stamp(r.get('request_at')) and five.stamp(r.get('failure_at'))
               and a['condition_since']<=r['request_at']<r['failure_at']<=now and now-r['failure_at']<=five.MAX_AGE
               and r.get('reciprocal_sctp_init_tags_matched') is True and (proto!='f1ap' or r.get('f1_transaction_id_matched') is True)
               and wire.CAUSE.get((proto,r.get('cause_group'),r.get('cause_value')))==r.get('cause_label')
               and (r.get('time_to_wait_seconds') is None or type(r['time_to_wait_seconds']) is int and r['time_to_wait_seconds'] in wire.WAIT)]
        if len(fresh)!=len(rows):continue
        # Retries on separately correlated associations may agree. Conflicting
        # causes/constraints remain ambiguous and cannot promote a hypothesis.
        keys={(v['cause_group'],v['cause_value'],v['time_to_wait_seconds']) for v in fresh}
        if len(keys)!=1 or len({(v['request_at'],v['failure_at']) for v in fresh})!=len(fresh):continue
        v=max(fresh,key=lambda item:item['failure_at']);count+=1;exchanges+=len(fresh)
        d['live_setup_context']={k:val for k,val in v.items() if k not in ('request_at','failure_at')}
        d['live_setup_context'].update(correlated_exchange_count=len(fresh),
            protocol_cause_hypothesis='F1_SETUP_REJECTED' if proto=='f1ap' else 'NG_SETUP_REJECTED',
            protocol_recommendation='INVESTIGATE_F1_CAUSE_AND_RETRY_CONSTRAINT' if proto=='f1ap' else 'INVESTIGATE_NG_CAUSE_AND_RETRY_CONSTRAINT',
            cryptographic_peer_authentication=False,independent_service_health_proven=False)
        d['protocol_status']='WIRE_CORRELATED_SETUP_REJECTION_NOT_ASSOCIATION_LOSS_PROOF'
        # Preserve original candidate, safety blocks and alarms; the Setup
        # rejection is a separate investigation context, not a loss diagnosis.
    report.update(wire_correlated_setup_rejections=exchanges,incident_setup_context_count=count,
        authenticated_protocol_failures=0,authenticated_setup_rejection_qualified=False,
        current_f1ap_ngap_outcomes='WIRE_CORRELATED_REJECTION_OBSERVED' if count else 'NOT_AUTHENTICATED',
        wire_capture_statuses={k:v['status'] for k,v in observed.items()},
        cryptographic_peer_authentication=False,production_execution_eligible=False,execution_allowed=False)
    return report


def inspect_live():
    from .kubernetes import KubernetesReader
    from .l3_r36_research_protocol_bridge import governance
    from .locking import exclusive
    sys.path.insert(0,str(ROOT/'scripts'))
    from runtime_config import load_config
    from state_schema import validate_state
    from scenario_registry import load_registry
    import yaml
    five.gate(os.geteuid()!=0,'RUN_AS_NORMAL_USER')
    cfg=load_config(require=('kubernetes','osm'))
    def state():
        s=validate_state(yaml.safe_load(Path(cfg['ACTIVE_STATE_PATH']).read_text()),load_registry())
        five.gate(s['context']['namespace']==NS,'ACTIVE_NAMESPACE_MISMATCH');return s
    safe={'mode':'OBSERVE_ONLY','emergency_stop':False,'executor':'DISABLED'}
    with exclusive(Path(cfg['RUNTIME_DIR'])/'.l3-collection.lock'):
        five.gate(governance()==safe,'GOVERNANCE_BLOCKED'); initial=state()
        reader=KubernetesReader(cfg,NS,budget=6)
        prefix=['kubectl','--kubeconfig',cfg['OSM_KUBECONFIG_PATH']]
        def context():
            r=reader.run_json(prefix+['config','view','--minify','-o','json']);five.gate(r.get('current-context')==CTX,'CONTEXT_MISMATCH')
        def lists():return tuple(reader.run_json(prefix+['--context',CTX,'--request-timeout=5s','--chunk-size=0','get',k,'-n',NS,'-o','json']) for k in ('services','endpoints'))
        def pods():return reader(['get','pods','-n',NS,'-o','json'])
        def nodes():return reader(['get','nodes','-o','json'])
        def host_net():
            try:
                r=subprocess.run(['/usr/bin/sudo','-n','/usr/bin/stat','-L','-c','%i','/proc/1/ns/net'],capture_output=True,timeout=3,check=False)
                return r.returncode==0 and int(r.stdout.strip())==os.stat('/proc/self/ns/net').st_ino
            except (OSError,ValueError,subprocess.TimeoutExpired):return False
        local=host_net(); hostname=socket.gethostname().lower(); samples=[]; reads=[]; role=[]; errors=[]
        context(); early=safety.read_snapshot(ROOT/'.runtime/assurance.sqlite'); observed={}
        for i in range(2):
            five.gate(governance()==safe and state()==initial,'STATE_OR_GOVERNANCE_DRIFT')
            p=pods();start=time.time(); n=nodes()
            try:
                bound=transport.bindings(p,start);sv,ep=lists();tables={r:transport.read_table(cfg,r,bound[r]['name']) if bound[r]['state']=='running' else None for r in transport.ROLES}
                inv=paths.inventory(p,sv,ep,start)
                ct=nat.read_conntrack() if local and nat.local_binding(p,inv,hostname) else (None,'LOCAL_NODE_BINDING_UNQUALIFIED')
                if i==0 and local and nat.local_binding(p,inv,hostname):
                    selected=set()
                    for a in early['alarm']:
                        scenario=five.BY_ALARM.get(a.get('alarm_type'))
                        if scenario in five.PEERS and a.get('status')=='firing' and a.get('service')==initial['osm'].get('active_instance_id') and a.get('cluster')==initial['context']['cluster_uid'] and a.get('namespace')==NS:
                            c,s=five.PEERS[scenario];parts=a.get('resource','').split('/')
                            if len(parts)==3 and parts==[bound[c]['uid'],EDGE[scenario],bound[s]['uid']] and five.obs(a).get('resource_uid')==bound[c]['uid']:
                                selected.add(scenario)
                    observed=passive_wire(bound,sorted(selected))
                sv2,ep2=lists(); q=pods();end=time.time()
                samples.append((p,sv,ep,tables,q,sv2,ep2,start,end));reads.append(ct)
            except (OSError,ValueError,KeyError,TypeError,RuntimeError) as exc:
                errors.append(type(exc).__name__);q=pods();end=time.time()
            role.append((q,n,end))
            if i==0:time.sleep(2)
        context(); snapshot=safety.read_snapshot(ROOT/'.runtime/assurance.sqlite')
        five.gate(governance()==safe and state()==initial,'STATE_OR_GOVERNANCE_DRIFT'); now=time.time()
        evidence=five.current_evidence(role[0][0],role[1][0],role[0][1],role[1][1],role[0][2],role[1][2],now)
        network=None
        if len(samples)==2:
            try:
                network=nat.evaluate(samples,reads,now=now,hostname=hostname,origin='LOCAL_READ_ONLY_COLLECTION')
                # nat.evaluate has already enforced stable identities across both brackets.
                last=transport.bindings(samples[1][4],samples[1][7]);network['bound_peer_uids']={k:v['uid'] for k,v in last.items()}
            except (ValueError,KeyError,TypeError,RuntimeError) as exc:network=None;errors.append(type(exc).__name__)
        scope=dict(now=now,cluster=initial['context']['cluster_uid'],service=initial['osm'].get('active_instance_id'),core_service=initial['osm'].get('core_instance_id'))
        report=safety.review_with_safety(snapshot,evidence,origin='LOCAL_READ_ONLY_COLLECTION',lifecycle=initial['osm'],**scope)
        report=qualify_context(report,snapshot,evidence,network,**scope)
        report['collection_status']='COMPLETE' if network and network['table_collection_complete'] else 'PARTIAL_FAIL_CLOSED'
        report['transport_collection_errors']=errors
        # Network evaluation proves stable runtime identities over both brackets.
        # If it fails, capture provenance cannot promote a rejection.
        return bind_rejections(report,snapshot,evidence,observed if network and network['table_collection_complete'] else {},network,**scope)

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--inspect-live-readonly',action='store_true',required=True);a.parse_args()
    try:
        five.gate(Path.cwd().resolve()==ROOT and (ROOT/'.git').exists(),'REPOSITORY_ROOT_MISMATCH')
        r=inspect_live();print(json.dumps(r,indent=2,sort_keys=True,allow_nan=False));return 0 if r['collection_status']=='COMPLETE' else 2
    except Exception as e:
        print(json.dumps({'status':'BLOCKED','error_class':type(e).__name__,'failed_gate':str(e) if isinstance(e,five.ReviewGate) else 'SOURCE_OR_COLLECTION_UNAVAILABLE','execution_allowed':False,'recovery_executor':'DISABLED'}));return 2
if __name__=='__main__':raise SystemExit(main())
