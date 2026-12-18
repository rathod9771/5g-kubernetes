"""Integrated five-family incident and native transport read-only review.
No historical receipt is promoted to live proof; no workload or journal mutation.
"""
import argparse,json,os,socket,subprocess,sys,time
from pathlib import Path
from . import l3_r41_five_recovery as five,l3_r41_five_safety as safety
from . import l3_r41_3b_transport_evidence as transport
from . import l3_r41_3b1a_path_diagnostics as paths
from . import l3_r41_3b1b_conntrack as nat
from . import l3_r41_five_wire as wire
ROOT=five.ROOT; NS=five.NS; CTX=five.EXPECTED_CONTEXT

def qualify_context(report,snapshot,evidence,network,*,cluster,service,core_service,now):
    """Bind current transport evidence to the exact incident endpoints.
    An established path never proves service health or clears an alarm.
    """
    alarms={five.digest(a['alarm_id']):a for a in snapshot['alarm']}
    by={p['scenario']:p for p in network.get('paths',[])} if network else {}
    for d in report['decisions']:
        scenario=d['scenario']; a=alarms[d['alarm_ref']]
        related={'du_failure':('f1_loss',),'cu_failure':('f1_loss','ngap_loss'),
                 'f1_loss':('f1_loss',),'ngap_loss':('ngap_loss',),'amf_unavailable':('ngap_loss',)}[scenario]
        valid=not five.condition_gates(a,now,five.load_catalog()) and not five.incident_gates(a,five.index(snapshot['incident'],'incident_id')) and report['governance_observe_only_clear'] and a.get('inhibited_by') is None
        expected=core_service if scenario=='amf_unavailable' else service
        valid=valid and a.get('cluster')==cluster and a.get('namespace')==NS and a.get('service')==expected
        out=[]
        for p in related:
            client,server=five.PEERS[p]; x,y=evidence.get(client,{}),evidence.get(server,{})
            bound=valid and five.known(x.get('uid')) and five.known(y.get('uid')) and x['uid']!=y['uid'] and x.get('service')==service and y.get('service')==(core_service if server=='amf' else service)
            if scenario in five.PEERS:
                parts=a.get('resource','').split('/')
                bound=bound and len(parts)==3 and parts[0]==x.get('uid') and parts[2]==y.get('uid') and five.obs(a).get('resource_uid')==x.get('uid')
            else: bound=bound and d['current_pod_bound']
            path=by.get(p,{}) if bound else {}
            status=path.get('nat_status','NOT_QUALIFIED')
            established=status=='CONNTRACK_DNAT_TUPLE_MATCH_OBSERVED_TWICE' and path.get('nat_mapping_verified_in_sampled_conntrack') is True
            direct=path.get('api_transport_status')=='DIRECT_TRANSPORT_ROWS_OBSERVED_TWICE'
            out.append({'scenario':p,'incident_peer_scope_bound':bool(bound),'transport_observation':path.get('api_transport_status','NOT_OBSERVABLE'),'sampled_nat_observation':status,'setup_outcome':'NOT_AUTHENTICATED','association_loss_contradicted_by_current_sample':bool((established or direct) and five.obs(a).get('f1_association' if p=='f1_loss' else 'ngap_association') is False)})
        d['live_transport_context']=out
        if any(p['association_loss_contradicted_by_current_sample'] for p in out):
            d['blockers']=sorted(set(d['blockers']+['CURRENT_TRANSPORT_ESTABLISHED_RECHECK_INCIDENT']))
    report.update(schema='l3-r41-five-final-live-v1',transport_collection=network or {'status':'NOT_OBSERVABLE'},current_dell_incident_qualified=False,production_execution_eligible=False,execution_allowed=False)
    return report

def passive_wire(bound,selected):
    """Capture only fixed peer pairs for active alarms, output metadata only."""
    import ipaddress
    if not selected:return {}
    pairs=[]
    for scenario in selected:
        c,s=five.PEERS[scenario];a,b=(str(ipaddress.IPv4Address(bound[r]['ip'])) for r in (c,s))
        pairs.append('(host '+a+' and host '+b+')')
    expression='ip proto 132 and ('+' or '.join(pairs)+')'
    start=time.time()
    try:
        p=subprocess.run(['/usr/bin/sudo','-n','/usr/bin/tshark','-n','-i','any','-a','duration:12','-c','200','-f',expression,*wire.field_args()],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20,check=False)
        end=time.time()
        if p.returncode or len(p.stdout)>1024*1024:raise ValueError('CAPTURE_FAILED_OR_BOUND')
        rows=p.stdout.decode('utf8','strict').splitlines();out={}
        for scenario in selected:
            c,s=five.PEERS[scenario];r=wire.decode(rows,'f1ap' if scenario=='f1_loss' else 'ngap',bound[c]['ip'],bound[s]['ip'],start=start,end=end)
            out[scenario]=dict(r,client_uid=bound[c]['uid'],server_uid=bound[s]['uid'])
        return out
    except (OSError,ValueError,subprocess.TimeoutExpired):return {s:{'status':'PASSIVE_CAPTURE_UNAVAILABLE','qualified_rejections':[]} for s in selected}


def bind_rejections(report,snapshot,evidence,observed,*,now,cluster,service,core_service):
    """Separate native Setup rejection evidence from transport-loss causality."""
    alarms={five.digest(a['alarm_id']):a for a in snapshot['alarm']};count=0
    for d in report['decisions']:
        name=d['scenario'];o=observed.get(name,{})
        if name not in five.PEERS or not o.get('qualified_rejections'):continue
        a=alarms[d['alarm_ref']];c,s=five.PEERS[name];x,y=evidence.get(c,{}),evidence.get(s,{})
        if not (report['governance_observe_only_clear'] and a.get('cluster')==cluster and a.get('namespace')==NS and a.get('service')==service and a.get('inhibited_by') is None
                and not five.condition_gates(a,now,five.load_catalog()) and not five.incident_gates(a,five.index(snapshot['incident'],'incident_id'))
                and five.known(x.get('uid')) and five.known(y.get('uid')) and x['uid']!=y['uid'] and o.get('client_uid')==x['uid'] and o.get('server_uid')==y['uid']
                and x.get('service')==service and y.get('service')==(core_service if s=='amf' else service)):continue
        parts=a.get('resource','').split('/')
        if len(parts)!=3 or parts[0]!=x['uid'] or parts[2]!=y['uid'] or five.obs(a).get('resource_uid')!=x['uid']:continue
        fresh=[r for r in o['qualified_rejections'] if a['condition_since']<=r['request_at']<r['failure_at']<=now and now-r['failure_at']<=five.MAX_AGE]
        if len(fresh)!=1:continue
        r=fresh[0];count+=1
        d['live_setup_context']={k:v for k,v in r.items() if k not in ('request_at','failure_at')}
        d['protocol_status']='WIRE_CORRELATED_SETUP_REJECTION_NOT_ASSOCIATION_LOSS_PROOF'
        if all(z.get('facts',{}).get('pod_ready') is True and z['facts'].get('node_ready') is True for z in (x,y)):
            stem='f1' if name=='f1_loss' else 'ng';facts={c+'_healthy':True,s+'_healthy':True,stem+'_setup_failure_seen':True,stem+'_cause_ie':r['cause_group']+':'+r['cause_label'],stem+'_time_to_wait_seconds':r['time_to_wait_seconds']}
            candidate=five.fixture_case(name,facts)
            d['live_setup_context']['protocol_cause_hypothesis']=candidate['candidate_cause'];d['live_setup_context']['protocol_recommendation']=candidate['proposed_action']
        # Never clear or authorize an incident on this evidence alone.
    report['wire_correlated_setup_rejections']=count
    report['authenticated_protocol_failures']=count
    report['authenticated_setup_rejection_qualified']=count>0
    report['current_f1ap_ngap_outcomes']='WIRE_CORRELATED_REJECTION_OBSERVED' if count else 'NOT_AUTHENTICATED'
    report['wire_capture_statuses']={k:v['status'] for k,v in observed.items()}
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
                            if len(parts)==3 and parts[0]==bound[c]['uid'] and parts[2]==bound[s]['uid'] and five.obs(a).get('resource_uid')==bound[c]['uid']:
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
            try:network=nat.evaluate(samples,reads,now=now,hostname=hostname,origin='LOCAL_READ_ONLY_COLLECTION')
            except (ValueError,KeyError,TypeError,RuntimeError) as exc:errors.append(type(exc).__name__)
        scope=dict(now=now,cluster=initial['context']['cluster_uid'],service=initial['osm'].get('active_instance_id'),core_service=initial['osm'].get('core_instance_id'))
        report=safety.review_with_safety(snapshot,evidence,origin='LOCAL_READ_ONLY_COLLECTION',lifecycle=initial['osm'],**scope)
        report=qualify_context(report,snapshot,evidence,network,**scope)
        report['collection_status']='COMPLETE' if network and network['table_collection_complete'] else 'PARTIAL_FAIL_CLOSED'
        report['transport_collection_errors']=errors
        # Network evaluation proves stable runtime identities over both brackets.
        # If it fails, capture provenance cannot promote a rejection.
        return bind_rejections(report,snapshot,evidence,observed if network else {},**scope)

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--inspect-live-readonly',action='store_true',required=True);a.parse_args()
    try:
        five.gate(Path.cwd().resolve()==ROOT and (ROOT/'.git').exists(),'REPOSITORY_ROOT_MISMATCH')
        r=inspect_live();print(json.dumps(r,indent=2,sort_keys=True,allow_nan=False));return 0 if r['collection_status']=='COMPLETE' else 2
    except Exception as e:
        print(json.dumps({'status':'BLOCKED','error_class':type(e).__name__,'failed_gate':str(e) if isinstance(e,five.ReviewGate) else 'SOURCE_OR_COLLECTION_UNAVAILABLE','execution_allowed':False,'recovery_executor':'DISABLED'}));return 2
if __name__=='__main__':raise SystemExit(main())
