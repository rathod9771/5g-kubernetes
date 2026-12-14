"""Five-family recovery decision entry point. Read-only; never an executor.
R41.4A rules are reused. Local Kubernetes/journal evidence is source assertion,
not authenticated protocol or independent service proof. Other 18 deferred.
"""
import argparse
import json
import math
from pathlib import Path
import sqlite3
import sys
import time
from . import l3_r41_4_recovery_decisions as rules
from . import l3_r41_3a_container_evidence as containers
from .catalog import load_catalog
from .model import digest, timestamp
from .hybrid_recovery_incident_bridge import ACTIVE_INCIDENT_STATES
from .native_dell_observer import NS, EXPECTED_CONTEXT, TARGETS

ROOT=Path(__file__).resolve().parents[2]
FAMILIES={'du_failure':'DUUnavailable','cu_failure':'CUUnavailable', 'f1_loss':'F1AssociationLost','ngap_loss':'NGAPAssociationLost','amf_unavailable':'AMFUnavailable'}
BY_ALARM={v:k for k,v in FAMILIES.items()}
ROLE={'du_failure':'du','cu_failure':'cu','amf_unavailable':'amf'}
PEERS={'f1_loss':('du','cu'),'ngap_loss':('cu','amf')}
VERIFY={'du_failure':('DU_READY_STABLE','F1AP_AND_CELL_SERVICE_RESTORED','NO_NEW_RESTARTS'), 'cu_failure':('CU_READY_STABLE','F1AP_AND_NGAP_SERVICE_RESTORED','NO_NEW_RESTARTS'), 'amf_unavailable':('AMF_READY_STABLE','NGAP_AND_REGISTRATION_SERVICE_RESTORED','PROTECTED_CORE_OPERATOR_CLEARANCE'), 'f1_loss':('BOUND_F1_TRANSPORT_RESTORED','F1AP_PROCEDURE_AND_CELL_SERVICE_VERIFIED'), 'ngap_loss':('BOUND_N2_TRANSPORT_RESTORED','NGAP_PROCEDURE_AND_REGISTRATION_VERIFIED')}
MAX_ROWS=500
MAX_RECORD=131072
MAX_AGE=120


def known(v):
    return isinstance(v,str) and 0<len(v)<=200 and v!='unknown' and all(ord(c)>=32 for c in v)


def stamp(v):
    return type(v) in (int,float) and math.isfinite(v) and v>=0


def obs(a):
    o=a.get('observations')
    return o if isinstance(o,dict) else {}


def read_snapshot(path):
    """Read one bounded SQL transaction, without Store.__init__ (which can create files)."""
    path=Path(path)
    if path.is_symlink() or not path.is_file(): raise ValueError('JOURNAL_MISSING_OR_LINKED')
    # Existing WAL readers can require shared-memory bookkeeping; do not create sidecars.
    for suffix in ('-wal','-shm'):
        if Path(str(path)+suffix).is_symlink(): raise ValueError('JOURNAL_SIDECAR_LINKED')
    with path.open('rb') as f:
        header=f.read(100)
    if len(header)!=100 or header[:16]!=b'SQLite format 3\x00': raise ValueError('INVALID_JOURNAL_HEADER')
    if (header[18:20]==b'\x02\x02' or Path(str(path)+'-wal').exists()) and not all(Path(str(path)+suffix).is_file() for suffix in ('-wal','-shm')):
        raise ValueError('WAL_SHM_NOT_PRESENT')
    con=sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=.2)
    try:
        con.execute('PRAGMA query_only=ON'); con.execute('BEGIN')
        def read(kind):
            rows=con.execute('SELECT length(CAST(data AS BLOB)), CASE WHEN length(CAST(data AS BLOB))<=? THEN data END FROM objects WHERE kind=? LIMIT ?', (MAX_RECORD,kind,MAX_ROWS+1))
            out=[]; total=0
            for size,data in rows:
                total+=size or 0
                if len(out)>=MAX_ROWS or data is None or total>8*1024*1024: raise ValueError('JOURNAL_BOUND_EXCEEDED')
                out.append(json.loads(data))
            return out
        result={k:read(k) for k in ('alarm','incident')}
        row=con.execute("SELECT CASE WHEN length(CAST(data AS BLOB))<=? THEN data END FROM objects WHERE kind='control' AND id='governance'",(MAX_RECORD,)).fetchone()
        result['governance']=json.loads(row[0]) if row and row[0] is not None else None
        return result
    finally: con.close()


def index(rows,key):
    if not isinstance(rows,list) or len(rows)>MAX_ROWS: raise ValueError('SNAPSHOT_BOUND')
    out={}
    for r in rows:
        if not isinstance(r,dict) or not known(r.get(key)) or r[key] in out: raise ValueError('SNAPSHOT_IDENTITY')
        out[r[key]]=r
    return out


def condition_gates(a,now,catalog):
    reasons=[]
    if a.get('provenance')!='LIVE': reasons.append('NOT_LIVE_SOURCE_ASSERTION')
    if a.get('status')!='firing' or a.get('state') not in ('RAISED','UPDATED','ACKNOWLEDGED'): reasons.append('ALARM_NOT_ACTIVE')
    if any(not known(a.get(k)) for k in ('cluster','namespace','resource','correlation_id')): reasons.append('UNBOUND_ALARM_SCOPE')
    for k in ('stale','maintenance','flapping'):
        if a.get(k) is not False: reasons.append(k.upper()+'_ACTIVE_OR_UNKNOWN')
    last, onset=a.get('last_seen'),a.get('condition_since')
    if not stamp(last) or not stamp(onset) or not 0<=onset<=last<=now or now-last>min(MAX_AGE,catalog[a['alarm_type']]['max_age']): reasons.append('STALE_OR_INVALID_TIME')
    elif last-onset<catalog[a['alarm_type']]['persistence'] or (catalog[a['alarm_type']]['persistence']>0 and (type(a.get('samples')) is not int or a['samples']<2)):
        reasons.append('PERSISTENCE_NOT_ESTABLISHED')
    return reasons


def incident_gates(a,incidents):
    i=incidents.get(a.get('incident_id')) if isinstance(a.get('incident_id'),str) else None
    if not i: return ['NO_BOUND_INCIDENT']
    bad=[]
    if i.get('state') not in ACTIVE_INCIDENT_STATES: bad.append('INCIDENT_NOT_ACTIVE')
    if i.get('provenance')!=a.get('provenance') or i.get('correlation_id')!=a.get('correlation_id'): bad.append('INCIDENT_SCOPE_MISMATCH')
    if not isinstance(i.get('source_alarms'),list) or a['alarm_id'] not in i['source_alarms']: bad.append('ALARM_NOT_LINKED')
    if not known(a.get('service')) or not isinstance(i.get('affected_services'),list) or a['service'] not in i['affected_services']: bad.append('INCIDENT_SERVICE_UNBOUND')
    if not stamp(i.get('detected_at')) or not stamp(a.get('last_seen')) or i['detected_at']>a['last_seen']+1: bad.append('INCIDENT_TIME_UNBOUND')
    uid=obs(a).get('resource_uid')
    if known(uid) and (not isinstance(i.get('resource_ids'),list) or uid not in i['resource_ids']): bad.append('INCIDENT_RESOURCE_UID_UNBOUND')
    return bad

class ReviewGate(ValueError):
    pass

def gate(ok,code):
    if not ok: raise ReviewGate(code)


def fixture_case(scenario,facts):
    """Existing cause rules with explicit tri-state protocol handling; no live trust."""
    gate(scenario in FAMILIES,'OUT_OF_FIVE_SCOPE')
    r=rules.plan_case({'scenario':scenario,'facts':facts})
    return {**r,'verification_requirements':list(VERIFY[scenario]),
            'execution_allowed':False,'live_cause_confirmed':False}


def list_items(payload):
    gate(isinstance(payload,dict) and isinstance(payload.get('items'),list) and len(payload['items'])<=256 and not payload.get('metadata',{}).get('continue'),'INCOMPLETE_K8S_LIST')
    return payload['items']


def role_rows(payload):
    result={}; seen=set()
    for p in list_items(payload):
        m=p['metadata']; name=m.get('name'); uid=m.get('uid')
        gate(known(name) and known(uid) and uid not in seen and m.get('namespace')==NS,'POD_IDENTITY')
        seen.add(uid)
        for role,(prefix,cname) in TARGETS.items():
            if not name.startswith(prefix): continue
            gate(role not in result and not m.get('deletionTimestamp'),'AMBIGUOUS_OR_DELETING_ROLE')
            gate(sum(c.get('name')==cname for c in p['spec']['containers'])==1,'APPLICATION_CONTAINER_UNBOUND')
            status=p['status']; c=[x for x in status.get('containerStatuses',[]) if x.get('name')==cname]
            gate(len(c)<=1,'DUPLICATE_CONTAINER')
            conditions=status.get('conditions',[])
            ready=[x.get('status') for x in conditions if x.get('type')=='Ready']
            scheduled=[x for x in conditions if x.get('type')=='PodScheduled']
            gate(len(ready)<=1 and len(scheduled)<=1,'DUPLICATE_POD_CONDITION')
            pod_ready=True if ready==['True'] else False if ready==['False'] else None
            app_ready=c[0].get('ready') if c and type(c[0].get('ready')) is bool else None
            gate(not (pod_ready is True and app_ready is not True),'CONFLICTING_READINESS')
            waiting=c[0].get('state',{}).get('waiting',{}).get('reason') if c else None
            result[role]={'name':name,'uid':uid,'node':p['spec'].get('nodeName'), 'pod_ready':pod_ready,'app_ready':app_ready,'waiting':waiting,
                          'unschedulable': bool(scheduled and scheduled[0].get('status')=='False' and scheduled[0].get('reason')=='Unschedulable'),
                          'created':timestamp(m['creationTimestamp']), 'service':m.get('labels',{}).get('osm.etsi.org/ns-id')}
    return result


def node_rows(payload):
    result={}; uids=set()
    for p in list_items(payload):
        m=p['metadata']; name=m.get('name'); uid=m.get('uid')
        gate(known(name) and known(uid) and name not in result and uid not in uids,'NODE_IDENTITY')
        uids.add(uid); cond=[x.get('status') for x in p['status'].get('conditions',[]) if x.get('type')=='Ready']
        gate(len(cond)<=1,'DUPLICATE_NODE_CONDITION')
        result[name]=(uid, True if cond==['True'] else False if cond==['False'] else None)
    return result


def current_evidence(p1,p2,n1,n2,t1,t2,now):
    """Bind two observations; pending containers may lack a runtime ID."""
    gate(all(stamp(x) for x in (t1,t2,now)) and 1<=t2-t1<=45 and 0<=now-t2<=15,'SAMPLE_TIME')
    a,b=role_rows(p1),role_rows(p2); na,nb=node_rows(n1),node_rows(n2)
    try:
        detail=containers.analyze(p1,p2,t1,t2,now=now)
        detailed={x['role']:x for x in detail['roles']}
    except (ValueError,TypeError,KeyError,AttributeError):
        detailed={} # no termination promotion if strict runtime identity failed
    out={}
    for role,row in b.items():
        old=a.get(role)
        if not old or any(old[k]!=row[k] for k in ('uid','name','node','created','service')): continue
        if row['created']>t1: continue
        facts={}
        if row['pod_ready'] is old['pod_ready'] and type(row['pod_ready']) is bool: facts['pod_ready']=row['pod_ready']
        node=row['node']
        if node in na and node in nb and na[node]==nb[node] and type(nb[node][1]) is bool: facts['node_ready']=nb[node][1]
        if row['unschedulable'] and old['unschedulable']: facts['pod_unschedulable']=True
        if row['waiting']==old['waiting'] and row['waiting'] in ('ImagePullBackOff','CrashLoopBackOff'): facts['container_waiting_reason']=row['waiting']
        codes=set(detailed.get(role,{}).get('cause_candidates',[]))
        if 'POSSIBLE_OOM_CONTRIBUTION_TO_UNREADINESS' in codes: facts['container_terminated_reason']='OOMKilled'
        if 'POSSIBLE_PROCESS_EXIT_CONTRIBUTION_TO_UNREADINESS' in codes: facts['process_exit_observed']=True
        out[role]={'name':row['name'],'uid':row['uid'],'node':node,'service':row['service'],'facts':facts,'termination_qualified':role in detailed}
    return out


def review(snapshot,evidence,*,now,cluster,service,core_service=None,origin='OFFLINE_FIXTURE'):
    gate(origin in ('OFFLINE_FIXTURE','LOCAL_READ_ONLY_COLLECTION') and stamp(now),'REVIEW_SCOPE')
    catalog=load_catalog(); gate(len(catalog)==44 and set(FAMILIES.values())<=set(catalog),'POLICY_INVENTORY')
    alarms=index(snapshot.get('alarm'),'alarm_id'); incidents=index(snapshot.get('incident'),'incident_id')
    g=snapshot.get('governance'); gov=isinstance(g,dict) and g.get('mode')=='OBSERVE_ONLY' and g.get('emergency_stop') is False
    out=[]
    for alarm in alarms.values():
        scenario=BY_ALARM.get(alarm.get('alarm_type'))
        if scenario is None or alarm.get('status')!='firing': continue
        blockers=condition_gates(alarm,now,catalog)+incident_gates(alarm,incidents)
        if not gov: blockers.append('GOVERNANCE_NOT_OBSERVE_ONLY_CLEAR')
        if alarm.get('inhibited_by') is not None: blockers.append('ALARM_INHIBITED')
        expected_service=core_service if scenario=='amf_unavailable' else service
        if not known(cluster) or not known(expected_service) or alarm.get('cluster')!=cluster or alarm.get('namespace')!=NS or alarm.get('service')!=expected_service: blockers.append('ACTIVE_SERVICE_SCOPE_UNBOUND')
        facts={}; bound=False; action='OBSERVE_NOTIFY'; dep=[]
        role=ROLE.get(scenario)
        if role:
            r=evidence.get(role,{})
            bound=bool(known(obs(alarm).get('resource_uid')) and obs(alarm)['resource_uid']==r.get('uid') and alarm.get('resource')==r.get('name') and known(expected_service) and r.get('service')==expected_service)
            if not bound: blockers.append('CURRENT_POD_UID_UNBOUND')
            if bound and not blockers:
                facts=dict(r['facts'])
                if facts.get('pod_ready') is not False: blockers.append('CURRENT_UNAVAILABILITY_NOT_CORROBORATED')
        else:
            # Alarm alone does not bind a current SCTP transaction. Do not map a
            # journal setup=false or sampled established DNAT to a procedure result.
            blockers.append('CURRENT_PEER_AND_PROCEDURE_BINDING_REQUIRED')
            # Only a same-service scope and fresh unready endpoint is a dependency
            # investigation hint; not proof it caused the protocol alarm.
            if gov and not any(x!='CURRENT_PEER_AND_PROCEDURE_BINDING_REQUIRED' for x in blockers):
                dep=[r for r in PEERS[scenario] if evidence.get(r,{}).get('facts',{}).get('pod_ready') is False and evidence[r].get('service')==(core_service if r=='amf' else service) and known(evidence[r].get('service'))]
        if blockers: facts={}
        plan=fixture_case(scenario,facts)
        if gov and scenario=='amf_unavailable' and not blockers:
            action='ESCALATE_PROTECTED_CORE_NO_RESTORE'
        elif not blockers:
            action=plan['proposed_action']
            if facts.get('pod_unschedulable') is True and facts.get('pod_ready') is False and facts.get('node_ready') is None:
                action='INVESTIGATE_SCHEDULING_NO_RESTORE'
            if facts.get('process_exit_observed') is True and plan['candidate_cause']=='UNKNOWN': action='INVESTIGATE_PROCESS_EXIT_AND_PROTOCOL_IMPACT'
        elif dep: action='INVESTIGATE_ENDPOINT_DEPENDENCY_NO_RESTORE'
        # All source-derived advice is investigation only, never restoration authority.
        if action.startswith('REVIEW_TARGETED_'): action='INVESTIGATE_PROCESS_EXIT_AND_PROTOCOL_IMPACT'
        out.append({'scenario':scenario,'alarm_policy':alarm['alarm_type'],'alarm_ref':digest(alarm['alarm_id']), 'current_pod_bound':bound,
                    'candidate_cause':plan['candidate_cause'],'proposed_action':action,'mapped_fact_names':sorted(facts), 'dependency_role_hints':dep,
                    'protocol_status':'UNKNOWN' if scenario in PEERS else 'NOT_EVALUATED',
                    'blockers':sorted(set(blockers+['NO_AUTHENTICATED_INDEPENDENT_SERVICE_PROOF','SAFETY_APPROVAL_COOLDOWN_ROLLBACK_NOT_QUALIFIED','EXECUTOR_DISABLED'])),
                    'verification_requirements':list(VERIFY[scenario]), 'root_cause_confirmed':False,'operator_review_candidate':False,'production_execution_eligible':False})
    role_summary=[]
    for role in ('du','cu','amf'):
        r=evidence.get(role,{})
        bound=known(r.get('service')) and r['service']==(core_service if role=='amf' else service)
        role_summary.append({'role':role,'scope_bound':bound,'pod_ready_in_both_samples':r.get('facts',{}).get('pod_ready') if bound else None,'node_ready_in_both_samples':r.get('facts',{}).get('node_ready') if bound else None,'termination_evidence_qualified':bool(bound and r.get('termination_qualified') is True)})
    return {'schema':'l3-r41-five-recovery-preview-v1','origin':origin,'role_observations':role_summary,'current_f1ap_ngap_outcomes':'NOT_AUTHENTICATED','scenario_count':5,'other_scenarios_deferred':18,'policy_count':44,
            'active_five_alarms':len(out),'decisions':out,'governance_observe_only_clear':gov,'no_active_alarm_is_not_health_proof':True,
            'authenticated_protocol_failures':0,'confirmed_root_causes':0,'production_execution_eligible':False,'recovery_executor':'DISABLED','journal_writes':0,'kubernetes_mutations':0}


def inspect_live():
    from .kubernetes import KubernetesReader
    from .l3_r36_research_protocol_bridge import governance
    from .locking import exclusive
    sys.path.insert(0,str(ROOT/'scripts'))
    from runtime_config import load_config
    from state_schema import validate_state
    from scenario_registry import load_registry
    import yaml
    cfg=load_config(require=('kubernetes','osm'))
    def state():
        s=validate_state(yaml.safe_load(Path(cfg['ACTIVE_STATE_PATH']).read_text()),load_registry())
        gate(s['context']['namespace']==NS,'ACTIVE_NAMESPACE_MISMATCH'); return s
    safe={'mode':'OBSERVE_ONLY','emergency_stop':False,'executor':'DISABLED'}
    with exclusive(Path(cfg['RUNTIME_DIR'])/'.l3-collection.lock'):
        gate(governance()==safe,'GOVERNANCE_BLOCKED'); before=state()
        reader=KubernetesReader(cfg,NS,budget=4)
        def context():
            r=reader.run_json(['kubectl','--kubeconfig',cfg['OSM_KUBECONFIG_PATH'],'config','view','--minify','-o','json'])
            gate(r.get('current-context')==EXPECTED_CONTEXT,'CONTEXT_MISMATCH')
        context(); args=['get','pods','-n',NS,'-o','json']; nodes=['get','nodes','-o','json']
        p1=reader(args); t1=time.time(); n1=reader(nodes); time.sleep(10)
        n2=reader(nodes); p2=reader(args); t2=time.time(); context()
        snap=read_snapshot(ROOT/'.runtime/assurance.sqlite')
        gate(state()==before and governance()==safe,'STATE_OR_GOVERNANCE_DRIFT')
        now=time.time(); evidence=current_evidence(p1,p2,n1,n2,t1,t2,now)
        return review(snap,evidence,now=now,cluster=before['context']['cluster_uid'],service=before['osm'].get('active_instance_id'),core_service=before['osm'].get('core_instance_id'),origin='LOCAL_READ_ONLY_COLLECTION')


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--inspect-live-readonly',action='store_true',required=True); p.parse_args(argv)
    try:
        gate(Path.cwd().resolve()==ROOT and (ROOT/'.git').exists(),'REPOSITORY_ROOT_MISMATCH')
        print(json.dumps(inspect_live(),indent=2,sort_keys=True,allow_nan=False)); return 0
    except Exception as e:
        print(json.dumps({'status':'BLOCKED_EVIDENCE_UNAVAILABLE','error_class':type(e).__name__,'failed_gate':str(e) if isinstance(e,ReviewGate) else 'SOURCE_VALIDATION_OR_READ_FAILED','recovery_executor':'DISABLED'})); return 2

if __name__=='__main__': raise SystemExit(main())
