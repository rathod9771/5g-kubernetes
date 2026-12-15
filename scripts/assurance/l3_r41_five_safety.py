"""Five-family incident decision and safety preview. No execution or journal writes.
Local records are assertions, not independently authenticated approval or rollback.
"""
import argparse
import json
from pathlib import Path
import sqlite3
import sys
import time
from . import l3_r41_five_recovery as five
from .catalog import load_catalog
from .policy import SafetyValidator
from .model import PROTECTED_NS, digest
from .native_dell_observer import NS, EXPECTED_CONTEXT
ROOT=five.ROOT
MAX_ROWS=five.MAX_ROWS
MAX_RECORD=five.MAX_RECORD
gate=five.gate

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
        result={k:read(k) for k in ('alarm','incident','action','maintenance','execution')}
        row=con.execute("SELECT CASE WHEN length(CAST(data AS BLOB))<=? THEN data END FROM objects WHERE kind='control' AND id='governance'",(MAX_RECORD,)).fetchone()
        cooldowns=con.execute("SELECT id,length(CAST(data AS BLOB)),CASE WHEN length(CAST(data AS BLOB))<=? THEN data END FROM objects WHERE kind='cooldown' LIMIT ?", (MAX_RECORD,MAX_ROWS+1))
        result['cooldown']={}; total=0
        for key,size,data in cooldowns:
            total+=size or 0
            if len(result['cooldown'])>=MAX_ROWS or data is None or total>8*1024*1024: raise ValueError('COOLDOWN_BOUND_EXCEEDED')
            result['cooldown'][key]=json.loads(data)
        result['governance']=json.loads(row[0]) if row and row[0] is not None else None
        return result
    finally: con.close()



def scope_rows(snapshot, kind):
    rows=snapshot.get(kind)
    gate(isinstance(rows,list) and len(rows)<=MAX_ROWS and all(isinstance(r,dict) for r in rows),'SAFETY_SNAPSHOT_INCOMPLETE')
    return rows


def approval_state(action,incident,alarm,now):
    if not action: return 'NO_BOUND_CATALOG_ACTION'
    if action.get('status') in ('REJECTED','CANCELLED'): return 'REJECTED_OR_CANCELLED'
    if action.get('status')!='APPROVED': return 'NOT_APPROVED'
    if action.get('class')!='C': return 'INVALID_APPROVAL_CLASS'
    decisions=incident.get('operator_decisions')
    if not isinstance(decisions,list) or not decisions or len(decisions)>MAX_ROWS: return 'APPROVAL_RECORD_MISSING'
    d=decisions[-1]
    if not isinstance(d,dict) or d.get('decision')!='APPROVED' or not five.known(d.get('actor')) or not five.stamp(d.get('at')): return 'APPROVAL_RECORD_INVALID'
    created=action.get('created_at'); onset=alarm.get('condition_since')
    if not all(five.stamp(x) for x in (created,onset)) or not max(created,onset)<=d['at']<=now or now-d['at']>five.MAX_AGE: return 'APPROVAL_STALE_OR_UNBOUND'
    # Engine's approval is for the catalog action, not an independently
    # authenticated approval of the newer cause-specific action/digest.
    return 'CATALOG_APPROVAL_RECORDED_NOT_CAUSE_PLAN_APPROVAL'


def cooldown_state(snapshot, action, service, now):
    if not action: return 'UNKNOWN_NO_ACTION'
    entries=scope_rows(snapshot,'execution'); cd=snapshot.get('cooldown')
    gate(isinstance(cd,dict) and len(cd)<=MAX_ROWS,'COOLDOWN_SNAPSHOT_INCOMPLETE')
    if any(e.get('service')==service and e.get('status') in ('EXECUTING','TIMEOUT_AMBIGUOUS') for e in entries): return 'OUTSTANDING_OR_AMBIGUOUS_OPERATION'
    # Honor active cooldowns for any same-service action, even if recorded in simulation.
    for key,row in cd.items():
        if not isinstance(key,str) or not isinstance(row,dict) or not five.stamp(row.get('until')): return 'UNKNOWN_INVALID_COOLDOWN_RECORD'
        if key.startswith(service+':') and row['until']>now: return 'ACTIVE_RECORDED_COOLDOWN'
    if any(e.get('action_id')==action['action_id'] for e in entries) or type(action.get('attempts')) is not int or action['attempts']!=0: return 'RETRY_OR_PREVIOUS_EXECUTION_BLOCKED'
    return 'NO_ACTIVE_RECORDED_COOLDOWN_PRODUCTION_HISTORY_UNQUALIFIED'


def maintenance_state(snapshot,service,now):
    for row in scope_rows(snapshot,'maintenance'):
        if not five.known(row.get('service')) or not all(five.stamp(row.get(k)) for k in ('start','end')) or row['end']<=row['start']: return 'UNKNOWN_INVALID_MAINTENANCE'
        if row['service']==service and row['start']<=now<row['end']: return 'ACTIVE'
    return 'NO_ACTIVE_RECORDED_WINDOW'


def safety_for(snapshot, decision, alarm, incidents, actions, *, now, service, core_service, lifecycle):
    incident=incidents.get(alarm.get('incident_id'),{}); expected=alarm.get('service')
    action=actions.get(incident.get('proposed_action'))
    catalog=load_catalog(); rule=catalog[alarm['alarm_type']]
    if action and not (action.get('incident_id')==incident.get('incident_id') and action.get('service')==expected and action.get('provenance')==alarm.get('provenance') and action.get('action') in (rule['action'],'observe_notify') and action['action_id']==digest([incident['incident_id'],action['action']])): action=None
    approval=approval_state(action,incident,alarm,now)
    cooldown=cooldown_state(snapshot,action,expected,now) if five.known(expected) else 'UNKNOWN_UNBOUND_SERVICE'
    maintenance=maintenance_state(snapshot,expected,now)
    protected=decision['scenario']=='amf_unavailable' or expected in PROTECTED_NS or expected==core_service or not five.known(expected) or not five.known(core_service) or expected!=service or five.obs(alarm).get('protected_state') is not False or (action is not None and action.get('protected') is not False)
    pending='UNKNOWN'
    if isinstance(lifecycle,dict) and five.known(service) and five.known(core_service) and service!=core_service and lifecycle.get('active_instance_id')==service and lifecycle.get('core_instance_id')==core_service:
        pending='RECORDED_PENDING_OPERATION' if lifecycle.get('pending_instance') or lifecycle.get('experimental_recovery') else 'NO_PENDING_IN_ACTIVE_STATE_NOT_LOCK_QUALIFIED'
    gov=snapshot.get('governance'); gov=gov if isinstance(gov,dict) else {}
    # Current role health is not equivalent to independent protected-core health.
    ctx={'protected_state':True if protected else None,'pending_operation':True if pending=='RECORDED_PENDING_OPERATION' else None}
    legacy=SafetyValidator().validate(action or {'action':'observe_notify','class':'A','provenance':alarm.get('provenance'),'service':expected,'status':'UNKNOWN'},ctx,mode=gov.get('mode'),emergency_stop=gov.get('emergency_stop') is not False)
    blockers=['CAUSE_SPECIFIC_APPROVAL_NOT_AUTHENTICATED','ROLLBACK_NOT_VALIDATED','PRODUCTION_COOLDOWN_NOT_QUALIFIED','LIFECYCLE_LOCK_NOT_ACQUIRED','NO_VALIDATED_PRODUCTION_ACTION','EXECUTOR_DISABLED']
    if not action: blockers.append('CATALOG_ACTION_UNBOUND')
    if protected: blockers.append('PROTECTED_OR_UNKNOWN_SERVICE')
    if maintenance!='NO_ACTIVE_RECORDED_WINDOW': blockers.append('MAINTENANCE_ACTIVE_OR_UNKNOWN')
    if pending!='NO_PENDING_IN_ACTIVE_STATE_NOT_LOCK_QUALIFIED': blockers.append('LIFECYCLE_PENDING_OR_UNKNOWN')
    if approval!='CATALOG_APPROVAL_RECORDED_NOT_CAUSE_PLAN_APPROVAL': blockers.append('CATALOG_APPROVAL_NOT_QUALIFIED')
    if cooldown!='NO_ACTIVE_RECORDED_COOLDOWN_PRODUCTION_HISTORY_UNQUALIFIED': blockers.append('COOLDOWN_OR_EXECUTION_HISTORY_BLOCKED')
    if gov.get('mode')!='OBSERVE_ONLY' or gov.get('emergency_stop') is not False: blockers.append('GOVERNANCE_NOT_OBSERVE_ONLY_CLEAR')
    return {'catalog_action_bound':bool(action),'approval_status':approval,'cooldown_status':cooldown,'maintenance_status':maintenance,'lifecycle_status':pending,'protected_or_unknown_service':protected,'rollback_status':'NOT_VALIDATED','retry_budget':0,'legacy_validator_blockers':legacy,'safety_blockers':sorted(set(blockers)),'execution_allowed':False,'production_execution_eligible':False}


def review_with_safety(snapshot,evidence,*,now,cluster,service,core_service=None,lifecycle=None,origin='OFFLINE_FIXTURE'):
    result=five.review(snapshot,evidence,now=now,cluster=cluster,service=service,core_service=core_service,origin=origin)
    incidents=five.index(scope_rows(snapshot,'incident'),'incident_id'); actions=five.index(scope_rows(snapshot,'action'),'action_id'); alarms=five.index(scope_rows(snapshot,'alarm'),'alarm_id')
    scope_rows(snapshot,'execution'); scope_rows(snapshot,'maintenance'); gate(isinstance(snapshot.get('cooldown'),dict),'COOLDOWN_SNAPSHOT_INCOMPLETE')
    byref={digest(k):v for k,v in alarms.items()}
    for d in result['decisions']:
        s=safety_for(snapshot,d,byref[d['alarm_ref']],incidents,actions,now=now,service=service,core_service=core_service,lifecycle=lifecycle)
        d['safety_review']=s
        d['blockers']=sorted(set(d['blockers']+s['safety_blockers']))
    result.update(schema='l3-r41-five-safety-preview-v1',safety_records_inspected=len(result['decisions']),safety_qualified_for_execution_count=0,execution_allowed=False)
    return result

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
        return review_with_safety(snap,evidence,now=now,cluster=before['context']['cluster_uid'],service=before['osm'].get('active_instance_id'),core_service=before['osm'].get('core_instance_id'),origin='LOCAL_READ_ONLY_COLLECTION', lifecycle=before['osm'])



def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--inspect-live-readonly',action='store_true',required=True);p.parse_args()
    try:
        gate(Path.cwd().resolve()==ROOT and (ROOT/'.git').exists(),'REPOSITORY_ROOT_MISMATCH')
        print(json.dumps(inspect_live(),indent=2,sort_keys=True,allow_nan=False));return 0
    except Exception as e:
        print(json.dumps({'status':'BLOCKED_EVIDENCE_UNAVAILABLE','error_class':type(e).__name__,'failed_gate':str(e) if isinstance(e,five.ReviewGate) else 'SOURCE_VALIDATION_OR_READ_FAILED','recovery_executor':'DISABLED'}));return 2
if __name__=='__main__':raise SystemExit(main())
