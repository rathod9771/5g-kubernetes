"""Opt-in R41 governed normal/trial journal admission. No Kubernetes or recovery writes."""
from pathlib import Path
import os
from .model import normalize

SOURCE='r41-normal-kubernetes-sctp'
SHADOW='r41-shadow-kubernetes-sctp'
MAX_GAP=85 # below reviewed 90-second max gap; 60s cadence with bounded jitter
NS='ab3d78a5-5f46-463c-a262-59cfb338b2cd'
POLICIES={'AMFUnavailable','F1AssociationLost','NGAPAssociationLost'}
HISTORICAL_F1_SOURCE='r41-dell-research-f1-path-v1'
F1_HANDOFF_ENV='R41_HISTORICAL_F1_HANDOFF'
F1_HANDOFF_AUDIT='r41_historical_f1_source_handoff'


def _qualified_f1_handoff(store,db,prior,candidate,shadow,now,mode):
    """Explicit per-record handoff of a resolved, retired supervised F1 alarm.

    Only fresh healthy evidence in NORMAL mode may substitute the normal
    collector. No active incident, unknown identity, or other source qualifies.
    The caller records the full original alarm in the append-only audit before
    switching ownership, then ingests the new sample in the same transaction.
    """
    if mode!='NORMAL' or prior.get('source')!=HISTORICAL_F1_SOURCE:
        return False
    aid=prior.get('alarm_id');iid=prior.get('incident_id')
    if not isinstance(aid,str) or not isinstance(iid,str) or not aid or not iid:
        return False
    if os.environ.get(F1_HANDOFF_ENV)!=aid+':'+iid:
        return False
    if (prior.get('alarm_type')!='F1AssociationLost' or candidate.get('alarm_type')!='F1AssociationLost'
        or prior.get('state')!='CLEARED' or prior.get('status')!='resolved'
        or prior.get('resolved') is not True or candidate.get('status')!='resolved'
        or prior.get('provenance')!='LIVE' or candidate.get('provenance')!='LIVE'
        or prior.get('observations',{}).get('f1_association') is not True
        or candidate.get('observations',{}).get('f1_association') is not True
        or candidate.get('timestamp',0)-prior.get('last_seen',0)<=MAX_GAP
        or any(prior.get(k)!=candidate.get(k) for k in
               ('key','cluster','namespace','resource','service','node','provenance'))
        or prior.get('observations',{}).get('resource_uid')!=candidate.get('observations',{}).get('resource_uid')):
        return False
    roles=shadow.get('roles',{})
    if any(roles.get(r,{}).get('status')!='BOUND' or
           any(roles.get(r,{}).get(k) is not True for k in ('pod_ready','app_ready','node_ready'))
           for r in ('du','cu','amf')):
        return False
    if shadow.get('edges',{}).get('f1_loss',{}).get('status') not in (
            'DIRECT_RECIPROCAL_ESTABLISHED_ROWS','SERVICE_BACKED_RECIPROCAL_CANDIDATE'):
        return False
    control=store.get(db,'control','governance',{})
    if control.get('mode')!='OBSERVE_ONLY' or control.get('emergency_stop') is not False:
        return False
    incidents=store.all(db,'incident')
    linked=[i for i in incidents if aid in i.get('source_alarms',[]) or i.get('incident_id')==iid]
    if (not any(i.get('incident_id')==iid and aid in i.get('source_alarms',[]) for i in linked)
        or any(i.get('state')!='RESOLVED' for i in linked)):
        return False
    linked_ids={i['incident_id'] for i in linked}
    if any(a.get('incident_id') in linked_ids and (
            a.get('execution_status')!='DISABLED' or a.get('status') not in ('CANCELLED','REJECTED'))
           for a in store.all(db,'action')):
        return False
    if store.all(db,'execution'):
        return False
    # A successful ownership transition must never be performed twice.
    if db.execute('SELECT 1 FROM audit WHERE kind=? AND object_id=? LIMIT 1',
                  (F1_HANDOFF_AUDIT,aid)).fetchone():
        return False
    return True


def validate_trial_path(path,runtime):
    # Only a new, user-owned private directory outside the normal runtime.
    if not path:raise ValueError('Explicit --journal required for R41 persistent trial')
    p=Path(path).absolute(); parent=p.parent
    if p.name!='r41-trial.sqlite' or parent.is_symlink() or not parent.is_dir() or p.is_symlink():
        raise ValueError('Unsafe R41 trial journal path')
    if parent.resolve().is_relative_to(runtime.resolve()) or parent.stat().st_uid!=os.getuid() or parent.stat().st_mode&0o077:
        raise ValueError('Private trial directory outside normal runtime required')
    if p.exists() and (not p.is_file() or p.stat().st_nlink!=1 or p.stat().st_uid!=os.getuid() or p.stat().st_mode&0o077):
        raise ValueError('Unsafe existing trial journal')


def validate_normal_path(path,runtime,root):
    """Bind normal mode to the existing real repository journal; no overrides."""
    import sqlite3
    if path is not None or not root.is_absolute() or root != root.resolve():
        raise ValueError('Normal R41 requires implicit canonical repository journal')
    p=runtime/'assurance.sqlite'
    if runtime != root/'.runtime' or runtime != runtime.resolve() or not runtime.is_dir() or p.is_symlink() or not p.is_file():
        raise ValueError('Existing canonical normal journal required')
    for item in (runtime,p):
        info=item.stat()
        if info.st_uid!=os.getuid() or info.st_mode&0o022:
            raise ValueError('Unsafe journal ownership or write permissions')
    if p.stat().st_nlink!=1:
        raise ValueError('Unsafe normal journal hard link')
    with sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=.2) as db:
        db.execute('PRAGMA query_only=ON')
        if db.execute('PRAGMA quick_check').fetchone()[0]!='ok':
            raise ValueError('Normal journal integrity failed')
        row=db.execute("SELECT data FROM objects WHERE kind='control' AND id='governance'").fetchone()
        import json
        governance=json.loads(row[0]) if row else None
        if not isinstance(governance,dict) or governance.get('mode')!='OBSERVE_ONLY' or governance.get('emergency_stop') is not False:
            raise PermissionError('Existing OBSERVE_ONLY governance required')
    return p


def prepare(store,db,telemetry,events,now,*,enabled=False,mode='TRIAL'):
    """Called inside existing governed transaction, before ANY event analysis.

    Unknown observations invalidate continuity but never clear the alarm.
    Other sources remain protected; only the explicit retired-F1 handoff may transfer ownership.
    """
    legacy=list(events); accepted={}; rejected=[]; handoffs={}
    old={a['key']:a for a in store.all(db,'alarm')}
    if not enabled and not any(a.get('source')==SOURCE for a in old.values()):return legacy
    legacy_keys={normalize(e,now)['key'] for e in legacy}
    # Legacy producers cannot silently take over an R41-owned condition.
    conflicting_keys={k for k in legacy_keys if old.get(k,{}).get('source')==SOURCE}
    legacy=[e for e in legacy if normalize(e,now)['key'] not in conflicting_keys]
    rejected.extend(['LEGACY_SOURCE_COLLISION']*len(conflicting_keys))
    shadow=telemetry.get('r41_collector_shadow',{})
    if enabled and isinstance(shadow,dict) and shadow.get('schema')=='r41-normal-collector-shadow-v1' and shadow.get('mode')=='SHADOW' and shadow.get('status')=='SAMPLED' and shadow.get('execution_allowed') is False:
        raw=shadow.get('candidate_events')
        if isinstance(raw,list) and len(raw)<=3:
            seen=set()
            for e in raw:
                try:
                    a=normalize(e,now); policy=a['alarm_type']; o=a['observations']; status=a['status']; k=a['key']
                    if policy not in POLICIES or policy in seen or a['source']!=SHADOW or a['namespace']!=NS or a['cluster']!=telemetry.get('cluster') or not 0<=now-a['timestamp']<=15:
                        raise ValueError('candidate scope/time')
                    seen.add(policy)
                    if any(a[x]=='unknown' for x in ('cluster','namespace','resource','node','service')) or not isinstance(o.get('resource_uid'),str) or o['resource_uid']=='unknown':raise ValueError('identity')
                    if policy=='AMFUnavailable':
                        if o.get('protected_state') is not True or o.get('metric_present') is not True or o.get('pod_ready') is not (status=='resolved') or o.get('service_degraded') is not (status=='firing'):raise ValueError('AMF evidence')
                    else:
                        name='f1_association' if policy=='F1AssociationLost' else 'ngap_association'
                        delim='/f1c/' if policy=='F1AssociationLost' else '/n2/'
                        parts=a['resource'].split(delim)
                        if len(parts)!=2 or parts[0]!=o['resource_uid'] or not parts[1] or parts[0]==parts[1] or o.get(name) is not (status=='resolved'):raise ValueError('edge evidence')
                        if policy=='NGAPAssociationLost' and status=='firing':
                            amf=shadow.get('roles',{}).get('amf',{})
                            if amf.get('status')!='BOUND' or not all(amf.get(v) is True for v in ('pod_ready','app_ready','node_ready')):raise ValueError('AMF dependency unavailable or unknown')
                    prior=old.get(k)
                    if k in legacy_keys:raise ValueError('concurrent legacy source conflict')
                    if prior:
                        if prior.get('observations',{}).get('resource_uid')!=o['resource_uid'] or a['timestamp']<=prior['last_seen']:
                            raise ValueError('identity or timestamp conflict')
                        if prior.get('source')!=SOURCE:
                            if not _qualified_f1_handoff(store,db,prior,a,shadow,now,mode):
                                raise ValueError('existing source conflict')
                            handoffs[k]=prior
                    accepted[k]={**e,'source':SOURCE}
                except (ValueError,TypeError,KeyError,AttributeError):
                    rejected.append('CANDIDATE_NOT_QUALIFIED')
            if len(seen)!=len(raw):accepted.clear() # ambiguity in batch: fail closed
    # Never change ownership on partial, ambiguous or firing batches. All
    # three reviewed candidates must be freshly qualified and resolved.
    if handoffs:
        healthy_batch=(not rejected and len(accepted)==3
            and {e.get('alarm_type') for e in accepted.values()}==POLICIES
            and all(e.get('status')=='resolved' for e in accepted.values()))
        for k,prior in handoffs.items():
            if not healthy_batch or k not in accepted:
                accepted.pop(k,None)
                rejected.append('F1_HANDOFF_HEALTHY_BATCH_REQUIRED')
                continue
            # Preserve identical alarm/incident IDs, complete old record and
            # source provenance; continuity starts at the next live ingestion.
            store.record(db,now,F1_HANDOFF_AUDIT,prior['alarm_id'],{
                'previous_alarm':prior,'new_source':SOURCE,
                'candidate_timestamp':accepted[k]['timestamp'],
                'incident_id':prior['incident_id'],
                'execution_allowed':False})
            transferred={**prior,'source':SOURCE,'r41_continuity_valid':False,'stale':True}
            store.put(db,'alarm',k,transferred)
            old[k]=transferred
    for k,a in old.items():
        if a.get('source')==SOURCE and a.get('r41_continuity_valid') is not False and (
            k not in accepted or accepted[k].get('status','firing')!=a['status'] or
            normalize(accepted[k],now)['timestamp']-a['last_seen']>MAX_GAP):
            a['r41_continuity_valid']=False;a['stale']=True
            store.put(db,'alarm',k,a)
            store.record(db,now,'r41_continuity_invalidated',a['alarm_id'],{'reason':'MISSING_UNQUALIFIED_OR_CHANGED_CURRENT_OBSERVATION'})
    if enabled or any(a.get('source')==SOURCE for a in old.values()):
        telemetry['r41_persistence']={'mode':mode if enabled else 'OFF','accepted':len(accepted),'rejected':len(rejected),'execution_allowed':False,'recovery_executor':'DISABLED'}
    # Parent DU/CU events remain first, within the same transaction.
    return legacy+list(accepted.values())
