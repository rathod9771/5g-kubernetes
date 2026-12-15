"""NGAP path evidence decision for isolated research; no production authority.

Positive Service/endpoint/socket mismatch is separate from Setup rejection.
Records are collector assertions; never authenticate a protocol transaction.
"""
from . import l3_r41_five_recovery as five, l3_r41_five_safety as safety
from .catalog import load_catalog

PORT=38412

def target_mismatch(target, backend, listeners):
    return (type(target) is int and 1<=target<=65535 and target!=PORT
            and type(backend) is int and backend==target
            and isinstance(listeners,list) and len(listeners)<=256
            and all(type(p) is int and 1<=p<=65535 for p in listeners)
            and PORT in listeners and target not in listeners)

def review_path(snapshot,evidence,record,*,now,cluster,service,core_service):
    """Reuse the incident/safety gates; only a bounded positive path hypothesis."""
    result=safety.review_with_safety(snapshot,evidence,now=now,cluster=cluster,
        service=service,core_service=core_service,origin='LOCAL_READ_ONLY_COLLECTION')
    result['ngap_path_evidence_scope']='ISOLATED_RESEARCH_ASSERTIONS'
    result['ngap_path_hypotheses']=0
    required={'cu_uid','amf_uid','target','backend','listeners','attempt_frames',
              'first_at','last_at','samples','association_absent'}
    if not isinstance(record,dict) or set(record)!=required:return result
    d,c=evidence.get('cu',{}),evidence.get('amf',{})
    if not (five.known(d.get('uid')) and five.known(c.get('uid')) and d['uid']!=c['uid']
            and record['cu_uid']==d['uid'] and record['amf_uid']==c['uid']
            and d.get('service')==service and c.get('service')==core_service and five.known(core_service)
            and c.get('facts',{}).get('pod_ready') is True
            and all(x.get('facts',{}).get('node_ready') is True for x in (d,c))
            and target_mismatch(record['target'],record['backend'],record['listeners'])
            and record['association_absent'] is True
            and type(record['attempt_frames']) is int and 1<=record['attempt_frames']<=100000
            and type(record['samples']) is int and record['samples']>=2
            and all(five.stamp(record[k]) for k in ('first_at','last_at'))
            and 0<=now-record['last_at']<=five.MAX_AGE
            and record['last_at']-record['first_at']>=load_catalog()['NGAPAssociationLost']['persistence']
            and result['governance_observe_only_clear']):return result
    alarms=five.index(snapshot['alarm'],'alarm_id')
    incidents=five.index(snapshot['incident'],'incident_id')
    byref={five.digest(k):v for k,v in alarms.items()}
    for decision in result['decisions']:
        if decision['scenario']!='ngap_loss':continue
        a=byref[decision['alarm_ref']]
        if (a.get('cluster')!=cluster or a.get('namespace')!=five.NS
            or a.get('service')!=service or a.get('resource')!=d['uid']+'/n2/'+c['uid']
            or five.obs(a).get('resource_uid')!=d['uid']
            or five.obs(a).get('ngap_association') is not False
            or a.get('inhibited_by') is not None
            or a.get('last_seen')!=record['last_at']
            or a.get('condition_since')!=record['first_at']
            or a.get('samples')!=record['samples']
            or five.condition_gates(a,now,load_catalog()) or five.incident_gates(a,incidents)):
            continue
        # This is a positive, independently observable path mismatch, not
        # the legacy "no Setup Failure" transport rule. Setup remains UNKNOWN.
        decision.update(candidate_cause='NGAP_SERVICE_TARGET_MISMATCH',
                        proposed_action='INVESTIGATE_NGAP_SERVICE_TARGET_NO_RESTORE',
                        protocol_status='UNKNOWN',
                        path_evidence='SERVICE_ENDPOINT_SOCKET_MISMATCH_WITH_NATIVE_INIT',
                        root_cause_confirmed=False,production_execution_eligible=False)
        result['ngap_path_hypotheses']+=1
    return result
