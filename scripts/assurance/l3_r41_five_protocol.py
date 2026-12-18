"""Five-family planner protocol input contract. OFFLINE replay only, never an authenticator.
No collector, journal writes, traffic generation, or executor. A complete Setup
exchange is not proof of current end-to-end service health or association loss.
"""
from . import l3_r41_five_recovery as five
from .native_cause_ingest import ENUM_TO_CAUSE
from .hybrid_recovery_planner import STANDARD_WAIT_SECONDS

PATHS={'f1_loss':('F1AP','du','cu','f1'), 'ngap_loss':('NGAP','cu','amf','ng')}
FIELDS={'scenario','cluster','namespace','ran_service','core_service','alarm_id','incident_id',
        'peer_uids','association_ref','events'}
EVENT={'kind','at','sender','association_ref','transaction_id','cause_group','cause_value','wait_seconds'}


def context(record, alarm, evidence, *, now, cluster, service, core_service):
    """Validate offline fixture linkage and correlate exactly one Setup exchange.
    Association references and event metadata are caller assertions, not proof.
    """
    g=five.gate
    g(isinstance(record,dict) and set(record)==FIELDS,'PROTOCOL_RECORD_FIELDS')
    scenario=record['scenario'];g(isinstance(scenario,str) and scenario in PATHS,'PROTOCOL_SCENARIO')
    protocol,client,server,stem=PATHS[scenario]
    g(all(five.known(v) for v in (cluster,service,core_service)), 'UNBOUND_SCOPE')
    g((record['cluster'],record['namespace'],record['ran_service'],record['core_service'])==(cluster,five.NS,service,core_service),'PROTOCOL_SCOPE')
    g(record['alarm_id']==alarm['alarm_id'] and record['incident_id']==alarm['incident_id'] and alarm['alarm_type']==five.FAMILIES[scenario],'PROTOCOL_INCIDENT')
    assoc='f1_association' if protocol=='F1AP' else 'ngap_association'
    g(five.obs(alarm).get(assoc) is False,'PROTOCOL_ALARM_CONDITION_UNBOUND')
    peers={r:evidence.get(r,{}) for r in (client,server)}
    ids={r:peers[r].get('uid') for r in peers}
    g(all(five.known(v) for v in ids.values()) and len(set(ids.values()))==2 and record['peer_uids']==ids,'PROTOCOL_PEER_UID')
    g(all(peers[r].get('service')==(core_service if r=='amf' else service) for r in peers),'PROTOCOL_PEER_SERVICE')
    # Existing edge resource form is local UID / interface ID / remote UID.
    # Exact initiator/responder direction is required for this focused profile.
    parts=alarm.get('resource','').split('/')
    g(len(parts)==3 and parts[0]==ids[client] and parts[2]==ids[server] and five.known(parts[1]),'PROTOCOL_ALARM_EDGE')
    ref=record['association_ref'];g(five.known(ref),'PROTOCOL_ASSOCIATION_REF')
    events=record['events'];g(isinstance(events,list) and len(events)<=16,'PROTOCOL_EVENT_BOUND')
    unknown={'protocol_context':'UNKNOWN','candidate_cause':'UNKNOWN','proposed_action':'OBSERVE_NOTIFY',
             'time_to_wait_seconds_if_present':None,'retry_not_before_fixture_epoch':None}
    for e in events:
        g(isinstance(e,dict) and set(e)==EVENT,'PROTOCOL_EVENT_FIELDS')
        g(e['kind'] in ('request','success','failure') and e['association_ref']==ref,'PROTOCOL_EVENT_ASSOCIATION')
        g(e['sender']==(client if e['kind']=='request' else server),'PROTOCOL_DIRECTION')
        g(five.stamp(e['at']) and 0<=now-e['at']<=five.MAX_AGE and e['at']>=alarm['condition_since'],'PROTOCOL_EVENT_TIME')
        tid=e['transaction_id'];g((type(tid) is int and 0<=tid<=255) if protocol=='F1AP' else tid is None,'PROTOCOL_TRANSACTION_ID')
        if e['kind']!='failure':
            g(all(e[k] is None for k in ('cause_group','cause_value','wait_seconds')),'UNEXPECTED_FAILURE_FIELDS')
        else:
            g(isinstance(e['cause_group'],str) and type(e['cause_value']) is int and 0<=e['cause_value']<=255,'CAUSE_FIELDS')
            g(e['wait_seconds'] is None or (type(e['wait_seconds']) is int and e['wait_seconds'] in STANDARD_WAIT_SECONDS),'INVALID_WAIT')
    # No selection of the latest pair from ambiguous/retried exchanges.
    if len(events)!=2 or events[0]['kind']!='request' or events[1]['kind'] not in ('success','failure'):
        return unknown
    req,end=events
    if not 0<end['at']-req['at']<=30 or req['transaction_id']!=end['transaction_id']:
        return unknown
    if end['kind']=='success':
        return {**unknown,'protocol_context':'OFFLINE_SETUP_SUCCESS_ONLY','proposed_action':'RECHECK_CURRENT_ASSOCIATION_AND_SERVICE_NO_RESTORE'}
    label=ENUM_TO_CAUSE.get((protocol,end['cause_group'],end['cause_value']))
    if not label:
        return {**unknown,'protocol_context':'OFFLINE_SETUP_FAILURE_CAUSE_UNMAPPED','proposed_action':'INVESTIGATE_UNMAPPED_PROTOCOL_CAUSE_NO_RESTORE'}
    if not all(peers[r].get('facts',{}).get('pod_ready') is True and peers[r]['facts'].get('node_ready') is True for r in peers):
        return {**unknown,'protocol_context':'OFFLINE_SETUP_FAILURE_ENDPOINT_HEALTH_UNQUALIFIED','proposed_action':'INVESTIGATE_ENDPOINT_DEPENDENCY_NO_RESTORE'}
    facts={r+'_healthy':True for r in peers}
    facts.update({stem+'_setup_failure_seen':True,stem+'_cause_ie':end['cause_group']+':'+label,stem+'_time_to_wait_seconds':end['wait_seconds']})
    plan=five.fixture_case(scenario,facts)
    return {'protocol_context':'OFFLINE_CORRELATED_SETUP_FAILURE','candidate_cause':plan['candidate_cause'],
            'proposed_action':plan['proposed_action'],'time_to_wait_seconds_if_present':end['wait_seconds'],
            'retry_not_before_fixture_epoch':None if end['wait_seconds'] is None else end['at']+end['wait_seconds']}


def review_fixture(snapshot,evidence,records,*,now,cluster,service,core_service):
    """Same five-family decision entry point, with isolated protocol fixtures.
    Never accepts LOCAL_READ_ONLY_COLLECTION or promotes a fixture to native proof.
    """
    result=five.review(snapshot,evidence,now=now,cluster=cluster,service=service,core_service=core_service,origin='OFFLINE_FIXTURE')
    five.gate(isinstance(records,list) and len(records)<=2,'PROTOCOL_RECORD_BOUND')
    by_id=five.index(records,'alarm_id'); alarms=five.index(snapshot['alarm'],'alarm_id')
    by_digest={five.digest(aid):aid for aid in alarms}
    consumed=set()
    for decision in result['decisions']:
        scenario=decision['scenario'];aid=by_digest[decision['alarm_ref']]
        if scenario not in PATHS or aid not in by_id:continue
        consumed.add(aid)
        # Ignore only the explicit unimplemented protocol gate and constant
        # global no-execution gates. All incident/governance gates stay intact.
        expected={'CURRENT_PEER_AND_PROCEDURE_BINDING_REQUIRED','NO_AUTHENTICATED_INDEPENDENT_SERVICE_PROOF',
                  'SAFETY_APPROVAL_COOLDOWN_ROLLBACK_NOT_QUALIFIED','EXECUTOR_DISABLED'}
        if set(decision['blockers'])-expected:continue
        try:
            c=context(by_id[aid],alarms[aid],evidence,now=now,cluster=cluster,service=service,core_service=core_service)
        except five.ReviewGate as exc:
            decision['blockers']=sorted(set(decision['blockers']+['OFFLINE_'+str(exc)]));continue
        # Keep original actual diagnosis unknown. This is a hypothetical
        # procedure context for the incident, not a confirmed cause of its alarm.
        decision['offline_protocol_context']=c
        decision['protocol_status']='UNKNOWN'
    five.gate(consumed==set(by_id),'UNLINKED_PROTOCOL_RECORD')
    result['schema']='l3-r41-five-protocol-fixture-v1'
    result['protocol_fixture_only']=True
    return result
