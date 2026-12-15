"""Isolated AMF evidence adapter. No production authority or executor."""
from scripts.assurance import l3_r41_five_recovery as five, l3_r41_five_safety as safety
from scripts.assurance.catalog import load_catalog

def review(snapshot,evidence,record,*,now,cluster,service,core_service):
    report=safety.review_with_safety(snapshot,evidence,now=now,cluster=cluster,service=service,
                                    core_service=core_service,origin='LOCAL_READ_ONLY_COLLECTION')
    report['amf_native_hypotheses']=0
    report['amf_evidence_scope']='ISOLATED_RESEARCH_ASSERTIONS'
    required={'amf_uid','cu_uid','first_at','last_at','samples','ngap_absent','amf_unready'}
    if not isinstance(record,dict) or set(record)!=required:return report
    amf,cu=evidence.get('amf',{}),evidence.get('cu',{})
    f=amf.get('facts',{})
    if not (five.known(amf.get('uid')) and five.known(cu.get('uid')) and amf['uid']!=cu['uid']
            and record['amf_uid']==amf['uid'] and record['cu_uid']==cu['uid']
            and five.known(core_service) and five.known(service) and core_service!=service
            and amf.get('service')==core_service and cu.get('service')==service
            and f.get('pod_ready') is False and f.get('node_ready') is True
            and cu.get('facts',{}).get('node_ready') is True
            and amf.get('termination_qualified') is True and f.get('process_exit_observed') is True
            and f.get('container_waiting_reason')=='CrashLoopBackOff'
            and record['ngap_absent'] is True and record['amf_unready'] is True
            and type(record['samples']) is int and record['samples']>=2
            and all(five.stamp(record[k]) for k in ('first_at','last_at'))
            and 0<=now-record['last_at']<=five.MAX_AGE
            and record['last_at']-record['first_at']>=load_catalog()['AMFUnavailable']['persistence']
            and report['governance_observe_only_clear']):return report
    alarms=five.index(snapshot['alarm'],'alarm_id'); incidents=five.index(snapshot['incident'],'incident_id')
    byref={five.digest(k):v for k,v in alarms.items()}
    for d in report['decisions']:
        if d['scenario']!='amf_unavailable' or not d['current_pod_bound'] or d['proposed_action']!='ESCALATE_PROTECTED_CORE_NO_RESTORE':continue
        a=byref[d['alarm_ref']]
        if (a.get('cluster')!=cluster or a.get('namespace')!=five.NS or a.get('service')!=core_service
            or a.get('resource')!=amf.get('name') or five.obs(a).get('resource_uid')!=amf['uid']
            or five.obs(a).get('ngap_association') is not False or five.obs(a).get('pod_ready') is not False
            or a.get('inhibited_by') is not None or a.get('last_seen')!=record['last_at']
            or a.get('condition_since')!=record['first_at'] or a.get('samples')!=record['samples']
            or five.condition_gates(a,now,load_catalog()) or five.incident_gates(a,incidents)):continue
        if d['safety_review'].get('execution_allowed') is not False or d['safety_review'].get('protected_or_unknown_service') is not True:continue
        facts={'process_exit_observed':True,'ngap_association':False,'amf_healthy':False}
        hypothesis=five.fixture_case('amf_unavailable',facts)
        if hypothesis['candidate_cause']!='AMF_PROCESS_UNAVAILABLE':continue
        d.update(candidate_cause=hypothesis['candidate_cause'],mapped_fact_names=sorted(set(d['mapped_fact_names'])|set(facts)),
                 amf_evidence='FRESH_PROCESS_EXIT_AND_BOUND_NGAP_ABSENCE',root_cause_confirmed=False,
                 production_execution_eligible=False)
        report['amf_native_hypotheses']+=1
    return report
