"""Consolidated five-family research decision interface, no collection or executor.
Caller-supplied path records are assertions, never live authentication.
Missing records leave the original conservative safety decision unchanged.
"""
from . import l3_r41_five_safety as safety
from . import l3_r41_five_f1_path as f1, l3_r41_five_ngap_path as ngap, l3_r41_five_amf_path as amf

ADAPTERS={'f1_loss':(f1.review_path,'f1_path_hypotheses'),
          'ngap_loss':(ngap.review_path,'ngap_path_hypotheses'),
          'amf_unavailable':(amf.review,'amf_native_hypotheses')}

def review(snapshot,evidence,records=None,*,now,cluster,service,core_service=None):
    if records is None: records={}
    if not isinstance(records,dict) or set(records)-set(ADAPTERS):
        raise ValueError('UNSUPPORTED_NATIVE_RECORD_SCOPE')
    scope=dict(now=now,cluster=cluster,service=service,core_service=core_service)
    report=safety.review_with_safety(snapshot,evidence,origin='OFFLINE_FIXTURE',**scope)
    decisions={d['alarm_ref']:d for d in report['decisions']}
    counts={name:0 for name in ADAPTERS}
    for name,record in records.items():
        fn,key=ADAPTERS[name]
        partial=fn(snapshot,evidence,record,**scope)
        selected=[d for d in partial['decisions'] if d['scenario']==name and (d.get('path_evidence') or d.get('amf_evidence'))]
        if len(selected)!=partial[key]: raise ValueError('ADAPTER_RESULT_INCONSISTENT')
        for d in selected:
            if d['alarm_ref'] not in decisions or d['safety_review']['execution_allowed'] is not False or d['production_execution_eligible'] is not False:
                raise ValueError('ADAPTER_SAFETY_OR_IDENTITY')
            decisions[d['alarm_ref']]=d
        counts[name]=len(selected)
    report.update(schema='l3-r41-five-native-research-review-v1',origin='OFFLINE_RESEARCH_ASSERTIONS',decisions=list(decisions.values()),native_record_hypotheses=counts,current_dell_incident_qualified=False)
    return report
