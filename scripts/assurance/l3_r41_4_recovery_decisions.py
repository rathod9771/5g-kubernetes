"""R41.4A: integrated, offline recovery decision preview. No executor or collector.
Reports are independent historical snapshots, not a jointly bound incident.
Caller claims cannot qualify current evidence, a Cause IE or authorization.
"""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from . import hybrid_recovery_planner as legacy
from . import hybrid_native_recovery_adapter as native
from . import l3_r41_1_cause_classification as classifier
from .simulation import SCENARIOS as SIM, EXTRA_SCENARIOS
from .catalog import load_catalog

POLICIES = dict(classifier.SCENARIOS)
ROLE_SCENARIO = {'du':'du_failure','cu':'cu_failure','amf':'amf_unavailable'}
# A request for evidence is not a diagnosis or a restart recommendation.
NEXT = {
 'du_failure':'CHECK_DU_READINESS_TERMINATION_AND_F1',
 'cu_failure':'CHECK_CU_READINESS_TERMINATION_AND_F1_N2',
 'amf_unavailable':'ESCALATE_PROTECTED_CORE_IF_TRIGGERED',
 'f1_loss':'CHECK_CURRENT_F1_PROCEDURE_AND_ASSOCIATION',
 'ngap_loss':'CHECK_CURRENT_NG_PROCEDURE_AND_ASSOCIATION',
 'upf_unavailable':'CHECK_UPF_IDENTITY_AND_N3_N4_N6',
 'cpu_overload':'CHECK_CPU_PSI_THROTTLING_AND_SERVICE_IMPACT',
 'memory_pressure':'CHECK_NODE_MEMORY_RECLAIM_AND_WORKLOAD_IMPACT',
 'fog_latency':'CHECK_FOG_LATENCY_WINDOW_AND_RESOURCE_CORRELATION',
 'osm_failure':'CHECK_OWNED_LIFECYCLE_OPERATION_AND_ERROR',
 'monitoring_loss':'CHECK_SCRAPE_PIPELINE_AND_INDEPENDENT_HEALTH',
 'node_failure':'CHECK_NODE_LEASE_KUBELET_AND_NETWORK',
 'crash_loops':'CHECK_CURRENT_CONTAINER_EXIT_AND_WAITING_REASON',
 'network_congestion':'CHECK_INTERFACE_LOSS_QUEUES_AND_LATENCY',
 'protected_emergency_policy':'VERIFY_PROTECTION_STATE_KEEP_RECOVERY_BLOCKED',
 'registration_failures':'CHECK_CORRELATED_RRC_NAS_REGISTRATION_OUTCOME',
 'nas_auth_failure':'CHECK_NAS_AUSF_UDM_TRANSACTION',
 'pdu_failure':'CHECK_NAS_SM_SMF_AND_PFCP_TRANSACTION',
 'pfcp_failure':'CHECK_N4_PEERS_AND_PFCP_TRANSACTION',
 'gtpu_interruption':'CHECK_SESSION_BOUND_N3_N6_FORWARDING',
 'sbi_timeout':'CHECK_NF_REQUEST_DNS_TLS_HTTP_AND_DEPENDENCIES',
 'disk_pressure':'CHECK_NODE_DISK_AND_INODES',
 'oom':'CHECK_FRESH_TERMINATION_AND_MEMORY_LIMIT_VS_NODE_PRESSURE',
}
PATHS = {'f1_loss':('f1','f1_association','f1_setup_failure_seen','f1_cause_ie','f1_time_to_wait_seconds'),
         'ngap_loss':('ng','ngap_association','ng_setup_failure_seen','ng_cause_ie','ng_time_to_wait_seconds')}
MAX_BYTES=524288


def require(ok, code):
    if not ok: raise ValueError(code)


def inventory():
    require(POLICIES=={n:p for n,p,_ in SIM+EXTRA_SCENARIOS} and len(POLICIES)==23 and set(NEXT)==set(POLICIES),'SCENARIO_DRIFT')
    catalog=load_catalog()
    require(len(catalog)==44 and set(POLICIES.values())<=set(catalog),'POLICY_DRIFT')


def plan_case(case):
    """Correct legacy alias + unknown Setup semantics for *offline* exercises.
    No legacy review permission survives this boundary. Positive protocol facts
    are hypothetical inputs only; they never authenticate a received PDU.
    """
    require(isinstance(case,dict) and set(case)<= {'scenario','facts'},'CASE_FIELDS')
    name=case.get('scenario'); name='f1_loss' if name=='f1_failure' else name
    require(name in POLICIES,'CASE_SCENARIO')
    raw=case.get('facts',{}); require(isinstance(raw,dict),'CASE_FACTS')
    if name not in ('du_failure','cu_failure','amf_unavailable','f1_loss','ngap_loss'):
        require(not raw,'EXTENDED_FACT_CONTRACT_NOT_IMPLEMENTED')
        return {'scenario':name,'candidate_cause':'UNKNOWN','proposed_action':NEXT[name],
                'decision_state':'OBSERVE_OR_ESCALATE','protocol_input':'NOT_EVALUATED',
                'time_to_wait_seconds_if_present':None,'operator_review_candidate':False,'production_execution_eligible':False,
                'recovery_executor':'DISABLED','native_procedure_authenticated':False}
    facts=dict(raw); protocol='NOT_APPLICABLE'; conflict=False
    if name in PATHS:
        _,assoc,setup,cause,wait=PATHS[name]
        # Validate raw facts using legacy before normalizing, including types and waits.
        legacy.plan({'scenario':'f1_failure' if name=='f1_loss' else name,'origin':'OFFLINE_FIXTURE','facts':facts,'evidence':{},'safety':{}})
        val=facts.get(setup)
        protocol='UNKNOWN' if val is None else 'OFFLINE_EXPLICIT_FAILURE' if val is True else 'OFFLINE_EXPLICIT_NO_FAILURE'
        conflict=val is not True and any(facts.get(k) is not None for k in (cause,wait))
        if val is None or conflict:
            facts[assoc]=None # prevent old `not setup` from treating unknown as false
            facts[setup]=None
            facts[cause]=None; facts[wait]=None
    result=legacy.plan({'scenario':'f1_failure' if name=='f1_loss' else name,'origin':'OFFLINE_FIXTURE','facts':facts,'evidence':{},'safety':{}})
    action=result['proposed_action']; candidate=result['candidate_cause']
    if name in PATHS and (protocol=='UNKNOWN' or conflict):
        action=NEXT[name]; candidate='UNKNOWN'; protocol='CONFLICTING' if conflict else 'UNKNOWN'
    if candidate in ('UNKNOWN','AMBIGUOUS') and action=='OBSERVE_NOTIFY': action=NEXT[name]
    return {'scenario':name,'candidate_cause':candidate,'proposed_action':action,
            'decision_state':'OFFLINE_HYPOTHESIS_ONLY' if candidate not in ('UNKNOWN','AMBIGUOUS') else 'OBSERVE_OR_ESCALATE',
            'protocol_input':protocol,'time_to_wait_seconds_if_present':None if conflict else result['time_to_wait_seconds_if_present'],
            'standard_class':result['standard_class'],'protocol_references':result['protocol_references'],
            'operator_review_candidate':False,'production_execution_eligible':False,
            'recovery_executor':'DISABLED','native_procedure_authenticated':False}


def zero(x,key): return type(x.get(key)) is int and x[key]==0


def safe_report(report,schema):
    require(isinstance(report,dict) and report.get('schema')==schema,'REPORT_SCHEMA')
    require(report.get('input_origin') in ('LOCAL_READ_ONLY_COLLECTION','OFFLINE_UNTRUSTED'),'REPORT_ORIGIN')
    require(report.get('recovery_executor')=='DISABLED' and all(zero(report,k) for k in ('kubernetes_mutations','journal_writes','alarms_emitted','confirmed_root_causes')),'REPORT_SAFETY')
    if schema!='l3-r41.3a-container-evidence-v1': require(zero(report,'authenticated_protocol_failures'),'AUTHENTICATED_PROTOCOL_CLAIM_UNSUPPORTED')


def index(items,key,expected):
    require(isinstance(items,list) and len(items)==len(expected),'REPORT_INVENTORY')
    result={}
    for item in items:
        require(isinstance(item,dict) and isinstance(item.get(key),str) and item[key] in expected and item[key] not in result,'REPORT_DUPLICATE_OR_UNKNOWN')
        require(item.get('root_cause_confirmed') is False,'UNSUPPORTED_ROOT_CAUSE_CLAIM')
        result[item[key]]=item
    return result


def codes(row,key):
    v=row.get(key); require(isinstance(v,list) and len(v)<=32 and all(isinstance(x,str) and len(x)<=128 for x in v),'REPORT_CODES')
    return set(v)

# Only static allowlisted condition codes become non-mutating advice. Never
# convert historic restarts, unverified cause labels or readiness to service proof.
BASE_RULES={
 'FRESH_UID_MATCHED_FAILED_SCHEDULING':'INVESTIGATE_SCHEDULING',
 'FRESH_UID_MATCHED_FAILED_MOUNT':'INVESTIGATE_VOLUME_MOUNT',
 'FRESH_UID_MATCHED_SANDBOX_FAILURE':'INVESTIGATE_POD_SANDBOX',
 'BOUND_NODE_NOT_READY':'INVESTIGATE_NODE_FIRST',
 'CONTAINER_CRASH_LOOP_BACKOFF':'INVESTIGATE_CRASH_LOOP',
 'NODE_READY_FALSE':'INVESTIGATE_NODE_FIRST',
 'NODE_MEMORYPRESSURE_TRUE':'INVESTIGATE_NODE_MEMORY_PRESSURE',
 'NODE_DISKPRESSURE_TRUE':'INVESTIGATE_NODE_DISK_PRESSURE',
 'FRESH_MONITORING_TARGET_DOWN':'INVESTIGATE_MONITORING_PIPELINE',
 'SCRAPE_CONNECTION_REFUSED':'INVESTIGATE_MONITORING_ENDPOINT',
}
BASE_ALLOWED={**{n:{'FRESH_UID_MATCHED_FAILED_SCHEDULING','FRESH_UID_MATCHED_FAILED_MOUNT','FRESH_UID_MATCHED_SANDBOX_FAILURE','BOUND_NODE_NOT_READY','CONTAINER_CRASH_LOOP_BACKOFF'} for n in ROLE_SCENARIO.values()},
 'node_failure':{'NODE_READY_FALSE'},'memory_pressure':{'NODE_MEMORYPRESSURE_TRUE'},'disk_pressure':{'NODE_DISKPRESSURE_TRUE'},
 'crash_loops':{'CONTAINER_CRASH_LOOP_BACKOFF'},'monitoring_loss':{'FRESH_MONITORING_TARGET_DOWN','SCRAPE_CONNECTION_REFUSED'}}


def review(bundle):
    """Join recommendations, not raw evidence; offline input never qualifies an incident."""
    inventory()
    require(isinstance(bundle,dict) and set(bundle)<= {'classifier','container','conntrack','native'},'BUNDLE_FIELDS')
    out={n:{'scenario':n,'alarm_policy':p,'observations':[],'investigations':[],
            'missing_evidence':NEXT[n],'protocol_status':'UNKNOWN' if n in PATHS else 'NOT_EVALUATED',
            'candidate_cause':'UNKNOWN','decision_state':'NOT_OBSERVABLE','root_cause_confirmed':False,
            'operator_review_candidate':False,'production_execution_eligible':False} for n,p in POLICIES.items()}
    def add(n,source,observation,action=None):
        out[n]['observations'].append({'source':source,'observation':observation})
        if action: out[n]['investigations'].append(action)
    if 'classifier' in bundle:
        r=bundle['classifier']; safe_report(r,'l3-r41.1-readonly-cause-classification-v1')
        require(r.get('source_authenticated_by_classifier') is False and zero(r,'incidents_modified') and r.get('scheduled_collection_changed') is False,'CLASSIFIER_SAFETY')
        require(r.get('scenario_count')==23 and r.get('policy_count')==44,'CLASSIFIER_COUNTS')
        for n,row in index(r.get('scenarios'),'scenario',POLICIES).items():
            require(row.get('alarm_policy')==POLICIES[n],'POLICY_MISMATCH')
            status=row.get('status'); require(status in ('NOT_OBSERVABLE','NOT_TRIGGERED_IN_BOUND_SNAPSHOT','OBSERVED_CONDITION','HYPOTHESIS_ONLY'),'CLASSIFIER_STATUS')
            observed=codes(row,'observed_conditions'); candidates=codes(row,'cause_candidates')
            if r.get('role_binding_qualified') is not True: continue
            add(n,'R41.1',status)
            if status in ('OBSERVED_CONDITION','HYPOTHESIS_ONLY'):
                for code in sorted(observed & BASE_ALLOWED.get(n,set())): add(n,'R41.1',code,BASE_RULES[code])
                if n in ('f1_loss','ngap_loss','registration_failures'):
                    relevant={'f1_loss':('DU','CU'),'ngap_loss':('CU','AMF'),'registration_failures':('CU','AMF')}[n]
                    for role in relevant:
                        if 'POSSIBLE_'+role+'_READINESS_CONTRIBUTION' in candidates:
                            add(n,'R41.1','POSSIBLE_'+role+'_DEPENDENT_SYMPTOM','INVESTIGATE_ENDPOINT_BEFORE_PROTOCOL_RECOVERY')
                if n in ROLE_SCENARIO.values():
                    add(n,'R41.1','UNAVAILABILITY_HYPOTHESIS','ESCALATE_PROTECTED_CORE' if n=='amf_unavailable' else NEXT[n])
    if 'container' in bundle:
        r=bundle['container']; safe_report(r,'l3-r41.3a-container-evidence-v1')
        require(r.get('scope')=='BOUND_CU_DU_AMF_APPLICATION_CONTAINERS_ONLY','CONTAINER_SCOPE')
        for role,row in index(r.get('roles'),'role',ROLE_SCENARIO).items():
            observed=codes(row,'observed_conditions'); causes=codes(row,'cause_candidates'); ready=row.get('ready_at_second_sample'); delta=row.get('restart_delta')
            require(type(ready) is bool and type(delta) is int and delta>=0,'CONTAINER_STATUS')
            if r.get('role_binding_qualified') is not True: continue
            n=ROLE_SCENARIO[role]; add(n,'R41.3A','READY_IN_SAMPLE' if ready else 'NOT_READY_IN_SAMPLE')
            if delta: add(n,'R41.3A','RESTART_DELTA_POSITIVE')
            if 'FRESH_KUBERNETES_REPORTED_OOM_TERMINATION' in observed:
                add('oom','R41.3A','FRESH_OOM_IN_RECORDED_SAMPLE','INVESTIGATE_MEMORY_LIMIT_VS_NODE_PRESSURE')
                if not ready and 'POSSIBLE_OOM_CONTRIBUTION_TO_UNREADINESS' in causes: add(n,'R41.3A','OOM_UNREADINESS_HYPOTHESIS','INVESTIGATE_MEMORY_BEFORE_RESTORE')
            if not ready and 'FRESH_NONZERO_PROCESS_EXIT' in observed and 'POSSIBLE_PROCESS_EXIT_CONTRIBUTION_TO_UNREADINESS' in causes: add(n,'R41.3A','PROCESS_EXIT_UNREADINESS_HYPOTHESIS','INVESTIGATE_PROCESS_EXIT_BEFORE_RESTORE')
            if not ready and 'CURRENT_CRASH_LOOP_BACKOFF' in observed: add('crash_loops','R41.3A','CRASH_LOOP_IN_RECORDED_SAMPLE','INVESTIGATE_CRASH_LOOP')
            if not ready and role=='amf': add(n,'R41.3A','PROTECTED_CORE_NOT_READY','ESCALATE_PROTECTED_CORE')
        if r.get('role_binding_qualified') is True and r.get('oom_status')=='NO_FRESH_OOM_IN_SAMPLED_STATUS': add('oom','R41.3A','NO_FRESH_OOM_IN_RECORDED_SAMPLE')
    if 'conntrack' in bundle:
        r=bundle['conntrack']; safe_report(r,'l3-r41.3b1b-conntrack-v1')
        for n,row in index(r.get('paths'),'scenario',PATHS).items():
            require(row.get('alarm_policy')==POLICIES[n] and row.get('protocol_status')=='NOT_OBSERVABLE','TRANSPORT_PROTOCOL_CLAIM')
            if (r.get('local_node_binding_qualified') is True and r.get('table_collection_complete') is True and r.get('conntrack_read_statuses')==['CONNTRACK_READ_COMPLETE']*2
                and row.get('nat_mapping_verified_in_sampled_conntrack') is True and row.get('tuple_consistent') is True
                and row.get('conntrack_samples')==['EXACT_ESTABLISHED_ASSURED_DNAT_TUPLE']*2 and row.get('nat_status')=='CONNTRACK_DNAT_TUPLE_MATCH_OBSERVED_TWICE'):
                add(n,'R41.3B.1b','ESTABLISHED_SERVICE_DNAT_IN_RECORDED_SAMPLES')
            else: add(n,'R41.3B.1b','NAT_OR_ASSOCIATION_NOT_QUALIFIED')
    if 'native' in bundle:
        # Existing native adapter explicitly prohibits converting a Cause assertion to an authenticated procedure.
        r=native.inspect(bundle['native'])
        for row in r['scenarios']:
            n='f1_loss' if row['scenario']=='f1_failure' else row['scenario']
            if row['untrusted_3gpp_cause_assertion_count']>0:
                add(n,'R6_NATIVE_ADAPTER','UNAUTHENTICATED_CAUSE_ASSERTION','REVIEW_PROTOCOL_CAUSE_WITH_TRANSACTION_EVIDENCE')
    for n,row in out.items():
        row['investigations']=sorted(set(row['investigations']))
        if row['investigations']: row['decision_state']='INVESTIGATE_RECORDED_CONDITIONS_ONLY'
        elif row['observations']: row['decision_state']='OBSERVE_OR_COLLECT_MISSING_EVIDENCE'
        row['proposed_action']='OBSERVE_NOTIFY' if not row['investigations'] else 'OPERATOR_INVESTIGATION_ONLY'
        row['blockers']=['NO_CURRENT_INCIDENT_BINDING','NO_AUTHENTICATED_CURRENT_EVIDENCE','NO_EXECUTOR','SAFETY_GATES_NOT_QUALIFIED']
        if n in PATHS: row['blockers'].append('CURRENT_SETUP_OUTCOME_UNKNOWN')
    return {'schema':'l3-r41.4a-integrated-recovery-preview-v1','mode':'OFFLINE_HISTORICAL_OR_UNTRUSTED_REPORTS',
            'scenario_count':23,'policy_count':44,'scenarios':list(out.values()),'confirmed_root_causes':0,
            'authenticated_protocol_failures':0,'cross_snapshot_causality_established':False,
            'automatic_recovery':'DISABLED','recovery_executor':'DISABLED','production_execution_eligible':False,
            'kubernetes_mutations':0,'journal_writes':0,'alarms_emitted':0}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__); g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--reports',type=Path); g.add_argument('--case',type=Path); g.add_argument('--inventory',action='store_true')
    a=p.parse_args(argv)
    try:
        inventory()
        if a.inventory: result=review({})
        else:
            with (a.reports or a.case).open('rb') as f: raw=f.read(MAX_BYTES+1)
            require(len(raw)<=MAX_BYTES,'INPUT_LIMIT'); data=json.loads(raw)
            result=review(data) if a.reports else plan_case(data)
        print(json.dumps(result,indent=2,sort_keys=True,allow_nan=False)); return 0
    except (ValueError,TypeError,KeyError,OSError,AttributeError) as exc:
        print(json.dumps({'status':'BLOCKED_INVALID_INPUT','error_class':type(exc).__name__,'recovery_executor':'DISABLED'})); return 2

if __name__=='__main__': raise SystemExit(main())
