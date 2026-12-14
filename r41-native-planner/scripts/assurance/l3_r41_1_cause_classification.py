"""R41.1 add-only read-only cause classification over the reviewed Dell R38 gate.

No alarm decisions, persistent writes, recovery, or new live collection paths.
Offline callers supply untrusted inputs; only explicit inspect uses local sources.
Observed conditions/corroborated hypotheses are not proven primary root causes.
"""
from __future__ import annotations
import argparse
import json
import math
from pathlib import Path
import sys
import time
from . import l3_r38_protocol_telemetry_overlay as r38
from . import l3_r39_fault_cause_preview as r39
from .catalog import load_catalog

SCENARIOS = (
    ('du_failure','DUUnavailable'), ('cu_failure','CUUnavailable'),
    ('f1_loss','F1AssociationLost'), ('ngap_loss','NGAPAssociationLost'),
    ('amf_unavailable','AMFUnavailable'), ('upf_unavailable','UPFUnavailable'),
    ('cpu_overload','HostCPUContentionHigh'), ('memory_pressure','KubernetesMemoryPressure'),
    ('fog_latency','FogProcessingLatencyHigh'), ('osm_failure','OSMLifecycleOperationFailed'),
    ('monitoring_loss','MonitoringPipelineDegraded'), ('node_failure','KubernetesNodeNotReady'),
    ('crash_loops','PodCrashLoop'), ('network_congestion','NetworkCongestion'),
    ('protected_emergency_policy','EmergencyServiceProtection'),
    ('registration_failures','UERegistrationFailureRateHigh'),
    ('nas_auth_failure','RANProtocolErrorRateHigh'), ('pdu_failure','PDUSessionFailureRateHigh'),
    ('pfcp_failure','PFCPAssociationLost'), ('gtpu_interruption','UPFUserPlaneDegraded'),
    ('sbi_timeout','SBIRequestFailureRateHigh'), ('disk_pressure','KubernetesDiskPressure'),
    ('oom','ContainerOOMKilled'),
)
GAPS = {
    'f1_loss':'CURRENT_F1_ASSOCIATION_AND_AUTHENTICATED_PROCEDURE_REQUIRED',
    'ngap_loss':'CURRENT_N2_ASSOCIATION_AND_AUTHENTICATED_PROCEDURE_REQUIRED',
    'upf_unavailable':'BOUND_UPF_IDENTITY_AND_N3_N4_N6_EVIDENCE_REQUIRED',
    'cpu_overload':'HOST_BOUND_THRESHOLD_WINDOW_AND_SERVICE_IMPACT_REQUIRED',
    'fog_latency':'BOUND_FOG_LATENCY_WINDOW_AND_RESOURCE_CORRELATION_REQUIRED',
    'osm_failure':'OWNED_OPERATION_FAILURE_TIME_AND_ERROR_CONTEXT_REQUIRED',
    'network_congestion':'INTERFACE_BOUND_LOSS_QUEUE_AND_LATENCY_WINDOW_REQUIRED',
    'protected_emergency_policy':'AUTHORITATIVE_PROTECTION_STATE_REQUIRED',
    'registration_failures':'CORRELATED_REGISTRATION_ATTEMPT_AND_OUTCOME_REQUIRED',
    'nas_auth_failure':'CORRELATED_NAS_AUTHENTICATION_TRANSACTION_REQUIRED',
    'pdu_failure':'CORRELATED_NAS_SM_AND_PFCP_TRANSACTION_REQUIRED',
    'pfcp_failure':'BOUND_N4_ASSOCIATION_AND_PFCP_TRANSACTION_REQUIRED',
    'gtpu_interruption':'SESSION_BOUND_N3_N6_FORWARDING_EVIDENCE_REQUIRED',
    'sbi_timeout':'BOUND_NF_REQUEST_TIMEOUT_AND_DEPENDENCY_EVIDENCE_REQUIRED',
}
MAX_AGE = 120
MAX_SKEW = 90

def fresh(at, now):
    return type(at) in (int,float) and math.isfinite(at) and 0 <= now-at <= MAX_AGE

def rows(collector, key, now, *, limit=256, completeness=False):
    record = collector.get(key)
    if not isinstance(record,dict) or record.get('provenance') != 'LIVE':
        return None
    at = record.get('observed_at')
    if not fresh(at,now) or abs(at-collector['observed_at']) > MAX_SKEW:
        return None
    if completeness and record.get('truncated') is not False:
        return None
    if record.get('truncated') is True:
        return None
    value = record.get('value')
    if not isinstance(value,list) or len(value)>limit or any(not isinstance(x,dict) for x in value):
        return None
    return value

def node_index(collector, now):
    ns=rows(collector,'nodes',now,limit=32)
    # Existing collector silently caps at 32. At limit completeness is unknown.
    if not ns or len(ns)>=32:
        return None
    result={}
    uids=set()
    for n in ns:
        name,uid,conditions=n.get('name'),n.get('uid'),n.get('conditions')
        if (not isinstance(name,str) or not name or name in result or
            not isinstance(uid,str) or not uid or uid in uids or
            not isinstance(conditions,dict)):
            return None
        for key in ('Ready','MemoryPressure','DiskPressure'):
            if key in conditions and conditions[key] not in ('True','False','Unknown'):
                return None
        result[name]=conditions
        uids.add(uid)
    return result

def warnings_for(pod, warnings, now, pod_at):
    if warnings is None:
        return set()
    found=set()
    for w in warnings:
        obj=w.get('resource')
        if (not isinstance(obj,dict) or obj.get('kind')!='Pod' or
            obj.get('uid')!=pod['uid'] or obj.get('name')!=pod['name'] or
            w.get('provenance')!='LIVE' or not fresh(w.get('at'),now) or
            abs(w['at']-pod_at)>MAX_SKEW):
            continue
        reason=w.get('reason')
        if isinstance(reason,str) and reason in ('FailedScheduling','FailedMount','FailedCreatePodSandBox','BackOff'):
            found.add(reason)
    return found

def result(status='NOT_OBSERVABLE', observed=(), candidates=(), gap=None):
    return {'status':status,'observed_conditions':sorted(set(observed)),
            'cause_candidates':sorted(set(candidates)),
            'missing_evidence':gap,'root_cause_confirmed':False}

def classify(collector, reconciliation, *, now=None, origin='OFFLINE_UNTRUSTED'):
    """Pure classifier. Source claims in offline objects are not authentication."""
    now=time.time() if now is None else now
    if origin not in ('OFFLINE_UNTRUSTED','LOCAL_READ_ONLY_COLLECTION'):
        raise ValueError('Unsupported origin')
    policies=load_catalog()
    if len(policies)!=44 or any(policy not in policies for _,policy in SCENARIOS):
        raise ValueError('R41 policy inventory drift')
    report={name:result(gap=GAPS.get(name,'QUALIFIED_CURRENT_EVIDENCE_REQUIRED')) for name,_ in SCENARIOS}
    bound=False
    try:
        preview=r39.correlate(collector,reconciliation,now=now)
        bound=preview['evidence_bound_to_collector'] is True
    except (r39.EvidenceUnavailable,ValueError,TypeError,KeyError):
        pass
    if bound:
        nodes=node_index(collector,now)
        warnings=rows(collector,'kubernetes_warnings',now,completeness=True)
        pods={p['name']:p for p in collector['kubernetes']['value']}
        roles={r:pods[i['pod_name']] for r,i in reconciliation['current_pod_identity'].items()}
        for role,pod in roles.items():
            base=preview['workload_evidence'][role]
            observed=list(base['observed_conditions'])
            # R39's node gate does not check UID/truncation; use stricter node index.
            observed=[x for x in observed if x!='BOUND_NODE_NOT_READY']
            candidates=[x for x in base['possible_causes'] if x!='POSSIBLE_NODE_AVAILABILITY_CONTRIBUTION']
            if not pod['ready']:
                reasons=warnings_for(pod,warnings,now,collector['kubernetes']['observed_at'])
                if pod['phase']=='Pending' and pod['node'] in (None,'') and 'FailedScheduling' in reasons:
                    observed.append('FRESH_UID_MATCHED_FAILED_SCHEDULING')
                    candidates.append('SCHEDULING_FAILURE_CONTRIBUTION')
                if 'FailedMount' in reasons:
                    observed.append('FRESH_UID_MATCHED_FAILED_MOUNT')
                    candidates.append('VOLUME_MOUNT_FAILURE_CONTRIBUTION')
                if 'FailedCreatePodSandBox' in reasons:
                    observed.append('FRESH_UID_MATCHED_SANDBOX_FAILURE')
                    candidates.append('POD_SANDBOX_FAILURE_CONTRIBUTION')
                if nodes is not None and nodes.get(pod['node'],{}).get('Ready')=='False':
                    observed.append('BOUND_NODE_NOT_READY')
                    candidates.append('POSSIBLE_NODE_AVAILABILITY_CONTRIBUTION')
                state='HYPOTHESIS_ONLY' if candidates else 'OBSERVED_CONDITION'
                gap='CAUSAL_SEQUENCE_AND_INDEPENDENT_SERVICE_EVIDENCE_REQUIRED'
            else:
                state='NOT_TRIGGERED_IN_BOUND_SNAPSHOT'
                gap='READINESS_ONLY_NOT_END_TO_END_SERVICE_PROOF'
            scenario={'cu':'cu_failure','du':'du_failure','amf':'amf_unavailable'}[role]
            report[scenario]=result(state,observed,candidates,gap)
        for name,links in (('f1_loss',('cu','du')),('ngap_loss',('cu','amf')),
                           ('registration_failures',('cu','amf'))):
            candidates=['POSSIBLE_'+role.upper()+'_READINESS_CONTRIBUTION'
                        for role in links if not roles[role]['ready']]
            report[name]=result('HYPOTHESIS_ONLY' if candidates else 'NOT_OBSERVABLE',
                                candidates=candidates,gap=GAPS[name])
        crash=any(p['crash_loop'] and not p['ready'] for p in roles.values())
        ambiguous_crash=any(p['crash_loop'] and p['ready'] for p in roles.values())
        old_oom=any(p['oom_killed'] for p in roles.values())
        report['crash_loops']=result('OBSERVED_CONDITION' if crash else 'HYPOTHESIS_ONLY' if ambiguous_crash else 'NOT_TRIGGERED_IN_BOUND_SNAPSHOT',
            ['CONTAINER_CRASH_LOOP_BACKOFF'] if crash else ['READY_AND_CRASH_LOOP_BOTH_REPORTED'] if ambiguous_crash else [],
            gap='BOUND_CU_DU_AMF_ONLY;PROCESS_EXIT_REASON_NOT_AVAILABLE')
        report['oom']=result('HYPOTHESIS_ONLY' if old_oom else 'NOT_OBSERVABLE',
            ['LAST_TERMINATION_OOM_KILLED'] if old_oom else [],
            ['HISTORICAL_OOM_POSSIBLE'] if old_oom else [],
            'TERMINATION_TIMESTAMP_AND_CONTAINER_IDENTITY_REQUIRED')
        if nodes is not None:
            for name,key,bad,good in (('node_failure','Ready','False','True'),
                                      ('memory_pressure','MemoryPressure','True','False'),
                                      ('disk_pressure','DiskPressure','True','False')):
                values=[n.get(key) for n in nodes.values()]
                if bad in values:
                    report[name]=result('OBSERVED_CONDITION',['NODE_'+key.upper()+'_'+bad.upper()],
                                         gap='NODE_CAUSE_AND_SERVICE_IMPACT_NOT_ESTABLISHED')
                elif all(v==good for v in values):
                    report[name]=result('NOT_TRIGGERED_IN_BOUND_SNAPSHOT',
                                         gap='NODE_CONDITION_SNAPSHOT_ONLY')
        targets=rows(collector,'prometheus_targets',now)
        if targets:
            valid=all(t.get('fresh') is True and fresh(t.get('last_scrape'),now)
                      and t.get('health') in ('up','down') for t in targets)
            if valid:
                down=[t for t in targets if t['health']=='down']
                if down:
                    codes=['FRESH_MONITORING_TARGET_DOWN']
                    if any(t.get('failure_class')=='connection_refused' for t in down):
                        codes.append('SCRAPE_CONNECTION_REFUSED')
                    report['monitoring_loss']=result('OBSERVED_CONDITION',codes,
                        gap='MONITORING_ENDPOINT_FAILURE_NOT_WORKLOAD_FAILURE')
                else:
                    report['monitoring_loss']=result('NOT_TRIGGERED_IN_BOUND_SNAPSHOT',
                        gap='TARGET_SCRAPES_ONLY_NOT_ALL_MONITORING_FUNCTIONS')
    entries=[{'scenario':name,'alarm_policy':policy,**report[name]} for name,policy in SCENARIOS]
    return {'schema':'l3-r41.1-readonly-cause-classification-v1',
            'input_origin':origin,'source_authenticated_by_classifier':False,
            'role_binding_qualified':bound,'scenario_count':len(entries),'policy_count':len(policies),
            'scenarios':entries,'confirmed_root_causes':0,'authenticated_protocol_failures':0,
            'alarms_emitted':0,'journal_writes':0,'incidents_modified':0,
            'kubernetes_mutations':0,'recovery_executor':'DISABLED','scheduled_collection_changed':False}

def inspect_live(root):
    # Existing R38 sources only, explicit opt-in; may touch existing collection lock.
    for path in ('scripts/assurance/cli.py','scripts/assurance/l3_r37_protocol_reconcile.py'):
        f=root/path
        if f.is_symlink() or not f.is_file():
            raise ValueError('Required source missing')
    collector=r38._json_child([sys.executable,'-B','-m','scripts.assurance.cli','--inspect-once'],root)
    reconciled=r38._json_child([sys.executable,'-B','-c',
        'import json; from scripts.assurance.l3_r37_protocol_reconcile import run_live; print(json.dumps(run_live()))'],root)
    return classify(collector,reconciled,origin='LOCAL_READ_ONLY_COLLECTION')

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--dry-run',action='store_true')
    g.add_argument('--inspect-live-readonly',action='store_true')
    args=p.parse_args(argv)
    if args.dry_run:
        print(json.dumps({'scenario_count':len(SCENARIOS),'mode':'OFFLINE_DESIGN',
                          'recovery_executor':'DISABLED','kubernetes_mutations':0}))
        return 0
    root=Path(__file__).resolve().parents[2]
    if root!=Path.cwd().resolve() or not (root/'.git').exists():
        return 2
    try:
        report=inspect_live(root)
    except (r38.EvidenceUnavailable,ValueError,TypeError,KeyError,OSError):
        print('R41.1=UNAVAILABLE; no cause qualification',file=sys.stderr)
        return 2
    print(json.dumps(report,indent=2,sort_keys=True,allow_nan=False))
    return 0 if report['role_binding_qualified'] else 2

if __name__=='__main__':
    raise SystemExit(main())
