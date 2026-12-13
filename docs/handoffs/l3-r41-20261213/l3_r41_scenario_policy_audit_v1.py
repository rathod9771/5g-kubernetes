#!/usr/bin/env python3
"""L3-R41: read-only, offline 23-scenario/policy inventory check.

No subprocess, network, Kubernetes access, packet capture, file writes, imports
of repository source, or recovery executor. Research simulation inventory !=
live fault detection. Python 3.10+.
"""
from __future__ import annotations

import argparse
import ast
import json
import unittest
from pathlib import Path

# Canonical research inventory from scripts/assurance/simulation.py on the
# repository default branch, inspected 2026-12-12. Local Dell files take precedence.
# (scenario name, reviewed alarm type, R39 preview link or empty,
#  plausible failure hypotheses, read-only corroboration required)
REFERENCE = (
    ('du_failure','DUUnavailable','du_failure',
     'DU process crash / OOM / unschedulable Pod / node or interface disruption',
     'Pod UID, Ready and container state; OOM/event reason; node condition; F1 peer'),
    ('cu_failure','CUUnavailable','cu_failure',
     'CU process crash / OOM / rollout error / resource pressure / node disruption',
     'CU Pod UID/readiness, container termination/events; node health; both F1 and N2'),
    ('f1_loss','F1AssociationLost','f1_failure',
     'CU-DU SCTP path loss, peer restart, address mismatch, or F1 setup rejection',
     'Current CU and DU identities; timestamped SCTP F1 transport and F1AP evidence'),
    ('ngap_loss','NGAPAssociationLost','ngap_loss',
     'CU-AMF SCTP N2 path loss, AMF restart, address mismatch, or NG setup rejection',
     'Current CU/AMF identities; timestamped SCTP N2 transport and NGAP evidence'),
    ('amf_unavailable','AMFUnavailable','amf_unavailable',
     'AMF crash / OOM / scheduling failure / endpoint unreachable',
     'AMF Pod readiness, UID, termination/events, endpoint health and N2'),
    ('upf_unavailable','UPFUnavailable','',
     'UPF crash / OOM / missing N3-N4-N6 routes or peer availability',
     'UPF Pod and node state; N3, N4 PFCP and N6 forwarding observations'),
    ('cpu_overload','HostCPUContentionHigh','',
     'High runnable workload, CPU throttling or noisy-neighbor contention',
     'Fresh node CPU PSI/utilization and per-Pod throttling plus service impact'),
    ('memory_pressure','KubernetesMemoryPressure','',
     'Node memory exhaustion, reclaim or eviction pressure',
     'Fresh node MemoryPressure condition, available memory and eviction events'),
    ('fog_latency','FogProcessingLatencyHigh','',
     'Fog-app CPU saturation, network latency or application backlog',
     'Fresh fog latency histogram, endpoint UID and node/network corroboration'),
    ('osm_failure','OSMLifecycleOperationFailed','',
     'OSM operation rejected, timeout, missing dependency or authorization error',
     'Bounded OSM LCM operation ID, error state and service-instance correlation'),
    ('monitoring_loss','MonitoringPipelineDegraded','',
     'Prometheus scrape pipeline outage, TLS/auth failure or missing target',
     'Fresh targets, Prometheus self-health and independent workload readiness'),
    ('node_failure','KubernetesNodeNotReady','',
     'Kubelet unavailable, node network failure or infrastructure interruption',
     'Node UID, current Ready condition, lease age and control-plane reachability'),
    ('crash_loops','PodCrashLoop','',
     'Repeated container exits, bad configuration, image or dependency errors',
     'Current Pod UID, waiting reason, restart delta and termination details'),
    ('network_congestion','NetworkCongestion','',
     'Packet drops, queue saturation, route issues or link degradation',
     'Fresh interface drops/utilization and independent loss/latency measurements'),
    ('protected_emergency_policy','EmergencyServiceProtection','',
     'Protected-state gate activated; not by itself a service outage',
     'Reviewed protection flag, policy provenance and inhibited action trace'),
    ('registration_failures','UERegistrationFailureRateHigh','ue_registration_failure',
     'Radio/RRC, NAS rejection, authentication, subscription or AMF path problem',
     'Dated NAS cause/timer and bounded UE attempt denominator; AMF/RAN correlation'),
    ('nas_auth_failure','RANProtocolErrorRateHigh','',
     'AUSF/UDM subscription mismatch, authentication vector or sync failure',
     'NAS authentication reject/cause and AUSF/UDM status for same attempt'),
    ('pdu_failure','PDUSessionFailureRateHigh','',
     'SMF/DNN/S-NSSAI rejection, UPF/PFCP path or address allocation fault',
     'SMF session outcome and NAS cause, PFCP and forwarding correlation'),
    ('pfcp_failure','PFCPAssociationLost','',
     'SMF-UPF N4 UDP reachability issue, restart or PFCP association timeout',
     'Current SMF/UPF identity and ordered PFCP association/heartbeat evidence'),
    ('gtpu_interruption','UPFUserPlaneDegraded','',
     'N3/N6 routing fault, UPF forwarder issue, GTP-U tunnel mismatch',
     'GTP-U/N3 and N6 packet counters before/after, with live PDU session identity'),
    ('sbi_timeout','SBIRequestFailureRateHigh','',
     '5GC NF endpoint unavailable, overload, DNS, HTTP/2 or TLS error',
     'Fresh SBI request latency/error by NF pair; NRF discovery and Pod readiness'),
    ('disk_pressure','KubernetesDiskPressure','',
     'Node disk/inode exhaustion, image/log accumulation or runtime storage pressure',
     'Fresh node DiskPressure condition, disk/inode availability and events'),
    ('oom','ContainerOOMKilled','',
     'Container cgroup memory limit exceeded or node memory eviction',
     'Pod UID, lastTerminationReason OOMKilled, memory limit and restart delta'),
)


def local_inventory(source: str) -> list[tuple[str,str]]:
    """Static AST inspection only: never import or execute repository code."""
    tree = ast.parse(source)
    found = {}
    for node in tree.body:
        value = None
        names = []
        if isinstance(node, ast.Assign):
            names = [x.id for x in node.targets if isinstance(x, ast.Name)]
            value = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names = [node.target.id]
            value = node.value
        for name in names:
            if name in ('SCENARIOS','EXTRA_SCENARIOS') and value is not None:
                literal=ast.literal_eval(value)
                if not isinstance(literal,(tuple,list)):
                    raise ValueError(f'{name} is not a literal sequence')
                parsed=[]
                for row in literal:
                    if not isinstance(row,(tuple,list)) or len(row)<2 or not all(isinstance(x,str) and x for x in row[:2]):
                        raise ValueError(f'{name} contains nonliteral scenario')
                    parsed.append((row[0],row[1]))
                found[name]=parsed
    if 'SCENARIOS' not in found or 'EXTRA_SCENARIOS' not in found:
        raise ValueError('SCENARIOS and EXTRA_SCENARIOS literal definitions were not both found')
    return found['SCENARIOS']+found['EXTRA_SCENARIOS']


def audit(source: str, policy: dict) -> dict:
    observed=local_inventory(source)
    reference={name:alarm for name,alarm,*_ in REFERENCE}
    observed_map=dict(observed)
    observed_names=[name for name,_ in observed]
    duplicates=sorted({name for name in observed_names if observed_names.count(name)>1})
    alarms=policy.get('alarms')
    if not isinstance(alarms,dict):
        raise ValueError('Alarm catalog missing or invalid')
    safe=(policy.get('schema_version')==1 and policy.get('live_auto_enabled') is False)
    rows=[]
    for name,alarm,r39,causes,evidence in REFERENCE:
        local_alarm=observed_map.get(name)
        p=alarms.get(local_alarm) if local_alarm else None
        rows.append({
            'scenario':name,
            'reference_alarm':alarm,
            'local_alarm':local_alarm,
            'scenario_defined_locally':local_alarm is not None,
            'reference_alarm_agrees':local_alarm==alarm,
            'reviewed_alarm_policy_present':isinstance(p,dict),
            'policy_automation_disabled':isinstance(p,dict) and p.get('automation_eligible') is False,
            'r39_preview_key_if_any':r39 or None,
            'possible_causes_NOT_CONFIRMED':causes,
            'additional_live_evidence_needed':evidence,
            'classification':'RESEARCH_SIMULATION_ONLY__LIVE_CAUSE_NOT_CONFIRMED'
        })
    unknown=sorted(set(observed_names)-set(reference))
    missing=sorted(set(reference)-set(observed_names))
    mismatched=sorted(name for name in set(reference)&set(observed_names) if observed_map[name]!=reference[name])
    missing_policies=sorted(set(name for name,alarm in observed if alarm not in alarms))
    unsafe_policies=sorted(set(name for name,alarm in observed if isinstance(alarms.get(alarm),dict) and alarms[alarm].get('automation_eligible') is not False))
    matching=(len(observed)==len(REFERENCE)==23 and not (duplicates or unknown or missing or mismatched or missing_policies or unsafe_policies) and safe)
    return {
        'schema':'l3-r41-offline-local-scenario-policy-audit-v1',
        'scope':'LOCAL_SOURCE_STATIC_AST_AND_LOCAL_POLICY_JSON_ONLY',
        'canonical_reference_count':len(REFERENCE),
        'local_scenarios_found':len(observed),
        'local_alarm_policy_count':len(alarms),
        'catalog_schema_valid_and_live_auto_disabled':safe,
        'local_matches_reference_23':matching,
        'duplicate_local_scenario_ids':duplicates,
        'unexpected_local_scenario_ids':unknown,
        'missing_reference_scenario_ids':missing,
        'reference_alarm_mismatches':mismatched,
        'local_scenarios_without_reviewed_policy':missing_policies,
        'local_scenarios_with_unsafe_policy':unsafe_policies,
        'r39_research_links_identified':sum(bool(x[2]) for x in REFERENCE),
        'rows':rows,
        'live_root_causes_confirmed':0,
        'fresh_live_protocol_procedures_authenticated':0,
        'governance':'READ_ONLY_OFFLINE',
        'journal_writes':0,
        'kubernetes_mutations':0,
        'recovery_executor':'DISABLED',
        'result':'OFFLINE_CATALOG_RECONCILED__LIVE_CLASSIFICATION_PENDING' if matching else 'OFFLINE_CATALOG_RECONCILIATION_REQUIRES_REVIEW'
    }


def inspect(repo: Path) -> dict:
    source=repo/'scripts/assurance/simulation.py'
    config=repo/'config/assurance-policies.json'
    if not source.is_file():
        raise FileNotFoundError(f'Missing local source: {source}')
    if not config.is_file():
        raise FileNotFoundError(f'Missing local policy: {config}')
    # Limit size to avoid inadvertently opening oversized or unrelated files.
    if source.stat().st_size>1_000_000 or config.stat().st_size>2_000_000:
        raise ValueError('Source or policy file exceeds conservative input limits')
    return audit(source.read_text(encoding='utf-8'),json.loads(config.read_text(encoding='utf-8')))


class Tests(unittest.TestCase):
    def setUp(self):
        self.src='SCENARIOS = '+repr(tuple((x[0],x[1],{}) for x in REFERENCE[:16]))+'\nEXTRA_SCENARIOS = '+repr(tuple((x[0],x[1],{}) for x in REFERENCE[16:]))
        self.policy={'schema_version':1,'live_auto_enabled':False,'alarms':{x[1]:{'automation_eligible':False} for x in REFERENCE}}

    def test_23_scenarios(self): self.assertEqual(len(REFERENCE),23)
    def test_unique_reference(self): self.assertEqual(len({x[0] for x in REFERENCE}),23)
    def test_local_literal_inventory(self): self.assertEqual(len(local_inventory(self.src)),23)
    def test_matches(self): self.assertTrue(audit(self.src,self.policy)['local_matches_reference_23'])
    def test_live_never_confirmed(self): self.assertEqual(audit(self.src,self.policy)['live_root_causes_confirmed'],0)
    def test_zero_mutations(self): self.assertEqual(audit(self.src,self.policy)['kubernetes_mutations'],0)
    def test_r39_six_links(self): self.assertEqual(audit(self.src,self.policy)['r39_research_links_identified'],6)
    def test_missing_policy(self):
        del self.policy['alarms']['PodCrashLoop']
        self.assertFalse(audit(self.src,self.policy)['local_matches_reference_23'])
    def test_unsafe_automation(self):
        self.policy['live_auto_enabled']=True
        self.assertFalse(audit(self.src,self.policy)['local_matches_reference_23'])
    def test_unsafe_policy(self):
        self.policy['alarms']['AMFUnavailable']['automation_eligible']=True
        self.assertFalse(audit(self.src,self.policy)['local_matches_reference_23'])
    def test_wrong_alarm(self):
        self.src=self.src.replace("'AMFUnavailable'", "'WrongAlarm'",1)
        self.assertIn('amf_unavailable',audit(self.src,self.policy)['reference_alarm_mismatches'])
    def test_missing_extra(self):
        self.assertRaises(ValueError,local_inventory,'SCENARIOS=()')
    def test_nonliteral_source_not_executed(self):
        self.assertRaises((ValueError,TypeError),local_inventory,'SCENARIOS=evil()\nEXTRA_SCENARIOS=()')
    def test_extras_detected(self):
        self.src=self.src.replace('EXTRA_SCENARIOS = (','EXTRA_SCENARIOS = ((\'unknown\',\'UnknownAlarm\',{}),')
        self.assertIn('unknown',audit(self.src,self.policy)['unexpected_local_scenario_ids'])
    def test_protocol_hypothesis_not_proof(self):
        for row in audit(self.src,self.policy)['rows']:
            self.assertIn('NOT_CONFIRMED',next(k for k in row if k.startswith('possible_causes_')))
            self.assertIn('LIVE_CAUSE_NOT_CONFIRMED',row['classification'])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    x=p.add_mutually_exclusive_group(required=True)
    x.add_argument('--self-test',action='store_true')
    x.add_argument('--inspect-local',action='store_true')
    p.add_argument('--repo',type=Path,default=Path('/home/administrator/rajdeep/dell-fresh-installer'))
    p.add_argument('--compact',action='store_true',help='summary and identity coverage only; suppress 23 cause/evidence descriptions')
    a=p.parse_args()
    if a.self_test:
        suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
        result=unittest.TextTestRunner(verbosity=1).run(suite)
        if result.wasSuccessful():
            print('L3_R41_OFFLINE_SELF_TEST=PASS; NO_EXTERNAL_READS')
        raise SystemExit(0 if result.wasSuccessful() else 1)
    try:
        report=inspect(a.repo)
    except (OSError,ValueError,TypeError,UnicodeError,KeyError,json.JSONDecodeError) as exc:
        print('L3_R41_LOCAL_AUDIT=BLOCKED:',type(exc).__name__,str(exc)[:300])
        raise SystemExit(2)
    if a.compact:
        report['rows']=[{k:r[k] for k in ('scenario','reference_alarm','local_alarm','scenario_defined_locally','reference_alarm_agrees','reviewed_alarm_policy_present','policy_automation_disabled','r39_preview_key_if_any','classification')} for r in report['rows']]
    print(json.dumps(report,indent=2,sort_keys=True))
    print('L3_R41_LOCAL_CATALOG_AUDIT=COMPLETE')

if __name__=='__main__':
    main()
