"""L3-R3: offline, fail-closed hybrid 3GPP/engineering recovery planner.

This module is an additive research decision artifact, NOT a production or
Kubernetes executor. Caller-supplied evidence is never authenticated here.
It deliberately has no network, subprocess, Kubernetes or OSM write path.

Provenance rule: local owned-process drills are valid *surrogate* tests, not
native 5G fault diagnoses or recoveries. Unknown/missing/contradictory data
stays UNKNOWN. Even a fully reviewable proposal cannot be executed here.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

SCENARIOS = (
    'du_failure', 'cu_failure', 'amf_unavailable', 'f1_failure', 'ngap_loss'
)
ORIGINS = ('LOCAL_SURROGATE', 'OFFLINE_FIXTURE', 'OFFLINE_NATIVE_RECORD')
FACT_KEYS = frozenset({
    'pod_ready', 'node_ready', 'du_healthy', 'cu_healthy', 'amf_healthy',
    'process_exit_observed', 'container_terminated_reason', 'container_waiting_reason',
    'pod_unschedulable', 'application_config_error', 'f1_association',
    'ngap_association', 'f1_setup_failure_seen', 'ng_setup_failure_seen',
    'f1_cause_ie', 'ng_cause_ie', 'f1_time_to_wait_seconds',
    'ng_time_to_wait_seconds', 'core_healthy'
})
EVIDENCE_KEYS = frozenset({'fresh', 'identity_bound', 'independent_sources'})
SAFETY_KEYS = frozenset({
    'ownership_verified', 'capacity_sufficient', 'monitoring_fresh',
    'osm_trustworthy', 'core_healthy', 'rollback_verified',
    'protected_state', 'pending_operation', 'cooldown_complete',
    'operator_approved', 'runtime_isolated', 'maintenance_clear',
})
SAFETY_TRUE = (
    'ownership_verified', 'capacity_sufficient', 'monitoring_fresh',
    'osm_trustworthy', 'core_healthy', 'rollback_verified',
    'cooldown_complete', 'operator_approved', 'runtime_isolated',
    'maintenance_clear',
)
SAFETY_FALSE = ('protected_state', 'pending_operation')
ALLOWED_CAUSE = re.compile(r'^[A-Za-z][A-Za-z0-9_.:-]{0,79}$')
STANDARD_WAIT_SECONDS = frozenset((1, 2, 5, 10, 20, 60))

# A protocol reference is NOT itself evidence of conformance or a native trace.
PROTOCOL_REFS = {
    'du_failure': ('3GPP TS 38.473 (F1AP)',),
    'cu_failure': ('3GPP TS 38.473 (F1AP)', '3GPP TS 38.413 (NGAP)'),
    'amf_unavailable': ('3GPP TS 38.413 (NGAP)', '3GPP TS 23.502 (5GS procedures)'),
    'f1_failure': ('3GPP TS 38.473 (F1 Setup Failure, Cause, Time To Wait)',),
    'ngap_loss': ('3GPP TS 38.413 (NG Setup Failure, Cause, Time To Wait)',),
}


def _tri(v):
    return v is True


def _false(v):
    return v is False


def _valid_fields(value, permitted, name):
    if not isinstance(value, dict):
        raise ValueError(name + ' must be an object')
    unknown = set(value) - permitted
    if unknown:
        raise ValueError(name + ' contains unknown keys')
    return value


def _cause_ie(value):
    return isinstance(value, str) and ALLOWED_CAUSE.fullmatch(value) is not None


def _wait(value):
    if value is None:
        return None
    if type(value) is not int or value not in STANDARD_WAIT_SECONDS:
        raise ValueError('Unverified or invalid Time To Wait seconds')
    return value


def _hypotheses(scenario, facts):
    """Return all possible diagnoses supported by supplied OFFLINE facts.

    More than one independent hypothesis remains ambiguous rather than
    silently choosing a recovery target. Preconditions are conservative.
    """
    candidates = []
    def add(when, cause, action, level, standard='ENGINEERING_POLICY', wait=None):
        if when:
            candidates.append((cause, action, level, standard, wait))

    pod_bad = _false(facts.get('pod_ready'))
    node_ok = _tri(facts.get('node_ready'))

    if scenario == 'du_failure':
        add(pod_bad and _false(facts.get('node_ready')),
            'NODE_UNAVAILABLE', 'INVESTIGATE_NODE_FIRST', 'A')
        add(pod_bad and node_ok and facts.get('container_terminated_reason') == 'OOMKilled',
            'DU_OOMKILLED', 'INVESTIGATE_DU_MEMORY_BEFORE_RESTORE', 'C')
        add(pod_bad and node_ok and facts.get('container_waiting_reason') == 'ImagePullBackOff',
            'DU_IMAGE_PULL_FAILURE', 'INVESTIGATE_IMAGE_PULL', 'A')
        add(pod_bad and node_ok and facts.get('container_waiting_reason') == 'CrashLoopBackOff'
            and facts.get('container_terminated_reason') != 'OOMKilled',
            'DU_CRASH_LOOP', 'INVESTIGATE_DU_CRASH_LOOP', 'A')
        add(pod_bad and node_ok and _tri(facts.get('pod_unschedulable')),
            'DU_UNSCHEDULABLE', 'INVESTIGATE_SCHEDULING', 'A')
        add(pod_bad and node_ok and _tri(facts.get('application_config_error')),
            'DU_CONFIGURATION_FAILURE', 'INVESTIGATE_DU_CONFIG', 'A')
        add(pod_bad and node_ok and _tri(facts.get('process_exit_observed'))
            and _false(facts.get('f1_association'))
            and facts.get('container_terminated_reason') is None
            and facts.get('container_waiting_reason') is None,
            'DU_PROCESS_EXIT', 'REVIEW_TARGETED_DU_RESTORE', 'C')

    elif scenario == 'cu_failure':
        add(_false(facts.get('node_ready')) and pod_bad,
            'NODE_UNAVAILABLE', 'INVESTIGATE_NODE_FIRST', 'A')
        add(pod_bad and node_ok and facts.get('container_terminated_reason') == 'OOMKilled',
            'CU_OOMKILLED', 'INVESTIGATE_CU_MEMORY_BEFORE_RESTORE', 'C')
        add(pod_bad and node_ok and facts.get('container_waiting_reason') == 'CrashLoopBackOff'
            and facts.get('container_terminated_reason') != 'OOMKilled',
            'CU_CRASH_LOOP', 'INVESTIGATE_CU_CRASH_LOOP', 'A')
        add(pod_bad and node_ok and _tri(facts.get('application_config_error')),
            'CU_CONFIGURATION_FAILURE', 'INVESTIGATE_CU_CONFIG', 'A')
        add(pod_bad and node_ok and _tri(facts.get('process_exit_observed'))
            and _false(facts.get('f1_association')) and _false(facts.get('ngap_association'))
            and facts.get('container_terminated_reason') is None
            and facts.get('container_waiting_reason') != 'CrashLoopBackOff',
            'CU_PROCESS_EXIT', 'REVIEW_TARGETED_CU_RESTORE', 'C')

    elif scenario == 'amf_unavailable':
        add(_tri(facts.get('process_exit_observed'))
            and _false(facts.get('ngap_association')) and _false(facts.get('amf_healthy')),
            'AMF_PROCESS_UNAVAILABLE', 'ESCALATE_PROTECTED_CORE', 'A')

    elif scenario == 'f1_failure':
        both_healthy = _tri(facts.get('du_healthy')) and _tri(facts.get('cu_healthy'))
        setup = _tri(facts.get('f1_setup_failure_seen'))
        decoded = _cause_ie(facts.get('f1_cause_ie'))
        add(both_healthy and setup and decoded,
            'F1_SETUP_REJECTED', 'INVESTIGATE_F1_CAUSE_AND_RETRY_CONSTRAINT', 'A',
            '3GPP_PROTOCOL_DEFINED', _wait(facts.get('f1_time_to_wait_seconds')))
        add(both_healthy and _false(facts.get('f1_association')) and not setup,
            'F1_TRANSPORT_UNAVAILABLE', 'INVESTIGATE_F1_TRANSPORT', 'A')

    elif scenario == 'ngap_loss':
        both_healthy = _tri(facts.get('cu_healthy')) and _tri(facts.get('amf_healthy'))
        setup = _tri(facts.get('ng_setup_failure_seen'))
        decoded = _cause_ie(facts.get('ng_cause_ie'))
        add(both_healthy and setup and decoded,
            'NG_SETUP_REJECTED', 'INVESTIGATE_NG_CAUSE_AND_RETRY_CONSTRAINT', 'A',
            '3GPP_PROTOCOL_DEFINED', _wait(facts.get('ng_time_to_wait_seconds')))
        add(both_healthy and _false(facts.get('ngap_association')) and not setup,
            'NGAP_TRANSPORT_UNAVAILABLE', 'INVESTIGATE_NGAP_TRANSPORT', 'A')

    return candidates


def plan(case):
    """Explainable offline proposal; never returns permission to execute."""
    if not isinstance(case, dict):
        raise ValueError('case must be an object')
    if set(case) - {'scenario', 'origin', 'facts', 'evidence', 'safety'}:
        raise ValueError('Unexpected top-level field')
    scenario, origin = case.get('scenario'), case.get('origin')
    if scenario not in SCENARIOS or origin not in ORIGINS:
        raise ValueError('Unrecognized scenario or origin')
    facts = _valid_fields(case.get('facts', {}), FACT_KEYS, 'facts')
    evidence = _valid_fields(case.get('evidence', {}), EVIDENCE_KEYS, 'evidence')
    safety = _valid_fields(case.get('safety', {}), SAFETY_KEYS, 'safety')
    for key in FACT_KEYS - {'container_terminated_reason', 'container_waiting_reason',
                            'f1_cause_ie', 'ng_cause_ie', 'f1_time_to_wait_seconds',
                            'ng_time_to_wait_seconds'}:
        if key in facts and facts[key] is not None and type(facts[key]) is not bool:
            raise ValueError('Invalid boolean fact: ' + key)
    for name in ('container_terminated_reason', 'container_waiting_reason'):
        if name in facts and facts[name] is not None and (
                not isinstance(facts[name], str) or
                not ALLOWED_CAUSE.fullmatch(facts[name])):
            raise ValueError('Unrecognized bounded reason: ' + name)
    for name in ('f1_cause_ie', 'ng_cause_ie'):
        if name in facts and facts[name] is not None and not _cause_ie(facts[name]):
            raise ValueError('Invalid bounded Cause IE label')
    for name in ('f1_time_to_wait_seconds', 'ng_time_to_wait_seconds'):
        if name in facts:
            _wait(facts[name])
    for name, value in evidence.items():
        if value is not None and type(value) is not bool:
            raise ValueError('Invalid evidence field')
    for name, value in safety.items():
        if value is not None and type(value) is not bool:
            raise ValueError('Invalid safety field')

    reasons = []
    candidates = _hypotheses(scenario, facts)
    confident = all(evidence.get(k) is True for k in EVIDENCE_KEYS)
    if not confident:
        reasons.append('missing fresh, identity-bound, independent evidence')
    if origin == 'LOCAL_SURROGATE':
        reasons.append('local surrogate cannot qualify a native 5G cause')
    if len(candidates) != 1:
        reasons.append('no unique corroborated cause' if not candidates else 'competing cause hypotheses')

    for k in SAFETY_TRUE:
        if safety.get(k) is not True:
            reasons.append('safety check not established: ' + k)
    for k in SAFETY_FALSE:
        if safety.get(k) is not False:
            reasons.append('safety protection not established: ' + k)

    if len(candidates) == 1:
        cause, action, action_class, standard, wait = candidates[0]
    else:
        cause, action, action_class, standard, wait = (
            'UNKNOWN' if not candidates else 'AMBIGUOUS',
            'OBSERVE_NOTIFY', 'A', 'ENGINEERING_POLICY', None)

    # A class A recommendation is an observation/investigation, not a mutation.
    # An off-host JSON record cannot elevate authorization even if every check
    # is true; the real runtime executor must independently authenticate and
    # repeat all gates under the lifecycle lock. This module has no executor.
    reviewable = (origin == 'OFFLINE_NATIVE_RECORD' and confident and
                  len(candidates) == 1 and not reasons and action_class == 'C')
    if origin == 'LOCAL_SURROGATE':
        state = 'LOCAL_SURROGATE_ONLY'
    elif len(candidates) != 1 or not confident:
        state = 'OBSERVE_OR_ESCALATE'
    elif reasons:
        state = 'BLOCKED'
    elif reviewable:
        state = 'OFFLINE_PROPOSAL_FOR_OPERATOR_REVIEW'
    else:
        state = 'OBSERVE_OR_ESCALATE'

    return {
        'scenario': scenario,
        'origin': origin,
        'candidate_cause': cause,
        'cause_status': ('OFFLINE_EVIDENCE_ONLY' if confident and len(candidates)==1
                         and origin != 'LOCAL_SURROGATE' else 'UNQUALIFIED'),
        'candidate_count': len(candidates),
        'proposed_action': action,
        'action_class': action_class,
        'standard_class': standard,
        'protocol_references': list(PROTOCOL_REFS[scenario]),
        'time_to_wait_seconds_if_present': wait,
        'decision_state': state,
        'safety_blockers': sorted(set(reasons)),
        'operator_review_candidate': reviewable,
        'production_execution_eligible': False,
        'execution_status': 'DISABLED_NO_EXECUTOR',
        'autonomous_recovery': 'DISABLED',
        'live_kubernetes_mutations': 0,
    }


def audit_owned_reports(folder):
    """Read existing Dell reports without re-running faults or modifying files."""
    root = Path(folder)
    if not root.is_dir():
        raise ValueError('Existing evidence directory not found')
    paths = sorted(root.glob('owned-local-faults-*.json'))
    if not paths or len(paths) > 500:
        raise ValueError('Expected 1 to 500 bounded owned-process reports')
    results = {s: [] for s in SCENARIOS}
    for path in paths:
        if not path.is_file() or path.stat().st_size > 1024 * 1024:
            raise ValueError('Unexpected report type or size')
        doc = json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(doc, dict):
            raise ValueError('Invalid report object')
        for entry in doc.get('results', []):
            if not isinstance(entry, dict):
                continue
            name = entry.get('scenario')
            if name not in results:
                continue
            recover = entry.get('recovery') or {}
            verified = (
                entry.get('actual_local_failure_verified') is True
                and entry.get('native_5g_fault_qualified') is False
                and doc.get('live_kubernetes_mutations') == 0
                and doc.get('autonomous_kubernetes_recovery') == 'DISABLED'
                and recover.get('status') == 'VERIFIED_60S_LOCAL_SURROGATE'
                and recover.get('all_healthy') is True
                and type(recover.get('duration_seconds')) in (int, float)
                and recover['duration_seconds'] >= 60
                and type(recover.get('samples')) is int
                and recover['samples'] >= 2
            )
            results[name].append({
                'verified_60_seconds': verified,
                'source_file': path.name,
                'samples': recover.get('samples') if verified else None,
                'root_cause_analogue': entry.get('primary_root_cause_analogue')
                    if entry.get('primary_root_cause_analogue') in {
                        'DU_WORKLOAD_UNREADY', 'CU_WORKLOAD_UNREADY',
                        'AMF_READINESS', 'F1_TRANSPORT_PATH', 'NGAP_TRANSPORT_PATH'
                    } else 'UNKNOWN',
            })
    summary = []
    for name in SCENARIOS:
        passed = next((v for v in reversed(results[name]) if v['verified_60_seconds']), None)
        summary.append({
            'scenario': name,
            'surrogate_recovery': 'VERIFIED_60S' if passed else 'NOT_VERIFIED',
            'samples': passed['samples'] if passed else None,
            'cause_analogue': passed['root_cause_analogue'] if passed else 'UNKNOWN',
            'native_5g_recovery_qualified': False,
            'planner_state': 'LOCAL_SURROGATE_ONLY',
            'autonomous_recovery': 'DISABLED',
        })
    return {
        'report_count': len(paths),
        'verified_surrogate_count': sum(r['surrogate_recovery'] == 'VERIFIED_60S'
                                         for r in summary),
        'scenarios': summary,
        'production_execution_eligible': False,
        'live_kubernetes_mutations': 0,
    }


def _demo():
    """Explicitly fake input, for decision-unit testing only."""
    return plan({
        'scenario': 'du_failure', 'origin': 'OFFLINE_FIXTURE',
        'facts': {'pod_ready': False, 'node_ready': True,
                  'container_terminated_reason': 'OOMKilled',
                  'f1_association': False},
        'evidence': {'fresh': True, 'identity_bound': True,
                     'independent_sources': True},
        'safety': {},
    })


def main(argv=None):
    parser = argparse.ArgumentParser(description='Offline L3-R3 decisions; no executor')
    g = parser.add_mutually_exclusive_group(required=True)
    g.add_argument('--audit-owned', metavar='DIR', help='Read saved local surrogate reports')
    g.add_argument('--fixture-demo', action='store_true', help='Run synthetic OOM fixture')
    args = parser.parse_args(argv)
    result = audit_owned_reports(args.audit_owned) if args.audit_owned else _demo()
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
