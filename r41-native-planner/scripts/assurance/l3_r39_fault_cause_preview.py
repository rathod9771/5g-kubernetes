"""L3-R39: explicit opt-in, read-only fault-cause hypothesis preview.

Uses the existing R38 identity/freshness/governance gate unchanged. Classifies
only workload observations with a current Pod UID and bounded K8s evidence.
Never infers F1AP/NGAP/NAS success/failure from readiness or log markers.
No alarm, incident, journal, scheduler, patch, deployment, or recovery writes.
"""
from __future__ import annotations

import argparse
import importlib
import json
from pathlib import Path
import sys
import time

SCHEMA = 'l3-r39-readonly-fault-cause-preview-v1'
ROLES = ('cu', 'du', 'amf')
MAX_AGE_SEC = 120


class EvidenceUnavailable(RuntimeError):
    """Bounded available evidence cannot justify an R39 classification."""


def _binding(collector, reconciliation, now):
    """Use reviewed R38 validator, including UID/time/provenance hard gates."""
    r38 = importlib.import_module('scripts.assurance.l3_r38_protocol_telemetry_overlay')
    return r38.compose(collector, reconciliation, now=now)


def _fresh_nodes(collector, now):
    """Only fresh Kubernetes Node conditions may qualify node candidates."""
    record = collector.get('nodes')
    if not isinstance(record, dict) or record.get('provenance') != 'LIVE':
        return {}
    at = record.get('observed_at')
    if type(at) not in (float, int) or not 0 <= now-at <= MAX_AGE_SEC:
        return {}
    rows = record.get('value')
    if not isinstance(rows, list) or len(rows) > 32:
        return {}
    nodes = {}
    for row in rows:
        if not isinstance(row, dict):
            return {}
        name, condition = row.get('name'), row.get('conditions')
        if not isinstance(name, str) or not name or not isinstance(condition, dict):
            return {}
        if name in nodes:
            return {}
        ready = condition.get('Ready')
        if ready not in ('True', 'False', 'Unknown', None):
            return {}
        nodes[name] = ready
    return nodes


def _role_diagnosis(pod, nodes):
    """Separate observed conditions from *possible* causes; no causal proof."""
    for key in ('name','uid','phase'):
        if not isinstance(pod.get(key), str) or not pod[key]:
            raise EvidenceUnavailable('Incomplete Pod record')
    for key in ('ready','crash_loop','oom_killed'):
        if type(pod.get(key)) is not bool:
            raise EvidenceUnavailable('Invalid Pod boolean observation')
    restart_count = pod.get('restarts')
    if type(restart_count) is not int or not 0 <= restart_count <= 10**9:
        raise EvidenceUnavailable('Invalid Pod restart observation')
    node = pod.get('node')
    if node is not None and not isinstance(node, str):
        raise EvidenceUnavailable('Invalid Pod node binding')
    observed = []
    candidates = []
    if pod['ready']:
        condition = 'WORKLOAD_READY_OBSERVED'
    else:
        condition = 'WORKLOAD_NOT_READY_OBSERVED'
        observed.append('POD_NOT_READY')
        if pod['phase'] != 'Running':
            observed.append('POD_NOT_RUNNING_PHASE')
            candidates.append('POSSIBLE_SCHEDULING_STARTUP_OR_TERMINATION_CONDITION')
        if pod['crash_loop']:
            observed.append('CONTAINER_CRASH_LOOP_BACKOFF')
            candidates.append('POSSIBLE_CRASH_LOOP_RELATED_UNAVAILABILITY')
        if pod['oom_killed']:
            # lastState may be historical: never call this a *new* OOM fault.
            observed.append('LAST_TERMINATION_OOM_KILLED')
            candidates.append('POSSIBLE_OOM_RELATED_UNAVAILABILITY')
        if node and nodes.get(node) == 'False':
            observed.append('BOUND_NODE_NOT_READY')
            candidates.append('POSSIBLE_NODE_AVAILABILITY_CONTRIBUTION')
    if restart_count > 0:
        observed.append('NONZERO_ACCUMULATED_CONTAINER_RESTARTS')
        # Historical restart counts are not necessarily recent or causal.
    return {'state':condition,
            'observed_conditions':sorted(set(observed)),
            'possible_causes':sorted(set(candidates)),
            'root_cause_confirmed':False}


def correlate(collector, reconciliation, *, now=None):
    """Pure, conservative classifier on a strictly R38-bound evidence pair."""
    current = time.time() if now is None else now
    if type(current) not in (int, float) or current <= 0:
        raise EvidenceUnavailable('Invalid observation time')
    try:
        overlay = _binding(collector, reconciliation, current)
    except Exception:
        raise EvidenceUnavailable('R38 binding unavailable') from None
    if not isinstance(overlay, dict) or (overlay.get('status') != 'READ_ONLY_TELEMETRY_OVERLAY_BOUND'
            or overlay.get('evidence_bound_to_collector') is not True
            or overlay.get('recovery_executor') != 'DISABLED'
            or overlay.get('scheduled_collection_changed') is not False
            or any(type(overlay.get(k)) is not int or overlay[k] != 0
                   for k in ('alarms_emitted','incidents_modified','journal_writes','kubernetes_mutations'))):
        raise EvidenceUnavailable('R38 binding not qualified')
    identities = reconciliation.get('current_pod_identity')
    kube = collector.get('kubernetes')
    if not isinstance(identities, dict) or not isinstance(kube, dict):
        raise EvidenceUnavailable('Current identities missing')
    rows = kube.get('value')
    if not isinstance(rows, list) or len(rows) > 256:
        raise EvidenceUnavailable('Incomplete Kubernetes snapshot')
    by_name = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get('name'), str):
            raise EvidenceUnavailable('Malformed Pod snapshot')
        if row['name'] in by_name:
            raise EvidenceUnavailable('Duplicate Pod name')
        by_name[row['name']] = row
    nodes = _fresh_nodes(collector, current)
    roles = {}
    for role in ROLES:
        ident = identities.get(role)
        if not isinstance(ident, dict):
            raise EvidenceUnavailable('Missing expected Pod identity')
        pod = by_name.get(ident.get('pod_name'))
        if not isinstance(pod, dict) or pod.get('uid') != ident.get('pod_uid'):
            raise EvidenceUnavailable('Pod UID drift after binding')
        roles[role] = _role_diagnosis(pod, nodes)

    def hypothesis(links):
        degraded = [role for role in links if roles[role]['state'] == 'WORKLOAD_NOT_READY_OBSERVED']
        return {'state':'PROCEDURE_NOT_AUTHENTICATED',
                'endpoint_workload_candidates':['POSSIBLE_'+role.upper()+'_READINESS_CONTRIBUTION' for role in degraded],
                'failure_proven':False}

    return {
        'schema':SCHEMA,
        'status':'READ_ONLY_FAULT_CAUSE_PREVIEW_COMPLETE',
        'evidence_bound_to_collector':True,
        'basis':'R38_UID_AND_FRESHNESS_BOUND_KUBERNETES_OBSERVATIONS',
        'workload_evidence':roles,
        'protocol_hypotheses':{
            'f1ap':hypothesis(('cu','du')),
            'ngap':hypothesis(('cu','amf')),
            'ue_registration':hypothesis(('cu','amf')),
        },
        'six_hypotheses':('DU_READINESS','CU_READINESS','AMF_READINESS','F1AP_UNVERIFIED',
                          'NGAP_UNVERIFIED','UE_REGISTRATION_UNVERIFIED'),
        'root_cause_confirmed':False,
        'protocol_failure_proven':False,
        'historical_ci':'HISTORICAL_ISOLATED_ONLY',
        'marker_evidence':'HEURISTIC_ONLY',
        'monitoring_target_failures_attributed_to_roles':False,
        'recovery_executor':'DISABLED',
        'scheduled_collection_changed':False,
        'alarms_emitted':0,
        'incidents_modified':0,
        'journal_writes':0,
        'kubernetes_mutations':0,
        'privacy':'NO_RAW_LOGS_PACKETS_IDENTITIES_HOSTS_OR_SUBSCRIBER_VALUES',
    }


def inspect_live(root):
    """Same two reviewed, bounded read-only subprocesses as R38; no extra reads."""
    r38 = importlib.import_module('scripts.assurance.l3_r38_protocol_telemetry_overlay')
    r37 = root / 'scripts/assurance/l3_r37_protocol_reconcile.py'
    cli = root / 'scripts/assurance/cli.py'
    if any(path.is_symlink() or not path.is_file() for path in (r37, cli)):
        raise EvidenceUnavailable('Required read-only sources unavailable')
    try:
        collector = r38._json_child([sys.executable,'-B','-m','scripts.assurance.cli','--inspect-once'],root)
        reconciliation = r38._json_child([sys.executable,'-B','-c',
            'import json; from scripts.assurance.l3_r37_protocol_reconcile import run_live; print(json.dumps(run_live()))'],root)
        return correlate(collector, reconciliation)
    except Exception:
        raise EvidenceUnavailable('Bounded read-only source unavailable') from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--dry-run', action='store_true')
    group.add_argument('--inspect-live-readonly', action='store_true')
    parser.add_argument('--repo', type=Path, default=Path.cwd())
    args = parser.parse_args(argv)
    if args.dry_run:
        print('L3_R39_MODE=OFFLINE_DESIGN; no collector, Kubernetes or journal access')
        print('L3_R39_WRITE_POLICY=ZERO; no alarm, incident, scheduler or recovery changes')
        return 0
    root = args.repo.resolve()
    if root != Path.cwd().resolve() or not (root / '.git').is_dir():
        print('L3_R39=BLOCKED: Dell repository root required',file=sys.stderr)
        return 2
    try:
        report = inspect_live(root)
    except EvidenceUnavailable:
        print('L3_R39=UNAVAILABLE: source or evidence contract not qualified', file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    print('L3_R39_READ_ONLY_FAULT_CAUSE_PREVIEW=COMPLETE')
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
