"""L3-R4 / L3-R5 (part 1): read-only recovery decision overlay for Layer 3 snapshots.

Consumes one existing Store.snapshot() object and an EXPLICITLY offline
planner case. It does not read the live journal itself and NEVER writes to
Store, Engine, Kubernetes, OSM, a network socket or a subprocess.

All evidence is caller-supplied and unauthenticated; even a reviewable
recommendation remains OFFLINE ONLY. Native cause-adapter integration and
journal writes require a separate source review and authorization.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math

from .hybrid_recovery_planner import SCENARIOS, plan

ALARM_SCENARIOS = {
    'du_failure': 'DUUnavailable',
    'cu_failure': 'CUUnavailable',
    'amf_unavailable': 'AMFUnavailable',
    'f1_failure': 'F1AssociationLost',
    'ngap_loss': 'NGAPAssociationLost',
}
ACTIVE_INCIDENT_STATES = frozenset({
    'DETECTED', 'TRIAGED', 'CORRELATED', 'IMPACT_ASSESSED',
    'ACTION_PROPOSED', 'APPROVAL_PENDING', 'ESCALATED',
})
VALID_GOVERNANCE = frozenset({'OBSERVE_ONLY', 'SIMULATION', 'APPROVAL_REQUIRED'})


def _hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     allow_nan=False).encode('utf-8')).hexdigest()


def _one(items, key, value):
    if not isinstance(items, list) or len(items) > 500:
        raise ValueError('Unbounded or invalid snapshot collection')
    matches = [obj for obj in items if isinstance(obj, dict) and obj.get(key) == value]
    if len(matches) > 1:
        raise ValueError('Duplicate matching snapshot objects')
    return matches[0] if matches else None


def _is_timestamp(value):
    return type(value) in (float, int) and math.isfinite(value) and value >= 0


def overlay(snapshot, planner_case, alarm_id, *, observed_at, max_age=120):
    """Produce sanitized, non-executable decision record, never a journal action.

    Raises on invalid input. Incomplete or contradictory *valid* input results
    in a blocked or observe/escalate decision, never positive recovery authority.
    """
    if not isinstance(snapshot, dict) or not isinstance(planner_case, dict):
        raise ValueError('Snapshot and planner case must be objects')
    if not isinstance(alarm_id, str) or not 1 <= len(alarm_id) <= 200:
        raise ValueError('Bounded alarm ID required')
    if not _is_timestamp(observed_at) or type(max_age) not in (int, float) or not 0 < max_age <= 120:
        raise ValueError('Invalid freshness boundary')
    scenario = planner_case.get('scenario')
    if scenario not in SCENARIOS:
        raise ValueError('Scenario not in reviewed local recovery planner')

    # Use only a bounded snapshot; no file reads, no database connection.
    alarm = _one(snapshot.get('alarm'), 'alarm_id', alarm_id)
    if alarm is None:
        raise ValueError('Alarm absent from supplied snapshot')
    if alarm.get('alarm_type') != ALARM_SCENARIOS[scenario]:
        raise ValueError('Scenario does not match current alarm type')

    reasons = []
    for field in ('cluster', 'namespace', 'resource', 'service', 'correlation_id'):
        value = alarm.get(field)
        if not isinstance(value, str) or not value or value == 'unknown':
            reasons.append('missing bound alarm identity: ' + field)
    if alarm.get('provenance') not in ('LIVE', 'SIMULATED'):
        reasons.append('missing or invalid alarm provenance')
    if alarm.get('provenance') == 'SIMULATED' and planner_case.get('origin') == 'OFFLINE_NATIVE_RECORD':
        reasons.append('synthetic alarm cannot authenticate native record')
    if alarm.get('state') == 'CLEARED' or alarm.get('status') == 'resolved':
        reasons.append('alarm already resolved or cleared')
    elif alarm.get('status') != 'firing':
        reasons.append('alarm not firing')
    if alarm.get('stale') is not False:
        reasons.append('alarm stale or freshness not asserted')
    last_seen = alarm.get('last_seen')
    if not _is_timestamp(last_seen) or last_seen > observed_at + 1 or observed_at - last_seen > max_age:
        reasons.append('alarm timestamp missing, future or expired')
    if alarm.get('flapping') is not False:
        reasons.append('alarm flapping state unknown or active')
    if alarm.get('maintenance') is not False:
        reasons.append('maintenance state unknown or active')
    if alarm.get('inhibited_by') is not None:
        reasons.append('alarm inhibited by higher-priority incident')

    incident = None
    incident_id = alarm.get('incident_id')
    if not isinstance(incident_id, str) or not incident_id:
        reasons.append('no existing correlated incident')
    else:
        incident = _one(snapshot.get('incident'), 'incident_id', incident_id)
        if not incident:
            reasons.append('incident not found in snapshot')
        else:
            if incident.get('state') not in ACTIVE_INCIDENT_STATES:
                reasons.append('incident already executing, verifying, failed or resolved')
            if incident.get('provenance') != alarm.get('provenance'):
                reasons.append('incident provenance mismatch')
            if incident.get('correlation_id') != alarm.get('correlation_id'):
                reasons.append('incident correlation mismatch')
            if not isinstance(incident.get('source_alarms'), list) or alarm_id not in incident['source_alarms']:
                reasons.append('alarm not linked to incident')
            if not isinstance(incident.get('affected_services'), list) or alarm.get('service') not in incident['affected_services']:
                reasons.append('incident service not bound to alarm')
    governance = snapshot.get('governance')
    if not isinstance(governance, dict):
        reasons.append('governance unavailable')
    else:
        if governance.get('mode') not in VALID_GOVERNANCE:
            reasons.append('governance mode unknown')
        if governance.get('emergency_stop') is not False:
            reasons.append('emergency stop on or not verified clear')

    candidate = plan(planner_case)
    if candidate['origin'] == 'LOCAL_SURROGATE':
        state = 'LOCAL_SURROGATE_ONLY'
    elif reasons or candidate['decision_state'] == 'BLOCKED':
        state = 'BLOCKED'
    elif candidate['decision_state'] == 'OFFLINE_PROPOSAL_FOR_OPERATOR_REVIEW':
        state = 'OFFLINE_REVIEW_ONLY'
    else:
        state = 'OBSERVE_OR_ESCALATE'
    blockers = sorted(set(reasons + candidate['safety_blockers']))

    record = {
        'schema': 'L3_RECOVERY_INCIDENT_OVERLAY_V1',
        'scenario': scenario,
        'alarm_type': ALARM_SCENARIOS[scenario],
        'alarm_ref_sha256': _hash(alarm_id),
        'incident_ref_sha256': _hash(incident_id) if incident else None,
        'snapshot_provenance': alarm.get('provenance') if alarm.get('provenance') in ('LIVE', 'SIMULATED') else 'UNKNOWN',
        'source_trust': 'CALLER_SUPPLIED_OFFLINE_UNAUTHENTICATED',
        'cause': candidate['candidate_cause'],
        'candidate_count': candidate['candidate_count'],
        'standard_class': candidate['standard_class'],
        'action_class': candidate['action_class'],
        'time_to_wait_seconds_if_present': candidate['time_to_wait_seconds_if_present'],
        'protocol_references': candidate['protocol_references'],
        'proposed_action': candidate['proposed_action'],
        'planner_state': candidate['decision_state'],
        'overlay_state': state,
        'blockers': blockers,
        'operator_review_candidate_offline_only': bool(state == 'OFFLINE_REVIEW_ONLY'),
        'journal_modified': False,
        'production_execution_eligible': False,
        'automatic_recovery': 'DISABLED',
        'kubernetes_osm_mutations': 0,
    }
    record['record_sha256'] = _hash(record)
    return record


def _demo():
    """A synthetic illustration, never an observed Dell/HP incident."""
    now = 2_000_000_060.
    alarm = {
        'alarm_id': 'synthetic-alarm', 'alarm_type': 'DUUnavailable',
        'state': 'RAISED', 'status': 'firing', 'provenance': 'SIMULATED',
        'stale': False, 'flapping': False, 'maintenance': False,
        'inhibited_by': None, 'last_seen': now, 'incident_id': 'synthetic-incident',
        'correlation_id': 'synthetic-correlation',
        'cluster': 'synthetic-cluster', 'namespace': 'synthetic-ns',
        'resource': 'synthetic-du', 'service': 'synthetic-service',
    }
    incident = {
        'incident_id': 'synthetic-incident', 'state': 'APPROVAL_PENDING',
        'source_alarms': ['synthetic-alarm'], 'provenance': 'SIMULATED',
        'affected_services': ['synthetic-service'],
        'correlation_id': 'synthetic-correlation',
    }
    case = {
        'scenario': 'du_failure', 'origin': 'OFFLINE_FIXTURE',
        'facts': {'pod_ready': False, 'node_ready': True,
                  'container_terminated_reason': 'OOMKilled'},
        'evidence': {'fresh': True, 'identity_bound': True, 'independent_sources': True},
        'safety': {},
    }
    return overlay({'alarm': [alarm], 'incident': [incident],
                    'governance': {'mode': 'SIMULATION', 'emergency_stop': False}},
                   case, 'synthetic-alarm', observed_at=now)


def main(argv=None):
    p = argparse.ArgumentParser(description='Read-only offline Layer 3 decision overlay')
    p.add_argument('--fixture-demo', action='store_true', required=True)
    a = p.parse_args(argv)
    if a.fixture_demo:
        print(json.dumps(_demo(), indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
