"""L3-R7a: correlate OFFLINE, caller-supplied protocol/platform observation receipts.

This module does NOT authenticate a producer, a capture, a 3GPP message, a
root cause, or a live cluster. Distinct source *families* reported by a caller
are not proof of independently authenticated observers. Cross-family matching
is only a research consistency check before a trusted collector is developed.

No kubectl, socket, packet capture, DB, audit writes, remediation, or executor.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys

SCHEMA = 'L3_NATIVE_EVIDENCE_CORRELATION_OFFLINE_V1'
INPUT_SCHEMA = 'L3_NATIVE_EVIDENCE_MANIFEST_V1'
ADAPTER_SCHEMA = 'L3_NATIVE_RECOVERY_ADAPTER_OFFLINE_V1'
SCENARIOS = ('du_failure', 'cu_failure', 'amf_unavailable', 'f1_failure', 'ngap_loss')
# An explicit event-to-family mapping prevents calling arbitrary strings protocol
# evidence. All of these are still untrusted caller assertions.
EVENT_FAMILY = {
    'DU_NOT_READY': 'KUBERNETES',
    'CU_NOT_READY': 'KUBERNETES',
    'AMF_NOT_READY': 'KUBERNETES',
    'DU_READY': 'KUBERNETES',
    'CU_READY': 'KUBERNETES',
    'AMF_READY': 'KUBERNETES',
    'DU_PROCESS_EXIT': 'HOST',
    'CU_PROCESS_EXIT': 'HOST',
    'AMF_PROCESS_EXIT': 'HOST',
    'F1_ASSOC_LOST': 'SCTP',
    'NGAP_ASSOC_LOST': 'SCTP',
    'F1_SETUP_FAILURE': 'F1AP',
    'NG_SETUP_FAILURE': 'NGAP',
    'F1_SETUP_SUCCESS': 'F1AP',
    'NG_SETUP_SUCCESS': 'NGAP',
}
CONTRADICTIONS = {
    frozenset(('DU_READY', 'DU_NOT_READY')),
    frozenset(('CU_READY', 'CU_NOT_READY')),
    frozenset(('AMF_READY', 'AMF_NOT_READY')),
    frozenset(('F1_SETUP_FAILURE', 'F1_SETUP_SUCCESS')),
    frozenset(('NG_SETUP_FAILURE', 'NG_SETUP_SUCCESS')),
}
REQUIRED = {
    'du_failure': (('DU_NOT_READY', 'DU_PROCESS_EXIT'), ('F1_ASSOC_LOST',)),
    'cu_failure': (('CU_NOT_READY', 'CU_PROCESS_EXIT'), ('F1_ASSOC_LOST',), ('NGAP_ASSOC_LOST',)),
    'amf_unavailable': (('AMF_NOT_READY', 'AMF_PROCESS_EXIT'), ('NGAP_ASSOC_LOST',)),
    'f1_failure': (('F1_ASSOC_LOST', 'F1_SETUP_FAILURE'), ('DU_READY',), ('CU_READY',)),
    'ngap_loss': (('NGAP_ASSOC_LOST', 'NG_SETUP_FAILURE'), ('CU_READY',), ('AMF_READY',)),
}
HEX = re.compile(r'^[a-f0-9]{64}$')
MAX_AGE = 120.0
MAX_SPAN = 30.0
MAX_RECORDS = 48
MAX_BYTES = 262144


def _sha(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':'),
                                     allow_nan=False).encode()).hexdigest()


def _time(value, name):
    if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
        raise ValueError('Invalid timestamp: ' + name)
    return float(value)


def _exact(obj, keys, name):
    if type(obj) is not dict or set(obj) != set(keys):
        raise ValueError('Unexpected or missing fields: ' + name)


def _validate_adapter(adapter):
    if type(adapter) is not dict or adapter.get('schema') != ADAPTER_SCHEMA:
        raise ValueError('Not an L3-R6 offline adapter record')
    if adapter.get('source_trust') != 'UNAUTHENTICATED_OFFLINE_OR_PASSIVE_EVIDENCE':
        raise ValueError('Attempted native authentication from untrusted adapter')
    if adapter.get('production_execution_eligible') is not False or adapter.get('automatic_recovery') != 'DISABLED':
        raise ValueError('Unsafe adapter claim')
    if adapter.get('kubernetes_osm_mutations') != 0 or adapter.get('journal_modified') is not False:
        raise ValueError('Unexpected adapter write claim')
    if adapter.get('record_sha256') != _sha({k: v for k, v in adapter.items() if k != 'record_sha256'}):
        raise ValueError('Inconsistent adapter digest (not an authentication proof)')
    cases = adapter.get('scenarios')
    if type(cases) is not list or len(cases) != 5 or [c.get('scenario') for c in cases if type(c) is dict] != list(SCENARIOS):
        raise ValueError('Unexpected five-scenario adapter inventory')
    for c in cases:
        if (c.get('decision_state') != 'BLOCKED_NO_AUTHENTICATED_NATIVE_EVIDENCE'
                or c.get('native_procedure_authenticated') is not False
                or c.get('native_root_cause_qualified') is not False
                or c.get('operator_review_candidate') is not False
                or c.get('production_execution_eligible') is not False):
            raise ValueError('Unsafe scenario elevation')


def _validate_manifest(manifest):
    _exact(manifest, ('schema', 'observed_at', 'records'), 'manifest')
    if manifest['schema'] != INPUT_SCHEMA:
        raise ValueError('Unsupported observation manifest schema')
    now = _time(manifest['observed_at'], 'observed_at')
    records = manifest['records']
    if type(records) is not list or len(records) > MAX_RECORDS:
        raise ValueError('Unbounded observation inventory')
    normalized = []
    for item in records:
        _exact(item, ('scenario', 'event', 'source_family', 'at', 'scope_sha256'), 'observation')
        scenario, event, family = item['scenario'], item['event'], item['source_family']
        if scenario not in SCENARIOS or event not in EVENT_FAMILY or family != EVENT_FAMILY[event]:
            raise ValueError('Invalid event, scenario or source-family combination')
        if type(item['scope_sha256']) is not str or HEX.fullmatch(item['scope_sha256']) is None:
            raise ValueError('Scope must be a bounded de-identified sha256')
        at = _time(item['at'], 'at')
        if at > now + 2 or now-at > MAX_AGE:
            # Never silently ignore stale/future observations and assert health.
            raise ValueError('Future or stale observation')
        normalized.append((scenario, event, family, at, item['scope_sha256']))
    return normalized


def correlate(adapter, manifest):
    """Correlate bounded metadata, never authorize native recovery or self-healing."""
    _validate_adapter(adapter)
    rows = _validate_manifest(manifest)
    result = []
    for scenario in SCENARIOS:
        selected = [r for r in rows if r[0] == scenario]
        labels = {r[1] for r in selected}
        scopes = {r[4] for r in selected}
        timestamps = [r[3] for r in selected]
        conflicts = any(pair <= labels for pair in CONTRADICTIONS)
        groups = REQUIRED[scenario]
        missing = [" or ".join(group) for group in groups if not any(event in labels for event in group)]
        mismatched_scope = len(scopes) > 1
        wide_window = bool(timestamps and max(timestamps)-min(timestamps) > MAX_SPAN)
        # Families are derived from each event type, rather than caller-provided
        # arbitrary source names; even so, they do NOT constitute authentication.
        families = {r[2] for r in selected}
        multi_family = len(families) >= 2
        if conflicts or mismatched_scope or wide_window:
            status = 'CONTRADICTORY_OR_UNBOUND_CANDIDATE'
        elif not selected or missing or not multi_family:
            status = 'INSUFFICIENT_CROSS_FAMILY_EVIDENCE'
        else:
            status = 'CORRELATED_OFFLINE_CANDIDATE_NOT_AUTHENTICATED'
        result.append({
            'scenario': scenario, 'status': status,
            'observation_count': len(selected),
            'distinct_source_families_claimed': len(families),
            'missing_evidence_groups': missing,
            'cross_scope_conflict': mismatched_scope,
            'contradictory_signals': conflicts,
            'time_window_exceeded': wide_window,
            'authenticated_source': False,
            'native_root_cause_proven': False,
            'production_execution_eligible': False,
            'recovery_executor': 'DISABLED',
        })
    output = {
        'schema': SCHEMA,
        'input_adapter_sha256': adapter['record_sha256'],
        'evidence_origin': 'CALLER_SUPPLIED_METADATA_NOT_VERIFIED',
        'source_authentication': 'NOT_IMPLEMENTED',
        'scenarios': result,
        'total_correlated_candidates': sum(x['status'] == 'CORRELATED_OFFLINE_CANDIDATE_NOT_AUTHENTICATED' for x in result),
        'journal_modified': False,
        'production_execution_eligible': False,
        'automatic_recovery': 'DISABLED',
        'kubernetes_osm_mutations': 0,
    }
    output['record_sha256'] = _sha(output)
    return output


def fixture_demo():
    """Synthetic, de-identified two-family observations; no live sources read."""
    from .hybrid_native_recovery_adapter import inspect
    upstream = {
        'mode': 'OFFLINE_CAUSE_INGEST_FIXTURE', 'provenance': 'SIMULATED',
        'autonomous_recovery': 'DISABLED', 'live_mutations': 0,
        'hybrid_diagnosis': {
            'autonomous_recovery': 'DISABLED', 'live_mutations': 0,
            'input_origin': 'OFFLINE_FIXTURE', 'original_alarm_decisions_preserved': True,
            'scenarios': [
                {'scenario': name, 'native_procedure_authenticated': False,
                 'primary_root_cause_proven': False, 'hybrid_assessment': 'NO_TRIGGER',
                 '3gpp_standardized_context': []}
                for name in (*SCENARIOS, 'ue_registration_failure')],
        },
    }
    adapter = inspect(upstream)
    scope = 'a'*64
    now = 2_000_000_100.0
    records = [
        {'scenario': scenario, 'event': event, 'source_family': EVENT_FAMILY[event],
         'at': now-delta, 'scope_sha256': scope}
        for scenario, event, delta in (
            ('du_failure', 'DU_NOT_READY', 8),
            ('du_failure', 'F1_ASSOC_LOST', 5),
            ('f1_failure', 'DU_READY', 8),
            ('f1_failure', 'CU_READY', 7),
            ('f1_failure', 'F1_SETUP_FAILURE', 4),
        )
    ]
    return correlate(adapter, {'schema': INPUT_SCHEMA, 'observed_at': now, 'records': records})


def main(argv=None):
    p = argparse.ArgumentParser(description='Offline protocol/platform evidence consistency; no recovery execution')
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument('--fixture-demo', action='store_true')
    group.add_argument('--stdin', action='store_true', help='Read JSON containing adapter_report and manifest')
    args = p.parse_args(argv)
    if args.fixture_demo:
        output = fixture_demo()
    else:
        blob = sys.stdin.buffer.read(MAX_BYTES+1)
        if len(blob) > MAX_BYTES:
            raise ValueError('Input exceeds bounded size')
        payload = json.loads(blob)
        _exact(payload, ('adapter_report','manifest'), 'input')
        output = correlate(payload['adapter_report'],payload['manifest'])
    print(json.dumps(output, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
