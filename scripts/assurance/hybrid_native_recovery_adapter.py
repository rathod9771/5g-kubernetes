"""L3-R6: bounded, OFFLINE-ONLY bridge from native-cause ingest into recovery advice.

The existing native_cause_ingest / hybrid_root_cause producers emit hybrid_diagnosis
records that may include F1AP/NGAP Cause labels. Their packet dissector and
caller-provided labels are NOT authenticated by this adapter. This stage must
NEVER infer a protocol failure, a native root cause, independent corroboration,
or permission to recover from such labels. It intentionally has no executor.

Input: the JSON *output* of native_cause_ingest --fixture-demo or --live-once,
which already contains hybrid_root_cause.combine's `hybrid_diagnosis` object.
Optional engineering facts must be separately provided; they are still offline
assertions and are not automatically authenticated or allowed to approve action.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys

from .hybrid_recovery_planner import SCENARIOS, FACT_KEYS, plan
from .hybrid_recovery_incident_bridge import overlay

SCHEMA = 'L3_NATIVE_RECOVERY_ADAPTER_OFFLINE_V1'
MAX_BYTES = 262144
SUPPORTED_MODES = frozenset({'OFFLINE_CAUSE_INGEST_FIXTURE', 'DELL_LIVE_PASSIVE_CAUSE_HYBRID'})
SCENARIO_NAMES = frozenset(SCENARIOS) | {'ue_registration_failure'}
# Protocol claims can only be derived from a separate authenticated procedure
# observer that is NOT implemented here. Explicitly prohibit pretending a
# caller-supplied label or passive Cause IE is such an observation.
PROTOCOL_FACTS = frozenset({
    'f1_setup_failure_seen', 'ng_setup_failure_seen', 'f1_cause_ie',
    'ng_cause_ie', 'f1_time_to_wait_seconds', 'ng_time_to_wait_seconds'
})
ENGINEERING_FACTS = FACT_KEYS - PROTOCOL_FACTS


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     allow_nan=False).encode()).hexdigest()


def _validate_report(report):
    if not isinstance(report, dict) or report.get('mode') not in SUPPORTED_MODES:
        raise ValueError('Unsupported native-cause report mode')
    if report.get('live_mutations') != 0 or report.get('autonomous_recovery') not in (None, 'DISABLED'):
        raise ValueError('Report claims unreviewed mutations or autonomous recovery')
    hybrid = report.get('hybrid_diagnosis')
    if not isinstance(hybrid, dict) or hybrid.get('live_mutations') != 0 or hybrid.get('autonomous_recovery') != 'DISABLED':
        raise ValueError('Missing or unsafe hybrid-diagnosis contract')
    if hybrid.get('original_alarm_decisions_preserved') is not True:
        raise ValueError('Upstream alarm decisions were not preserved')
    if report['mode'] == 'OFFLINE_CAUSE_INGEST_FIXTURE':
        if report.get('provenance') != 'SIMULATED' or hybrid.get('input_origin') != 'OFFLINE_FIXTURE':
            raise ValueError('Fixture provenance inconsistent')
    else:
        if hybrid.get('input_origin') != 'LIVE_READ_ONLY' or report.get('source_authenticated') is not False:
            raise ValueError('Unexpected live-passive source authentication claim')
    cases = hybrid.get('scenarios')
    if not isinstance(cases, list) or not 1 <= len(cases) <= 10:
        raise ValueError('Invalid or unbounded hybrid scenario inventory')
    mapped = {}
    for item in cases:
        if not isinstance(item, dict) or item.get('scenario') not in SCENARIO_NAMES:
            raise ValueError('Unknown hybrid scenario')
        name = item['scenario']
        if name in mapped:
            raise ValueError('Duplicate hybrid scenario')
        if item.get('native_procedure_authenticated') is not False or item.get('primary_root_cause_proven') is not False:
            # This adapter is not a validator for a future authenticated feed.
            raise ValueError('Unsupported authenticated-procedure or proven-cause claim')
        context = item.get('3gpp_standardized_context', [])
        if not isinstance(context, list) or len(context) > 24:
            raise ValueError('Unbounded protocol cause assertions')
        if any(not isinstance(c, dict) or c.get('claim_status') not in
               ('UNAUTHENTICATED_CAUSE_ASSERTION', 'UNVERIFIED') for c in context):
            raise ValueError('Unexpected authenticated cause assertion')
        mapped[name] = item
    return mapped


def _facts_for(name, facts_by_scenario):
    if facts_by_scenario is None:
        return {}
    if not isinstance(facts_by_scenario, dict) or set(facts_by_scenario) - set(SCENARIOS):
        raise ValueError('Unexpected scenario in engineering facts')
    facts = facts_by_scenario.get(name, {})
    if not isinstance(facts, dict) or set(facts) - ENGINEERING_FACTS:
        raise ValueError('Protocol facts cannot be promoted from untrusted context')
    return dict(facts)


def _case(name, facts):
    # Force independent evidence to FALSE, regardless of caller assertions.
    # Caller data are useful for exploratory hypotheses only.
    return {'scenario': name, 'origin': 'OFFLINE_FIXTURE', 'facts': facts,
            'evidence': {'fresh': False, 'identity_bound': False, 'independent_sources': False},
            'safety': {}}


def inspect(report, *, facts_by_scenario=None):
    """Return only non-executable, de-identified five-scenario recovery proposals."""
    mapped = _validate_report(report)
    results = []
    for name in SCENARIOS:
        upstream = mapped.get(name)
        facts = _facts_for(name, facts_by_scenario)
        planner = plan(_case(name, facts))
        context = upstream.get('3gpp_standardized_context', []) if upstream else []
        # Never reuse original cause labels, source IDs, raw message contents,
        # timestamps, or subscriber data in the output.
        result = {
            'scenario': name,
            'hybrid_record_present': upstream is not None,
            'hybrid_assessment': (
                upstream.get('hybrid_assessment') if upstream and upstream.get('hybrid_assessment') in
                ('NO_TRIGGER', 'CAUSE_ASSERTION_ONLY_NOT_AN_ALARM', 'ORIGINAL_HYPOTHESIS_WITH_CAUSE_CONTEXT')
                else 'UNKNOWN_OR_MISSING'),
            'untrusted_3gpp_cause_assertion_count': len(context),
            'native_procedure_authenticated': False,
            'native_root_cause_qualified': False,
            'engineering_facts_supplied': bool(facts),
            'candidate_cause': planner['candidate_cause'],
            'proposed_action': planner['proposed_action'],
            'action_class': planner['action_class'],
            'protocol_reference_only': list(planner['protocol_references']),
            'planner_state': planner['decision_state'],
            'decision_state': 'BLOCKED_NO_AUTHENTICATED_NATIVE_EVIDENCE',
            'operator_review_candidate': False,
            'production_execution_eligible': False,
            'automatic_recovery': 'DISABLED',
            'kubernetes_osm_mutations': 0,
        }
        results.append(result)
    data = {
        'schema': SCHEMA, 'input_mode': report['mode'],
        'source_trust': 'UNAUTHENTICATED_OFFLINE_OR_PASSIVE_EVIDENCE',
        'scenarios': results, 'ue_registration_in_scope': False,
        'journal_modified': False, 'production_execution_eligible': False,
        'automatic_recovery': 'DISABLED', 'kubernetes_osm_mutations': 0,
    }
    data['record_sha256'] = _digest(data)
    return data


def incident_review(report, snapshot, alarm_id, scenario, *, observed_at, facts=None):
    """Read-only association with an existing incident; never promotes provenance.

    A blocked diagnostic record remains blocked regardless of a snapshot's
    operator approval. Overlay can add more blockers, never remove them.
    """
    if scenario not in SCENARIOS:
        raise ValueError('Unsupported incident scenario')
    base = inspect(report, facts_by_scenario={scenario: facts or {}})
    case = _case(scenario, _facts_for(scenario, {scenario: facts or {}}))
    linked = overlay(snapshot, case, alarm_id, observed_at=observed_at)
    out = {
        'schema': 'L3_NATIVE_RECOVERY_INCIDENT_REVIEW_V1',
        'scenario': scenario,
        'input_sha256': base['record_sha256'],
        'incident_ref_sha256': linked['incident_ref_sha256'],
        'alarm_ref_sha256': linked['alarm_ref_sha256'],
        'candidate_cause': linked['cause'],
        'proposed_action': linked['proposed_action'],
        'overlay_state': 'BLOCKED_NO_AUTHENTICATED_NATIVE_EVIDENCE',
        'incident_overlay_state_before_provenance_gate': linked['overlay_state'],
        'native_procedure_authenticated': False,
        'blockers': sorted(set(linked['blockers'] + ['unauthenticated native cause adapter evidence'])),
        'journal_modified': False,
        'production_execution_eligible': False,
        'automatic_recovery': 'DISABLED',
        'kubernetes_osm_mutations': 0,
    }
    out['record_sha256'] = _digest(out)
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description='Offline read-only native cause to recovery adapter')
    p.add_argument('--stdin', action='store_true', help='Read upstream fixture JSON from standard input')
    args = p.parse_args(argv)
    if not args.stdin:
        p.error('Only --stdin is supported; no capture or live execution')
    data = sys.stdin.buffer.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError('Upstream record exceeds limit')
    print(json.dumps(inspect(json.loads(data.decode('utf-8'))), indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
