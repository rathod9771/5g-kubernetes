"""Dell Layer-3 HYBRID root-cause review: existing six rules + 3GPP cause vocabulary.

Adds no new alarm triggers or recovery actions. Never interprets a user-supplied
cause assertion as an authenticated native PDU. The installed Dell six-scenario
research_faults.evaluate is authoritative for the existing infrastructure rules;
threegpp_traceability.classify_case supplies only separate source traceability.

Usage, within the existing Dell repository:
  python3 -B -m scripts.assurance.hybrid_root_cause --fixture-demo
  python3 -B -m scripts.assurance.hybrid_root_cause --live-once
  python3 -B -m scripts.assurance.hybrid_root_cause --offline-input PATH.json

Offline file format: {"schema":1,"mode":"OFFLINE_UNTRUSTED_INPUT",
  "evidence":{"schema_version":1,"observations":{...}},
  "cases":[{"schema":1,"provenance":"OFFLINE_FIXTURE",...}]}
No identifier, raw log, PDU or secret fields are accepted in a cause record.
"""
from __future__ import annotations
import argparse
import json
import math
from pathlib import Path
import sys
import time
from typing import Any

from .research_faults import ALARM_NAMES, EvidenceError, _fixture_bundle, evaluate
from .threegpp_traceability import (CauseInputError, MATRIX, SCENARIOS,
                                     classify_case, sample_cases)

MAX_INPUT_BYTES = 65536
MAX_CASES = 24

class HybridInputError(ValueError):
    """Invalid or unsafe metadata that cannot be used in hybrid analysis."""


def _validate_diagnosis(payload: dict) -> list[dict]:
    if not isinstance(payload, dict) or payload.get('schema_version') != 1:
        raise HybridInputError('Invalid original diagnostic schema')
    if payload.get('live_mutations') != 0 or payload.get('qualified_scenarios') != 0:
        raise HybridInputError('Refusing externally asserted live recovery/qualification')
    entries = payload.get('diagnoses')
    if not isinstance(entries, list) or len(entries) != len(SCENARIOS):
        raise HybridInputError('Expected exactly six original diagnoses')
    if {x.get('scenario') for x in entries if isinstance(x, dict)} != set(SCENARIOS):
        raise HybridInputError('Missing, duplicate or nonstandard scenario')
    for x in entries:
        if not isinstance(x, dict) or not isinstance(x.get('status'), str):
            raise HybridInputError('Invalid original diagnosis')
        if x['status'] not in ('NO_TRIGGER', 'CORROBORATED_CANDIDATE',
                             'DEPENDENT_SYMPTOM', 'INSUFFICIENT_INDEPENDENT_EVIDENCE'):
            raise HybridInputError('Unexpected original alarm status')
        if type(x.get('hypothesis_only')) is not bool or not x['hypothesis_only']:
            raise HybridInputError('Diagnosis may not claim proven cause')
        if not isinstance(x.get('inhibited_by'), list) or not set(x['inhibited_by']) <= set(SCENARIOS):
            raise HybridInputError('Invalid upstream inhibition')
    return entries


def combine(diagnosis: dict, cases: list[dict], *, origin: str) -> dict:
    """Keep original alarm verdicts; attach independent 3GPP + infra annotations.

    source assertions are UNTRUSTED, even if a later source records observed
    bytes. This function cannot authenticate protocols and never triggers an
    action. Evidence precedence: primary original alarm > dependent symptom;
    standardized Cause IE alone != SCTP outage, container death, or auth failure.
    """
    if origin not in ('OFFLINE_FIXTURE', 'OFFLINE_UNTRUSTED_INPUT', 'LIVE_READ_ONLY'):
        raise HybridInputError('Unsupported input origin')
    entries = _validate_diagnosis(diagnosis)
    if not isinstance(cases, list) or len(cases) > MAX_CASES:
        raise HybridInputError('Too many cause assertions')
    grouped: dict[str, list[dict]] = {name: [] for name in SCENARIOS}
    for case in cases:
        try:
            classified = classify_case(case)
        except (CauseInputError, TypeError, KeyError, ValueError) as exc:
            raise HybridInputError('Cause assertion rejected by 3GPP adapter') from exc
        name = classified.get('scenario')
        if name in grouped:
            # Never copy raw user records; classification contains only allowlisted names.
            grouped[name].append({
                'evidence_family': classified['mapping'],
                'cause_label': classified['cause_label'],
                'category': classified['category'],
                'specification': classified['specification'],
                'clause': classified['clause'],
                'assertion_provenance': classified['input_provenance'],
                'claim_status': 'UNAUTHENTICATED_CAUSE_ASSERTION',
            })
    output = []
    for entry in entries:
        name = entry['scenario']
        original = entry['status']
        std = [x for x in grouped[name] if x['evidence_family']=='STANDARD_3GPP_CAUSE']
        infra = [x for x in grouped[name] if x['evidence_family']=='NON_3GPP_INFRASTRUCTURE_EVENT']
        unknown = [x for x in grouped[name] if x not in std and x not in infra]
        if original == 'DEPENDENT_SYMPTOM':
            assessment = 'DEPENDENT_SYMPTOM_SUPPRESSED'
        elif original == 'CORROBORATED_CANDIDATE':
            assessment = 'ORIGINAL_HYPOTHESIS_WITH_CAUSE_CONTEXT' if grouped[name] else 'ORIGINAL_HYPOTHESIS_ONLY'
        elif original == 'INSUFFICIENT_INDEPENDENT_EVIDENCE':
            assessment = 'INSUFFICIENT_ORIGINAL_EVIDENCE'
        elif grouped[name]:
            assessment = 'CAUSE_ASSERTION_ONLY_NOT_AN_ALARM'
        else:
            assessment = 'NO_TRIGGER'
        output.append({
            'scenario': name,
            'alarm_type': ALARM_NAMES[name],
            'original_status': original,
            'original_cause_code': entry['cause_code'],
            'original_sources': list(entry['sources']),
            'inhibited_by': list(entry['inhibited_by']),
            'hybrid_assessment': assessment,
            '3gpp_standardized_context': std,
            'our_infrastructure_context': infra,
            'unmapped_context': unknown,
            '3gpp_references': MATRIX[name]['3gpp_refs'],
            'primary_root_cause_proven': False,
            'native_procedure_authenticated': False,
            'recovery_decision': 'BLOCKED_UNQUALIFIED',
        })
    return {
        'schema': 1,
        'mode': 'DELL_HYBRID_3GPP_AND_INFRASTRUCTURE_REVIEW',
        'input_origin': origin,
        'original_alarm_decisions_preserved': True,
        'cause_assertions_not_native_packet_evidence': True,
        'scenario_count': len(output),
        'scenarios': output,
        'live_native_faults_qualified': 0,
        'live_recoveries_qualified': 0,
        'autonomous_recovery': 'DISABLED',
        'live_mutations': 0,
    }


def from_offline_file(path: Path, *, now: float) -> dict:
    if not isinstance(path, Path) or path.is_symlink() or not path.is_file():
        raise HybridInputError('Input must be an existing regular non-symlink file')
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise HybridInputError('Offline input exceeds size limit')
    try:
        with path.open('rb') as f:
            raw = f.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise HybridInputError('Offline input exceeds size limit')
        record = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HybridInputError('Malformed offline input') from exc
    if (not isinstance(record, dict) or set(record) != {'schema','mode','evidence','cases'}
            or record['schema'] != 1 or record['mode'] != 'OFFLINE_UNTRUSTED_INPUT'):
        raise HybridInputError('Unexpected offline report schema')
    if type(now) not in (int,float) or not math.isfinite(now):
        raise HybridInputError('Invalid analysis time')
    diagnosis = evaluate(record['evidence'], now=now)
    return combine(diagnosis, record['cases'], origin='OFFLINE_UNTRUSTED_INPUT')


def live_once(*, sampler=None, clock=time.time) -> dict:
    """The already installed exact-allowlist Kubernetes/SCTP collector only.

    No live cause assertions: read-only readiness and transport are not NAS/F1AP
    and NGAP Cause IEs. The untrusted standardized-cause list must remain empty.
    """
    if sampler is None:
        from .native_dell_observer import ReadOnlyKubectl, collect
        payload = collect(ReadOnlyKubectl())
    else:
        payload = sampler()
    if not isinstance(payload, dict) or payload.get('live_mutations') != 0:
        raise HybridInputError('Native observer was not read-only')
    diagnosis = evaluate(payload['evidence'], now=clock())
    result = combine(diagnosis, [], origin='LIVE_READ_ONLY')
    result['native_protocol_cause_extraction'] = 'NOT_AVAILABLE_IN_READ_ONLY_SCTP_MONITOR'
    result['transport_readiness_evidence'] = 'OBSERVED_NOT_PROOF_OF_PROTOCOL_SETUP'
    return result


def fixture_demo() -> dict:
    out = []
    # Each scenario gets independent fixture state; never combine different faults.
    cases = sample_cases()
    for scenario in SCENARIOS:
        diag = evaluate(_fixture_bundle(scenario), now=2000000000.)
        compatible = [c for c in cases if classify_case(c).get('scenario') == scenario]
        merged = combine(diag, compatible, origin='OFFLINE_FIXTURE')
        out.append(next(x for x in merged['scenarios'] if x['scenario']==scenario))
    return {'mode':'OFFLINE_HYBRID_SIX_SCENARIO_FIXTURE',
            'provenance':'SIMULATED', 'scenario_count':6, 'scenarios':out,
            'live_native_faults_qualified':0, 'live_recoveries_qualified':0,
            'autonomous_recovery':'DISABLED','live_mutations':0}


def main(argv=None) -> int:
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--fixture-demo',action='store_true')
    g.add_argument('--live-once',action='store_true')
    g.add_argument('--offline-input',type=Path)
    args=p.parse_args(argv)
    try:
        if args.fixture_demo:
            result=fixture_demo()
        elif args.live_once:
            result=live_once()
        else:
            result=from_offline_file(args.offline_input, now=time.time())
    except (HybridInputError, EvidenceError, CauseInputError, KeyError, TypeError, ValueError, OSError) as exc:
        print(json.dumps({'status':'UNAVAILABLE', 'reason':type(exc).__name__,
                          'live_mutations':0,'autonomous_recovery':'DISABLED'}))
        return 2
    print(json.dumps(result,indent=2,sort_keys=True,allow_nan=False))
    return 0

if __name__=='__main__':
    sys.exit(main())
