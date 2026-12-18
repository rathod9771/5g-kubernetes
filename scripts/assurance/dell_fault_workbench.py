"""Dell checkout-only six-fault evidence workbench.

Runs inside the existing ``dell-fresh-installer`` Python package. No VM,
namespace, new service, Git branch, cluster write, or fault injection.

Modes:
  --once          Read two successive Dell Kubernetes/SCTP views; diagnose all six.
  --window        Collect seven read-only views, 10 seconds apart (bounded).
  --rehearse-six  Run six independent SIMULATED faults and in-memory recovery.

This code never imports Kubernetes write clients. It deliberately cannot
execute autonomous remediation on the existing CU, DU, or shared 5GC.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
import time
from pathlib import Path

from .research_faults import (
    ALARM_NAMES, RECOVERY_ACTIONS, EvidenceError, FixtureOnlyAutonomy,
    ResearchSafetyContext, _fixture_bundle, evaluate,
)
from .native_dell_observer import EvidenceUnavailable, ReadOnlyKubectl, collect

EXPECTED_REPO = Path('/home/administrator/rajdeep/dell-fresh-installer')
HEALTH_SIGNALS = frozenset((
    'cu_ready', 'du_ready', 'amf_ready', 'f1_connected',
    'ngap_connected', 'node_ready',
))
MAX_GAP = 25


def characterize(payload: dict, *, at: float) -> dict:
    """Work only with allowlisted boolean evidence. Unknown != healthy."""
    if not isinstance(payload, dict) or payload.get('live_mutations') != 0:
        raise ValueError('Invalid Dell read-only payload')
    bundle = payload['evidence']
    observations = bundle['observations']
    if bundle.get('schema_version') != 1 or not isinstance(observations, dict):
        raise ValueError('Invalid observation schema')
    if not isinstance(at, (int, float)) or not math.isfinite(at):
        raise ValueError('Invalid observation time')
    required = {key: observations.get(key, {}).get('value') for key in HEALTH_SIGNALS}
    if not all(type(value) is bool for value in required.values()):
        transport = 'UNKNOWN'
    elif all(value is True for value in required.values()):
        transport = 'TRANSPORT_AND_READINESS_OK'
    else:
        transport = 'DEGRADED_CANDIDATE'
    diagnosis = evaluate(bundle, now=at)
    entries = [{
        'scenario': d['scenario'],
        'status': d['status'],
        'cause_code': d['cause_code'],
        'inhibited_by': d['inhibited_by'],
        'source_count': len(d['sources']),
    } for d in diagnosis['diagnoses']]
    return {
        'at': float(at), 'transport_readiness': transport,
        'scenarios': entries,
        'native_protocol_setup': 'UNKNOWN',
        'nas_registration_outcome': 'UNKNOWN',
        'diagnostic_provenance': 'READ_ONLY_STRUCTURED_EVIDENCE',
        'live_mutations': 0,
    }


def rollup(samples: list[dict], *, min_seconds: float = 60, max_gap: float = MAX_GAP) -> dict:
    """Review-only temporal qualification; no alarm truth or recovery inference.

    A sustained candidate requires consecutive independent corroboration for
    the *whole* interval and no gaps larger than max_gap. Transient candidates
    and missing observations never become verified faults.
    """
    if not isinstance(samples, list) or not 2 <= len(samples) <= 64:
        return {'status': 'INSUFFICIENT_SAMPLES', 'live_mutations': 0}
    if not 0 < min_seconds <= 300 or not 0 < max_gap <= 60:
        raise ValueError('Invalid persistence thresholds')
    try:
        times = [x['at'] for x in samples]
        if not all(type(t) in (int, float) and math.isfinite(t) for t in times):
            raise ValueError('Invalid timestamp')
        if any(not 0 < b-a <= max_gap for a,b in zip(times, times[1:])):
            return {'status': 'GAP_OR_CLOCK_DISCONTINUITY', 'live_mutations': 0}
        per_round = [
            {d['scenario']: d for d in sample['scenarios']}
            for sample in samples
        ]
    except (KeyError, TypeError, ValueError):
        return {'status': 'INVALID_SAMPLES', 'live_mutations': 0}
    duration = times[-1] - times[0]
    candidates = {}
    for scenario in ALARM_NAMES:
        states = [frame.get(scenario, {}).get('status') for frame in per_round]
        if duration >= min_seconds and all(
            state == 'CORROBORATED_CANDIDATE' for state in states
        ):
            candidates[scenario] = 'SUSTAINED_HYPOTHESIS_FOR_REVIEW'
        elif 'DEPENDENT_SYMPTOM' in states:
            candidates[scenario] = 'DEPENDENT_SYMPTOM'
        elif 'CORROBORATED_CANDIDATE' in states:
            candidates[scenario] = 'TRANSIENT_OR_INCOMPLETE_CANDIDATE'
        elif 'INSUFFICIENT_INDEPENDENT_EVIDENCE' in states:
            candidates[scenario] = 'INSUFFICIENT_EVIDENCE'
        elif all(state == 'NO_TRIGGER' for state in states):
            candidates[scenario] = 'NO_QUALIFYING_TRIGGER'
        else:
            candidates[scenario] = 'UNKNOWN'
    baseline_ok = (duration >= min_seconds and
                   all(frame.get('transport_readiness') == 'TRANSPORT_AND_READINESS_OK'
                       for frame in samples))
    return {
        'status': 'COMPLETE' if duration >= min_seconds else 'SHORT_WINDOW',
        'duration_seconds': round(duration, 3),
        'transport_readiness_baseline': 'PASS' if baseline_ok else 'NOT_ESTABLISHED',
        'scenarios': candidates,
        'native_protocol_setup': 'UNKNOWN',
        'nas_registration_outcome': 'UNKNOWN',
        'recovery_executor': 'DISABLED',
        'live_mutations': 0,
    }


def collect_once(*, reader=None, clock=time.time, sampler=collect) -> dict:
    """Single bounded collection; no kubectl mutation."""
    payload = sampler(reader if reader is not None else ReadOnlyKubectl())
    return characterize(payload, at=clock())


def run_window(*, count=7, interval=10.0, reader=None, clock=time.time,
               sleeper=time.sleep, sampler=collect) -> dict:
    if type(count) is not int or not 2 <= count <= 20:
        raise ValueError('Invalid count')
    if type(interval) not in (int, float) or not 1 <= interval <= 20:
        raise ValueError('Invalid interval')
    samples = []
    for i in range(count):
        try:
            samples.append(collect_once(reader=reader, clock=clock, sampler=sampler))
        except (EvidenceUnavailable, EvidenceError, ValueError, KeyError, TypeError):
            # Do not claim a healthy interval when a collection failed.
            samples.append({'at': float(clock()), 'transport_readiness': 'UNKNOWN',
                            'scenarios': [], 'live_mutations': 0})
        if i < count-1:
            sleeper(interval)
    return {'mode':'DELL_READ_ONLY_WINDOW', 'samples': samples,
            'assessment': rollup(samples), 'live_mutations':0}


def rehearse_six() -> dict:
    """Offline fault injection into copies of structured signals, not the cluster."""
    ctx = ResearchSafetyContext(
        explicit_opt_in=True, disposable_target=True, isolated_namespace=True,
        ownership_verified=True, monitoring_fresh=True, protected_service=False,
        core_healthy=True, pending_lifecycle_operation=False,
    )
    port = FixtureOnlyAutonomy()
    events = []
    for scenario in ALARM_NAMES:
        evidence = _fixture_bundle(scenario, now=2000000000.)
        result = evaluate(evidence, now=2000000000.)
        target = next(d for d in result['diagnoses'] if d['scenario'] == scenario)
        # This is an IN-MEMORY state transition only. No Kubernetes action.
        recovery = port.run(scenario, ctx,
                            [(0, True), (20, True), (40, True), (60, True)])
        events.append({
            'scenario': scenario,
            'detected': target['status'] == 'CORROBORATED_CANDIDATE',
            'diagnosis': target['cause_code'],
            'recovery': recovery['status'],
            'recovery_provenance': 'SIMULATED',
        })
    return {
        'mode': 'OFFLINE_SIX_SCENARIO_REHEARSAL',
        'provenance': 'SIMULATED',
        'detected': sum(e['detected'] for e in events),
        'fixture_recoveries': sum(e['recovery']=='SIMULATED_VERIFIED' for e in events),
        'live_recoveries': 0,
        'events': events,
        'live_mutations': 0,
    }


def write_report(repo: Path, report: dict) -> Path:
    """Opt-in creation of an immutable, non-secret report INSIDE Dell repo."""
    repo = repo.resolve()
    if repo != EXPECTED_REPO or not (repo/'.git').is_dir():
        raise ValueError('Only the existing Dell research checkout is permitted')
    directory = repo/'evidence'/'layer3-six-scenarios'
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Time-based filename plus exclusive create; never overwrite other research.
    destination = directory/('research-'+str(time.time_ns())+'.json')
    with destination.open('x', encoding='utf-8') as f:
        json.dump(report,f,indent=2,sort_keys=True,allow_nan=False)
        f.write('\n')
    destination.chmod(0o600)
    return destination


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--once', action='store_true')
    choice.add_argument('--window', action='store_true')
    choice.add_argument('--rehearse-six', action='store_true')
    parser.add_argument('--save', action='store_true',
                        help='Create unique sanitized report in Dell repo; never overwrite')
    args = parser.parse_args(argv)
    try:
        if args.rehearse_six:
            result = rehearse_six()
        elif args.window:
            result = run_window()
        else:
            result = collect_once()
        if args.save:
            destination = write_report(Path.cwd(), result)
            result = {'report_path': str(destination), 'result': result}
    except (EvidenceUnavailable, EvidenceError, ValueError, TypeError, KeyError, OSError):
        print(json.dumps({'status':'UNAVAILABLE','live_mutations':0,
                          'reason':'No safe diagnosis or report available'}))
        return 2
    print(json.dumps(result,indent=2,sort_keys=True,allow_nan=False))
    return 0


if __name__ == '__main__':
    sys.exit(main())
