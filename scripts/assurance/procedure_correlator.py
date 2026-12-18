"""Dell repository-only, fail-closed Layer-3 procedure *metadata* correlation.

Consumes pre-existing sanitized SCTP summaries or offline, structured event metadata.
No packets, cluster reads/writes, remediations, or subscriber identifiers are used.
Correlation of untrusted event records NEVER authenticates native signaling or faults.
"""
import argparse
from collections import Counter, defaultdict
import json
import math
from pathlib import Path
import re
import sys
import uuid

REPO = Path('/home/administrator/rajdeep/dell-fresh-installer')
EVIDENCE_REL = Path('evidence/layer3-six-scenarios')
MAX_FILE = 128 * 1024
MAX_EVENTS = 600
MAX_WINDOW_SECONDS = 30
# Flow IDs MUST be per-capture randomly generated identifiers; never IMSI/SUPI/RAN UE IDs.
FLOW_RE = re.compile(r'^[0-9a-f]{32}$')
PROCEDURES = {
    'F1_SETUP': {
        'request': ('F1_SETUP_REQUEST', 'du'),
        'success': ('F1_SETUP_RESPONSE', 'cu'),
        'failure': ('F1_SETUP_FAILURE', 'cu'),
    },
    'NG_SETUP': {
        'request': ('NG_SETUP_REQUEST', 'cu'),
        'success': ('NG_SETUP_RESPONSE', 'amf'),
        'failure': ('NG_SETUP_FAILURE', 'amf'),
    },
    'NAS_REGISTRATION': {
        'request': ('NAS_REGISTRATION_REQUEST', 'ue'),
        'success': ('NAS_REGISTRATION_ACCEPT', 'amf'),
        'failure': ('NAS_REGISTRATION_REJECT', 'amf'),
    },
}
EVENT_MAP = {name: (procedure, kind, origin)
             for procedure, stages in PROCEDURES.items()
             for kind, (name, origin) in stages.items()}
PROVENANCES = {'OFFLINE_FIXTURE', 'NATIVE_LOG_EVENT_UNVERIFIED', 'PASSIVE_DECODE_UNVERIFIED'}
SCENARIOS = ('ue_registration_failure', 'du_failure', 'cu_failure', 'f1_failure', 'ngap_loss', 'amf_unavailable')


class CorrelatorError(ValueError):
    """Fail closed on invalid/untrusted metadata."""


def _safe_read(path, *, repo=REPO):
    """Only owner-controlled regular evidence files from the named Dell worktree."""
    root = repo.resolve(strict=True)
    physical_base = root / EVIDENCE_REL
    if physical_base.is_symlink():
        raise CorrelatorError('Evidence folder symlink prohibited')
    base = physical_base.resolve(strict=True)
    if not base.is_relative_to(root) or not base.is_dir():
        raise CorrelatorError('Evidence folder invalid or outside repository')
    provided = Path(path).expanduser()
    # Reject symlinks before resolution and cross-tree references after it.
    if provided.is_symlink():
        raise CorrelatorError('Evidence symlinks are prohibited')
    resolved = provided.resolve(strict=True)
    if not resolved.is_relative_to(base) or not resolved.is_file():
        raise CorrelatorError('Evidence must be a regular file inside the Dell repository')
    if resolved.stat().st_size > MAX_FILE:
        raise CorrelatorError('Evidence file exceeds bounded size')
    with resolved.open('rb') as fp:
        raw = fp.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise CorrelatorError('Evidence exceeded bounded size')
    try:
        return json.loads(raw)
    except (UnicodeError, json.JSONDecodeError):
        raise CorrelatorError('Evidence is not valid JSON') from None


def assess_sctp(summary):
    """Interpret existing collector aggregates without inventing application events."""
    if not isinstance(summary, dict):
        raise CorrelatorError('Invalid SCTP evidence schema')
    if summary.get('mode') != 'DELL_PASSIVE_SCTP_METADATA_ONLY' or summary.get('schema') != 1:
        raise CorrelatorError('Unsupported or incompatible SCTP evidence')
    if summary.get('provenance') != 'PASSIVE_LIVE_CAPTURE' or summary.get('live_mutations') != 0:
        raise CorrelatorError('Unacceptable SCTP provenance or mutation claim')
    counts = summary.get('counts')
    if not isinstance(counts, dict) or len(counts) > 32:
        raise CorrelatorError('Invalid SCTP counts')
    safe_counts = {}
    for key in ('f1_sctp_frames', 'ngap_sctp_frames', 'f1_heartbeat_frames',
                'ngap_heartbeat_frames', 'f1_cleartext_application_ppid_frames',
                'ngap_cleartext_application_ppid_frames', 'f1_abort_frames', 'ngap_abort_frames'):
        val = counts.get(key, 0)
        if type(val) is not int or val < 0 or val > 1000000:
            raise CorrelatorError('Invalid SCTP numeric count')
        safe_counts[key] = val
    for plane in ('f1', 'ngap'):
        if safe_counts[plane + '_heartbeat_frames'] > safe_counts[plane + '_sctp_frames']:
            raise CorrelatorError('Heartbeat count exceeds frames')
        if safe_counts[plane + '_cleartext_application_ppid_frames'] > safe_counts[plane + '_sctp_frames']:
            raise CorrelatorError('Application count exceeds frames')
    if any(safe_counts[x] for x in ('f1_cleartext_application_ppid_frames',
                                     'ngap_cleartext_application_ppid_frames')):
        observation = 'APPLICATION_PPID_OBSERVED_NOT_TRANSACTION_PROOF'
    elif any(safe_counts[x] for x in ('f1_heartbeat_frames', 'ngap_heartbeat_frames')):
        observation = 'SCTP_HEARTBEATS_ONLY_NO_PROCEDURE_EVIDENCE'
    elif any(safe_counts[x] for x in ('f1_sctp_frames', 'ngap_sctp_frames')):
        observation = 'SCTP_TRAFFIC_ONLY_NO_PROCEDURE_EVIDENCE'
    else:
        observation = 'NO_FRAMES_NOT_A_FAULT'
    return {
        'status': 'EVIDENCE_ASSESSED',
        'mode': 'READ_ONLY_SCTP_EVIDENCE_REVIEW',
        'observation': observation,
        'counts': safe_counts,
        'f1_setup': 'NOT_VERIFIED',
        'ng_setup': 'NOT_VERIFIED',
        'nas_registration': 'NOT_VERIFIED',
        'scenario_qualification': {item: 'NOT_QUALIFIED' for item in SCENARIOS},
        'native_fault_confirmed': False,
        'live_recovery_qualified': False,
        'live_mutations': 0,
    }


def correlate_events(document, *, max_window=MAX_WINDOW_SECONDS):
    """Correlate sanitized structured input, while clearly treating it as untrusted.

    No event source authentication is possible from an uploaded or local JSON file.
    A successful correlation is a *syntactic fixture/metadata assertion* only.
    """
    if not isinstance(document, dict) or document.get('schema') != 1:
        raise CorrelatorError('Invalid event document schema')
    if document.get('mode') != 'OFFLINE_STRUCTURED_EVENT_METADATA':
        raise CorrelatorError('Only offline event metadata is accepted')
    if type(max_window) is not int or not 1 <= max_window <= 120:
        raise CorrelatorError('Invalid correlation window')
    events = document.get('events')
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        raise CorrelatorError('Invalid event count')
    grouped = defaultdict(list)
    seen_provenances = set()
    for event in events:
        if not isinstance(event, dict) or set(event) != {'event', 'origin', 'flow_id', 'timestamp', 'provenance'}:
            raise CorrelatorError('Event schema is not minimal/allowed')
        name = event['event']
        if not isinstance(name, str) or name not in EVENT_MAP:
            raise CorrelatorError('Unrecognized procedure event')
        procedure, role, expected_origin = EVENT_MAP[name]
        if event['origin'] != expected_origin:
            raise CorrelatorError('Event origin inconsistent with procedure stage')
        if event['provenance'] not in PROVENANCES:
            raise CorrelatorError('Untrusted event provenance')
        seen_provenances.add(event['provenance'])
        flow_id = event['flow_id']
        if not isinstance(flow_id, str) or not FLOW_RE.fullmatch(flow_id):
            raise CorrelatorError('Flow identifier must be a random UUID4 hex string (no UE/subscriber identifiers)')
        timestamp = event['timestamp']
        if type(timestamp) not in (int, float) or not math.isfinite(timestamp) or timestamp <= 0:
            raise CorrelatorError('Invalid event timestamp')
        grouped[(procedure, flow_id)].append((role, float(timestamp)))
    outcomes = {key: Counter() for key in PROCEDURES}
    for (procedure, _), stages in grouped.items():
        starts = [ts for role, ts in stages if role == 'request']
        ends = [(role, ts) for role, ts in stages if role in {'success', 'failure'}]
        if len(starts) != 1 or len(ends) != 1 or len(stages) != 2:
            outcomes[procedure]['INCOMPLETE_OR_AMBIGUOUS'] += 1
            continue
        finish_role, end_ts = ends[0]
        dt = end_ts - starts[0]
        if dt < 0 or dt > max_window:
            outcomes[procedure]['OUT_OF_ORDER_OR_WINDOW'] += 1
            continue
        outcomes[procedure]['CORRELATED_' + finish_role.upper() + '_UNVERIFIED'] += 1
    return {
        'status': 'OFFLINE_METADATA_CORRELATION_COMPLETE',
        'mode': 'OFFLINE_UNTRUSTED_STRUCTURED_EVENTS',
        'total_events': len(events),
        'distinct_procedure_flows': len(grouped),
        'by_procedure': {key: dict(sorted(outcomes[key].items())) for key in PROCEDURES},
        'input_provenance_categories': sorted(seen_provenances),
        'native_procedures_authenticated': False,
        'nas_registration_verified': False,
        'fault_root_causes_proven': 0,
        'autonomous_recovery': 'DISABLED',
        'live_mutations': 0,
        'note': 'Correlation validates supplied metadata consistency, not event authenticity, 3GPP conformance or root cause.',
    }


def _fixture():
    records = []
    sec = 10000
    for index, name in enumerate(PROCEDURES):
        fid = uuid.uuid4().hex
        stages = PROCEDURES[name]
        for role, step in [('request', 0), ('success', 1)]:
            kind, origin = stages[role]
            records.append({'event': kind, 'origin': origin, 'flow_id': fid,
                            'timestamp': sec + index * 10 + step,
                            'provenance': 'OFFLINE_FIXTURE'})
    return {'schema': 1, 'mode': 'OFFLINE_STRUCTURED_EVENT_METADATA', 'events': records}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--sctp-report', metavar='PATH')
    choice.add_argument('--offline-trace', metavar='PATH')
    choice.add_argument('--fixture-demo', action='store_true')
    args = parser.parse_args(argv)
    try:
        if args.sctp_report:
            output = assess_sctp(_safe_read(args.sctp_report))
        elif args.offline_trace:
            output = correlate_events(_safe_read(args.offline_trace))
        else:
            output = correlate_events(_fixture())
        print(json.dumps(output, indent=2, sort_keys=True))
        return 0
    except (CorrelatorError, OSError, ValueError) as exc:
        print('UNAVAILABLE: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
