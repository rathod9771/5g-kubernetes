"""Dell-only, passive F1/NG Setup marker observer with NO live recovery.

Observes only fixed CU-DU and CU-AMF pairs. Extracts six Wireshark
ASN.1 dissector *label-presence* fields; no pcap, IMSI, NAS or payloads saved.
Request/response matches are temporal CANDIDATES, not authenticated flows.
No live mutations, fault injections, UE startups, or resource changes.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import ipaddress
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import struct
import sys

from . import sctp_metadata_probe as probe

REPO = Path('/home/administrator/rajdeep/dell-fresh-installer')
FIELDS = (
    'frame.time_epoch', 'ip.src', 'ip.dst', 'sctp.srcport', 'sctp.dstport',
    'sctp.data_payload_proto_id', 'sctp.data_tsn',
    'f1ap.F1SetupRequest_element', 'f1ap.F1SetupResponse_element',
    'f1ap.F1SetupFailure_element', 'ngap.NGSetupRequest_element',
    'ngap.NGSetupResponse_element', 'ngap.NGSetupFailure_element',
)
MARKERS = (
    ('F1_SETUP', 'request', 'du', 'cu', 62),
    ('F1_SETUP', 'success', 'cu', 'du', 62),
    ('F1_SETUP', 'failure', 'cu', 'du', 62),
    ('NG_SETUP', 'request', 'cu', 'amf', 60),
    ('NG_SETUP', 'success', 'amf', 'cu', 60),
    ('NG_SETUP', 'failure', 'amf', 'cu', 60),
)
MAX_STDOUT = 192 * 1024
MAX_LINE = 2048
EVIDENCE_REL = Path('evidence/layer3-six-scenarios')


def validate_tshark_fields():
    """Verify all requested fields without privileges, capture or saved PCAP.

    TShark reads a synthetic *empty* 24-byte PCAP header through stdin.
    This exercises field registration without inspecting any real packets.
    """
    binary = shutil.which('tshark')
    if not binary:
        raise RuntimeError('Local TShark not installed')
    # libpcap global header; Ethernet linktype. Contains NO frames.
    empty_header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    argv = [binary, '-n', '-r', '-', '-T', 'fields',
            *[part for field in FIELDS for part in ('-e', field)]]
    try:
        result = subprocess.run(argv, input=empty_header, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=12, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise RuntimeError('Local TShark field validation unavailable') from None
    if result.returncode != 0 or len(result.stdout) > 2048:
        # Never surface raw stderr, which may contain private local paths.
        raise RuntimeError('Local TShark rejected requested fields or empty-PCAP validation')
    return True


def _capture_error_category(proc):
    """Return an allowlisted diagnostic code only; NEVER expose stderr text."""
    if len(proc.stdout) > MAX_STDOUT:
        return 'BOUNDED_OUTPUT_EXCEEDED'
    if proc.returncode == 0:
        return 'OK'
    raw = proc.stderr[:4096].decode('utf-8', 'replace').lower()
    if 'some fields aren' in raw or 'field is not valid' in raw or 'invalid field' in raw:
        return 'INVALID_FIELD_NAME'
    if 'permission denied' in raw or 'operation not permitted' in raw:
        return 'CAPTURE_PERMISSION_DENIED'
    if 'no such device' in raw or 'there is no device' in raw:
        return 'CAPTURE_INTERFACE_UNAVAILABLE'
    return 'CAPTURE_COMMAND_FAILED'


def capture_command(ips, *, duration=25, packets=150, sudo=False):
    """Reuse the original fixed-endpoint BPF and capture size/time budgets."""
    base = probe.capture_command(ips, duration=duration, max_packets=packets, sudo=sudo)
    offset = base.index('-T')
    return base[:offset] + ['-T', 'fields', '-E', 'occurrence=a', '-E', 'aggregator=,'] + [
        arg for field in FIELDS for arg in ('-e', field)
    ]


def _one_positive_int(cell, *, maxval=2**32 - 1):
    if not cell or ',' in cell or len(cell) > 20:
        return None
    try:
        val = int(cell)
    except ValueError:
        return None
    return val if 0 <= val <= maxval else None


def _timed_candidates(events, seconds=30):
    """Single outstanding setup request/response only, not flow authentication.

    Multiple requests, retransmissions without TSNs or out-of-order markers
    must not be promoted into matched transactions. Never infer a fault from
    pending requests or from the absence of any messages.
    """
    assert 1 <= seconds <= 120
    by_kind = {}
    for kind in ('F1_SETUP', 'NG_SETUP'):
        group = sorted((event for event in events if event[0] == kind), key=lambda e: e[2])
        pending = []
        out = Counter()
        for _, role, t in group:
            if role == 'request':
                pending = [ts for ts in pending if t - ts <= seconds]
                pending.append(t)
                out['requests_seen'] += 1
                continue
            if role not in ('success', 'failure'):
                continue
            pending = [ts for ts in pending if 0 <= t - ts <= seconds]
            if len(pending) == 1:
                out['temporal_' + role + '_candidates_unverified'] += 1
            elif len(pending) > 1:
                out['ambiguous_multiple_pending_requests'] += 1
            else:
                out['orphan_outcomes_no_request'] += 1
            pending = []
        out['pending_unresolved_requests_not_a_fault'] += len(pending)
        by_kind[kind] = dict(sorted(out.items()))
    return by_kind


def summarize(rows, ips, *, window_seconds=30):
    """Discard all raw Wireshark field values after count/temporal analysis."""
    if type(window_seconds) is not int or not 1 <= window_seconds <= 120:
        raise ValueError('Invalid correlation window')
    if set(ips) != {'cu', 'du', 'amf'} or len(set(ips.values())) != 3:
        raise ValueError('Invalid fixed endpoint inventory')
    for value in ips.values():
        if not isinstance(value, str):
            raise ValueError('Invalid endpoint address')
        ipaddress.IPv4Address(value)
    events = []
    stats = Counter()
    dedup = set()
    for line in rows:
        if not isinstance(line, str) or len(line) > MAX_LINE:
            stats['rejected_rows'] += 1
            continue
        cells = line.rstrip('\r\n').split('\t')
        if len(cells) != len(FIELDS):
            stats['rejected_rows'] += 1
            continue
        at, src, dst, sp, dp, ppids, tsn, *labels = cells
        try:
            ipaddress.IPv4Address(src)
            ipaddress.IPv4Address(dst)
            at = float(at)
        except (ValueError, ipaddress.AddressValueError, OverflowError):
            stats['rejected_rows'] += 1
            continue
        if not math.isfinite(at) or not 946684800 <= at <= 4102444800:
            stats['rejected_rows'] += 1
            continue
        ports = {_one_positive_int(sp, maxval=65535), _one_positive_int(dp, maxval=65535)}
        ppids_seen = set(probe._numbers(ppids))
        if {src, dst} == {ips['cu'], ips['du']} and 38472 in ports:
            family = 'F1_SETUP'
            ppid_expected = 62
            marker_offset = 0
        elif {src, dst} == {ips['cu'], ips['amf']} and 38412 in ports:
            family = 'NG_SETUP'
            ppid_expected = 60
            marker_offset = 3
        else:
            stats['rejected_rows'] += 1
            continue
        stats['frames_in_scope'] += 1
        if ppid_expected not in ppids_seen:
            # Normal HEARTBEAT, DTLS or unrelated payload; not an outage.
            stats['frames_without_cleartext_app_ppid'] += 1
            continue
        stats['cleartext_app_ppid_frames'] += 1
        present = [k for k, x in enumerate(labels) if x.strip()]
        if len(present) != 1 or not marker_offset <= present[0] < marker_offset + 3:
            # Multi-PDU frames are deliberately not interpreted as transactions.
            stats['ambiguous_or_unrecognized_app_frames'] += 1
            continue
        kind, role, expected_src, expected_dst, ppid = MARKERS[present[0]]
        if kind != family or ppid != ppid_expected or src != ips[expected_src] or dst != ips[expected_dst]:
            stats['direction_or_family_mismatch'] += 1
            continue
        tsn_value = _one_positive_int(tsn)
        if tsn_value is None:
            stats['missing_or_ambiguous_tsn'] += 1
            continue
        # Duplicate interfaces and retransmissions may report same TSN.
        fingerprint = (family, tsn_value, src, dst, role)
        if fingerprint in dedup:
            stats['duplicate_tsn_records_ignored'] += 1
            continue
        dedup.add(fingerprint)
        stats[kind + '_' + role + '_markers'] += 1
        events.append((kind, role, at))
    return {
        'status': 'SETUP_MARKERS_OBSERVED_UNVERIFIED' if events else 'NO_SETUP_MARKERS_NOT_A_FAULT',
        'counters': dict(sorted(stats.items())),
        'procedure_candidate_counts': _timed_candidates(events, seconds=window_seconds),
        'native_setup_authenticated': False,
        'nas_registration_verified': False,
        'confirmed_faults': 0,
        'autonomous_recovery': 'DISABLED',
        'live_mutations': 0,
        'raw_packets_or_field_rows_saved': False,
        'note': ('Temporal matches on a single pair of endpoints are not unique transaction IDs, '
                 'protocol compliance, registration evidence or proven root causes. '
                 'No marker or unresolved request is not a fault.'),
    }


def _new_report(report):
    root = REPO.resolve(strict=True)
    output_dir = REPO / EVIDENCE_REL
    if output_dir.is_symlink() or not output_dir.is_dir() or not output_dir.resolve().is_relative_to(root):
        raise RuntimeError('Expected repository evidence directory invalid')
    filename = 'setup-labels-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ') + '.json'
    target = output_dir / filename
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write('\n')
    return str(target)


def _offline_demo():
    ips = {'cu':'10.244.0.139','du':'10.244.0.140','amf':'10.244.0.42'}
    rows = []
    for i, (family, role, origin, dest, ppid) in enumerate(MARKERS):
        if role == 'failure':
            continue
        fields = ['1796269000.' + str(i), ips[origin], ips[dest],
                  '38472' if family == 'F1_SETUP' else '38412',
                  '45000', str(ppid), str(4000 + i)] + [''] * 6
        fields[MARKERS.index((family, role, origin, dest, ppid)) + 7] = '1'
        rows.append('\t'.join(fields))
    return {'mode': 'OFFLINE_FIXTURE_ONLY', 'provenance': 'SIMULATED', **summarize(rows, ips)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    choices = parser.add_mutually_exclusive_group(required=True)
    choices.add_argument('--preflight', action='store_true')
    choices.add_argument('--capture', action='store_true')
    choices.add_argument('--offline-demo', action='store_true')
    choices.add_argument('--validate-fields', action='store_true',
                         help='Verify local TShark -e fields without capture or root')
    parser.add_argument('--sudo-capture', action='store_true', help='Use sudo -n for bounded tshark process only')
    parser.add_argument('--seconds', type=int, default=25)
    parser.add_argument('--max-packets', type=int, default=150)
    args = parser.parse_args(argv)
    try:
        if args.offline_demo:
            print(json.dumps(_offline_demo(), indent=2, sort_keys=True))
            return 0
        if os.geteuid() == 0:
            raise RuntimeError('Run as ordinary user, not root')
        ips = probe.endpoints()
        command = capture_command(ips, duration=args.seconds, packets=args.max_packets,
                                  sudo=args.sudo_capture)
        if args.preflight:
            print(json.dumps({'status':'PREFLIGHT_PASS','capture_attempted':False,
                              'mode':'READ_ONLY', 'fields': ['F1Setup','NGSetup'],
                              'local_tshark_fields_validated': False,
                              'live_mutations':0},sort_keys=True))
            return 0
        validate_tshark_fields()
        if args.validate_fields:
            print(json.dumps({'status':'TSHARK_FIELDS_VALID', 'capture_attempted':False,
                              'sctp_tsn_field':'sctp.data_tsn',
                              'checked_field_count':len(FIELDS),
                              'live_mutations':0},sort_keys=True))
            return 0
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=args.seconds+20, check=False)
        except (subprocess.TimeoutExpired, OSError):
            raise RuntimeError('Bounded capture unavailable or timed out; no fault inferred') from None
        if result.returncode or len(result.stdout) > MAX_STDOUT:
            category = _capture_error_category(result)
            raise RuntimeError('TShark capture failed (' + category + '); no fault inferred')
        data = result.stdout.decode('utf-8','replace')
        details = summarize(data.splitlines(), ips)
        report = {'schema':1, 'mode':'DELL_PASSIVE_SETUP_LABEL_METADATA',
                  'capture_duration_requested_seconds':args.seconds,
                  'observed_at_utc':datetime.now(timezone.utc).isoformat(),
                  'provenance':'PASSIVE_LIVE_UNAUTHENTICATED_LABELS', **details}
        report['report_path'] = _new_report(report)
        print(json.dumps(report,indent=2,sort_keys=True))
        return 0
    except (ValueError, RuntimeError, OSError) as error:
        print('UNAVAILABLE: ' + str(error), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
