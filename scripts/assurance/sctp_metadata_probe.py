"""Dell-only passive F1/NGAP SCTP metadata probe; no payload output or cluster writes.

Fixed namespace and pod owners. Never injects a fault or runs a remediation.
A capture is not proof of F1/NG Setup, NAS registration, or lack of failure.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

NS = 'ab3d78a5-5f46-463c-a262-59cfb338b2cd'
CONTEXT = 'kubernetes-admin@kubernetes'
PODS = {
    'cu': 'cran-srsran-cu-6ff9d8c869-v4j6h',
    'du': 'cran-srsran-du-75d7ccb78b-6flrs',
    'amf': 'open5gs-0089280954-amf-f8594f554-78wfs',
}
FIELDS = ('frame.time_epoch', 'ip.src', 'ip.dst', 'sctp.srcport',
          'sctp.dstport', 'sctp.chunk_type', 'sctp.data_payload_proto_id',
          'f1ap.procedureCode', 'ngap.procedureCode')
ALLOWED_DURATIONS = range(5, 61)
MAX_OUTPUT = 192 * 1024


def _read(argv, *, timeout=15):
    try:
        completed = subprocess.run(argv, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise RuntimeError('Read-only environment query unavailable') from None
    if completed.returncode != 0 or len(completed.stdout) > 8192:
        raise RuntimeError('Read-only environment query failed or exceeded limit')
    return completed.stdout.decode('ascii', 'strict').strip()


def endpoints(read=_read):
    if read(['kubectl', 'config', 'current-context']) != CONTEXT:
        raise RuntimeError('Unexpected Kubernetes context; refused capture')
    found = {}
    for key, pod in PODS.items():
        value = read(['kubectl', 'get', 'pod', pod, '-n', NS,
                      '-o', 'jsonpath={.status.podIP}'])
        try:
            parsed = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError:
            raise RuntimeError('Pod IP unavailable; refused capture') from None
        if not parsed.is_private or parsed.is_loopback or parsed.is_link_local:
            raise RuntimeError('Unexpected pod IP; refused capture')
        found[key] = str(parsed)
    if len(set(found.values())) != 3:
        raise RuntimeError('Ambiguous pod IP mapping; refused capture')
    return found


def capture_command(ips, *, duration=25, max_packets=150, sudo=False):
    if type(duration) is not int or duration not in ALLOWED_DURATIONS:
        raise ValueError('Capture duration must be 5..60 seconds')
    if type(max_packets) is not int or not 1 <= max_packets <= 200:
        raise ValueError('Packet cap must be 1..200')
    a, b, c = (ips[key] for key in ('cu', 'du', 'amf'))
    for addr in (a, b, c):
        ipaddress.IPv4Address(addr)
    # Only the two expected endpoints; never capture other node traffic.
    expression = ('ip proto 132 and ((' + f'host {a} and host {b}' + ') or ('
                  + f'host {a} and host {c}' + '))')
    tshark = shutil.which('tshark')
    if not tshark:
        raise RuntimeError('tshark is not installed')
    command = (["sudo", "-n"] if sudo else []) + [
        tshark, '-n', '-i', 'any', '-a', f'duration:{duration}',
        '-c', str(max_packets), '-s', '512', '-f', expression,
        '-T', 'fields', '-E', 'occurrence=a', '-E', 'aggregator=,',
        *[part for field in FIELDS for part in ('-e', field)]
    ]
    return command


def _numbers(value):
    result = []
    for part in value.split(','):
        part = part.strip()
        if not part:
            continue
        try:
            value = int(part, 0) if part.lower().startswith('0x') else int(part)
        except ValueError:
            continue
        if 0 <= value <= 2**32 - 1:
            result.append(value)
    return result


def summarize(rows, ips):
    """Only counts and bare numeric protocol codes survive; never keep raw rows."""
    counts = Counter()
    procedures = {'f1': Counter(), 'ngap': Counter()}
    frames = 0
    rejected = 0
    for line in rows:
        if len(line) > 2048:
            rejected += 1
            continue
        cells = line.rstrip('\r\n').split('\t')
        if len(cells) != len(FIELDS):
            rejected += 1
            continue
        _, src, dst, src_port, dst_port, chunks, ppids, f1code, ngcode = cells
        try:
            ipaddress.IPv4Address(src)
            ipaddress.IPv4Address(dst)
        except ipaddress.AddressValueError:
            rejected += 1
            continue
        pair = {src, dst}
        ports = _numbers(src_port) + _numbers(dst_port)
        if pair == {ips['cu'], ips['du']} and 38472 in ports:
            kind = 'f1'
        elif pair == {ips['cu'], ips['amf']} and 38412 in ports:
            kind = 'ngap'
        else:
            rejected += 1
            continue
        frames += 1
        counts[kind + '_sctp_frames'] += 1
        chunk_types = set(_numbers(chunks))
        if 0 in chunk_types:
            counts[kind + '_data_chunk_frames'] += 1
        if 4 in chunk_types or 5 in chunk_types:
            counts[kind + '_heartbeat_frames'] += 1
        if 6 in chunk_types:
            counts[kind + '_abort_frames'] += 1
        ppid = 62 if kind == 'f1' else 60
        if ppid in _numbers(ppids):
            counts[kind + '_cleartext_application_ppid_frames'] += 1
            for code in _numbers(f1code if kind == 'f1' else ngcode):
                if code < 256:
                    procedures[kind][str(code)] += 1
        elif (68 if kind == 'f1' else 66) in _numbers(ppids):
            counts[kind + '_dtls_ppid_frames'] += 1
    return {
        'frames_in_scope': frames,
        'rejected_or_unrecognized_rows': rejected,
        'counts': dict(sorted(counts.items())),
        'procedure_code_counts_unverified': {k: dict(sorted(v.items())) for k, v in procedures.items()},
        'protocol_setup_verified': False,
        'nas_registration_verified': False,
        'fault_confirmed': False,
        'autonomous_recovery': 'DISABLED',
        'note': 'Passive observed frames may be duplicated on Linux any; counts are not unique procedures. No traffic is not an outage.',
    }


def save_report(root, report):
    if root.resolve() != Path('/home/administrator/rajdeep/dell-fresh-installer').resolve():
        raise RuntimeError('Repository-only destination required')
    dest = root / 'evidence' / 'layer3-six-scenarios'
    if not dest.is_dir() or dest.is_symlink():
        raise RuntimeError('Expected existing evidence directory is missing')
    filename = 'sctp-metadata-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ') + '.json'
    path = dest / filename
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write('\n')
    return str(path)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--preflight', action='store_true')
    modes.add_argument('--capture', action='store_true')
    parser.add_argument('--sudo-capture', action='store_true', help='Use noninteractive sudo for tshark only; first run sudo -v in terminal')
    parser.add_argument('--seconds', type=int, default=25)
    parser.add_argument('--max-packets', type=int, default=150)
    args = parser.parse_args(argv)
    try:
        if os.geteuid() == 0:
            raise RuntimeError('Run as ordinary Dell user, not root')
        ips = endpoints()
        command = capture_command(ips, duration=args.seconds,
                                  max_packets=args.max_packets, sudo=args.sudo_capture)
        if args.preflight:
            print(json.dumps({'status': 'PREFLIGHT_PASS', 'mode': 'READ_ONLY',
                              'capture_target': 'EXACT_CU_DU_AMF_IP_PAIRS',
                              'tshark_installed': True, 'capture_attempted': False,
                              'live_mutations': 0}))
            return 0
        try:
            proc = subprocess.run(command, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  timeout=args.seconds + 20, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise RuntimeError('Capture unavailable or timed out; no interface failure inferred') from None
        if proc.returncode != 0 or len(proc.stdout) > MAX_OUTPUT:
            raise RuntimeError('Capture failed or exceeded output limit; check capture privileges; no interface failure inferred')
        text = proc.stdout.decode('utf-8', 'replace')
        summary = summarize(text.splitlines(), ips)
        report = {'schema': 1, 'mode': 'DELL_PASSIVE_SCTP_METADATA_ONLY',
                  'observed_at_utc': datetime.now(timezone.utc).isoformat(),
                  'capture_seconds_requested': args.seconds,
                  'packet_cap': args.max_packets,
                  'status': 'SCTP_METADATA_OBSERVED' if summary['frames_in_scope'] else 'NO_PACKETS_OBSERVED_NOT_A_FAULT',
                  'provenance': 'PASSIVE_LIVE_CAPTURE',
                  'no_raw_pcap_saved': True,
                  'live_mutations': 0, **summary}
        repo = Path('/home/administrator/rajdeep/dell-fresh-installer')
        report['report_path'] = save_report(repo, report)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except (RuntimeError, ValueError) as error:
        print('UNAVAILABLE: ' + str(error), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
