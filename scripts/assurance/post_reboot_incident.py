#!/usr/bin/env python3
"""Read-only Dell post-reboot incident correlation, separate from live fault alarms.

Historical Kubernetes LastTermination evidence is NOT current outage evidence.
Temporal proximity to host reboot is NOT proof of host or process root cause.
No Kubernetes mutations, restarts, packet capture, or autonomous recovery.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

CONTEXT = "kubernetes-admin@kubernetes"
NAMESPACE = "ab3d78a5-5f46-463c-a262-59cfb338b2cd"
NODE = "precision-3680"
ROLES = {
    "cu": re.compile(r"^cran-srsran-cu-[a-z0-9-]+$"),
    "du": re.compile(r"^cran-srsran-du-[a-z0-9-]+$"),
    "amf": re.compile(r"^open5gs-0089280954-amf-[a-z0-9-]+$"),
}
PROJECTION = (
    '{range .items[*]}{.metadata.name}{"\\t"}{.spec.nodeName}{"\\t"}'
    '{range .status.containerStatuses[*]}'
    '{.name}{"|"}{.ready}{"|"}{.restartCount}{"|"}'
    '{.lastState.terminated.reason}{"|"}'
    '{.lastState.terminated.exitCode}{"|"}'
    '{.lastState.terminated.finishedAt}{";"}'
    '{end}{"\\n"}{end}'
)


def parse_time(value):
    if not isinstance(value, str):
        return None
    try:
        result = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return result.astimezone(timezone.utc) if result.tzinfo else None
    except ValueError:
        return None


def boot_time_from_proc(text):
    if not isinstance(text, str):
        raise ValueError('invalid proc stat')
    candidates = re.findall(r'^btime ([0-9]+)$', text, re.MULTILINE)
    if len(candidates) != 1:
        raise ValueError('missing or ambiguous btime')
    seconds = int(candidates[0]); now = time.time()
    if seconds < 1_600_000_000 or seconds > now + 5:
        raise ValueError('invalid boot epoch')
    return datetime.fromtimestamp(seconds, timezone.utc)


def _int(value):
    if not isinstance(value, (str, int)) or not str(value).isdigit():
        return None
    return int(value)


def parse_projection(raw):
    """Keep only expected roles/containers. Ambiguity is reported, not resolved by guess."""
    if not isinstance(raw, str) or len(raw.encode()) > 65536:
        raise ValueError('invalid or oversized Kubernetes projection')
    found = {}
    for line in raw.splitlines():
        if not line.strip():
            continue
        parts = line.split('\t')
        if len(parts) != 3:
            raise ValueError('malformed pod projection')
        pod, node, statuses = parts
        matches = [role for role, pattern in ROLES.items() if pattern.fullmatch(pod)]
        if not matches:
            continue
        role = matches[0]
        if role in found:
            raise ValueError('ambiguous multiple pods for role: ' + role)
        if node != NODE:
            raise ValueError('unexpected host for ' + role)
        candidates = [chunk.split('|') for chunk in statuses.split(';') if chunk]
        # AMF has an Istio sidecar; require exactly the application container.
        wanted = 'open5gs-0089280954-amf' if role == 'amf' else role
        matches_c = [x for x in candidates if len(x) == 6 and x[0] == wanted]
        if len(matches_c) != 1:
            raise ValueError('missing or ambiguous app container: ' + role)
        x = matches_c[0]
        if x[1] not in {'true','false'} or _int(x[2]) is None:
            raise ValueError('invalid readiness/restart data: ' + role)
        # No termination information can be normal for a running service.
        has_termination = any(x[i] for i in (3, 4, 5))
        if has_termination and (not x[3] or _int(x[4]) is None or parse_time(x[5]) is None):
            raise ValueError('incomplete termination data: ' + role)
        found[role] = {
            'pod_role': role,
            'currently_ready': x[1] == 'true',
            'restart_count': int(x[2]),
            'last_termination_reason': x[3] or None,
            'last_exit_code': _int(x[4]) if has_termination else None,
            'last_terminated_utc': x[5] if has_termination else None,
        }
    return found


def assess(snapshot):
    if not isinstance(snapshot, dict) or snapshot.get('schema') != 1:
        raise ValueError('invalid snapshot schema')
    if snapshot.get('node') != NODE or snapshot.get('namespace') != NAMESPACE:
        raise ValueError('snapshot belongs to unexpected cluster scope')
    boot = parse_time(snapshot.get('boot_at_utc'))
    if boot is None:
        raise ValueError('no valid boot timestamp')
    roles = snapshot.get('roles')
    if not isinstance(roles, dict):
        raise ValueError('invalid roles')
    recognized = {}
    associated = []
    for role in ROLES:
        item = roles.get(role)
        if not isinstance(item, dict) or item.get('pod_role') != role:
            recognized[role] = {'status': 'UNKNOWN_MISSING_ROLE_EVIDENCE'}
            continue
        ready = item.get('currently_ready')
        count = item.get('restart_count')
        if not isinstance(ready, bool) or type(count) is not int or count < 0:
            recognized[role] = {'status': 'UNKNOWN_INVALID_ROLE_EVIDENCE'}
            continue
        reason = item.get('last_termination_reason')
        code = item.get('last_exit_code')
        end = parse_time(item.get('last_terminated_utc'))
        if code is not None and (type(code) is not int or code < 0 or code > 255):
            recognized[role] = {'status': 'UNKNOWN_INVALID_EXIT_CODE'}
            continue
        delta = round((end - boot).total_seconds(), 3) if end else None
        near = count > 0 and delta is not None and 0 <= delta <= 300
        if near:
            associated.append(role)
        status = ('POST_BOOT_TERMINATION_OBSERVED' if near else
                  'HISTORICAL_TERMINATION_OTHER_WINDOW' if end else
                  'NO_LAST_TERMINATION_RETAINED')
        recognized[role] = {
            'status': status,
            'ready_now': ready,
            'restart_count': count,
            'last_termination_reason': reason,
            'exit_code': code,
            'last_termination_utc': item.get('last_terminated_utc'),
            'seconds_after_boot': delta,
            'exit_cause': 'UNKNOWN_NOT_INTERPRETED_FROM_EXIT_CODE' if code is not None else 'UNKNOWN',
            'qualified_live_5g_fault': False,
        }
    shared = len(associated) >= 2
    result = {
        'schema': 1,
        'mode': 'DELL_READ_ONLY_HISTORICAL_INCIDENT_CORRELATION',
        'node': NODE,
        'namespace': NAMESPACE,
        'boot_at_utc': boot.isoformat(),
        'host_reboot_event': 'OBSERVED_FROM_HOST_BOOT_TIMESTAMP',
        'scenario_assessments': recognized,
        'temporally_associated_roles': associated,
        'incident_classification': ('MULTI_COMPONENT_POST_BOOT_TERMINATION_CLUSTER' if shared else
                                    'SINGLE_COMPONENT_POST_BOOT_TERMINATION' if associated else
                                    'INSUFFICIENT_POST_BOOT_TERMINATION_EVIDENCE'),
        'shared_host_event_candidate': shared,
        'host_reboot_cause': 'UNKNOWN',
        'individual_process_exit_causes': 'UNKNOWN_NOT_PROVEN',
        'causality': 'TEMPORAL_ASSOCIATION_ONLY_NOT_PROVEN' if shared else 'NOT_ESTABLISHED',
        'recovery_observation': ('ALL_THREE_READY_AT_SNAPSHOT' if len(recognized)==3 and
                                 all(x.get('ready_now') is True for x in recognized.values()) else
                                 'NOT_ALL_COMPONENTS_VERIFIED_READY'),
        'native_f1ap_ngap_nas_procedures_verified': False,
        'real_5g_fault_root_cause_qualified': False,
        'autonomous_recovery': 'DISABLED',
        'live_mutations': 0,
        'note': ('This assesses retained Kubernetes termination data around a host reboot. '
                 'It does not explain the host restart or prove that any exit code identifies '
                 'the application root cause. Historical failures are not current alarms.'),
    }
    return result


def _run(args, timeout=12, limit=65536):
    try:
        r = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError('read-only query unavailable: ' + type(exc).__name__) from None
    if r.returncode or len(r.stdout) > limit:
        raise RuntimeError('read-only query failed or oversized')
    return r.stdout.decode('utf-8', 'replace')


def live_snapshot():
    if os.geteuid() == 0:
        raise RuntimeError('run as normal Dell user, not root')
    if _run(['kubectl', 'config', 'current-context'], limit=1024).strip() != CONTEXT:
        raise RuntimeError('wrong Kubernetes context')
    # boot time and workload evidence from separate local sources. No shell execution.
    boot = boot_time_from_proc(Path('/proc/stat').read_text(encoding='utf-8'))
    raw = _run(['kubectl', 'get', 'pods', '-n', NAMESPACE, '-o', 'jsonpath=' + PROJECTION])
    return {'schema': 1, 'node': NODE, 'namespace': NAMESPACE,
            'boot_at_utc': boot.isoformat(), 'roles': parse_projection(raw)}


def save_report(report):
    root = Path(__file__).resolve().parents[2]
    directory = root / 'evidence' / 'layer3-six-scenarios'
    if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
        raise RuntimeError('unsafe evidence directory')
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    name = 'post-reboot-incident-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S') + f'-{time.time_ns()}.json'
    path = directory / name
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as fp:
        json.dump(report, fp, indent=2, sort_keys=True)
        fp.write('\n'); fp.flush(); os.fsync(fp.fileno())
    return str(path)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument('--live-once', action='store_true')
    group.add_argument('--analyze-snapshot', metavar='JSON_FILE')
    p.add_argument('--save', action='store_true')
    args = p.parse_args(argv)
    try:
        if args.live_once:
            snapshot = live_snapshot()
            mode = 'LIVE_KUBERNETES_AND_HOST_READ_ONLY'
        else:
            path = Path(args.analyze_snapshot)
            if not path.is_file() or path.is_symlink() or path.stat().st_size > 65536:
                raise ValueError('snapshot file unsafe or oversized')
            snapshot = json.loads(path.read_text(encoding='utf-8'))
            mode = 'USER_SUPPLIED_SNAPSHOT_NOT_AUTHENTICATED'
        report = assess(snapshot)
        report['input_provenance'] = mode
        if args.save:
            report['report_path'] = save_report(report)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except (ValueError, RuntimeError, OSError, json.JSONDecodeError) as e:
        print('UNAVAILABLE: ' + str(e), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
