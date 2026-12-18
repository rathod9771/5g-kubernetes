#!/usr/bin/env python3
"""Classify historical srsRAN startup parser failures, WITHOUT changing live alarms.

Requires a timestamped native start log, a matching native parser error, and a
Kubernetes last-termination timestamp for a specific CU/DU container. Classifies
an observed *immediate application failure mechanism*, NOT the upstream origin
of an empty peer IP, a current outage, or a standardized 3GPP Cause IE.

Usage:
  python3 -B -m scripts.assurance.native_startup_history --replay-dec03
  python3 -B -m scripts.assurance.native_startup_history --live-once [--save]

The live path executes only bounded kubectl GET and logs --previous. No shell,
Kubernetes writes, service operations, sudo, packet capture or auto-recovery.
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

from . import post_reboot_incident as history
from .research_faults import Sample, _choose_cause

MAX_LOG_BYTES = 32768
MAX_LINES = 180
WINDOW_BOOT_SECONDS = 300
WINDOW_EXIT_SECONDS = 30
WINDOW_PAIR_SECONDS = 12

SPEC = {
    'cu': {
        'start': re.compile(r'^C-RAN CU starting: POD_IP=(\S+) AMF_IP=(\S*)$'),
        'error': 'INI was not able to parse cu_cp.amf.addr.++',
        'code': 'CU_CONFIG', 'scenario': 'cu_failure', 'peer': 'AMF_IP',
    },
    'du': {
        'start': re.compile(r'^C-RAN DU starting: POD_IP=(\S+) CU_IP=(\S*)$'),
        'error': 'INI was not able to parse f1ap.cu_cp_addr.++',
        'code': 'DU_CONFIG', 'scenario': 'du_failure', 'peer': 'CU_IP',
    },
}
LOG_PATTERN = re.compile(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))\s+(.+)$')


def _events(log: str, role: str):
    """Sanitize raw previous logs to allowlisted marker timestamps ONLY."""
    if role not in SPEC:
        raise ValueError('unsupported application role')
    if not isinstance(log, str) or len(log.encode('utf-8')) > MAX_LOG_BYTES:
        raise ValueError('unsafe log size')
    lines = log.splitlines()
    if len(lines) > MAX_LINES:
        raise ValueError('log line limit exceeded')
    cfg = SPEC[role]
    starts = []; errors = []
    for line in lines:
        mat = LOG_PATTERN.fullmatch(line.strip())
        if not mat:
            continue
        timestamp = history.parse_time(mat.group(1))
        if timestamp is None:
            continue
        body = mat.group(2).strip()
        st = cfg['start'].fullmatch(body)
        if st:
            # Never copy POD_IP/peer value into the report. Only a missing peer flag.
            starts.append((timestamp, not bool(st.group(2))))
        if body == cfg['error']:
            errors.append(timestamp)
    return starts, errors


def classify(role: str, log: str | None, record: dict, boot_at: str, *, origin: str):
    """Historical classification, no claims about present readiness or 3GPP IE."""
    if role not in SPEC or origin not in ('LIVE_READ_ONLY', 'USER_SUPPLIED_TRANSCRIPT_REPLAY'):
        raise ValueError('unsupported role or evidence origin')
    if not isinstance(record, dict) or record.get('pod_role') != role:
        raise ValueError('role mismatch')
    boot = history.parse_time(boot_at)
    if boot is None:
        raise ValueError('invalid boot timestamp')
    ready = record.get('currently_ready')
    restarts = record.get('restart_count')
    if type(ready) is not bool or type(restarts) is not int or restarts < 0:
        raise ValueError('invalid readiness or restart metadata')
    end = history.parse_time(record.get('last_terminated_utc'))
    exit_code = record.get('last_exit_code')
    if exit_code is not None and (type(exit_code) is not int or not 0 <= exit_code <= 255):
        raise ValueError('invalid exit code')
    base = {
        'role': role, 'scenario': SPEC[role]['scenario'],
        'current_readiness_from_kubernetes': ready,
        'reported_restart_count': restarts,
        'last_exit_code_observed': exit_code,
        'last_exit_reason_observed': (record.get('last_termination_reason')
                                      if record.get('last_termination_reason') in
                                      ('Error','Unknown','OOMKilled','Completed','ContainerCannotRun','StartError')
                                      else 'OTHER_OR_UNAVAILABLE'),
        'last_termination_utc': end.isoformat() if end else None,
        'historical_not_current_alarm': True,
        'native_3gpp_cause_ie_observed': False,
        'standardized_3gpp_cause': None,
        'native_root_cause_proven': False,
        'recovery_action': 'DISABLED',
        'input_origin': origin,
        'classification': 'UNQUALIFIED_INCOMPLETE_EVIDENCE',
        'immediate_failure_mechanism': 'UNKNOWN',
        'upstream_peer_resolution_cause': 'UNKNOWN',
        'original_layer3_code': None,
        'corroboration': 'NOT_ESTABLISHED',
    }
    if end is None or restarts == 0 or not 0 <= (end - boot).total_seconds() <= WINDOW_BOOT_SECONDS:
        base['classification'] = 'NO_RETAINED_POST_BOOT_TERMINATION'
        return base
    if log is None:
        base['classification'] = 'PREVIOUS_LOG_UNAVAILABLE'
        return base
    starts, errors = _events(log, role)
    if len(starts) != 1 or len(errors) != 1:
        base['classification'] = ('AMBIGUOUS_OR_MISSING_NATIVE_MARKERS' if starts or errors
                                  else 'NO_NATIVE_CONFIG_ERROR_SIGNATURE')
        return base
    start_at, peer_empty = starts[0]
    error_at = errors[0]
    if not (boot <= start_at <= error_at and
            (error_at - start_at).total_seconds() <= WINDOW_PAIR_SECONDS and
            -2 <= (end - error_at).total_seconds() <= WINDOW_EXIT_SECONDS):
        base['classification'] = 'EVENT_TIME_MISMATCH_NOT_CORROBORATED'
        return base
    if not peer_empty:
        base['classification'] = 'NONEMPTY_PEER_PARSER_FAILURE_DIFFERENT_CAUSE'
        return base
    # Re-use the original six-scenario priority instead of inventing new alarm codes.
    signal_name = 'cu_config_failure' if role == 'cu' else 'du_config_failure'
    original_code = _choose_cause({signal_name: Sample(True, 'host', error_at.timestamp())},
                                  SPEC[role]['scenario'])[0]
    if original_code != SPEC[role]['code']:
        raise RuntimeError('Original Layer 3 diagnostic priority changed')
    base.update({
        'classification': 'NATIVE_STARTUP_EMPTY_PEER_PARSE_FAILURE_CORROBORATED',
        'immediate_failure_mechanism': 'EMPTY_PEER_ADDRESS_CAUSED_CONFIGURATION_PARSE_REJECTION',
        'empty_peer_variable': SPEC[role]['peer'],
        'original_layer3_code': original_code,
        'corroboration': 'MATCHED_NATIVE_START_AND_PARSE_LOG_PLUS_K8S_TERMINATION_TIME',
        'native_failure_mechanism_observed': True,
        'native_root_cause_proven': False,
        'native_event_utc': error_at.isoformat(),
    })
    return base


def report(boot_at: str, roles: dict, logs: dict, *, origin: str):
    if not isinstance(roles, dict) or not isinstance(logs, dict):
        raise ValueError('invalid evidence')
    boot = history.parse_time(boot_at)
    if boot is None:
        raise ValueError('invalid boot time')
    records = {}
    for name in SPEC:
        if name not in roles:
            records[name] = {'role':name, 'scenario':SPEC[name]['scenario'],
                             'classification':'ROLE_METADATA_UNAVAILABLE',
                             'native_3gpp_cause_ie_observed':False,
                             'original_layer3_code':None,
                             'historical_not_current_alarm':True,
                             'recovery_action':'DISABLED'}
        else:
            records[name] = classify(name, logs.get(name), roles[name], boot_at, origin=origin)
    return {
        'schema': 1, 'mode': 'DELL_HISTORICAL_NATIVE_STARTUP_DIAGNOSIS',
        'input_origin': origin,
        'boot_at_utc': boot.isoformat(),
        'scenarios': records,
        'confirmed_application_failure_mechanisms': sum(
            x['classification'] == 'NATIVE_STARTUP_EMPTY_PEER_PARSE_FAILURE_CORROBORATED'
            for x in records.values()),
        'what_is_confirmed': 'ONLY_HISTORICAL_CU_DU_CONFIG_PARSE_MECHANISMS_WHEN_MATCHED',
        'shared_upstream_cause': 'UNKNOWN',
        'host_reboot_cause': 'UNKNOWN',
        'native_5g_signaling_cause_ie_verified': False,
        'native_six_scenario_root_causes_qualified': 0,
        'historical_findings_do_not_trigger_live_alarms': True,
        'live_kubernetes_mutations': 0,
        'autonomous_recovery': 'DISABLED',
        'raw_logs_or_subscriber_data_retained': False,
    }


def demo_real_evidence():
    """Redacted USER-SUPPLIED Dec 3 transcript replay, not independent live proof."""
    boot = '2026-12-03T07:54:27+00:00'
    roles = {
        'cu': {'pod_role':'cu','currently_ready':True,'restart_count':2,
               'last_termination_reason':'Error','last_exit_code':110,
               'last_terminated_utc':'2026-12-03T07:55:04Z'},
        'du': {'pod_role':'du','currently_ready':True,'restart_count':2,
               'last_termination_reason':'Error','last_exit_code':110,
               'last_terminated_utc':'2026-12-03T07:55:07Z'},
    }
    logs = {
        'cu': ('2026-12-03T13:25:04.744368365+05:30 C-RAN CU starting: POD_IP=10.244.0.136 AMF_IP=\n'
               '2026-12-03T13:25:04.765916396+05:30 INI was not able to parse cu_cp.amf.addr.++\n'),
        'du': ('2026-12-03T13:25:07.559880163+05:30 C-RAN DU starting: POD_IP=10.244.0.150 CU_IP=\n'
               '2026-12-03T13:25:07.638716793+05:30 INI was not able to parse f1ap.cu_cp_addr.++\n'),
    }
    return report(boot, roles, logs, origin='USER_SUPPLIED_TRANSCRIPT_REPLAY')


def _pod_names():
    # Another bounded read-only lookup; fails closed on zero/multiple exact matches.
    raw = history._run(['kubectl', 'get', 'pods', '-n', history.NAMESPACE,
                        '-o', 'jsonpath={range .items[*]}{.metadata.name}{"\\n"}{end}'])
    names = raw.splitlines()
    selected = {}
    for role in SPEC:
        matches = [name for name in names if history.ROLES[role].fullmatch(name)]
        if len(matches) != 1:
            raise RuntimeError('cannot uniquely resolve ' + role + ' pod')
        selected[role] = matches[0]
    return selected


def live_once():
    """Read only logs --previous, plus existing guarded Kubernetes snapshot."""
    if os.geteuid() == 0:
        raise RuntimeError('refusing root execution')
    snapshot = history.live_snapshot()  # checks current-context, namespace and node
    names = _pod_names()
    logs = {}
    for role in SPEC:
        name = names[role]
        try:
            logs[role] = history._run(
                ['kubectl', 'logs', '-n', history.NAMESPACE, name, '-c', role,
                 '--previous', '--timestamps', '--tail=160', '--limit-bytes=32768'],
                timeout=12, limit=MAX_LOG_BYTES)
        except RuntimeError:
            logs[role] = None   # prior log unavailability must never become 'healthy'
    result = report(snapshot['boot_at_utc'], snapshot['roles'], logs, origin='LIVE_READ_ONLY')
    result['node'] = history.NODE
    result['namespace'] = history.NAMESPACE
    return result


def save_report(result):
    # Retain only sanitized classifications in a new owner-only report.
    root = Path(__file__).resolve().parents[2]
    directory = root / 'evidence' / 'layer3-six-scenarios'
    if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
        raise RuntimeError('unsafe evidence directory')
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    name = 'native-startup-history-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S') + f'-{time.time_ns()}.json'
    path = directory / name
    fd = os.open(path, os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump(result, f, sort_keys=True, indent=2)
        f.write('\n'); f.flush(); os.fsync(f.fileno())
    return str(path)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument('--replay-dec03', action='store_true')
    g.add_argument('--live-once', action='store_true')
    p.add_argument('--save', action='store_true')
    args = p.parse_args(argv)
    try:
        result = demo_real_evidence() if args.replay_dec03 else live_once()
        if args.save:
            result['report_path'] = save_report(result)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        print(json.dumps({'status':'UNAVAILABLE', 'error_type':type(exc).__name__,
                          'live_kubernetes_mutations':0, 'autonomous_recovery':'DISABLED'}),
              file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
