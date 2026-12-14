"""L3-R38: opt-in READ-ONLY Layer-3 telemetry overlay for Dell.

Joins the already reconciled R37 *classification* to an existing native
assurance `--inspect-once` snapshot. Never writes the assurance journal,
changes an alarm/incident, authenticates an unobserved protocol exchange,
or installs/schedules a periodic observer.
"""
from __future__ import annotations
import argparse
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import time

SCHEMA = 'l3-r38-readonly-telemetry-overlay-v1'
SOURCE_SCHEMA = 'l3-r37-compatibility-reconciliation-v1'
ROLES = ('cu', 'du', 'amf')
MAX_AGE_SEC = 120
MAX_OVERLAY_SKEW = 90

class EvidenceUnavailable(RuntimeError):
    pass


def _expected(reconciliation):
    if not isinstance(reconciliation, dict):
        raise EvidenceUnavailable('R37 report unavailable')
    exact = {
        'schema': SOURCE_SCHEMA,
        'status': 'READ_ONLY_RECONCILED',
        'source_integrity': 'PINNED_51_FILES_PASS',
        'governance': 'OBSERVE_ONLY',
        'executor': 'DISABLED',
        'historical_isolated_validation': 'HISTORICAL_ISOLATED_ONLY',
        'current_procedure_authentication': 'NOT_ESTABLISHED',
        'runtime_f1ap_ngap': 'PENDING_EXISTING_PCAP_DECODE',
        'journal_writes': 0,
        'kubernetes_mutations': 0,
        'six_scenario_inventory_count': 6,
        'pod_name_agreement_pre_post': True,
        'uid_and_image_stable_pre_post': True,
    }
    for field, value in exact.items():
        got = reconciliation.get(field)
        if type(got) is not type(value) or got != value:
            raise EvidenceUnavailable('Unreviewed R37 evidence or governance')
    assessment = reconciliation.get('marker_assessment')
    if not isinstance(assessment, dict):
        raise EvidenceUnavailable('Marker assessment missing')
    for key in ('native_protocol_setup_verified', 'fresh_failure_evidence_qualified'):
        if assessment.get(key) is not False:
            raise EvidenceUnavailable('Heuristic incorrectly promoted')
    identities = reconciliation.get('current_pod_identity')
    if not isinstance(identities,dict) or set(identities)!=set(ROLES):
        raise EvidenceUnavailable('Complete role identity set missing')
    result = {}
    for role in ROLES:
        item=identities[role]
        if not isinstance(item,dict) or any(not isinstance(item.get(k),str) or not item[k]
            for k in ('pod_name','pod_uid','image_id')):
            raise EvidenceUnavailable('Invalid role identity')
        result[role] = (item['pod_name'],item['pod_uid'])
    if len(set(result.values())) != len(ROLES):
        raise EvidenceUnavailable('Duplicate identity')
    return result


def _stamp(x):
    return type(x) in (int,float) and math.isfinite(x) and x>0


def compose(collector, reconciliation, *, now=None):
    """Pure deterministic gate: no source accesses, journal, API or disk writes.

    Result never asserts F1/NG setup, generates policy events, or copies source
    telemetry. Presence of current role identity is required to bind evidence.
    """
    expected = _expected(reconciliation)
    if not isinstance(collector,dict):
        raise EvidenceUnavailable('Native assurance telemetry missing')
    current = time.time() if now is None else now
    if not _stamp(current):
        raise EvidenceUnavailable('Invalid audit time')
    kube = collector.get('kubernetes')
    if not isinstance(kube,dict):
        raise EvidenceUnavailable('Native Kubernetes evidence missing')
    observed_at = collector.get('observed_at')
    pod_at = kube.get('observed_at')
    result = {
        'schema':SCHEMA,
        'status':'INCONCLUSIVE',
        'provenance':'R37_RECONCILED_PLUS_EXISTING_COLLECTOR_INSPECTION',
        'evidence_bound_to_collector':False,
        'transport_readiness':reconciliation.get('transport_readiness','UNKNOWN'),
        'f1ap_setup':'NOT_AUTHENTICATED',
        'ngap_setup':'NOT_AUTHENTICATED',
        'nas_registration':'NOT_AUTHENTICATED',
        'historical_ci':'HISTORICAL_ISOLATED_ONLY',
        'marker_evidence':'HEURISTIC_ONLY_NOT_PROCEDURE_PROOF',
        'alarms_emitted':0,
        'incidents_modified':0,
        'journal_writes':0,
        'recovery_executor':'DISABLED',
        'kubernetes_mutations':0,
        'scheduled_collection_changed':False,
        'privacy':'NO_RAW_LOGS_PACKETS_POD_IDENTITIES_OR_SUBSCRIBER_VALUES',
    }
    if not _stamp(observed_at) or not _stamp(pod_at):
        result['reason']='COLLECTOR_TIMESTAMP_UNAVAILABLE'
        return result
    if (not 0 <= current-observed_at <= MAX_AGE_SEC
        or not 0 <= current-pod_at <= MAX_AGE_SEC
        or abs(observed_at-pod_at)>MAX_OVERLAY_SKEW):
        result['reason']='COLLECTOR_TIMESTAMP_STALE_OR_UNCORRELATED'
        return result
    if kube.get('provenance')!='LIVE' or kube.get('truncated') is not False:
        result['reason']='COLLECTOR_KUBERNETES_NOT_COMPLETE'
        return result
    items=kube.get('value')
    if not isinstance(items,list) or len(items)>256:
        result['reason']='COLLECTOR_POD_INVENTORY_NOT_BOUNDED'
        return result
    names={}
    for item in items:
        if not isinstance(item,dict):
            result['reason']='COLLECTOR_POD_RECORD_INVALID'
            return result
        name, uid = item.get('name'), item.get('uid')
        if not isinstance(name,str) or not isinstance(uid,str) or not name or not uid:
            result['reason']='COLLECTOR_POD_IDENTITY_INVALID'
            return result
        if name in names:
            result['reason']='COLLECTOR_POD_NAME_AMBIGUOUS'
            return result
        names[name] = uid
    for role,(name,uid) in expected.items():
        if name not in names:
            result['reason']='COLLECTOR_ROLE_IDENTITY_NOT_IN_ACTIVE_SCOPE'
            return result
        if names[name]!=uid:
            result['reason']='COLLECTOR_ROLE_UID_MISMATCH'
            return result
    result['status']='READ_ONLY_TELEMETRY_OVERLAY_BOUND'
    result['reason']='ROLE_NAME_UID_BOUND;_PROCEDURE_AUTHENTICATION_STILL_PENDING'
    result['evidence_bound_to_collector']=True
    return result


def _json_child(cmd, root, timeout=85):
    try:
        p=subprocess.run(cmd,cwd=root,stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                         check=False,timeout=timeout,env={**os.environ,
                            'PYTHONDONTWRITEBYTECODE':'1',
                            'PYTHONPATH':str(root/'scripts')+os.pathsep+str(root)
                                +(os.pathsep+os.environ['PYTHONPATH'] if os.environ.get('PYTHONPATH') else '')})
    except (OSError,subprocess.TimeoutExpired):
        raise EvidenceUnavailable('Bounded read-only source unavailable') from None
    if p.returncode!=0 or len(p.stdout)>4*1024*1024:
        raise EvidenceUnavailable('Bounded read-only source unavailable')
    try:return json.loads(p.stdout.decode('utf-8'))
    except (UnicodeError,json.JSONDecodeError):
        raise EvidenceUnavailable('Collector read-only JSON unavailable') from None


def inspect_live(root):
    """Explicit opt-in; CLI inspection may obtain its existing collection lock.

    R37 internally uses read-only kubectl log tails and governance SELECT.
    Existing assurance CLI --inspect-once may read monitored APIs and touch its
    collection-lock metadata, but does not persist telemetry or generate alarms.
    """
    r37=root/'scripts/assurance/l3_r37_protocol_reconcile.py'
    cli=root/'scripts/assurance/cli.py'
    if r37.is_symlink() or not r37.is_file() or cli.is_symlink() or not cli.is_file():
        raise EvidenceUnavailable('Required read-only Dell modules unavailable')
    # Execute the reviewed existing entrypoints; no shell, no arbitrary commands.
    x = _json_child([sys.executable,'-B','-m','scripts.assurance.cli','--inspect-once'],root)
    r = _json_child([sys.executable,'-B','-c',
       'import json; from scripts.assurance.l3_r37_protocol_reconcile import run_live; print(json.dumps(run_live()))'],root)
    return compose(x,r)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--self-test',action='store_true')
    mode.add_argument('--dry-run',action='store_true')
    mode.add_argument('--inspect-live-readonly',action='store_true')
    p.add_argument('--repo',type=Path,default=Path.cwd())
    a=p.parse_args(argv)
    if a.self_test:
        import unittest
        test = Path(__file__).resolve().parents[2]/'tests/test_l3_r38_protocol_telemetry_overlay.py'
        if not test.is_file():
            print('L3_R38=BLOCKED: offline test module missing',file=sys.stderr);return 2
        suite=unittest.defaultTestLoader.discover(str(test.parent),pattern=test.name)
        result=unittest.TextTestRunner(stream=sys.stdout,verbosity=0).run(suite)
        if not result.wasSuccessful() or result.testsRun!=12:return 1
        print('L3_R38_OFFLINE_CONTRACTS=PASS (12 cases); NO LIVE SOURCE ACCESS')
        return 0
    root=a.repo.resolve()
    if a.dry_run:
        print('L3_R38_PREVIEW=READ_ONLY; no collector, Kubernetes or journal access')
        print('L3_R38_MODE=EXPLICIT_OPT_IN_ONLY; no scheduler, alarms, recovery or code changes')
        return 0
    if root!=Path.cwd().resolve() or not (root/'.git').is_dir():
        print('L3_R38=BLOCKED: run from Dell repository root',file=sys.stderr);return 2
    try:
        print(json.dumps(inspect_live(root),sort_keys=True,indent=2))
        print('L3_R38_READONLY_COLLECTOR_OVERLAY=COMPLETE')
    except EvidenceUnavailable:
        print('L3_R38=UNAVAILABLE: cannot qualify combined source evidence; no live alarm decision',file=sys.stderr)
        return 2
    return 0

if __name__=='__main__':
    raise SystemExit(main())
