"""Dell-only bounded, read-only protocol marker bridge for six fault hypotheses.

Reuses the existing non-H-CRAN marker definitions from
scripts/layer3/local_protocol_observer.py. Does NOT decode SCTP, F1AP, NGAP,
or NAS PDUs; counts are heuristic and not registration or setup proof.

Reads only the pinned Dell CU / DU log tails and the pinned Open5GS AMF
container's recent log tail, plus the existing read-only Kubernetes/SCTP
observer. No new workloads, namespaces, VM, Git branch, fault injection,
production executor, or Kubernetes mutations. No raw subscriber/log content is
emitted or retained.

Usage (from /home/administrator/rajdeep/dell-fresh-installer):
    python3 -B -m scripts.assurance.native_protocol_bridge --once
    python3 -B -m scripts.assurance.native_protocol_bridge --patch-audit
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time

from .dell_fault_workbench import characterize
from .native_dell_observer import (
    EXPECTED_CONTEXT, NS, TARGETS, EvidenceUnavailable,
    ReadOnlyKubectl, _read_inventory, collect,
)

REPO = Path('/home/administrator/rajdeep/dell-fresh-installer')
MAX_LOG_BYTES = 65536
MAX_PATCH_BYTES = 1048576
MAX_PATCH_COUNT = 32
# No dynamic command, shell, user input, Kubernetes API writes, or log output.
LOG_CONFIG = {
    'cu': ('cu', '/tmp/cu.log'),
    'du': ('du', '/tmp/du.log'),
    'amf': ('open5gs-0089280954-amf', None),
}


class BridgeUnavailable(RuntimeError):
    """A read-only query could not be completed or safely evaluated."""


def _command(component: str, pod: str) -> list[str]:
    """Exactly three reviewed read commands; no caller-supplied command parts."""
    if component not in LOG_CONFIG or not isinstance(pod, str):
        raise BridgeUnavailable('Unknown component')
    prefix, container = TARGETS[component]
    if not re.fullmatch(re.escape(prefix) + r'[a-z0-9-]{1,64}', pod):
        raise BridgeUnavailable('Unrecognized workload name')
    common = ['kubectl', '--request-timeout=5s']
    if component in ('cu', 'du'):
        return [*common, 'exec', '-n', NS, pod, '-c', container,
                '--', 'tail', '-c', str(MAX_LOG_BYTES), LOG_CONFIG[component][1]]
    return [*common, 'logs', '-n', NS, pod, '-c', container,
            '--since=120s', '--tail=300', '--limit-bytes='+str(MAX_LOG_BYTES),
            '--timestamps=true']


def _bounded_run(args: list[str], *, runner=subprocess.run) -> bytes | None:
    """Bounded stdout; never expose stderr or raw stdout in diagnostics."""
    try:
        result = runner(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                        stdin=subprocess.DEVNULL, timeout=18, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0 or len(result.stdout) > MAX_LOG_BYTES:
        return None
    return result.stdout


def marker_counts(raw: bytes | None) -> dict:
    """Aggregate only pre-existing allowlisted marker names; never output lines.

    A marker's presence is *not* proof of current setup state or an authenticated
    NAS outcome. A missing marker never means a failed protocol procedure.
    """
    from scripts.layer3.local_protocol_observer import PATTERNS
    if raw is None:
        return {'availability':'UNAVAILABLE', 'bytes_read':0,
                'marker_counts':{name:0 for name in sorted(PATTERNS)}}
    if not isinstance(raw, bytes) or len(raw) > MAX_LOG_BYTES:
        raise BridgeUnavailable('Log input is not bounded')
    text = raw.decode('utf-8', errors='replace')
    # Literal pattern definitions are controlled by the existing local observer.
    counts = {name:min(len(pattern.findall(text)), 10000)
              for name, pattern in sorted(PATTERNS.items())}
    return {'availability':'READABLE', 'bytes_read':len(raw),
            'marker_counts':counts}


def summarize_protocol(samples: dict[str,dict]) -> dict:
    """No historical log marker is promoted to a fresh diagnosis."""
    def total(names):
        return sum(sum(sample.get('marker_counts',{}).get(name,0) for name in names)
                   for sample in samples.values())
    f1 = ('f1ap_f1_setup_request','f1ap_f1_setup_response','f1ap_f1_setup_failure')
    ng = ('ngap_ng_setup_request','ngap_ng_setup_response','ngap_ng_setup_failure')
    nas = ('registration_request','registration_accept')
    def disposition(keys):
        return ('HEURISTIC_MARKER_ONLY_NOT_TRANSACTION_VERIFIED' if total(keys)
                else 'UNKNOWN_NO_MATCHING_MARKER_IN_BOUNDED_SAMPLE')
    return {'f1_setup':disposition(f1), 'ng_setup':disposition(ng),
            'nas_registration':disposition(nas),
            'native_protocol_setup_verified':False,
            'nas_registration_verified':False,
            'fresh_failure_evidence_qualified':False,
            'raw_logs_retained':False}


def inspect_live(*, reader=None, capture=None, clock=time.time) -> dict:
    """Evaluate six native transport/readiness conditions + historical markers.

    Log markers from different pods are not treated as independent evidence of
    protocol completion, and never alter existing six-scenario alarm inputs.
    """
    reader = reader if reader is not None else ReadOnlyKubectl()
    try:
        context = reader.run('config', 'current-context').strip()
    except (EvidenceUnavailable, ValueError) as exc:
        raise BridgeUnavailable('Dell Kubernetes context not readable') from None
    if context != EXPECTED_CONTEXT:
        raise BridgeUnavailable('Wrong Kubernetes context')
    payload = collect(reader)
    result = characterize(payload, at=clock())
    pods = _read_inventory(reader)
    samples = {}
    for component in ('cu','du','amf'):
        pod = pods.get(component)
        if pod is None:
            raw = None
        else:
            cmd = _command(component, pod['metadata']['name'])
            raw = capture(cmd) if capture is not None else _bounded_run(cmd)
        samples[component] = marker_counts(raw)
    summary = summarize_protocol(samples)
    return {
        'mode':'DELL_READ_ONLY_NATIVE_PROTOCOL_MARKER_AUDIT',
        'status':('COMPLETE' if all(x['availability']=='READABLE' for x in samples.values())
                  else 'COMPLETE_WITH_LOG_GAPS'),
        'transport_readiness':result['transport_readiness'],
        'six_scenarios':result['scenarios'],
        'protocol_sources':samples,
        'protocol_assessment':summary,
        'observability':('WARNING_LOG_LEVEL_CAN_HIDE_INFO_EVENTS'),
        'fault_injection':'NOT_EXECUTED',
        'native_recovery':'NOT_QUALIFIED',
        'recovery_executor':'DISABLED',
        'live_mutations':0,
    }


def patch_audit(repo: Path=REPO) -> dict:
    """Inventory patch *source*, not installed runtime instrumentation."""
    root = repo/'scripts'/'layer3'/'native_hooks'
    if not root.is_dir():
        raise BridgeUnavailable('Native hooks directory missing')
    patches = sorted(root.glob('*.patch'))
    if not patches or len(patches)>MAX_PATCH_COUNT:
        raise BridgeUnavailable('Patch count unavailable or excessive')
    result=[]
    for path in patches:
        if path.is_symlink() or path.stat().st_size > MAX_PATCH_BYTES:
            raise BridgeUnavailable('Unexpected patch file')
        raw=path.read_bytes()
        targets=re.findall(r'^\+\+\+ b/([^\r\n]+)$',raw.decode('utf8','replace'),re.M)
        # Never output arbitrary added diff contents, only sanitized target count.
        result.append({'patch_name':path.name,'sha256':hashlib.sha256(raw).hexdigest(),
                       'source_file_count':len(targets),
                       'applied_to_runtime_binary':'UNKNOWN_NOT_VERIFIED'})
    return {'mode':'DELL_SOURCE_ONLY_PATCH_INVENTORY',
            'instrumentation_patches':result,'count':len(result),
            'live_mutations':0,'patches_applied':0,
            'note':'patches_applied=0 means no patch application attempted by this command'}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--once',action='store_true')
    group.add_argument('--patch-audit',action='store_true')
    args=parser.parse_args(argv)
    if Path.cwd().resolve()!=REPO or not (REPO/'.git').is_dir():
        print('BLOCKED: Run from original Dell repository',file=sys.stderr)
        return 2
    try:
        report=patch_audit() if args.patch_audit else inspect_live()
    except (BridgeUnavailable,EvidenceUnavailable,OSError,ValueError,KeyError,TypeError):
        print(json.dumps({'status':'UNAVAILABLE','live_mutations':0,
                          'reason':'Bounded Dell evidence collection unavailable'}))
        return 2
    print(json.dumps(report,indent=2,sort_keys=True,allow_nan=False))
    return 0


if __name__=='__main__':
    sys.exit(main())
