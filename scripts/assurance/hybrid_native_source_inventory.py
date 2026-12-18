"""L3-R8: bounded, read-only Dell Kubernetes source inventory.

This is discovery, NOT proof of 5G root cause, protocol source authentication,
or authorization to perform recovery. It executes only explicitly named
read-only kubectl commands when --collect is supplied. No sudo, capture,
SCTP injection, OSM client, journal access or Kubernetes mutations.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timezone

SCHEMA = 'L3_NATIVE_SOURCE_INVENTORY_READONLY_V1'
MAX_ITEMS = 2000
MAX_BYTES = 16 * 1024 * 1024
MAX_CANDIDATES = 50
ROLE_RE = re.compile(r'(?<![a-z0-9])(du|cu|amf|upf|smf|gnb|nr-ue)(?![a-z0-9])', re.I)
VALID_CONTEXT = re.compile(r'^[^\x00-\x1f\x7f]{1,200}$')


def _sha(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def _only_strings(items, count=20):
    if not isinstance(items, list):
        return []
    return [x for x in items[:count] if isinstance(x, str) and len(x) < 300]


def _role(blob):
    match = ROLE_RE.search(blob)
    return match.group(1).upper() if match else None


def _status(conditions, kind):
    if not isinstance(conditions, list):
        return 'UNKNOWN'
    vals = [c.get('status') for c in conditions if isinstance(c, dict) and c.get('type') == kind]
    return vals[0] if len(vals) == 1 and vals[0] in ('True', 'False', 'Unknown') else 'UNKNOWN'


def summarize(nodes, pods, context, now):
    """Summarize authoritative API objects only as an unverified snapshot."""
    if not isinstance(context, str) or not VALID_CONTEXT.fullmatch(context):
        raise ValueError('Invalid Kubernetes context')
    if type(now) not in (float, int) or not 0 < now < 10**12:
        raise ValueError('Invalid observation time')
    if not isinstance(nodes, dict) or not isinstance(pods, dict):
        raise ValueError('Unexpected JSON documents')
    if nodes.get('kind') != 'NodeList' or pods.get('kind') != 'PodList':
        raise ValueError('Unexpected Kubernetes response kind')
    ns, ps = nodes.get('items'), pods.get('items')
    if not isinstance(ns, list) or not isinstance(ps, list) or len(ns) > MAX_ITEMS or len(ps) > MAX_ITEMS:
        raise ValueError('Invalid or unbounded Kubernetes inventory')
    node_rows = []
    for item in ns:
        if not isinstance(item, dict):
            raise ValueError('Invalid node object')
        meta, status = item.get('metadata', {}), item.get('status', {})
        if not isinstance(meta, dict) or not isinstance(status, dict):
            raise ValueError('Invalid node metadata')
        name = meta.get('name', '')
        if not isinstance(name, str) or not 0 < len(name) <= 253:
            raise ValueError('Invalid node name')
        cond = status.get('conditions', [])
        node_rows.append({'name': name, 'Ready': _status(cond, 'Ready'),
                          'MemoryPressure': _status(cond, 'MemoryPressure'),
                          'DiskPressure': _status(cond, 'DiskPressure'),
                          'PIDPressure': _status(cond, 'PIDPressure')})
    candidate_rows = []
    for item in ps:
        if not isinstance(item, dict):
            raise ValueError('Invalid pod object')
        meta, spec, status = (item.get('metadata', {}), item.get('spec', {}), item.get('status', {}))
        if any(not isinstance(x, dict) for x in (meta, spec, status)):
            raise ValueError('Invalid pod metadata')
        namespace, name, uid = meta.get('namespace'), meta.get('name'), meta.get('uid')
        if not all(isinstance(x, str) and 0 < len(x) <= 253 for x in (namespace, name, uid)):
            raise ValueError('Invalid pod identity')
        containers = spec.get('containers', [])
        if not isinstance(containers, list):
            raise ValueError('Invalid containers')
        # Pod names are hints, not source identity or evidence of a 3GPP function.
        role = _role(name)
        if not role:
            continue
        st = status.get('containerStatuses', [])
        if not isinstance(st, list):
            raise ValueError('Invalid container statuses')
        reasons = []
        for c in st[:20]:
            if not isinstance(c, dict):
                continue
            state = c.get('state', {})
            if isinstance(state, dict):
                for k in ('waiting', 'terminated'):
                    d = state.get(k)
                    if isinstance(d, dict) and isinstance(d.get('reason'), str):
                        reasons.append(d['reason'][:70])
        cready = [c.get('ready') for c in st if isinstance(c, dict)]
        candidate_rows.append({'namespace': namespace, 'name': name,
                               'role_hint_only': role,
                               'resource_uid_sha256': _sha(namespace + '/' + uid),
                               'node': spec.get('nodeName') if isinstance(spec.get('nodeName'), str) else None,
                               'phase': status.get('phase') if status.get('phase') in ('Pending','Running','Succeeded','Failed','Unknown') else 'Unknown',
                               'pod_ready': _status(status.get('conditions', []), 'Ready'),
                               'container_ready': bool(cready) and all(x is True for x in cready),
                               'container_reasons': sorted(set(_only_strings(reasons)))} )
    candidate_rows.sort(key=lambda x: (x['role_hint_only'], x['namespace'], x['name']))
    out = {
        'schema': SCHEMA, 'observed_at_utc': datetime.fromtimestamp(now, timezone.utc).isoformat(),
        'kube_context_sha256': _sha(context), 'cluster_api_read': 'SUCCEEDED',
        'node_count': len(ns), 'pod_count': len(ps),
        'candidate_count_total': len(candidate_rows),
        'candidate_rows_truncated': len(candidate_rows) > MAX_CANDIDATES,
        'nodes': sorted(node_rows, key=lambda x: x['name']),
        'workload_candidates': candidate_rows[:MAX_CANDIDATES],
        'resource_identity': 'API_METADATA_NOT_PROTOCOL_BOUND',
        'source_authenticated': False,
        'protocol_packet_provenance_verified': False,
        'native_5g_fault_observed': False,
        'snapshot_atomic': False,
        'root_cause_qualified': False,
        'recovery_executor': 'DISABLED',
        'production_execution_eligible': False,
        'kubernetes_osm_mutations': 0,
        'journal_modified': False,
    }
    out['record_sha256'] = hashlib.sha256(json.dumps(out, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return out


def _run(args):
    cmd = ['kubectl', *args]
    proc = subprocess.run(cmd, capture_output=True, timeout=20, check=False)
    if proc.returncode != 0:
        raise RuntimeError('Read-only Kubernetes query failed; check context and read permissions')
    if len(proc.stdout) > MAX_BYTES:
        raise ValueError('Unbounded Kubernetes response refused')
    return proc.stdout


def collect(context):
    """Make exactly two Kubernetes GETs. Never call a Kubernetes mutation API."""
    if not isinstance(context, str) or not VALID_CONTEXT.fullmatch(context) or context.startswith('-'):
        raise ValueError('Invalid explicit context')
    actual = _run(['config', 'current-context']).decode('utf-8', 'replace').strip()
    if actual != context:
        raise ValueError('Requested context differs from current context; refusing query')
    # kubectl get TYPE -o json may return a client-side generic 'List' wrapper.
    # Request the core v1 API collections directly so the strict NodeList / PodList
    # validation in summarize() remains intact. Both endpoints are GET-only.
    flags = [f'--context={context}', '--request-timeout=10s', 'get']
    nodes = json.loads(_run([*flags, '--raw=/api/v1/nodes']))
    pods = json.loads(_run([*flags, '--raw=/api/v1/pods']))
    return summarize(nodes, pods, context, time.time())


def fixture_demo():
    node = {'metadata': {'name': 'offline-node'}, 'status': {'conditions': [{'type': 'Ready', 'status': 'True'}]}}
    pod = {'metadata': {'namespace': 'lab', 'name': 'demo-du-0', 'uid': 'fixture-uid'},
           'spec': {'nodeName': 'offline-node', 'containers': [{'name': 'du'}]},
           'status': {'phase': 'Running', 'conditions': [{'type': 'Ready', 'status': 'True'}],
                      'containerStatuses': [{'name': 'du', 'ready': True}]}}
    return summarize({'kind': 'NodeList', 'items': [node]}, {'kind': 'PodList', 'items': [pod]}, 'OFFLINE_FIXTURE', 2000000000.0)


def main(argv=None):
    parser = argparse.ArgumentParser(description='L3-R8 read-only Kubernetes source inventory; no 5G capture, no recovery')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--fixture-demo', action='store_true')
    group.add_argument('--collect', action='store_true')
    parser.add_argument('--context', help='Must exactly match kubectl config current-context')
    args = parser.parse_args(argv)
    if args.collect and not args.context:
        parser.error('--collect requires explicit --context')
    if args.fixture_demo and args.context:
        parser.error('--context is only used with --collect')
    try:
        out = collect(args.context) if args.collect else fixture_demo()
        print(json.dumps(out, indent=2, sort_keys=True))
    except (ValueError, RuntimeError, TimeoutError, json.JSONDecodeError, subprocess.TimeoutExpired, OSError) as err:
        print('STOP:', type(err).__name__, str(err)[:180], file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
