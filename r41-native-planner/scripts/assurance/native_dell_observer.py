"""Dell-only read-only 5G fault evidence snapshot; no remediation or live fault injection.

Reads a pinned Kubernetes context/namespace and per-container SCTP associations.
Prints only boolean operational signals and bounded diagnostic reason codes.
Requires a second matching observation before treating loss as evidence.
No raw NAS, authentication data, IP addresses, logs, or subscriber identities leave the collector.

Usage: python3 -B -m scripts.assurance.native_dell_observer --once
"""
from __future__ import annotations
import argparse
import json
import subprocess
import sys
import time

NS = 'ab3d78a5-5f46-463c-a262-59cfb338b2cd'
EXPECTED_CONTEXT = 'kubernetes-admin@kubernetes'
TARGETS = {
    'cu': ('cran-srsran-cu-', 'cu'),
    'du': ('cran-srsran-du-', 'du'),
    'amf': ('open5gs-0089280954-amf-', 'open5gs-0089280954-amf'),
}
# Compact API-side projections prevent Istio/Helm pod annotations from exhausting a
# 256 KiB receive budget. Never fetch full namespace PodList JSON for this observer.
POD_JSONPATH = (r'jsonpath={range .items[*]}'
                r'{.metadata.name}{"\t"}{.status.phase}{"\t"}'
                r'{range .status.containerStatuses[*]}'
                r'{.name}{"="}{.ready}{","}{end}{"\n"}{end}')
NODE_JSONPATH = (r'jsonpath={range .items[*]}'
                 r'{.metadata.name}{"\t"}'
                 r'{range .status.conditions[?(@.type=="Ready")]}'
                 r'{.status}{end}{"\n"}{end}')
MAX_OUTPUT = 256 * 1024

class EvidenceUnavailable(RuntimeError):
    pass

class ReadOnlyKubectl:
    """Exact allowlist of read-only kubectl commands. Not a generic shell wrapper."""
    def __init__(self, binary='kubectl'):
        self.binary = binary

    def run(self, *parts):
        allowed = (parts == ('config', 'current-context')
            or parts == ('get', 'pods', '-n', NS, '-o', POD_JSONPATH)
            or parts == ('get', 'nodes', '-o', NODE_JSONPATH))
        if len(parts) == 9 and parts[0:3] == ('exec', '-n', NS):
            pod, flag, container, sep, cat, path = parts[3:]
            allowed = allowed or (
                flag == '-c' and sep == '--' and cat == 'cat'
                and path == '/proc/net/sctp/assocs'
                and any(pod.startswith(prefix) and container == cname
                        for prefix, cname in TARGETS.values()))
        if not allowed:
            raise EvidenceUnavailable('Blocked unapproved kubectl read')
        try:
            p = subprocess.run([self.binary, '--request-timeout=5s', *parts],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=12, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise EvidenceUnavailable('Kubernetes read unavailable') from None
        # Do not reveal stdout or stderr (which could contain workload data).
        if p.returncode != 0:
            raise EvidenceUnavailable('Kubernetes read failed at '+parts[0]+
                                      ' (exit '+str(p.returncode)+')')
        if len(p.stdout) > MAX_OUTPUT:
            raise EvidenceUnavailable('Bounded '+parts[0]+' projection exceeded 256KiB')
        return p.stdout.decode('utf-8', 'replace')


def parse_assocs(table: str):
    """Return (local port, remote port, state) for valid rows; None for malformed input."""
    if not isinstance(table, str) or not table or len(table) > 65536:
        return None
    lines = table.strip().splitlines()
    if not lines or len(lines) > 256:
        return None
    columns = lines[0].split()
    if not {'ST', 'LPORT', 'RPORT'}.issubset(columns) or len(set(columns)) != len(columns):
        return None
    offsets = [columns.index(k) for k in ('LPORT', 'RPORT', 'ST')]
    out = set()
    for line in lines[1:]:
        items = line.split()
        if len(items) <= max(offsets):
            return None
        try:
            lp, rp, state = (int(items[i]) for i in offsets)
        except ValueError:
            return None
        if not 0 <= lp <= 65535 or not 0 <= rp <= 65535 or not 0 <= state <= 12:
            return None
        out.add((lp, rp, state))
    return out


def paired_link(a, b, a_port, b_port):
    """Truth only if both pods agree; contradictory tables => UNKNOWN (None)."""
    if a is None or b is None:
        return None
    a_ok = {(lp, rp) for lp, rp, state in a if state == 3 and lp == a_port and rp == b_port} if a_port else {
        (lp, rp) for lp, rp, state in a if state == 3 and rp == b_port
    }
    b_ok = {(lp, rp) for lp, rp, state in b if state == 3 and lp == b_port and (a_port == 0 or rp == a_port)}
    mirrored = any((rp, lp) in b_ok for lp, rp in a_ok)
    if mirrored:
        return True
    # Inconsistent half-observation can reflect collection skew; avoid false alarms.
    if a_ok or b_ok:
        return None
    return False


def pod_readiness(pod, container):
    if not isinstance(pod, dict):
        return None
    statuses = pod.get('status', {}).get('containerStatuses')
    phase = pod.get('status', {}).get('phase')
    if not isinstance(statuses, list) or not statuses or phase not in ('Running', 'Pending', 'Failed'):
        return None
    match = [s for s in statuses if s.get('name') == container]
    if len(match) != 1 or type(match[0].get('ready')) is not bool:
        return None
    return phase == 'Running' and match[0]['ready']


def node_readiness(nodes):
    if not isinstance(nodes, dict) or not isinstance(nodes.get('items'), list):
        return None
    matches = [n for n in nodes['items'] if n.get('metadata', {}).get('name') == 'precision-3680']
    if len(matches) != 1:
        return None
    conditions = [c for c in matches[0].get('status', {}).get('conditions', []) if c.get('type') == 'Ready']
    if len(conditions) != 1:
        return None
    return {'True':True,'False':False}.get(conditions[0].get('status'))


def parse_pod_projection(raw):
    """Convert bounded kubectl JSONPath rows into strictly limited readiness data.

    Only name, phase, and per-container readiness are retained. No annotations,
    Kubernetes configuration, addresses, logs, identifiers or secrets are kept.
    """
    if not isinstance(raw, str) or len(raw) > MAX_OUTPUT:
        raise EvidenceUnavailable('Pod projection malformed or oversized')
    out = []
    if not raw.strip():
        return out
    import re
    for line in raw.splitlines():
        fields = line.split('\t')
        if len(fields) != 3:
            raise EvidenceUnavailable('Pod projection column count invalid')
        name, phase, status_csv = fields
        if not re.fullmatch(r'[a-z0-9][-a-z0-9.]{0,252}', name):
            raise EvidenceUnavailable('Pod projection name invalid')
        if phase not in ('Running','Pending','Failed','Succeeded','Unknown','<none>'):
            raise EvidenceUnavailable('Pod projection phase invalid')
        statuses = []
        if status_csv:
            for part in status_csv.rstrip(',').split(','):
                if not part:
                    continue
                if part.count('=') != 1:
                    raise EvidenceUnavailable('Pod container readiness malformed')
                cname, ready = part.split('=')
                if not re.fullmatch(r'[a-z0-9][-a-z0-9]{0,62}', cname):
                    raise EvidenceUnavailable('Pod container name invalid')
                if ready not in ('true','false','<none>'):
                    raise EvidenceUnavailable('Pod readiness value invalid')
                if ready != '<none>':
                    statuses.append({'name':cname, 'ready':ready == 'true'})
        out.append({'metadata':{'name':name},'status':{'phase':phase,'containerStatuses':statuses}})
        if len(out)>500:
            raise EvidenceUnavailable('Pod projection exceeds bounded inventory')
    return out


def parse_node_projection(raw):
    """Return Dell node status, or unknown for missing/malformed data."""
    if not isinstance(raw,str) or len(raw)>MAX_OUTPUT:
        return None
    matches = []
    for line in raw.splitlines():
        columns=line.split('\t')
        if len(columns)!=2:
            return None
        if columns[0]=='precision-3680':
            matches.append(columns[1])
    if len(matches)!=1:
        return None
    return {'True':True,'False':False}.get(matches[0])


def _read_inventory(reader):
    # Full PodList JSON exceeded MAX_OUTPUT on Dell; use only server-filtered
    # fields via kubectl JSONPath, retaining the original 256KiB cap.
    data = parse_pod_projection(reader.run('get', 'pods', '-n', NS, '-o', POD_JSONPATH))
    names = {}
    for key,(prefix,container) in TARGETS.items():
        found = [p for p in data if p['metadata']['name'].startswith(prefix)]
        # Zero or multiple pods => UNKNOWN rather than forcing false.
        names[key] = found[0] if len(found) == 1 else None
    return names


def scan(reader):
    """One bounded read, no mutations. Return booleans or None; failures never imply fault."""
    pods = _read_inventory(reader)
    observed = {}
    for name in TARGETS:
        pod = pods[name]
        observed[name+'_ready'] = pod_readiness(pod, TARGETS[name][1])
    try:
        nodes = reader.run('get','nodes','-o',NODE_JSONPATH)
        observed['node_ready'] = parse_node_projection(nodes)
    except (EvidenceUnavailable, ValueError):
        observed['node_ready'] = None
    associations = {}
    for name,(prefix,container) in TARGETS.items():
        if pods[name] is None:
            associations[name] = None
            continue
        try:
            table = reader.run('exec','-n',NS,pods[name]['metadata']['name'],
                               '-c',container,'--','cat','/proc/net/sctp/assocs')
            associations[name] = parse_assocs(table)
        except EvidenceUnavailable:
            associations[name] = None
    observed['f1_connected'] = paired_link(associations['du'],associations['cu'],0,38472)
    # For NGAP, CU endpoint uses a dynamic source port, AMF listens on 38412.
    observed['ngap_connected'] = paired_link(associations['cu'],associations['amf'],0,38412)
    return observed


def stable_two_pass(first, second):
    keys = set(first) | set(second)
    return {k: first[k] if k in first and k in second and first[k] is second[k] else None
            for k in sorted(keys)}


def collect(reader, *, sleep=time.sleep, clock=time.time):
    context = reader.run('config', 'current-context').strip()
    if context != EXPECTED_CONTEXT:
        raise EvidenceUnavailable('Wrong Kubernetes context; Dell-only guard stopped collection')
    first = scan(reader)
    sleep(1)
    second = scan(reader)
    states = stable_two_pass(first,second)
    at = clock()
    sources = {'f1_connected':'sctp','ngap_connected':'sctp'}
    evidence = {'schema_version':1, 'observations':{
        name: {'value':value, 'source':sources.get(name,'kubernetes'), 'at':at}
        for name,value in states.items() if type(value) is bool
    }}
    unknown = [name for name,value in states.items() if value is None]
    return {'mode':'DELL_READ_ONLY','evidence':evidence,
            'unknown_signals':unknown,
            'protocol_setup':'UNKNOWN_NO_NATIVE_F1AP_NGAP_PDU_CAPTURE',
            'registration':'UNKNOWN_NO_TRANSACTION_CORRELATED_NAS',
            'recovery':'DISABLED','live_mutations':0,
            'notes':['Independent CU/DU and CU/AMF SCTP views checked twice; SCTP transport only.',
                     'A Ready pod is not proof of native service health.',
                     'No OOM or NAS conclusion inferred from historical logs.']}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--once',action='store_true',required=True,
                        help='Collect two successive read-only samples, no mutations')
    args = parser.parse_args(argv)
    try:
        payload = collect(ReadOnlyKubectl())
    except (EvidenceUnavailable, ValueError, KeyError, TypeError) as e:
        print(json.dumps({'status':'UNAVAILABLE','reason':str(e),'live_mutations':0}),file=sys.stdout)
        return 2
    try:
        from .research_faults import evaluate
        payload['diagnosis'] = evaluate(payload['evidence'],now=time.time())
    except (ImportError, ValueError):
        payload['diagnosis'] = 'UNAVAILABLE: existing research_faults executable missing'
    print(json.dumps(payload,indent=2,sort_keys=True))
    return 0

if __name__ == '__main__':
    sys.exit(main())
