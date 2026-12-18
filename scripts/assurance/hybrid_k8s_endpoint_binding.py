"""L3-R9: read-only Kubernetes Pod/Service/Endpoints identity-candidate binding.

This is an internal consistency check of API data, not F1/NGAP packet binding,
source authentication, 3GPP root-cause proof, or recovery authorization.
No pod logs, secrets, config maps, exec, watches, writes or packet capture.
"""
from __future__ import annotations
import argparse
import hashlib
import ipaddress
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timezone

SCHEMA = 'L3_K8S_ENDPOINT_BINDING_READONLY_V1'
CTX = re.compile(r'^[^\x00-\x1f\x7f]{1,200}$')
NS = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
ROLE = re.compile(r'(?<![a-z0-9])(du|cu|amf|upf|smf|gnb|nr-ue)(?![a-z0-9])', re.I)
MAX_ITEMS, MAX_BYTES, MAX_CANDIDATES, MAX_LINKS = 600, 8*1024*1024, 60, 120


def _digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def _record_digest(value):
    return _digest(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False))


def _items(document, kind):
    if not isinstance(document, dict) or document.get('kind') != kind:
        raise ValueError('Unexpected Kubernetes API response kind; refusing evidence')
    items = document.get('items')
    if not isinstance(items, list) or len(items) > MAX_ITEMS or any(not isinstance(x, dict) for x in items):
        raise ValueError('Invalid or unbounded Kubernetes API collection')
    return items


def _meta(obj, namespace):
    m = obj.get('metadata')
    if not isinstance(m, dict) or m.get('namespace') != namespace:
        raise ValueError('Kubernetes metadata scope mismatch or missing namespace')
    name = m.get('name')
    if not isinstance(name, str) or not name or len(name) > 253:
        raise ValueError('Invalid Kubernetes object name')
    return m


def _ip(value):
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _has_label(selector, labels):
    if not isinstance(selector, dict) or not selector or not isinstance(labels, dict):
        return False
    return all(isinstance(k, str) and isinstance(v, str) and labels.get(k) == v for k, v in selector.items())


def _endpoints(ep):
    out = []
    for subset in ep.get('subsets', []) or []:
        if not isinstance(subset, dict):
            raise ValueError('Invalid Endpoints subset')
        for group, ready in (('addresses', True), ('notReadyAddresses', False)):
            for addr in subset.get(group, []) or []:
                if not isinstance(addr, dict):
                    raise ValueError('Invalid endpoint address')
                ref = addr.get('targetRef')
                ref = ref if isinstance(ref, dict) else {}
                out.append({'ip': _ip(addr.get('ip')), 'uid': ref.get('uid'),
                            'kind': ref.get('kind'), 'namespace': ref.get('namespace'),
                            'ready': ready})
    return out


def summarize(pods, services, endpoints, context, namespace, now):
    """Compare API internal identity with no claims about SCTP/F1/NGAP connectivity."""
    if not isinstance(context, str) or not CTX.fullmatch(context) or context.startswith('-'):
        raise ValueError('Invalid explicit context')
    if not isinstance(namespace, str) or not NS.fullmatch(namespace):
        raise ValueError('Invalid namespace')
    if type(now) not in (int, float) or not 0 < now < 10**12:
        raise ValueError('Invalid observation time')
    ps, ss, es = _items(pods, 'PodList'), _items(services, 'ServiceList'), _items(endpoints, 'EndpointsList')
    pmap = {}
    for p in ps:
        m = _meta(p, namespace)
        name, uid = m['name'], m.get('uid')
        if not isinstance(uid, str) or not uid or len(uid) > 253:
            raise ValueError('Pod UID missing or invalid')
        if name in pmap:
            raise ValueError('Duplicate Pod identity')
        labels = m.get('labels') or {}
        if not isinstance(labels, dict) or len(labels) > 128:
            raise ValueError('Invalid pod labels')
        st = p.get('status', {})
        if not isinstance(st, dict):
            raise ValueError('Invalid Pod status')
        pmap[name] = {'uid': uid, 'ip': _ip(st.get('podIP')), 'labels': labels,
                      'role': (ROLE.search(name).group(1).upper() if ROLE.search(name) else None),
                      'phase': st.get('phase') if st.get('phase') in ('Pending','Running','Succeeded','Failed','Unknown') else 'Unknown'}
    smap, emap = {}, {}
    for s in ss:
        m = _meta(s, namespace)
        if m['name'] in smap:
            raise ValueError('Duplicate Service identity')
        spec = s.get('spec', {})
        if not isinstance(spec, dict):
            raise ValueError('Invalid Service spec')
        sel = spec.get('selector') or {}
        if not isinstance(sel, dict) or len(sel) > 128:
            raise ValueError('Invalid Service selector')
        ports = spec.get('ports', []) or []
        if not isinstance(ports, list) or len(ports) > 64:
            raise ValueError('Invalid service ports')
        safe_ports = []
        for port in ports:
            if not isinstance(port, dict) or type(port.get('port')) is not int or not 1 <= port['port'] <= 65535:
                raise ValueError('Invalid service port')
            proto = port.get('protocol', 'TCP')
            if proto not in ('TCP','UDP','SCTP'):
                raise ValueError('Invalid service protocol')
            safe_ports.append({'number': port['port'], 'protocol': proto})
        smap[m['name']] = {'selector': sel, 'ports': safe_ports}
    for ep in es:
        m = _meta(ep, namespace)
        if m['name'] in emap:
            raise ValueError('Duplicate Endpoint identity')
        emap[m['name']] = _endpoints(ep)
    out_rows = []
    for name, p in pmap.items():
        if not p['role']:
            continue
        links = []
        for svc, s in smap.items():
            selector_match = _has_label(s['selector'], p['labels'])
            entries = emap.get(svc, [])
            candidates = [e for e in entries if e['uid'] == p['uid'] and e['kind'] == 'Pod' and
                          e['namespace'] in (None, namespace)]
            conflict = any(e['uid'] == p['uid'] and (e['kind'] != 'Pod' or e['namespace'] not in (None,namespace) or
                                                     e['ip'] != p['ip']) for e in entries)
            if not selector_match and not candidates:
                continue
            good = [e for e in candidates if e['ip'] is not None and e['ip'] == p['ip']]
            if conflict:
                binding = 'CONFLICTING_ENDPOINT_REFERENCE'
            elif good:
                binding = 'K8S_ENDPOINT_TARGETREF_AND_POD_IP_MATCH'
            elif selector_match:
                binding = 'SERVICE_SELECTOR_MATCH_ONLY'
            else:
                binding = 'NO_VERIFIABLE_BINDING'
            links.append({'service': svc, 'selector_match': selector_match,
                          'api_endpoint_targetref_match': bool(good) and not conflict,
                          'endpoint_ready': bool(good) and all(e['ready'] for e in good),
                          'binding': binding, 'service_ports': s['ports']})
        links.sort(key=lambda x: x['service'])
        if len(links) > MAX_LINKS:
            raise ValueError('Unbounded service links')
        out_rows.append({'pod': name, 'namespace': namespace, 'role_hint_only': p['role'],
                         'pod_uid_sha256': _digest(namespace + '/' + p['uid']),
                         'pod_ip_sha256': _digest(p['ip']) if p['ip'] else None,
                         'pod_phase': p['phase'], 'service_links': links,
                         'network_protocol_association_verified': False})
    out_rows.sort(key=lambda x: (x['role_hint_only'],x['pod']))
    r = {'schema': SCHEMA, 'observed_at_utc': datetime.fromtimestamp(now, timezone.utc).isoformat(),
         'kube_context_sha256': _digest(context), 'namespace': namespace,
         'pod_count': len(ps), 'service_count': len(ss), 'endpoints_object_count': len(es),
         'candidate_count_total': len(out_rows), 'candidate_rows_truncated': len(out_rows) > MAX_CANDIDATES,
         'candidates': out_rows[:MAX_CANDIDATES],
         'service_identity_source': 'KUBERNETES_API_INTERNAL_CROSS_CHECK',
         'source_authenticated_independently': False,
         'f1ap_ngap_packet_binding_verified': False, 'sctp_association_verified': False,
         'snapshot_atomic': False, 'native_root_cause_qualified': False,
         'recovery_executor': 'DISABLED', 'production_execution_eligible': False,
         'journal_modified': False, 'kubernetes_osm_mutations': 0}
    r['record_sha256'] = _record_digest(r)
    return r


def _run(args):
    p = subprocess.run(['kubectl', *args], capture_output=True, check=False, timeout=20)
    if p.returncode:
        raise RuntimeError('Read-only Kubernetes API query failed; check context, namespace and permissions')
    if len(p.stdout) > MAX_BYTES:
        raise ValueError('Unbounded Kubernetes API response')
    return p.stdout


def collect(context, namespace):
    if not isinstance(context, str) or not CTX.fullmatch(context) or context.startswith('-'):
        raise ValueError('Invalid explicit context')
    if not isinstance(namespace, str) or not NS.fullmatch(namespace):
        raise ValueError('Invalid namespace')
    actual = _run(['config','current-context']).decode('utf-8', 'replace').strip()
    if actual != context:
        raise ValueError('Current Kubernetes context differs from requested context')
    base = ['--context='+context,'--request-timeout=10s','get']
    path = '/api/v1/namespaces/'+namespace+'/'
    pod_doc = json.loads(_run([*base, '--raw='+path+'pods']))
    svc_doc = json.loads(_run([*base, '--raw='+path+'services']))
    ep_doc = json.loads(_run([*base, '--raw='+path+'endpoints']))
    return summarize(pod_doc,svc_doc,ep_doc,context,namespace,time.time())


def fixture_demo():
    ns='lab'
    p={'kind':'PodList','items':[{'metadata':{'namespace':ns,'name':'cran-srsran-du-1','uid':'uid1','labels':{'app':'du'}},
        'status':{'podIP':'10.1.0.4','phase':'Running'}}]}
    s={'kind':'ServiceList','items':[{'metadata':{'namespace':ns,'name':'du-svc'},
        'spec':{'selector':{'app':'du'},'ports':[{'port':38472,'protocol':'SCTP'}]}}]}
    e={'kind':'EndpointsList','items':[{'metadata':{'namespace':ns,'name':'du-svc'},
       'subsets':[{'addresses':[{'ip':'10.1.0.4','targetRef':{'kind':'Pod','uid':'uid1','namespace':ns}}]}]}]}
    return summarize(p,s,e,'OFFLINE_FIXTURE',ns,2000000000.0)


def main(argv=None):
    parser=argparse.ArgumentParser(description='Read-only Kubernetes API endpoint identity cross-check; no 3GPP or recovery claim')
    g=parser.add_mutually_exclusive_group(required=True)
    g.add_argument('--fixture-demo',action='store_true')
    g.add_argument('--collect',action='store_true')
    parser.add_argument('--context')
    parser.add_argument('--namespace')
    args=parser.parse_args(argv)
    if args.collect and (not args.context or not args.namespace):
        parser.error('--collect requires --context and --namespace')
    if args.fixture_demo and (args.context or args.namespace):
        parser.error('fixture mode does not accept cluster arguments')
    try:
        r=collect(args.context,args.namespace) if args.collect else fixture_demo()
        print(json.dumps(r,indent=2,sort_keys=True))
    except (ValueError, RuntimeError, OSError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print('STOP:',type(error).__name__,str(error)[:160],file=sys.stderr)
        return 1
    return 0

if __name__=='__main__':
    raise SystemExit(main())
