"""R41.3B.1a: classify alternate SCTP addresses against bracketed API evidence.
Service-backed matches are hypotheses, not verified NAT or protocol outcomes.
"""
import argparse
import ipaddress
import json
import math
from pathlib import Path
import sys
import time
import traceback
from . import l3_r41_3b_transport_evidence as base
from .l3_r41_3a_container_evidence import NS, EXPECTED_CONTEXT, ROLES


def addr(value):
    a = ipaddress.ip_address(value)
    return str(a.ipv4_mapped or a) if a.version == 6 else str(a)


class EvidenceGate(ValueError):
    pass


def gate(ok, code):
    if not ok:
        raise EvidenceGate(code)


def items(doc, kind):
    # kubectl may emit a generic v1 List rather than the resource-specific list.
    expected = {'ServiceList': 'Service', 'EndpointsList': 'Endpoints'}[kind]
    gate(isinstance(doc, dict), 'LIST_NOT_OBJECT')
    wrapper = doc.get('kind')
    gate(wrapper in (kind, 'List'), 'LIST_WRAPPER_KIND_MISMATCH')
    gate(doc.get('apiVersion', 'v1') == 'v1', 'LIST_API_VERSION_MISMATCH')
    meta = doc.get('metadata', {})
    gate(isinstance(meta, dict) and not meta.get('continue'), 'LIST_PARTIAL_OR_BAD_METADATA')
    rows = doc.get('items')
    gate(isinstance(rows, list) and len(rows) <= 256, 'LIST_ITEMS_INVALID_OR_LIMIT')
    out = {}
    for r in rows:
        gate(isinstance(r, dict), 'LIST_ITEM_NOT_OBJECT')
        if wrapper == 'List':
            gate(r.get('kind') == expected and r.get('apiVersion') == 'v1', 'GENERIC_LIST_ITEM_TYPE_MISMATCH')
        else:
            gate(r.get('kind', expected) == expected and r.get('apiVersion', 'v1') == 'v1', 'TYPED_LIST_ITEM_TYPE_MISMATCH')
        m = r.get('metadata'); gate(isinstance(m, dict), 'ITEM_METADATA_INVALID')
        name = m.get('name')
        gate(m.get('namespace') == NS, 'ITEM_NAMESPACE_MISMATCH')
        gate(isinstance(name, str) and name and name not in out, 'ITEM_NAME_INVALID_OR_DUPLICATE')
        gate(not m.get('deletionTimestamp'), 'ITEM_DELETING')
        out[name] = r
    return out


def inventory(pods, services, endpoints, at):
    bound = base.bindings(pods, at)
    ss, es = items(services, 'ServiceList'), items(endpoints, 'EndpointsList')
    known_pods = {}; secondary = {}
    for p in pods['items']:
        st = p['status']; uid = p['metadata']['uid']; addresses = []
        if st.get('podIP'): addresses.append(addr(st['podIP']))
        for x in st.get('podIPs', []): addresses.append(addr(x['ip']))
        for ip in set(addresses):
            gate(ip not in known_pods or known_pods[ip] == uid, 'POD_ADDRESS_SHARED_BY_DISTINCT_UIDS')
            known_pods[ip] = uid
        for role, b in bound.items():
            if b['uid'] == uid: secondary[role] = set(addresses) - {b['ip']}
    aliases = {}; all_service_ips = {}; fingerprints = []
    for name, svc in ss.items():
        spec = svc['spec']; primary = spec.get('clusterIP'); ips = spec.get('clusterIPs', [primary] if primary else [])
        gate(isinstance(ips, list) and len(ips) <= 8, 'SERVICE_IP_LIST_INVALID')
        if primary and primary != 'None': gate(primary in ips, 'SERVICE_PRIMARY_IP_NOT_IN_LIST')
        ips = {addr(x) for x in ips if x and x != 'None'}
        for ip in ips:
            gate(ip not in all_service_ips and ip not in known_pods, 'SERVICE_ADDRESS_COLLISION')
            all_service_ips[ip] = name
        for scenario, (_, role, port, _) in base.PATHS.items():
            matching = [p for p in spec.get('ports', []) if p.get('port') == port and p.get('protocol') == 'SCTP']
            if not ips or spec.get('type') not in (None, 'ClusterIP', 'NodePort', 'LoadBalancer') or len(matching) != 1: continue
            if not spec.get('selector') or name not in es: continue
            b = bound[role]; pod = next(p for p in pods['items'] if p['metadata']['uid'] == b['uid'])
            if not all(pod['metadata'].get('labels', {}).get(k) == v for k,v in spec['selector'].items()): continue
            ep = es[name]; subsets = ep.get('subsets', [])
            # Refuse multi-backend, not-ready, unbound or target-port ambiguous Services.
            if len(subsets) != 1: continue
            sub = subsets[0]; ready = sub.get('addresses', [])
            if len(ready) != 1 or sub.get('notReadyAddresses'): continue
            e = ready[0]; ref = e.get('targetRef', {})
            if (ref.get('kind'), ref.get('namespace'), ref.get('name'), ref.get('uid')) != ('Pod', NS, b['name'], b['uid']): continue
            if addr(e['ip']) != b['ip']: continue
            sp = matching[0]; target = sp.get('targetPort', port)
            ports = [p for p in sub.get('ports', []) if p.get('protocol') == 'SCTP' and p.get('name','') == sp.get('name','') and p.get('port') == port]
            if len(ports) != 1: continue
            if type(target) is int:
                if target != port: continue
            elif isinstance(target, str):
                # A named target needs a matching declared SCTP container port.
                if not any(q.get('name') == target and q.get('containerPort') == port and q.get('protocol') == 'SCTP'
                           for c in pod['spec']['containers'] if c['name'] == base.TARGETS[role][1] for q in c.get('ports', [])): continue
            else: continue
            gate(isinstance(svc['metadata'].get('uid'),str) and bool(svc['metadata']['uid']), 'SERVICE_UID_MISSING')
            gate(isinstance(ep['metadata'].get('uid'),str) and bool(ep['metadata']['uid']), 'ENDPOINTS_UID_MISSING')
            aliases.setdefault(scenario,set()).update(ips)
            fingerprints.append((scenario, name, svc['metadata']['uid'], ep['metadata']['uid'], b['uid'], tuple(sorted(ips))))
    return bound, known_pods, secondary, all_service_ips, aliases, sorted(fingerprints)


def describe(inv, tables, scenario):
    bound, known, secondary, services, aliases, _ = inv
    client, server, port, _ = base.PATHS[scenario]
    def category(ip, role):
        if ip == bound[role]['ip']: return 'EXPECTED_PRIMARY_POD_IP'
        if ip in secondary.get(role,set()): return 'EXPECTED_SECONDARY_POD_IP'
        if role == server and ip in aliases.get(scenario,set()): return 'EXPECTED_SERVICE_CANDIDATE'
        if ip in known: return 'OTHER_NAMESPACE_POD_IP'
        if ip in services: return 'OTHER_OR_UNQUALIFIED_SERVICE_IP'
        a = ipaddress.ip_address(ip)
        if a.is_loopback: return 'LOOPBACK'
        if a.is_unspecified: return 'UNSPECIFIED'
        return 'UNBOUND_ADDRESS'
    summaries = {}; candidates = {}
    for role, peer, is_server in ((client,server,False),(server,client,True)):
        rows = base.parse(tables[role]); candidates[role] = []
        if rows is None:
            summaries[role] = {'table_valid':False}; continue
        selected = [(r,s) for r,s in rows if r['local_port' if is_server else 'remote_port'] == port]
        summaries[role] = {'table_valid':True,'matching_port_rows':len(selected),'address_patterns':[]}
        for r,s in selected:
            lc = sorted({category(ip,role) for ip in r['local_ips']}); rc = sorted({category(ip,peer) for ip in r['remote_ips']})
            summaries[role]['address_patterns'].append({'local':lc,'remote':rc,'state':s})
            # A Service alias is permitted only on the client's remote side.
            expected = bound[peer]['ip'] in r['remote_ips']; via = not is_server and bool(set(r['remote_ips']) & aliases.get(scenario,set()))
            if bound[role]['ip'] in r['local_ips'] and (expected or via):
                candidates[role].append((r['local_port'],r['remote_port'],s,via and not expected))
        summaries[role]['address_patterns'].sort(key=lambda x:json.dumps(x,sort_keys=True))
    status = 'INCONCLUSIVE_ALTERNATE_PATH'
    if all(bound[r]['state']=='running' and summaries[r].get('table_valid') for r in (client,server)):
        if all(summaries[r]['matching_port_rows']==1 and len(candidates[r])==1 for r in (client,server)):
            lp,rp,ls,via = candidates[client][0]; sp,cp,rs,_ = candidates[server][0]
            if (lp,rp)==(cp,sp) and ls==rs==3:
                status = 'SERVICE_BACKED_RECIPROCAL_CANDIDATE' if via else 'DIRECT_RECIPROCAL_ESTABLISHED_ROWS'
        elif all(summaries[r]['matching_port_rows']==0 for r in (client,server)):
            status = 'NO_MATCHING_PORT_ROWS'
    return {'status':status,'endpoints':summaries,'qualified_service_alias_count':len(aliases.get(scenario,set()))}


def evaluate(samples, *, now, origin='OFFLINE_UNTRUSTED'):
    gate(origin in ('OFFLINE_UNTRUSTED','LOCAL_READ_ONLY_COLLECTION') and len(samples)==2, 'SAMPLE_ORIGIN_OR_COUNT_INVALID')
    old = None; reports=[]; times=[]
    for before,sv,ep,tables,after,sv2,ep2,start,end in samples:
        gate(all(type(x) in (int,float) and math.isfinite(x) for x in (start,end,now)), 'SAMPLE_TIMESTAMP_INVALID')
        gate(0<=end-start<=base.MAX_SAMPLE and set(tables)==set(ROLES), 'SAMPLE_DURATION_OR_ROLE_SET_INVALID')
        a,b = inventory(before,sv,ep,start),inventory(after,sv2,ep2,end)
        base.stable(a[0],b[0]); gate(a[1:]==b[1:], 'NETWORK_INVENTORY_DRIFT_WITHIN_SAMPLE')
        if old is not None: base.stable(old[0],b[0]); gate(old[1:]==b[1:], 'NETWORK_INVENTORY_DRIFT_BETWEEN_SAMPLES')
        old=b; reports.append({s:describe(b,tables,s) for s in base.PATHS}); times.append((start,end))
    gate(1<=times[1][0]-times[0][1]<=base.MAX_GAP and 0<=now-times[1][1]<=15, 'SAMPLE_GAP_OR_FRESHNESS_INVALID')
    paths=[]
    for s,(_,_,_,policy) in base.PATHS.items():
        x,y=reports[0][s],reports[1][s]
        status='INCONCLUSIVE_TRANSPORT_EVIDENCE'
        if x['status']==y['status']=='SERVICE_BACKED_RECIPROCAL_CANDIDATE': status='SERVICE_PATH_HYPOTHESIS_ONLY'
        elif x['status']==y['status']=='DIRECT_RECIPROCAL_ESTABLISHED_ROWS': status='DIRECT_TRANSPORT_ROWS_OBSERVED_TWICE'
        paths.append({'scenario':s,'alarm_policy':policy,'transport_status':status,'first':x,'second':y,
                      'nat_mapping_verified':False,'protocol_status':'NOT_OBSERVABLE','root_cause_confirmed':False})
    return {'schema':'l3-r41.3b1a-path-diagnostics-v1','input_origin':origin,'paths':paths,
            'table_collection_complete':all(v['table_valid'] for r in reports for s in r.values() for v in s['endpoints'].values()),
            'snapshot_atomic':False,'role_binding_qualified':True,'confirmed_root_causes':0,'authenticated_protocol_failures':0,
            'recovery_executor':'DISABLED','journal_writes':0,'alarms_emitted':0,'kubernetes_mutations':0,
            'limitations':['API_SERVICE_BINDING_NOT_DATAPLANE_NAT_PROOF','NO_SOCKET_PROCESS_OWNERSHIP','NO_PROTOCOL_TRANSACTION_DECODE','NO_RAW_ADDRESSES_EXPORTED','NOT_MERGED_INTO_CLASSIFIER']}

def inspect_live(root):
    import resource
    from .kubernetes import KubernetesReader
    from .l3_r36_research_protocol_bridge import governance
    from .locking import exclusive
    from .catalog import load_catalog
    gate(resource.getrlimit(resource.RLIMIT_AS)[0]==resource.RLIM_INFINITY, 'FINITE_INHERITED_MEMORY_LIMIT')
    catalog=load_catalog(); gate(len(catalog)==44 and all(v[3] in catalog for v in base.PATHS.values()), 'POLICY_CATALOG_MISMATCH')
    sys.path.insert(0,str(root/'scripts'))
    from runtime_config import load_config
    from state_schema import validate_state
    from scenario_registry import load_registry
    import yaml
    cfg=load_config(require=('kubernetes','osm'))
    def bound_state():
        state=validate_state(yaml.safe_load(Path(cfg['ACTIVE_STATE_PATH']).read_text()),load_registry())
        gate(state.get('context',{}).get('namespace')==NS, 'ACTIVE_NAMESPACE_MISMATCH')
        return state['context']
    safe={'mode':'OBSERVE_ONLY','emergency_stop':False,'executor':'DISABLED'}
    with exclusive(Path(cfg['RUNTIME_DIR'])/'.l3-collection.lock'):
        gate(governance()==safe, 'GOVERNANCE_NOT_OBSERVE_ONLY'); context=bound_state()
        reader=KubernetesReader(cfg,NS,budget=4)
        def check_context():
            value=reader.run_json(['kubectl','--kubeconfig',cfg['OSM_KUBECONFIG_PATH'],'config','view','--minify','-o','json'])
            gate(value.get('current-context')==EXPECTED_CONTEXT, 'KUBERNETES_CONTEXT_MISMATCH')
        def network_lists():
            out=[]
            for kind in ('services','endpoints'):
                try:
                    out.append(reader.run_json(['kubectl','--kubeconfig',cfg['OSM_KUBECONFIG_PATH'],
                        '--context',EXPECTED_CONTEXT,'--request-timeout=5s','--chunk-size=0','get',kind,'-n',NS,'-o','json']))
                except Exception as exc:
                    raise EvidenceGate('SERVICE_LIST_READ_FAILED' if kind=='services' else 'ENDPOINTS_LIST_READ_FAILED') from exc
            return tuple(out)
        check_context(); samples=[]
        for index in range(2):
            gate(governance()==safe and bound_state()==context, 'GOVERNANCE_OR_ACTIVE_CONTEXT_DRIFT')
            args=['get','pods','-n',NS,'-o','json']; before=reader(args); start=time.time()
            bound=base.bindings(before,start)
            sv,ep=network_lists()
            tables={r:base.read_table(cfg,r,bound[r]['name']) if bound[r]['state']=='running' else None for r in ROLES}
            sv2,ep2=network_lists()
            after=reader(args); end=time.time(); samples.append((before,sv,ep,tables,after,sv2,ep2,start,end))
            if index==0: time.sleep(10)
        check_context(); gate(governance()==safe and bound_state()==context, 'GOVERNANCE_OR_ACTIVE_CONTEXT_DRIFT')
        return evaluate(samples,now=time.time(),origin='LOCAL_READ_ONLY_COLLECTION')

GATE_CODES = frozenset(['ACTIVE_NAMESPACE_MISMATCH', 'ACTIVE_STATE_PATH', 'API_SERVICE_BINDING_NOT_DATAPLANE_NAT_PROOF', 'DEPENDENCY_OR_UNEXPECTED_GATE', 'DIRECT_RECIPROCAL_ESTABLISHED_ROWS', 'DIRECT_TRANSPORT_ROWS_OBSERVED_TWICE', 'DISABLED', 'ENDPOINTS_LIST_READ_FAILED', 'ENDPOINTS_UID_MISSING', 'EXPECTED_PRIMARY_POD_IP', 'EXPECTED_SECONDARY_POD_IP', 'EXPECTED_SERVICE_CANDIDATE', 'FINITE_INHERITED_MEMORY_LIMIT', 'GENERIC_LIST_ITEM_TYPE_MISMATCH', 'GOVERNANCE_NOT_OBSERVE_ONLY', 'GOVERNANCE_OR_ACTIVE_CONTEXT_DRIFT', 'INCONCLUSIVE_ALTERNATE_PATH', 'INCONCLUSIVE_TRANSPORT_EVIDENCE', 'ITEM_DELETING', 'ITEM_METADATA_INVALID', 'ITEM_NAMESPACE_MISMATCH', 'ITEM_NAME_INVALID_OR_DUPLICATE', 'KUBERNETES_CONTEXT_MISMATCH', 'LIST_API_VERSION_MISMATCH', 'LIST_ITEMS_INVALID_OR_LIMIT', 'LIST_ITEM_NOT_OBJECT', 'LIST_NOT_OBJECT', 'LIST_PARTIAL_OR_BAD_METADATA', 'LIST_WRAPPER_KIND_MISMATCH', 'LOCAL_READ_ONLY_COLLECTION', 'LOOPBACK', 'NETWORK_INVENTORY_DRIFT_BETWEEN_SAMPLES', 'NETWORK_INVENTORY_DRIFT_WITHIN_SAMPLE', 'NOT_MERGED_INTO_CLASSIFIER', 'NOT_OBSERVABLE', 'NO_MATCHING_PORT_ROWS', 'NO_PROTOCOL_TRANSACTION_DECODE', 'NO_RAW_ADDRESSES_EXPORTED', 'NO_SOCKET_PROCESS_OWNERSHIP', 'OBSERVE_ONLY', 'OFFLINE_DESIGN', 'OFFLINE_UNTRUSTED', 'OSM_KUBECONFIG_PATH', 'OTHER_NAMESPACE_POD_IP', 'OTHER_OR_UNQUALIFIED_SERVICE_IP', 'POD_ADDRESS_SHARED_BY_DISTINCT_UIDS', 'POLICY_CATALOG_MISMATCH', 'REPOSITORY_ROOT_MISMATCH', 'RUNTIME_DIR', 'SAMPLE_DURATION_OR_ROLE_SET_INVALID', 'SAMPLE_GAP_OR_FRESHNESS_INVALID', 'SAMPLE_ORIGIN_OR_COUNT_INVALID', 'SAMPLE_TIMESTAMP_INVALID', 'SCTP', 'SERVICE_ADDRESS_COLLISION', 'SERVICE_BACKED_RECIPROCAL_CANDIDATE', 'SERVICE_IP_LIST_INVALID', 'SERVICE_LIST_READ_FAILED', 'SERVICE_PATH_HYPOTHESIS_ONLY', 'SERVICE_PRIMARY_IP_NOT_IN_LIST', 'SERVICE_UID_MISSING', 'TYPED_LIST_ITEM_TYPE_MISMATCH', 'UNBOUND_ADDRESS', 'UNSPECIFIED'])

def safe_error(exc):
    allowed = {'l3_r41_3b1a_path_diagnostics.py', 'l3_r41_3b_transport_evidence.py',
               'l3_r41_3a_container_evidence.py', 'kubernetes.py'}
    frames = [{'module': Path(f.filename).name, 'function': f.name, 'line': f.lineno}
              for f in traceback.extract_tb(exc.__traceback__) if Path(f.filename).name in allowed]
    return {'schema':'l3-r41.3b1a-diagnostic-error-v1', 'status':'NOT_OBSERVABLE',
            'error_class':type(exc).__name__, 'failed_gate':str(exc) if type(exc) is EvidenceGate and str(exc) in GATE_CODES else 'DEPENDENCY_OR_UNEXPECTED_GATE',
            'source_frames':frames[-8:], 'recovery_executor':'DISABLED',
            'kubernetes_mutations':0, 'journal_writes':0, 'alarms_emitted':0}


def main():
    p=argparse.ArgumentParser(description=__doc__); g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--dry-run',action='store_true');g.add_argument('--inspect-live-readonly',action='store_true')
    a=p.parse_args()
    if a.dry_run:
        print(json.dumps({'mode':'OFFLINE_DESIGN','scenarios':list(base.PATHS),'recovery_executor':'DISABLED'})); return 0
    try:
        root=Path(__file__).resolve().parents[2];gate(root==Path.cwd().resolve() and (root/'.git').exists(), 'REPOSITORY_ROOT_MISMATCH')
        report=inspect_live(root)
        print(json.dumps(report,indent=2,sort_keys=True,allow_nan=False)); return 0 if report['table_collection_complete'] else 2
    except Exception as exc:
        print(json.dumps(safe_error(exc),indent=2,sort_keys=True)); return 2
if __name__=='__main__': raise SystemExit(main())
