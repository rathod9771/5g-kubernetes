"""R41.3B.1b: correlate SCTP Service tuples with local read-only conntrack evidence."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import selectors
import socket
import subprocess
import sys
import time
from . import l3_r41_3b1a_path_diagnostics as prior
from . import l3_r41_3b_transport_evidence as base
from .l3_r41_3a_container_evidence import NS, EXPECTED_CONTEXT, ROLES

LIMIT = 512 * 1024
COMMAND = ['/usr/bin/sudo','-n','/usr/sbin/conntrack','-L','-f','ipv4','-p','sctp','-o','extended']
STATES = {'NONE','CLOSED','COOKIE_WAIT','COOKIE_ECHOED','ESTABLISHED','SHUTDOWN_SENT','SHUTDOWN_RECD','SHUTDOWN_ACK_SENT','HEARTBEAT_SENT','HEARTBEAT_ACKED'}

def parse_conntrack(raw):
    if raw is None: return None
    if not isinstance(raw,str) or len(raw.encode())>LIMIT: return None
    result=[]
    try:
        for line in raw.splitlines():
            if not line.strip(): continue
            fields=line.split()
            if fields[:2]==['ipv4','2']: fields=fields[2:]
            if len(fields)<12 or fields[:2]!=['sctp','132'] or not fields[2].isdigit() or fields[3] not in STATES: return None
            pairs=[x.split('=',1) for x in fields[4:] if '=' in x and x.split('=',1)[0] in ('src','dst','sport','dport')]
            if [k for k,v in pairs]!=['src','dst','sport','dport']*2: return None
            def tup(part):
                src,dst=(str(ipaddress.IPv4Address(part[i][1])) for i in (0,1))
                ports=[int(part[i][1]) for i in (2,3)]
                if any(not part[i][1].isdigit() for i in (2,3)) or not all(1<=p<=65535 for p in ports): raise ValueError()
                return (src,dst,*ports)
            result.append((tup(pairs[:4]),tup(pairs[4:]),fields[3], '[ASSURED]' in fields and '[UNREPLIED]' not in fields))
        return result
    except (ValueError,TypeError,IndexError): return None

def read_conntrack():
    # Only a literal list command is executed here with privilege. Python and Kubernetes stay unprivileged.
    if not Path(COMMAND[2]).is_file(): return None,'CONNTRACK_TOOL_NOT_FOUND'
    proc=None; sel=selectors.DefaultSelector(); data=bytearray(); started=time.monotonic()
    try:
        proc=subprocess.Popen(COMMAND,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=False,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
        sel.register(proc.stdout,selectors.EVENT_READ)
        while sel.get_map():
            left=5-(time.monotonic()-started)
            if left<=0: return None,'CONNTRACK_READ_TIMEOUT'
            for key,_ in sel.select(left):
                chunk=os.read(key.fileobj.fileno(),65536)
                if not chunk: sel.unregister(key.fileobj); continue
                data.extend(chunk)
                if len(data)>LIMIT: return None,'CONNTRACK_OUTPUT_LIMIT'
        if proc.wait(timeout=max(.01,5-(time.monotonic()-started)))!=0: return None,'CONNTRACK_READ_FAILED_OR_PRIVILEGE_REQUIRED'
        raw=data.decode('ascii','strict')
        if parse_conntrack(raw) is None: return None,'CONNTRACK_FORMAT_UNSUPPORTED'
        return raw,'CONNTRACK_READ_COMPLETE'
    except (OSError,UnicodeError,subprocess.TimeoutExpired): return None,'CONNTRACK_READ_FAILED_OR_TIMEOUT'
    finally:
        sel.close()
        if proc is not None:
            if proc.poll() is None:
                try: proc.kill()
                except OSError: pass
                try: proc.wait(timeout=1)
                except subprocess.TimeoutExpired: pass
            proc.stdout.close()

def candidate(inv,tables,scenario):
    if prior.describe(inv,tables,scenario)['status']!='SERVICE_BACKED_RECIPROCAL_CANDIDATE': return None
    bound,_,_,_,aliases,_=inv
    client,server,port,_=base.PATHS[scenario]
    c,s=bound[client]['ip'],bound[server]['ip']
    rows=base.parse(tables[client]); r=next(r for r,state in rows if r['remote_port']==port)
    # Conservative: single-address IPv4 only; no multihoming or mixed direct/VIP rows.
    if set(r['local_ips'])!={c} or len(set(r['remote_ips']))!=1: return None
    vip=next(iter(r['remote_ips']))
    if vip==s or vip not in aliases.get(scenario,set()): return None
    r2=next(r for r,state in base.parse(tables[server]) if r['local_port']==port)
    if set(r2['local_ips'])!={s} or set(r2['remote_ips'])!={c}: return None
    try:
        for ip in (c,s,vip): ipaddress.IPv4Address(ip)
    except ValueError: return None
    return (c,vip,r['local_port'],port),(s,c,port,r['local_port'])

def match(expected,entries):
    if expected is None: return 'NO_UNIQUE_SERVICE_TUPLE'
    if entries is None: return 'CONNTRACK_NOT_OBSERVABLE'
    original,reply=expected
    found=[x for x in entries if x[0]==original]
    if not found: return 'ORIGINAL_TUPLE_NOT_OBSERVED'
    if len(found)!=1: return 'AMBIGUOUS_ORIGINAL_TUPLE'
    if found[0][1]!=reply: return 'REPLY_TUPLE_MISMATCH'
    if found[0][2:]!=('ESTABLISHED',True): return 'STATE_OR_REPLY_NOT_QUALIFIED'
    return 'EXACT_ESTABLISHED_ASSURED_DNAT_TUPLE'

def local_binding(pods,inv,hostname):
    if not hostname: return False
    return all(p['spec'].get('nodeName')==hostname for b in inv[0].values() for p in pods['items'] if p['metadata']['uid']==b['uid'])

def evaluate(samples,reads,*,now,hostname,origin='OFFLINE_UNTRUSTED'):
    report=prior.evaluate(samples,now=now,origin=origin)
    if len(reads)!=2: raise ValueError('READ_COUNT')
    info=[]
    for sample,(raw,read_status) in zip(samples,reads):
        before,sv,ep,tables,after,sv2,ep2,start,end=sample
        inv=prior.inventory(after,sv2,ep2,end)
        local=local_binding(before,inv,hostname) and local_binding(after,inv,hostname)
        entries=parse_conntrack(raw) if local and read_status=='CONNTRACK_READ_COMPLETE' else None
        info.append((inv,tables,entries,local,read_status))
    paths=[]
    for old in report['paths']:
        scenario=old['scenario']; expected=[candidate(i,t,scenario) for i,t,_,_,_ in info]
        statuses=[match(ex,e) if local else 'LOCAL_NODE_BINDING_UNQUALIFIED' for ex,(_,_,e,local,_) in zip(expected,info)]
        qualified=expected[0] is not None and expected[0]==expected[1] and statuses==['EXACT_ESTABLISHED_ASSURED_DNAT_TUPLE']*2
        paths.append({'scenario':scenario,'alarm_policy':old['alarm_policy'],'api_transport_status':old['transport_status'],
                      'conntrack_samples':statuses,'tuple_consistent':expected[0] is not None and expected[0]==expected[1],
                      'nat_status':'CONNTRACK_DNAT_TUPLE_MATCH_OBSERVED_TWICE' if qualified else 'NAT_MAPPING_NOT_QUALIFIED',
                      'nat_mapping_verified_in_sampled_conntrack':qualified and origin=='LOCAL_READ_ONLY_COLLECTION',
                      'protocol_status':'NOT_OBSERVABLE','root_cause_confirmed':False})
    return {'schema':'l3-r41.3b1b-conntrack-v1','input_origin':origin,'paths':paths,'conntrack_read_statuses':[i[-1] for i in info],
            'local_node_binding_qualified':all(i[3] for i in info),'table_collection_complete':report['table_collection_complete'],
            'confirmed_root_causes':0,'authenticated_protocol_failures':0,'recovery_executor':'DISABLED','journal_writes':0,'alarms_emitted':0,'kubernetes_mutations':0,
            'limitations':['IPV4_SINGLE_ADDRESS_DNAT_ONLY','CONNTRACK_STATE_NOT_PACKET_CAPTURE_OR_PROCESS_OWNERSHIP','NO_AUTHENTICATED_PROTOCOL_PROCEDURE','NON_ATOMIC_SNAPSHOTS','NOT_MERGED_INTO_CLASSIFIER']}

def inspect_live(root):
    import resource
    gate = prior.gate
    EvidenceGate = prior.EvidenceGate
    gate(os.geteuid()!=0, "RUN_AS_NORMAL_USER")
    try:
        nscheck=subprocess.run(["/usr/bin/sudo","-n","/usr/bin/stat","-L","-c","%i","/proc/1/ns/net"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,timeout=3,check=False)
        host_ns_ok=nscheck.returncode==0 and int(nscheck.stdout.strip())==os.stat("/proc/self/ns/net").st_ino
    except (OSError,ValueError,subprocess.TimeoutExpired): host_ns_ok=False
    gate(host_ns_ok,"HOST_NETWORK_NAMESPACE_REQUIRED")
    hostname=socket.gethostname().lower()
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
        check_context(); samples=[]; reads=[]
        for index in range(2):
            gate(governance()==safe and bound_state()==context, 'GOVERNANCE_OR_ACTIVE_CONTEXT_DRIFT')
            args=['get','pods','-n',NS,'-o','json']; before=reader(args); start=time.time()
            bound=base.bindings(before,start)
            sv,ep=network_lists()
            tables={r:base.read_table(cfg,r,bound[r]['name']) if bound[r]['state']=='running' else None for r in ROLES}
            inv=prior.inventory(before,sv,ep,start)
            reads.append(read_conntrack() if local_binding(before,inv,hostname) else (None,"LOCAL_NODE_BINDING_UNQUALIFIED"))
            sv2,ep2=network_lists()
            after=reader(args); end=time.time(); samples.append((before,sv,ep,tables,after,sv2,ep2,start,end))
            if index==0: time.sleep(10)
        check_context(); gate(governance()==safe and bound_state()==context, 'GOVERNANCE_OR_ACTIVE_CONTEXT_DRIFT')
        return evaluate(samples,reads,now=time.time(),hostname=hostname,origin='LOCAL_READ_ONLY_COLLECTION')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inspect-live-readonly',action='store_true',required=True)
    parser.parse_args()
    try:
        root=Path(__file__).resolve().parents[2]
        prior.gate(root==Path.cwd().resolve() and (root/'.git').exists(),'REPOSITORY_ROOT_MISMATCH')
        result=inspect_live(root)
        print(json.dumps(result,indent=2,sort_keys=True)); return 0 if result['table_collection_complete'] and result['conntrack_read_statuses']==['CONNTRACK_READ_COMPLETE']*2 and result['local_node_binding_qualified'] else 2
    except Exception as exc:
        result=prior.safe_error(exc)
        if type(exc) is prior.EvidenceGate and str(exc) in ('RUN_AS_NORMAL_USER','HOST_NETWORK_NAMESPACE_REQUIRED'): result['failed_gate']=str(exc)
        print(json.dumps(result,indent=2));return 2
if __name__=='__main__': raise SystemExit(main())
