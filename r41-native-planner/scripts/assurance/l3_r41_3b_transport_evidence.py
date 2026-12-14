"""R41.3B: two identity-bracketed read-only SCTP snapshots; no procedure claims."""
import argparse
import ipaddress
import json
import math
from pathlib import Path
import re
import subprocess
import sys
import time
from .l3_r41_3a_container_evidence import normalize, require, ROLES, NS, EXPECTED_CONTEXT, TARGETS
from .hybrid_sctp_path_inventory import parse_assocs, _assoc_ip

PATHS = {'f1_loss': ('du','cu',38472,'F1AssociationLost'),
         'ngap_loss': ('cu','amf',38412,'NGAPAssociationLost')}
MAX_SAMPLE = 35
MAX_GAP = 90

def bindings(payload, at):
    result=normalize(payload,at)
    for role,row in result.items():
        pod=next(p for p in payload['items'] if p['metadata']['uid']==row['uid'])
        addr=ipaddress.ip_address(pod['status']['podIP'])
        require(not (addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local))
        row['ip']=str(addr.ipv4_mapped or addr) if addr.version==6 else str(addr)
        require(pod['spec'].get('hostNetwork',False) is False)
    require(len({r['ip'] for r in result.values()})==3)
    return result

def stable(a,b):
    keys=('uid','name','image','cid','restart','state','ip','created')
    require(all(a[r][k]==b[r][k] for r in ROLES for k in keys))

def parse(raw):
    if raw is None: return None
    try:
        require(isinstance(raw,str) and len(raw.encode())<=65536)
        lines=[x for x in raw.splitlines() if x.strip()]
        require(1<=len(lines)<=257)
        header=lines[0].split(); require(len(set(header))==len(header) and 'ST' in header)
        ix=header.index('ST'); require(ix<header.index('LPORT'))
        # Validate layout even for an empty table.
        parse_assocs(lines[0])
        result=[]
        for line in lines[1:]:
            row=parse_assocs(lines[0]+'\n'+line)[0]
            fields=line.split(); sep=fields.index('<->'); suffix=len(header)-header.index('RADDRS')-1
            tail=fields[sep+1:]
            require(len(tail)>suffix and all(_assoc_ip(x) is not None for x in (tail[:-suffix] if suffix else tail)))
            require(not suffix or all(re.fullmatch(r'[0-9]+',x) for x in tail[-suffix:]))
            state=int(fields[ix]); require(0<=state<=12)
            result.append((row,state))
        return result
    except (ValueError,IndexError,TypeError,UnicodeError): return None

def path_sample(bound,tables,client,server,port):
    a,b=bound[client],bound[server]
    if a['state']!='running' or b['state']!='running': return 'ENDPOINT_CONTAINER_NOT_RUNNING'
    x,y=parse(tables[client]),parse(tables[server])
    if x is None or y is None: return 'TABLE_UNAVAILABLE_OR_INVALID'
    def select(rows,src,dst,server_side):
        exact=[]; other=0
        for row,state in rows:
            lp,rp=row['local_port'],row['remote_port']
            if (lp if server_side else rp)!=port: continue
            if src['ip'] in row['local_ips'] and dst['ip'] in row['remote_ips']:
                exact.append((lp,rp,state))
            else: other+=1
        return exact,other
    left,lother=select(x,a,b,False); right,rother=select(y,b,a,True)
    if lother or rother: return 'ALTERNATE_OR_UNBOUND_PATH_PRESENT'
    if not left and not right: return 'NO_DIRECT_PEER_ROWS'
    if len(left)!=1 or len(right)!=1: return 'AMBIGUOUS_OR_ONE_SIDED_PEER_ROWS'
    lp,rp,ls=left[0]; sp,cp,rs=right[0]
    if (lp,rp)!=(cp,sp): return 'AMBIGUOUS_OR_ONE_SIDED_PEER_ROWS'
    # Linux procfs ST=3 follows the existing reviewed Dell observer convention.
    if ls==rs==3: return 'RECIPROCAL_ESTABLISHED_DIRECT_PEER_ROWS'
    if ls!=3 and rs!=3: return 'RECIPROCAL_NON_ESTABLISHED_DIRECT_PEER_ROWS'
    return 'CONFLICTING_ASSOCIATION_STATES'

def evaluate(samples, *, now, origin='OFFLINE_UNTRUSTED'):
    require(origin in ('OFFLINE_UNTRUSTED','LOCAL_READ_ONLY_COLLECTION') and len(samples)==2)
    snapshots=[]
    for before,tables,after,start,end in samples:
        require(all(type(x) in (float,int) and math.isfinite(x) for x in (start,end,now)))
        require(0<=end-start<=MAX_SAMPLE and set(tables)==set(ROLES))
        a,b=bindings(before,start),bindings(after,end); stable(a,b)
        snapshots.append((b,tables))
    require(1<=samples[1][3]-samples[0][4]<=MAX_GAP and 0<=now-samples[1][4]<=15)
    stable(snapshots[0][0],snapshots[1][0])
    results=[]
    for scenario,(client,server,port,policy) in PATHS.items():
        first,second=[path_sample(b,t,client,server,port) for b,t in snapshots]
        candidate=[]
        if first==second=='RECIPROCAL_ESTABLISHED_DIRECT_PEER_ROWS':
            status='TRANSPORT_ESTABLISHED_IN_BOTH_SNAPSHOTS'
        elif first=='RECIPROCAL_ESTABLISHED_DIRECT_PEER_ROWS' and second in ('NO_DIRECT_PEER_ROWS','RECIPROCAL_NON_ESTABLISHED_DIRECT_PEER_ROWS'):
            status='TRANSPORT_CHANGE_OBSERVED'; candidate=['POSSIBLE_DIRECT_SCTP_ASSOCIATION_LOSS']
        elif first==second=='RECIPROCAL_NON_ESTABLISHED_DIRECT_PEER_ROWS':
            status='NON_ESTABLISHED_TRANSPORT_OBSERVED'; candidate=['POSSIBLE_SCTP_ASSOCIATION_ESTABLISHMENT_OR_SHUTDOWN_CONDITION']
        elif first==second=='NO_DIRECT_PEER_ROWS':
            status='DIRECT_PATH_NOT_OBSERVED' # alternate interfaces or NAT not ruled out
        elif second=='ENDPOINT_CONTAINER_NOT_RUNNING':
            status='ENDPOINT_UNAVAILABLE_FOR_TRANSPORT_INSPECTION'; candidate=['POSSIBLE_ENDPOINT_CONTRIBUTION']
        else: status='INCONCLUSIVE_TRANSPORT_EVIDENCE'
        results.append({'scenario':scenario,'alarm_policy':policy,'transport_status':status,
                        'first_snapshot':first,'second_snapshot':second,'cause_candidates':candidate,
                        'protocol_status':'NOT_OBSERVABLE_NO_AUTHENTICATED_CURRENT_PROCEDURE',
                        'protocol_failure_confirmed':False,'root_cause_confirmed':False})
    return {'schema':'l3-r41.3b-transport-evidence-v1','input_origin':origin,'paths':results,
            'role_binding_qualified':True,'table_collection_complete':all(
                parse(t[r]) is not None for b,t in snapshots for r in ROLES if b[r]['state']=='running'),
            'snapshot_atomic':False,'sample_gap_seconds':round(samples[1][3]-samples[0][4],3),
            'sample_durations_seconds':[round(s[4]-s[3],3) for s in samples],
            'confirmed_root_causes':0,
            'authenticated_protocol_failures':0,'kubernetes_mutations':0,'journal_writes':0,
            'alarms_emitted':0,'recovery_executor':'DISABLED',
            'limitations':['DIRECT_PRIMARY_POD_IP_PATHS_ONLY','PROCFS_NETNS_NOT_PROCESS_SOCKET_OWNERSHIP',
                           'NO_SCTP_HANDSHAKE_AUTHENTICATION','NO_CURRENT_F1AP_NGAP_TRANSACTION_DECODE',
                           'NO_PACKET_CAPTURE_OR_TRAFFIC_GENERATION','NOT_MERGED_INTO_R41_1_CLASSIFIER']}

def read_table(cfg,role,name):
    prefix,container=TARGETS[role]
    require(re.fullmatch(re.escape(prefix)+r'[a-z0-9-]{1,64}',name) is not None)
    # Existing reviewed R10/R37 read pattern, explicitly pinned to the configured kubeconfig.
    command=['kubectl','--kubeconfig',cfg['OSM_KUBECONFIG_PATH'],'--context',EXPECTED_CONTEXT,
             '--request-timeout=5s','exec','-n',NS,name,'-c',container,'--','cat','/proc/net/sctp/assocs']
    try:
        p=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL,timeout=8,check=False)
        if p.returncode or len(p.stdout)>65536: return None
        return p.stdout.decode('utf8','strict')
    except (OSError,subprocess.TimeoutExpired,UnicodeError): return None

def inspect_live(root):
    import resource
    from .kubernetes import KubernetesReader
    from .l3_r36_research_protocol_bridge import governance
    from .locking import exclusive
    from .catalog import load_catalog
    require(resource.getrlimit(resource.RLIMIT_AS)[0]==resource.RLIM_INFINITY)
    catalog=load_catalog(); require(len(catalog)==44 and all(v[3] in catalog for v in PATHS.values()))
    sys.path.insert(0,str(root/'scripts'))
    from runtime_config import load_config
    from state_schema import validate_state
    from scenario_registry import load_registry
    import yaml
    cfg=load_config(require=('kubernetes','osm'))
    def bound_state():
        state=validate_state(yaml.safe_load(Path(cfg['ACTIVE_STATE_PATH']).read_text()),load_registry())
        require(state.get('context',{}).get('namespace')==NS)
        return state['context']
    safe={'mode':'OBSERVE_ONLY','emergency_stop':False,'executor':'DISABLED'}
    with exclusive(Path(cfg['RUNTIME_DIR'])/'.l3-collection.lock'):
        require(governance()==safe); context=bound_state()
        reader=KubernetesReader(cfg,NS,budget=4)
        def check_context():
            value=reader.run_json(['kubectl','--kubeconfig',cfg['OSM_KUBECONFIG_PATH'],'config','view','--minify','-o','json'])
            require(value.get('current-context')==EXPECTED_CONTEXT)
        check_context(); samples=[]
        for index in range(2):
            require(governance()==safe and bound_state()==context)
            args=['get','pods','-n',NS,'-o','json']; before=reader(args); start=time.time()
            bound=bindings(before,start)
            tables={r:read_table(cfg,r,bound[r]['name']) if bound[r]['state']=='running' else None for r in ROLES}
            after=reader(args); end=time.time(); samples.append((before,tables,after,start,end))
            if index==0: time.sleep(10)
        check_context(); require(governance()==safe and bound_state()==context)
        return evaluate(samples,now=time.time(),origin='LOCAL_READ_ONLY_COLLECTION')

def main():
    p=argparse.ArgumentParser(description=__doc__); g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--dry-run',action='store_true');g.add_argument('--inspect-live-readonly',action='store_true')
    a=p.parse_args()
    if a.dry_run:
        print(json.dumps({'mode':'OFFLINE_DESIGN','scenarios':list(PATHS),'recovery_executor':'DISABLED'})); return 0
    try:
        root=Path(__file__).resolve().parents[2];require(root==Path.cwd().resolve() and (root/'.git').exists())
        report=inspect_live(root)
        print(json.dumps(report,indent=2,sort_keys=True,allow_nan=False)); return 0 if report['table_collection_complete'] else 2
    except Exception as exc:
        print(json.dumps({'status':'NOT_OBSERVABLE','error_class':type(exc).__name__,'recovery_executor':'DISABLED'})); return 2
if __name__=='__main__': raise SystemExit(main())
