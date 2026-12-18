"""L3-R10: bounded read-only SCTP association *candidate* inventory.

Reads exactly 3 named Pods through Kubernetes API and their per-Pod SCTP tables
using `kubectl exec -- cat /proc/net/sctp/assocs`. No raw tables or addresses
are retained or emitted. No packet capture, logs, shell, network probes, or
workload writes. An SCTP table row is NOT F1/NG Setup protocol evidence.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
import subprocess
import sys
import time

SCHEMA='L3_SCTP_PATH_INVENTORY_READONLY_V1'
NS=re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
POD=re.compile(r'^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$')
CONTAINER=re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
CTX=re.compile(r'^[^\x00-\x1f\x7f]{1,200}$')
MAX_BYTES=65536


def _sha(x):
    return hashlib.sha256(x.encode('utf-8')).hexdigest()


def _digest(x):
    return _sha(json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False))


def _ip(x):
    try:
        val=ipaddress.ip_address(x.split('%',1)[0].strip('[]'))
        if val.version==6 and val.ipv4_mapped:return str(val.ipv4_mapped)
        return str(val)
    except (ValueError,AttributeError):
        return None


def _assoc_ip(token):
    """Normalize SCTP procfs address; a single leading '*' marks primary path.

    The marker is emitted by the Linux kernel on either local or remote
    primary address. It is not part of the IP and proves no setup success.
    Do not relax Kubernetes Pod identity parsing, which still uses `_ip`.
    """
    if not isinstance(token, str) or not token:
        return None
    if token.startswith('*'):
        token = token[1:]
    if not token or '*' in token:
        return None
    return _ip(token)


def parse_assocs(raw):
    """Parse only local/remote port and address columns, fail closed on drift."""
    if not isinstance(raw,str) or len(raw.encode('utf8'))>MAX_BYTES:
        raise ValueError('Invalid or oversized SCTP association table')
    lines=[x.split() for x in raw.splitlines() if x.strip()]
    if not lines:
        raise ValueError('Missing SCTP association table header')
    header=lines[0]
    if 'LPORT' not in header or 'RPORT' not in header or 'LADDRS' not in header or 'RADDRS' not in header or '<->' not in header:
        raise ValueError('Unexpected SCTP association table header')
    idx_l=header.index('LPORT');idx_r=header.index('RPORT'); idx_a=header.index('LADDRS')
    if idx_r!=idx_l+1 or idx_a!=idx_r+1 or header[idx_a+1]!='<->':
        raise ValueError('Unsupported SCTP table layout')
    records=[]
    for row in lines[1:]:
        if len(row)<=idx_a or '<->' not in row or row.index('<->')<=idx_a:
            raise ValueError('Unexpected SCTP table record layout')
        try:lport,rport=int(row[idx_l]),int(row[idx_r])
        except (ValueError,IndexError):raise ValueError('Invalid SCTP port') from None
        if not 1<=lport<=65535 or not 1<=rport<=65535:
            raise ValueError('Out of range SCTP port')
        div=row.index('<->')
        local=[_assoc_ip(x) for x in row[idx_a:div]]
        remote=[]
        for token in row[div+1:]:
            x=_assoc_ip(token)
            if x is None:break
            remote.append(x)
        if not local or not remote or any(x is None for x in local):
            raise ValueError('Invalid SCTP address lists')
        records.append({'local_port':lport,'remote_port':rport,
                        'local_ips':sorted(set(local)),'remote_ips':sorted(set(remote))})
    if len(records)>256:raise ValueError('Unbounded SCTP association records')
    return records


def _run(argv,timeout=12):
    p=subprocess.run(['kubectl',*argv], capture_output=True,timeout=timeout,check=False)
    if p.returncode:
        raise RuntimeError('Kubernetes read or scoped exec failed')
    if len(p.stdout)>MAX_BYTES:
        raise ValueError('Oversized Kubernetes read response')
    return p.stdout.decode('utf8','strict')


def _pod(ctx,ns,name,container=None):
    """Bind one explicit regular container to the Pod UID, never guess a sidecar."""
    data=json.loads(_run(['--context='+ctx,'--request-timeout=10s','get',
                           '--raw=/api/v1/namespaces/'+ns+'/pods/'+name]))
    if not isinstance(data,dict) or data.get('kind')!='Pod':raise ValueError('Wrong pod API kind')
    meta=data.get('metadata',{})
    if meta.get('name')!=name or meta.get('namespace')!=ns or not meta.get('uid'):
        raise ValueError('Pod identity mismatch')
    status=data.get('status',{})
    ip=_ip(status.get('podIP'))
    if not ip:raise ValueError('Pod IP unavailable')
    containers=data.get('spec',{}).get('containers',[])
    if not isinstance(containers,list) or not containers or len(containers)>50:
        raise ValueError('Pod regular-container list is invalid')
    names=[]
    for row in containers:
        cname=row.get('name') if isinstance(row,dict) else None
        if not isinstance(cname,str) or not CONTAINER.fullmatch(cname):
            raise ValueError('Invalid regular-container name')
        names.append(cname)
    if len(names)!=len(set(names)):
        raise ValueError('Duplicate regular-container names')
    if container is None:
        if len(names)!=1:
            raise ValueError('Pod has multiple containers; explicit --cu-container/--du-container/--amf-container required')
        cname=names[0]
    else:
        if not isinstance(container,str) or not CONTAINER.fullmatch(container):
            raise ValueError('Invalid explicit container name')
        if container not in names:
            raise ValueError('Requested container not in Pod regular containers')
        cname=container
    return {'ip':ip,'uid':meta['uid'],'container':cname,
            'ready':status.get('phase')=='Running'}


def evaluate(identities, tables, now, context, namespace):
    """Compare independent per-Pod table rows against Kubernetes Pod IPs."""
    if set(identities)!= {'cu','du','amf'} or set(tables)!=set(identities):
        raise ValueError('Exactly CU, DU and AMF required')
    if type(now) not in (int,float) or not 0<now<1e12:
        raise ValueError('Invalid time')
    parsed={}
    for role in ('cu','du','amf'):
        item=identities[role]
        if not isinstance(item,dict) or not isinstance(item.get('uid'),str):raise ValueError('Pod metadata invalid')
        ip=_ip(item.get('ip'))
        if not ip:raise ValueError('Pod IP missing')
        parsed[role]=parse_assocs(tables[role])
    paths={}
    for label,left,right,port in [('F1','cu','du',38472),('NGAP','cu','amf',38412)]:
        def matches(src,dst):
            target=identities[dst]['ip']
            return sum(1 for row in parsed[src]
                       if target in row['remote_ips'] and port in (row['local_port'],row['remote_port'])
                       and (identities[src]['ip'] in row['local_ips'] or '0.0.0.0' in row['local_ips'] or '::' in row['local_ips']))
        a,b=matches(left,right),matches(right,left)
        paths[label]={'first_role':left.upper(),'second_role':right.upper(),
                      'standard_port':port,'first_peer_row_count':a,'second_peer_row_count':b,
                      'status':('BOTH_POD_TABLES_SHOW_PEER_CANDIDATES' if a and b else
                                'ONE_POD_TABLE_SHOWS_PEER_CANDIDATE' if a or b else
                                'NO_PEER_CANDIDATE_IN_SNAPSHOT'),
                      'sctp_established_state_verified':False,
                      'f1_ng_setup_verified':False,'native_3gpp_procedure_authenticated':False}
    result={'schema':SCHEMA,'observed_at_utc':datetime.fromtimestamp(now,timezone.utc).isoformat(),
            'namespace':namespace,'kube_context_sha256':_sha(context),
            'pod_identities':{k:{'uid_sha256':_sha(namespace+'/'+identities[k]['uid']),
                                'ip_sha256':_sha(identities[k]['ip']),
                                'sctp_table_entries':len(parsed[k])} for k in ('cu','du','amf')},
            'paths':paths,
            'source':'POD_NETNS_PROCFS_READ_ONLY_EXEC',
            'protocol_provenance_authenticated':False,'native_root_cause_qualified':False,
            'kubernetes_osm_mutations':0,'journal_modified':False,
            'recovery_executor':'DISABLED','production_execution_eligible':False,
            'snapshot_atomic':False}
    result['record_sha256']=_digest(result)
    return result


def collect(context,namespace,cu,du,amf,*,cu_container=None,du_container=None,amf_container=None):
    if not isinstance(context,str) or not CTX.fullmatch(context) or context.startswith('-'):
        raise ValueError('Invalid context')
    if not isinstance(namespace,str) or not NS.fullmatch(namespace):raise ValueError('Invalid namespace')
    roles={'cu':cu,'du':du,'amf':amf}
    if any(not isinstance(v,str) or not POD.fullmatch(v) for v in roles.values()):
        raise ValueError('Invalid Pod name')
    if len(set(roles.values()))!=3:raise ValueError('Pod names must be different')
    selected={'cu':cu_container,'du':du_container,'amf':amf_container}
    if any(v is not None and (not isinstance(v,str) or not CONTAINER.fullmatch(v))
           for v in selected.values()):
        raise ValueError('Invalid container selection')
    actual=_run(['config','current-context']).strip()
    if actual!=context:raise ValueError('Kubernetes context mismatch')
    identities={}
    for role,name in roles.items():
        identities[role]=_pod(context,namespace,name,selected[role])
    tables={}
    for role,name in roles.items():
        tables[role]=_run(['--context='+context,'--request-timeout=10s','exec','--namespace='+namespace,
                           name,'--container='+identities[role]['container'],'--','cat','/proc/net/sctp/assocs'])
    # Re-read identities to detect Pod recreation between data sources.
    for role,name in roles.items():
        confirm=_pod(context,namespace,name,selected[role])
        if confirm['uid']!=identities[role]['uid'] or confirm['ip']!=identities[role]['ip'] or confirm['container']!=identities[role]['container']:
            raise ValueError('Pod identity changed during observation')
    return evaluate(identities,tables,time.time(),context,namespace)


def fixture_demo():
    h='ASSOC SOCK STY SST ST HBKT ASSOC-ID TX_QUEUE RX_QUEUE UID INODE LPORT RPORT LADDRS <-> RADDRS HBINT\n'
    def row(lp,rp,src,dst):return f'0 0 1 1 3 0 10 0 0 100 200 {lp} {rp} {src} <-> {dst} 300\n'
    identities={'cu':{'ip':'10.1.0.10','uid':'a'},'du':{'ip':'10.1.0.11','uid':'b'},'amf':{'ip':'10.1.0.12','uid':'c'}}
    tables={'cu':h+row(38472,40000,'10.1.0.10','10.1.0.11'),
            'du':h+row(40000,38472,'10.1.0.11','10.1.0.10'),
            'amf':h}
    return evaluate(identities,tables,2000000000.0,'OFFLINE','lab')


def main(argv=None):
    p=argparse.ArgumentParser(description='Read-only L3-R10 SCTP candidate path inventory (does NOT validate F1 or NG Setup)')
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--fixture-demo',action='store_true')
    g.add_argument('--collect',action='store_true')
    p.add_argument('--context');p.add_argument('--namespace');p.add_argument('--cu');p.add_argument('--du');p.add_argument('--amf')
    p.add_argument('--cu-container');p.add_argument('--du-container');p.add_argument('--amf-container')
    a=p.parse_args(argv)
    if a.collect and not all([a.context,a.namespace,a.cu,a.du,a.amf]):p.error('--collect requires --context --namespace --cu --du --amf')
    if a.fixture_demo and any([a.context,a.namespace,a.cu,a.du,a.amf,
                               a.cu_container,a.du_container,a.amf_container]):
        p.error('Fixture mode takes no cluster arguments')
    try:
        result=(collect(a.context,a.namespace,a.cu,a.du,a.amf,
                        cu_container=a.cu_container,du_container=a.du_container,
                        amf_container=a.amf_container) if a.collect else fixture_demo())
        print(json.dumps(result,sort_keys=True,indent=2))
        return 0
    except (ValueError,RuntimeError,UnicodeError,subprocess.TimeoutExpired,json.JSONDecodeError) as e:
        print('STOP:',type(e).__name__,str(e)[:140],file=sys.stderr)
        return 1

if __name__=='__main__':raise SystemExit(main())
