"""R41 normal collector shadow adapter. No alarm ingestion or lifecycle authority.

One read-only bracket per collection, using reviewed role and SCTP parsers.
Observations are source assertions, not authenticated protocol outcomes.
"""
import time
from pathlib import Path
from . import l3_r41_five_recovery as five
from . import l3_r41_3b_transport_evidence as transport
from . import l3_r41_3b1a_path_diagnostics as paths
from .kubernetes import KubernetesReader

SCHEMA = 'r41-normal-collector-shadow-v1'
MAX_BRACKET = 20

def report(status, *, candidates=(), roles=None, edges=None):
    return {'schema':SCHEMA,'mode':'SHADOW','status':status,
            'roles':roles or {},'edges':edges or {},'candidate_events':list(candidates),
            'alarms_emitted':0,'execution_allowed':False,'recovery_executor':'DISABLED',
            'protocol_status':'NOT_AUTHENTICATED','ue_service_status':'NOT_QUALIFIED'}


def scope(state):
    c=state.get('context',{}); o=state.get('osm',{})
    ids=(c.get('cluster_uid'),o.get('active_instance_id'),o.get('core_instance_id'))
    if c.get('namespace')!=five.NS or not all(five.known(x) for x in ids) or ids[1]==ids[2]:
        raise ValueError('SCOPE_UNAVAILABLE')
    return ids


def assess(state, before, after, tables, start, end, *, now):
    """Pure function; preserve unknowns; proposals are never ingested here."""
    cluster,ran,core=scope(state)
    if not all(five.stamp(x) for x in (start,end,now)) or not (0<=end-start<=MAX_BRACKET and 0<=now-end<=15):
        return report('INVALID_TIME')
    p1,s1,e1,n1=before; p2,s2,e2,n2=after
    r1,r2=five.role_rows(p1),five.role_rows(p2)
    nodes1,nodes2=five.node_rows(n1),five.node_rows(n2)
    roles={}; candidates=[]; edges={}
    for role in ('cu','du','amf'):
        a,b=r1.get(role),r2.get(role); expected=core if role=='amf' else ran
        if not a or not b or not five.known(b.get('node')) or b.get('service')!=expected or any(a.get(k)!=b.get(k) for k in ('uid','name','node','created','service')) or b['created']>start:
            roles[role]={'status':'UNBOUND'}; continue
        n=nodes1.get(b['node']); healthy=bool(n and n==nodes2.get(b['node']) and n[1] is True)
        ready=b['pod_ready'] if a['pod_ready'] is b['pod_ready'] and type(b['pod_ready']) is bool else None
        app=b['app_ready'] if a['app_ready'] is b['app_ready'] and type(b['app_ready']) is bool else None
        roles[role]={'status':'BOUND','pod_ready':ready,'app_ready':app,'node_ready':healthy}
        if role=='amf' and healthy and ready is not None and app is ready:
            candidates.append({'alarm_type':'AMFUnavailable','status':'resolved' if ready else 'firing',
                'resource':b['name'],'service':core,'node':b['node'],'observations':{
                'resource_uid':b['uid'],'pod_ready':ready,'metric_present':True,
                'service_degraded':not ready,'protected_state':True}})
    # Transport unavailable is independent of AMF readiness. Do not treat
    # an exec error or a stopped endpoint as proof that an association is absent.
    try:
        inv1=paths.inventory(p1,s1,e1,start); inv2=paths.inventory(p2,s2,e2,end)
        transport.stable(inv1[0],inv2[0]); paths.gate(inv1[1:]==inv2[1:],'NETWORK_INVENTORY_DRIFT')
        for scenario,(client,server,port,policy) in transport.PATHS.items():
            if any(roles.get(r,{}).get('status')!='BOUND' or not roles[r]['node_ready'] for r in (client,server)):
                edges[scenario]={'status':'UNBOUND'}; continue
            d=paths.describe(inv2,tables,scenario); status=d['status']
            edges[scenario]={'status':status,'qualified_service_alias_count':d['qualified_service_alias_count']}
            value=None
            if status in ('DIRECT_RECIPROCAL_ESTABLISHED_ROWS','SERVICE_BACKED_RECIPROCAL_CANDIDATE'):
                value=True
            elif status=='NO_MATCHING_PORT_ROWS' and d['qualified_service_alias_count']>0:
                # Only report scoped absence for a declared/qualified expected path.
                # A dependency can be unready; the normal engine may inhibit it.
                value=False
            if value is None:continue
            a,b=r2[client],r2[server]; key='f1_association' if scenario=='f1_loss' else 'ngap_association'
            observations={'resource_uid':a['uid'],key:value,'pod_ready':roles[client]['pod_ready']}
            # Do not claim core_healthy from AMF readiness alone.
            candidates.append({'alarm_type':policy,'status':'resolved' if value else 'firing',
                'resource':a['uid']+('/f1c/' if scenario=='f1_loss' else '/n2/')+b['uid'],
                'service':ran,'node':a['node'],'observations':observations})
    except (ValueError,TypeError,KeyError,AttributeError,IndexError):
        edges={k:{'status':'UNAVAILABLE_OR_DRIFT'} for k in transport.PATHS}
        candidates=[c for c in candidates if c['alarm_type']=='AMFUnavailable']
    for c in candidates:
        c.update(cluster=cluster,namespace=five.NS,timestamp=end,source='r41-shadow-kubernetes-sctp')
    return report('SAMPLED',candidates=candidates,roles=roles,edges=edges)


def collect_shadow(cfg,state,*,clock=time.time):
    """Read-only on reviewed namespace. No shell, sudo, journal or nested lock.

    Serial bounded reads; strict elapsed-time rejection, no retry loop.
    The normal caller already owns the collection lock.
    """
    try:
        scope(state)
    except (ValueError,TypeError,AttributeError):return report('OUT_OF_SCOPE')
    def api(kind):
        reader=KubernetesReader(cfg,five.NS,timeout=3,max_output=2*1024*1024)
        command=['kubectl','--kubeconfig',cfg['OSM_KUBECONFIG_PATH'],'--context',five.EXPECTED_CONTEXT,
                 '--request-timeout=3s','--chunk-size=0','get',kind,'-o','json']
        if kind!='nodes':command.extend(['-n',five.NS])
        try:
            return reader.run_json(command)
        except Exception as error:
            error.r41_resource_kind=kind
            raise
    def bracket():
        # One bounded subprocess at a time to avoid task contention.
        return tuple(api(kind) for kind in
                     ('pods','services','endpoints','nodes'))
    stage='ACTIVE_STATE'
    try:
        import yaml
        active=Path(cfg['ACTIVE_STATE_PATH'])
        if active.is_symlink() or not active.is_file() or active.stat().st_size>1024*1024:
            return report('ACTIVE_STATE_UNAVAILABLE')
        raw=active.read_bytes()
        if scope(yaml.safe_load(raw))!=scope(state):return report('ACTIVE_STATE_DRIFT')
        stage='BEFORE_BRACKET'
        start=clock(); before=bracket(); roles=five.role_rows(before[0])
        # Transport parser enforces exact app identity, name and fixed command.
        try:
            bound=transport.bindings(before[0],clock())
        except (ValueError,TypeError,KeyError,AttributeError):bound={}
        def table(role):
            b=bound.get(role)
            expected=scope(state)[2 if role=='amf' else 1]
            return transport.read_table(cfg,role,b['name']) if b and b['state']=='running' and roles.get(role,{}).get('service')==expected else None
        stage='SCTP_TABLES'
        tables={role:table(role) for role in transport.ROLES}
        stage='AFTER_BRACKET'
        after=bracket(); end=clock()
        if active.read_bytes()!=raw:return report('ACTIVE_STATE_DRIFT')
        stage='ASSESS'
        return assess(state,before,after,tables,start,end,now=clock())
    except Exception as error:
        result=report('SOURCE_UNAVAILABLE')
        result['diagnostic']={
            'stage':stage,
            'exception_class':type(error).__name__,
            'resource_kind':getattr(error,'r41_resource_kind',None)
        }
        detail=getattr(error,'diagnostic',None)
        if isinstance(detail,dict):
            allowed=('stage','exception_class','failure_class',
                     'category','returncode','exit_code','stdout_bytes',
                     'stderr_bytes','stderr_bytes_captured','watchdog',
                     'cleanup_exit_code',
                     'cleanup_signal')
            result['diagnostic']['reader']={
                k:detail[k] for k in allowed
                if k in detail
                and isinstance(detail[k],(str,int,type(None)))
            }
        return result
