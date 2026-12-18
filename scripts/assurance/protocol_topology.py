"""Pure architecture-neutral topology admission and protocol-state correlation.

No network, acquisition, lifecycle or journal I/O. Existing live paths opt in to
nothing here. Inputs are trusted collector projections, not self-authenticating
claims. Semantic/identity review must occur independently of measurements.
"""
import ipaddress
import math
from .model import digest


def fresh(at, now):
    return (type(at) in (int,float) and type(now) in (int,float) and
            math.isfinite(at) and math.isfinite(now) and 0 <= now-at <= 120)


def pod_identity(pod, pin, namespace):
    if not isinstance(pin,dict):return False
    keys=('name','uid','owner_uid','pod_ip')
    if any(not isinstance(pin.get(k),str) or not pin[k] or pod.get(k)!=pin[k] for k in keys):return False
    if pod.get('namespace')!=namespace or pod.get('host_network') is not False:return False
    old=pin.get('containers');current=pod.get('containers')
    if not isinstance(old,list) or not old or not isinstance(current,list):return False
    if len({c.get('name') for c in old})!=len(old) or len(current)!=len(old):return False
    for c in old:
        matches=[v for v in current if v.get('name')==c.get('name')]
        if len(matches)!=1:return False
        if any(not isinstance(c.get(k),str) or not c[k] or matches[0].get(k)!=c[k] for k in ('name','container_id','image_id')):return False
    return True


def resolve(topology, pins, address, port, *, now):
    """Resolve a direct pod IP or Service VIP into a validated candidate set.

    Multiple backends remain AMBIGUOUS. Never choose by readiness, ordering or
    an address mentioned in a log. NodePort/external/NAT/multihoming unsupported.
    A mapping is topology only and never reports protocol health.
    """
    unknown={'status':'UNKNOWN','candidates':[],'reason':'invalid_or_incomplete_topology','health':'UNKNOWN'}
    try:
        if (topology.get('provenance')!='LIVE' or topology.get('complete') is not True
                or not fresh(topology.get('observed_at'),now)):return unknown
        scope={k:topology[k] for k in ('cluster_uid','namespace_uid','namespace')}
        if any(not isinstance(v,str) or not v for v in scope.values()) or any(pins.get(k)!=v for k,v in scope.items()):return unknown
        if type(port) is not int or not 0<port<=65535:return unknown
        ipaddress.ip_address(address)
        pods=topology['pods'];services=topology['services'];slices=topology['slices']
        if len(pods)>256 or len(services)>64 or len(slices)>256:return unknown
        if len({p['uid'] for p in pods})!=len(pods):return unknown
        if len({s['uid'] for s in services})!=len(services) or len({s['uid'] for s in slices})!=len(slices):return unknown
        def bound(p):return pod_identity(p,pins['pods'].get(p['uid']),scope['namespace'])
        direct=[p for p in pods if p.get('pod_ip')==address]
        svcs=[s for s in services if address in s.get('cluster_ips',[])]
        if direct and svcs:return unknown
        if direct:
            if len(direct)!=1 or not bound(direct[0]):return unknown
            return {'status':'RESOLVED','candidates':[direct[0]['uid']],'reason':'direct_pod_ip','health':'UNKNOWN'}
        if len(svcs)!=1:return unknown
        svc=svcs[0]
        if svc.get('namespace')!=scope['namespace'] or pins.get('services',{}).get(svc['name'])!=svc['uid']:return unknown
        selector=svc.get('selector')
        if not isinstance(selector,dict) or not selector:return unknown
        # Missing label coverage is UNKNOWN, never fabricated from Service selectors.
        if any(p.get('selector_labels_complete') is not True or not isinstance(p.get('labels'),dict) for p in pods):return unknown
        selected={p['uid']:p for p in pods if p.get('namespace')==scope['namespace'] and all(p['labels'].get(k)==v for k,v in selector.items())}
        ports=[p for p in svc['ports'] if p.get('port')==port and p.get('protocol')=='SCTP']
        if len(ports)!=1 or not selected:return unknown
        service_port=ports[0];target=service_port.get('target_port',port)
        service_slices=[s for s in slices if s.get('service_name')==svc['name']]
        if not service_slices:return unknown
        found=set()
        for sl in service_slices:
            if sl.get('namespace')!=scope['namespace'] or sl.get('owner_service_uid')!=svc['uid']:return unknown
            matched_ports=[p for p in sl['ports'] if p.get('name')==service_port.get('name') and p.get('protocol')=='SCTP']
            if len(matched_ports)!=1:return unknown
            for endpoint in sl['endpoints']:
                ref=endpoint.get('target_ref',{})
                if ref.get('kind')!='Pod' or ref.get('namespace')!=scope['namespace']:return unknown
                p=selected.get(ref.get('uid'))
                if p is None or ref.get('name')!=p['name'] or not bound(p):return unknown
                if endpoint.get('addresses')!=[p['pod_ip']]:return unknown
                conditions=endpoint.get('conditions',{})
                if conditions.get('ready') is not True or conditions.get('serving') is False or conditions.get('terminating') is True:return unknown
                if p.get('ready') is not True:return unknown
                if type(target) is str:
                    matches=[v for c in p['containers'] for v in c.get('ports',[]) if v.get('name')==target and v.get('protocol')=='SCTP']
                    if len(matches)!=1:return unknown
                    target_number=matches[0]['port']
                else:target_number=target
                if type(target_number) is not int or matched_ports[0].get('port')!=target_number:return unknown
                found.add(p['uid'])
        if found!=set(selected):return unknown
        return {'status':'RESOLVED' if len(found)==1 else 'AMBIGUOUS','candidates':sorted(found),
                'service_uid':svc['uid'],'reason':'service_backends','health':'UNKNOWN'}
    except (KeyError,TypeError,ValueError,AttributeError):return unknown


def profile(workloads, interfaces):
    """Explicit deployment interface profile, not an architecture-name guess.

    workloads maps configured roles to pod UIDs; interfaces lists id/protocol,
    local_role/peer_role, configured and required booleans. No implicit F1/E2.
    Registry chart KDU roles can seed workloads, but do not prove live bindings.
    """
    if not isinstance(workloads,dict) or not isinstance(interfaces,list) or len(interfaces)>16:raise ValueError('Invalid interface profile')
    ids=set();out=[]
    for row in interfaces:
        if (not isinstance(row,dict) or not isinstance(row.get('id'),str) or not row['id'] or row['id'] in ids
                or row.get('protocol') not in ('F1','NGAP','E2')
                or type(row.get('configured')) is not bool or type(row.get('required')) is not bool):raise ValueError('Invalid interface')
        ids.add(row['id'])
        if row['configured'] and (row.get('local_role') not in workloads or row.get('peer_role') not in workloads):raise ValueError('Unbound interface roles')
        if row['required'] and not row['configured']:raise ValueError('Required interface unconfigured')
        if row['configured'] and (not all(isinstance(workloads[r],str) and workloads[r] for r in (row['local_role'],row['peer_role'])) or workloads[row['local_role']]==workloads[row['peer_role']]):raise ValueError('Invalid peer identity')
        out.append(dict(row))
    return {'workloads':dict(workloads),'interfaces':out}


def correlate(topology, pins, deployment, endpoints, evidence, *, now):
    """Independent per-interface application state; transport stays separate.

    HEALTHY/FAILED requires two current, agreeing application-state assertions
    with reviewed semantics and exact observer/peer/container identities. Setup
    events, silent logs and transport alone cannot establish current state.
    """
    deployment=profile(deployment['workloads'],deployment['interfaces'])
    result={};events=[];topology_id=digest(topology)
    for edge in deployment['interfaces']:
        item={'status':'UNKNOWN','transport':'UNKNOWN','setup_events':0,'ownership':'UNKNOWN'};result[edge['id']]=item
        if not edge['configured']:item['status']='NOT_CONFIGURED';continue
        local=deployment['workloads'][edge['local_role']];peer=deployment['workloads'][edge['peer_role']]
        ep=endpoints.get(edge['id'],{})
        mapping=resolve(topology,pins,ep.get('address'),ep.get('port'),now=now)
        if mapping['status']!='RESOLVED' or mapping['candidates']!=[peer]:continue
        current_pods={p['uid']:p for p in topology['pods']}
        if local not in current_pods or not pod_identity(current_pods[local],pins['pods'].get(local),topology['namespace']):continue
        samples=[]
        for row in evidence if isinstance(evidence,list) and len(evidence)<=256 else []:
            if not isinstance(row,dict) or row.get('interface_id')!=edge['id'] or row.get('protocol')!=edge['protocol']:continue
            observer=row.get('observer_uid');other=peer if observer==local else local if observer==peer else None
            if other is None or row.get('peer_uid')!=other or row.get('peer_identity_verified') is not True:continue
            if row.get('topology_digest')!=topology_id or row.get('provenance')!='LIVE' or not fresh(row.get('observed_at'),now) or abs(row['observed_at']-topology['observed_at'])>10:continue
            pod=current_pods.get(observer,{})
            if not pod_identity(pod,pins['pods'].get(observer),topology['namespace']):continue
            containers=[c for c in pod['containers'] if c['name']==row.get('container_name')]
            if len(containers)!=1 or any(row.get(k)!=containers[0].get(k) for k in ('container_id','image_id')):continue
            if not all(isinstance(row.get(k),str) and row[k].strip() for k in ('semantic_review_id','source_id')) or row.get('coverage_complete') is not True:continue
            source=pins.get('sources',{}).get(row['source_id'],{})
            if (source.get('review_id')!=row['semantic_review_id'] or source.get('observer_uid')!=observer
                    or source.get('peer_uid')!=other or source.get('container_name')!=row['container_name']
                    or source.get('protocol')!=edge['protocol'] or source.get('kind')!=row.get('kind')
                    or source.get('interface_id')!=edge['id'] or source.get('peer_identity_supported') is not True
                    or source.get('coverage_supported') is not True):continue
            if row.get('kind')=='SETUP_EVENT':item['setup_events']+=1
            elif row.get('kind') in ('CURRENT_PROTOCOL_STATE','TRANSPORT_STATE') and row.get('state') in ('UP','DOWN'):samples.append(row)
        def consensus(kind):
            rows=[r for r in samples if r['kind']==kind]
            # Contradictory evidence in the window remains UNKNOWN, no last-wins.
            if len({r['state'] for r in rows})>1:return 'UNKNOWN',None,True
            if {r['observer_uid'] for r in rows}!={local,peer}:return 'UNKNOWN',None,False
            if max(r['observed_at'] for r in rows)-min(r['observed_at'] for r in rows)>10:return 'UNKNOWN',None,False
            return rows[0]['state'],min(r['observed_at'] for r in rows),False
        app,at,app_conflict=consensus('CURRENT_PROTOCOL_STATE');transport,_,transport_conflict=consensus('TRANSPORT_STATE')
        item['transport']=transport
        if app!='UNKNOWN':item['status']='HEALTHY' if app=='UP' else 'FAILED';item['observed_at']=at
        # Contradictory application and transport state cannot assert health.
        if app_conflict or transport_conflict or (app!='UNKNOWN' and transport!='UNKNOWN' and app!=transport):item['status']='UNKNOWN'
        # Existing association alarms require independent transport evidence too;
        # never rename an application rejection into a transport loss.
        if item['status'] in ('HEALTHY','FAILED') and transport==app and edge['protocol'] in ('F1','NGAP'):
            key='f1_association' if edge['protocol']=='F1' else 'ngap_association'
            observations={key:app=='UP','ownership_verified':False,'namespace_uid':topology['namespace_uid']}
            observations.update({'pod_ready':None} if edge['protocol']=='F1' else {'core_healthy':None})
            events.append({'alarm_type':'F1AssociationLost' if edge['protocol']=='F1' else 'NGAPAssociationLost',
                'source':'reviewed_protocol_state','cluster':topology['cluster_uid'],'namespace':topology['namespace'],
                'resource':local+'/'+edge['id']+'/'+peer,'service':'unknown','timestamp':at,
                'status':'resolved' if app=='UP' else 'firing','observations':observations})
    return result,events
