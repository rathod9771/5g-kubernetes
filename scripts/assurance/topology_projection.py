"""Offline projection of separately approved Kubernetes observations.

No client, collector loop, filesystem, credentials or journal access. Raw Pod
specifications are consumed in memory; only selector/identity/port fields survive.
"""
import ipaddress
from .model import digest
from .protocol_topology import fresh


class ProjectionError(ValueError):
    pass


def require(ok, reason):
    if not ok:raise ProjectionError(reason)


def prepare(before, after, services, slices, scope, *, now):
    """Build the resolver input without activating or expanding collection.

    Each envelope has provenance, observed_at, complete, value. Pod envelopes
    must explicitly attest unfiltered_namespace_list=True; collection must stop
    on pagination instead of following it. scope is independently verified.
    services/slices are lists of exact Service / filtered EndpointSlice envelopes.
    Namespace/cluster UIDs cannot be inferred from Pod responses.
    """
    try:
        require(set(scope)=={'cluster_uid','namespace_uid','namespace'} and
                all(isinstance(v,str) and v for v in scope.values()),'SCOPE_IDENTITY_REQUIRED')
        require(isinstance(services,list) and len(services)<=64 and isinstance(slices,list) and len(slices)<=64,'COLLECTION_SCOPE')
        records=[before,after]+services+slices
        for e in records:
            require(e.get('provenance')=='LIVE' and e.get('complete') is True and fresh(e.get('observed_at'),now),'STALE_OR_INCOMPLETE_SOURCE')
        times=[e['observed_at'] for e in records]
        require(max(times)-min(times)<=10,'TOPOLOGY_ACQUISITION_SKEW')
        def listing(e,kind,limit):
            d=e['value'];require(d.get('kind')==kind and isinstance(d.get('items'),list),'LIST_SHAPE')
            require(not d.get('metadata',{}).get('continue') and not d.get('metadata',{}).get('remainingItemCount'),'PAGINATED_OR_TRUNCATED')
            require(len(d['items'])<=limit,'LIST_LIMIT')
            return d['items']
        service_rows=[]
        for e in services:
            d=e['value'];m=d['metadata'];s=d['spec']
            require(d.get('kind')=='Service' and m['namespace']==scope['namespace'] and m.get('uid'),'SERVICE_SCOPE')
            selector=s.get('selector');require(isinstance(selector,dict) and selector,'SELECTOR_REQUIRED')
            service_rows.append({'name':m['name'],'uid':m['uid'],'namespace':m['namespace'],
                'cluster_ips':s.get('clusterIPs',[s.get('clusterIP')]),'selector':dict(selector),
                'ports':[{'name':p.get('name'),'protocol':p.get('protocol','TCP'),'port':p['port'],'target_port':p.get('targetPort',p['port'])} for p in s.get('ports',[])]})
        require(len({s['name'] for s in service_rows})==len(service_rows) and len({s['uid'] for s in service_rows})==len(service_rows),'DUPLICATE_SERVICE')
        needed={k for s in service_rows for k in s['selector']}
        def pods(e):
            require(e.get('unfiltered_namespace_list') is True,'POD_COVERAGE_UNVERIFIED')
            rows=[]
            for p in listing(e,'PodList',256):
                m=p['metadata'];s=p['spec'];status=p.get('status',{})
                require(m['namespace']==scope['namespace'] and m.get('uid') and isinstance(s.get('containers'),list) and bool(s['containers']),'POD_SCOPE_OR_SPEC')
                require(not m.get('deletionTimestamp'),'POD_TERMINATING')
                labels=m.get('labels',{});require(isinstance(labels,dict),'POD_LABELS')
                owners=[o for o in m.get('ownerReferences',[]) if o.get('controller') is True]
                require(len(owners)<=1,'AMBIGUOUS_CONTROLLER')
                containers=[]
                statuses=status.get('containerStatuses',[])
                for c in s['containers']:
                    matches=[x for x in statuses if x.get('name')==c['name']];require(len(matches)<=1,'DUPLICATE_CONTAINER_STATUS')
                    cs=matches[0] if matches else {}
                    containers.append({'name':c['name'],'container_id':cs.get('containerID'),'image_id':cs.get('imageID'),
                        'restart_count':cs.get('restartCount'),'ready':cs.get('ready'),
                        'ports':[{'name':v.get('name'),'protocol':v.get('protocol','TCP'),'port':v['containerPort']} for v in c.get('ports',[])]})
                require(len({c['name'] for c in containers})==len(containers),'DUPLICATE_CONTAINER')
                address=status.get('podIP')
                if address:ipaddress.ip_address(address)
                host=s.get('hostNetwork',False);require(type(host) is bool,'HOST_NETWORK_TYPE')
                rows.append({'name':m['name'],'uid':m['uid'],'namespace':m['namespace'],
                    'owner_uid':owners[0].get('uid') if owners else None,'pod_ip':address,'host_network':host,
                    'ready':next((c.get('status')=='True' if c.get('status') in ('True','False') else None for c in status.get('conditions',[]) if c.get('type')=='Ready'),None),
                    'selector_labels_complete':True,'labels':{k:v for k,v in labels.items() if k in needed},'containers':containers})
            require(len({p['uid'] for p in rows})==len(rows) and len({p['name'] for p in rows})==len(rows),'DUPLICATE_POD')
            return sorted(rows,key=lambda p:p['uid'])
        first=pods(before);last=pods(after)
        # Identity and restart continuity include the whole complete namespace
        # projection. Readiness/state changes are also exposed as uncertainty.
        require(first==last,'POD_OR_CONTAINER_CONTINUITY_CHANGED')
        slice_rows=[];service_ids={s['name']:s['uid'] for s in service_rows}
        for e in slices:
            for d in listing(e,'EndpointSliceList',256):
                m=d['metadata'];name=m.get('labels',{}).get('kubernetes.io/service-name')
                require(m['namespace']==scope['namespace'] and name in service_ids,'SLICE_SCOPE')
                owners=[o for o in m.get('ownerReferences',[]) if o.get('kind')=='Service' and o.get('controller') is True]
                require(len(owners)==1 and owners[0].get('uid')==service_ids[name],'SLICE_OWNER_MISMATCH')
                endpoints=[]
                require(len(d.get('endpoints',[]))<=256,'ENDPOINT_LIMIT')
                for epoint in d.get('endpoints',[]):
                    addresses=epoint.get('addresses',[])
                    require(isinstance(addresses,list) and len(addresses)<=8,'ADDRESS_LIMIT')
                    for address in addresses:ipaddress.ip_address(address)
                    ref=epoint.get('targetRef',{})
                    endpoints.append({'addresses':addresses,'conditions':{k:epoint.get('conditions',{}).get(k) for k in ('ready','serving','terminating')},
                        'target_ref':{k:ref.get(k) for k in ('kind','name','namespace','uid')}})
                slice_rows.append({'uid':m['uid'],'namespace':m['namespace'],'service_name':name,'owner_service_uid':owners[0]['uid'],
                    'ports':[{'name':p.get('name'),'protocol':p.get('protocol','TCP'),'port':p.get('port')} for p in d.get('ports',[])],'endpoints':endpoints})
        require(len(slice_rows)<=256 and len({s['uid'] for s in slice_rows})==len(slice_rows),'SLICE_COVERAGE_OR_DUPLICATE')
        topology={**scope,'observed_at':min(times),'provenance':'LIVE','complete':True,
            'pods':first,'services':service_rows,'slices':slice_rows}
        return {'status':'PREPARED','topology':topology,'topology_digest':digest(topology),
                'protocol_health':'UNKNOWN','scope_identity':'CALLER_INDEPENDENTLY_VERIFIED'}
    except ProjectionError as error:return {'status':'UNKNOWN','reason':str(error),'topology':None}
    except (KeyError,TypeError,ValueError,AttributeError):return {'status':'UNKNOWN','reason':'INVALID_SOURCE_PROJECTION','topology':None}
