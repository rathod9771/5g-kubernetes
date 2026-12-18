"""Offline HP staging admission policy. No cluster creation or host mutations.

Budgets are conservative experiment ceilings, not vendor sizing guarantees.
Keep 8 GiB available for shared services after reserving all experiment ceilings.
"""
import math

GIB=1024**3
REQUIRED_WORKER=('uidmap_helpers','delegated_cgroups','isolated_runtime_storage',
                 'verified_no_host_network','verified_tun','verified_images')


def admission(snapshot,*,worker=False,prerequisites=None):
    reasons=[]
    memory=6*GIB if worker else 3*GIB
    cpu=4 if worker else 2
    available=snapshot.get('available_bytes')
    if type(available) is not int or available<0:
        reasons.append('MEMORY_EVIDENCE_MISSING')
    elif available<memory+8*GIB:
        reasons.append('INSUFFICIENT_RESERVED_MEMORY_HEADROOM')
    cpus=snapshot.get('logical_cpus')
    if type(cpus) is not int or cpus<cpu:
        reasons.append('INSUFFICIENT_CPU_CAPACITY_EVIDENCE')
    for name,limit in [('cpu_some',25),('io_full',10),('memory_some',1)]:
        for period in ('avg10','avg60'):
            value=snapshot.get(name,{}).get(period)
            if type(value) not in (int,float) or not math.isfinite(value) or not 0<=value<=100:
                reasons.append('INVALID_'+name.upper()+'_'+period.upper())
            elif value>limit:
                reasons.append('EXCESSIVE_'+name.upper()+'_'+period.upper())
    if worker:
        for key in REQUIRED_WORKER:
            if (prerequisites or {}).get(key) is not True:reasons.append('UNVERIFIED_'+key.upper())
    return {'status':'BLOCKED' if reasons else 'ADMITTED',
            'purpose':'PROTOCOL_WORKER' if worker else 'AGENTLESS_API_ONLY',
            'memory_ceiling_bytes':memory,'cpu_quota_cores':cpu,
            'shared_service_reserve_bytes':8*GIB,'reasons':reasons,
            'runtime_validation_passed':False}
