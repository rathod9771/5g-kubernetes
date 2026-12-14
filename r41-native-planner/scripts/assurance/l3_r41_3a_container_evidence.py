"""R41.3A: read-only, two-snapshot application-container termination evidence.
No alarm, journal, workload or recovery changes. Raw Pod objects stay in memory.
"""
import argparse
import json
from pathlib import Path
import re
import sys
import time
from .model import timestamp
from .native_dell_observer import NS, EXPECTED_CONTEXT, TARGETS

WINDOW = 120
MAX_INTERVAL = 45
MIN_INTERVAL = 1
ROLES = ('cu', 'du', 'amf')

def require(ok):
    if not ok:
        raise ValueError('Evidence contract not satisfied')

def text(value):
    require(isinstance(value, str) and 0 < len(value) <= 512)
    return value

def instant(value):
    require(isinstance(value,str))
    return timestamp(value)

def count(value):
    require(type(value) is int and 0 <= value <= 2147483647)
    return value

def termination(raw, created, at):
    require(isinstance(raw,dict))
    started, finished = instant(raw.get('startedAt')), instant(raw.get('finishedAt'))
    require(created <= started <= finished <= at)
    cid = text(raw.get('containerID'))
    reason = text(raw.get('reason'))
    code = raw.get('exitCode')
    require(type(code) is int and 0 <= code <= 255)
    signal = raw.get('signal',0)
    require(type(signal) is int and 0 <= signal <= 127)
    return (cid, started, finished, reason, code, signal)

def normalize(payload, at):
    """Strict fixed namespace and application-role binding; no sidecar inference."""
    at = timestamp(at)
    items = payload.get('items')
    require(isinstance(items,list) and 0 < len(items) <= 256)
    require(not payload.get('metadata',{}).get('continue'))
    result = {}
    names, uids = set(), set()
    for pod in items:
        meta = pod['metadata']
        name, uid = text(meta.get('name')), text(meta.get('uid'))
        require(meta.get('namespace') == NS and name not in names and uid not in uids)
        names.add(name); uids.add(uid)
        matches = [r for r,(prefix,_) in TARGETS.items() if name.startswith(prefix)]
        if not matches:
            continue
        require(len(matches)==1)
        role = matches[0]; prefix, cname = TARGETS[role]
        require(re.fullmatch(re.escape(prefix)+r'[a-z0-9-]{1,64}',name) is not None)
        require(role not in result and not meta.get('deletionTimestamp'))
        created = instant(meta.get('creationTimestamp'))
        require(created <= at)
        specs = pod['spec']['containers']; status = pod['status']
        require(isinstance(specs,list) and sum(x.get('name')==cname for x in specs)==1)
        statuses = status.get('containerStatuses')
        require(isinstance(statuses,list) and len(statuses)<=32)
        found = [x for x in statuses if x.get('name')==cname]
        require(len(found)==1)
        c = found[0]; restart = count(c.get('restartCount'))
        cid, image = text(c.get('containerID')), text(c.get('imageID'))
        require(type(c.get('ready')) is bool)
        states = c.get('state'); last = c.get('lastState',{})
        require(isinstance(states,dict) and len(states)==1 and isinstance(last,dict))
        state, detail = next(iter(states.items()))
        require(state in ('running','waiting','terminated') and isinstance(detail,dict))
        require(set(last)<= {'terminated'})
        old = termination(last['terminated'],created,at) if 'terminated' in last else None
        current = termination(detail,created,at) if state=='terminated' else None
        if current:
            require(current[0]==cid)
        if state=='running':
            started = instant(detail.get('startedAt'))
            require(created<=started<=at and (old is None or (old[0]!=cid and old[2]<=started)))
        if current and old:
            require(old[0]!=current[0] and old[2]<=current[1])
        if c['ready']:
            require(state=='running' and status.get('phase')=='Running')
        result[role] = {'uid':uid,'name':name,'image':image,'cid':cid,'created':created,
                        'restart':restart,'ready':c['ready'],'state':state,
                        'waiting':detail.get('reason') if state=='waiting' else None,
                        'last':old,'current':current}
    require(set(result)==set(ROLES))
    return result

def analyze(first, second, t1, t2, *, now, origin='OFFLINE_UNTRUSTED'):
    require(origin in ('OFFLINE_UNTRUSTED','LOCAL_READ_ONLY_COLLECTION'))
    t1,t2,now=map(timestamp,(t1,t2,now))
    require(MIN_INTERVAL<=t2-t1<=MAX_INTERVAL and 0<=now-t2<=30)
    a,b=normalize(first,t1),normalize(second,t2)
    out=[]
    for role in ROLES:
        p,q=a[role],b[role]
        require(all(p[k]==q[k] for k in ('uid','name','image','created')))
        require(q['restart']>=p['restart'])
        delta=q['restart']-p['restart']
        if p['cid']!=q['cid']:
            require(delta>0)
            if delta==1 and p['state']=='running' and q['last'] is not None:
                require(q['last'][0]==p['cid'] and q['last'][2]>t1)
        if p['current'] is not None and q['current'] is not None and p['cid']==q['cid']:
            require(p['current']==q['current'])
        if delta==0 and p['last']!=q['last']:
            require(False)  # changed history without a restart: ambiguous
        observed=[]; candidates=[]
        if delta: observed.append('RESTART_COUNTER_INCREASED')
        if delta and q['last'] is None and q['current'] is None:
            observed.append('RESTART_WITHOUT_RETAINED_TERMINATION_DETAILS')
        if q['state']=='waiting' and q['waiting']=='CrashLoopBackOff':
            observed.append('CURRENT_CRASH_LOOP_BACKOFF')
        terms=[x for x in (q['last'],q['current']) if x is not None]
        fresh=[x for x in terms if 0<=t2-x[2]<=WINDOW]
        recent=[x for x in fresh if t1<x[2]<=t2 and x not in (p['last'],p['current'])]
        if any(x[3]=='OOMKilled' for x in terms if x not in fresh):
            observed.append('HISTORICAL_OOM_TERMINATION')
        if any(x[3]=='OOMKilled' for x in fresh):
            observed.append('FRESH_KUBERNETES_REPORTED_OOM_TERMINATION')
        if any(x[3]=='OOMKilled' for x in recent):
            observed.append('OOM_TERMINATION_WITHIN_SAMPLE_INTERVAL')
        if any(x[4]!=0 for x in fresh): observed.append('FRESH_NONZERO_PROCESS_EXIT')
        if any(x[5]>0 for x in fresh): observed.append('FRESH_PROCESS_SIGNAL_REPORTED')
        if not q['ready'] and any(x[3]=='OOMKilled' for x in fresh):
            candidates.append('POSSIBLE_OOM_CONTRIBUTION_TO_UNREADINESS')
        if not q['ready'] and any(x[4]!=0 and x[3]!='OOMKilled' for x in fresh):
            candidates.append('POSSIBLE_PROCESS_EXIT_CONTRIBUTION_TO_UNREADINESS')
        out.append({'role':role,'ready_at_second_sample':q['ready'],'restart_delta':delta,
                    'observed_conditions':observed,'cause_candidates':candidates,
                    'status':'HYPOTHESIS_ONLY' if candidates else 'OBSERVED_CONDITION' if any(x!='HISTORICAL_OOM_TERMINATION' for x in observed) else 'HISTORICAL_ONLY' if observed else 'NO_CONDITION_IN_SAMPLED_STATUS',
                    'root_cause_confirmed':False})
    oom=any('FRESH_KUBERNETES_REPORTED_OOM_TERMINATION' in x['observed_conditions'] for x in out)
    return {'schema':'l3-r41.3a-container-evidence-v1','input_origin':origin,
            'scope':'BOUND_CU_DU_AMF_APPLICATION_CONTAINERS_ONLY','sample_interval_seconds':round(t2-t1,3),
            'termination_freshness_seconds':WINDOW,'role_binding_qualified':True,'roles':out,
            'policy_links':{'oom':'ContainerOOMKilled','crash_loops':'PodCrashLoop',
                            'cu_failure':'CUUnavailable','du_failure':'DUUnavailable','amf_unavailable':'AMFUnavailable'},
            'oom_status':'OBSERVED_CONDITION' if oom else 'NO_FRESH_OOM_IN_SAMPLED_STATUS',
            'limitations':['KUBELET_STATUS_NOT_INDEPENDENT_PROCESS_TRACE','LAST_TERMINATION_ONLY_NOT_COMPLETE_HISTORY',
                           'NO_INFERENCE_OF_CONTAINER_LIMIT_VS_NODE_OOM','NO_END_TO_END_SERVICE_PROOF',
                           'NOT_MERGED_INTO_R41_1_CLASSIFIER_OR_ALARMS'],
            'confirmed_root_causes':0,'kubernetes_mutations':0,'journal_writes':0,
            'alarms_emitted':0,'recovery_executor':'DISABLED'}

def inspect_live(root):
    import resource
    from .kubernetes import KubernetesReader
    require(resource.getrlimit(resource.RLIMIT_AS)[0]==resource.RLIM_INFINITY)
    from .l3_r36_research_protocol_bridge import governance
    from .locking import exclusive
    sys.path.insert(0,str(root/'scripts'))
    from runtime_config import load_config
    from state_schema import validate_state
    from scenario_registry import load_registry
    import yaml
    from .catalog import load_catalog
    catalog=load_catalog()
    require(len(catalog)==44 and 'ContainerOOMKilled' in catalog and 'PodCrashLoop' in catalog)
    cfg=load_config(require=('kubernetes','osm'))
    def bound_state():
        state=validate_state(yaml.safe_load(Path(cfg['ACTIVE_STATE_PATH']).read_text()),load_registry())
        require(state.get('context',{}).get('namespace')==NS)
        return state['context']
    with exclusive(Path(cfg['RUNTIME_DIR'])/'.l3-collection.lock'):
        require(governance()=={'mode':'OBSERVE_ONLY','emergency_stop':False,'executor':'DISABLED'})
        before=bound_state()
        reader=KubernetesReader(cfg,NS,budget=2)
        def context():
            value=reader.run_json(['kubectl','--kubeconfig',cfg['OSM_KUBECONFIG_PATH'],'config','view','--minify','-o','json'])
            require(value.get('current-context')==EXPECTED_CONTEXT)
        context()
        args=['get','pods','-n',NS,'-o','json']
        first=reader(args); t1=time.time()
        time.sleep(10)
        second=reader(args); t2=time.time()
        context()
        require(bound_state()==before)
        require(governance()=={'mode':'OBSERVE_ONLY','emergency_stop':False,'executor':'DISABLED'})
        return analyze(first,second,t1,t2,now=time.time(),origin='LOCAL_READ_ONLY_COLLECTION')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--dry-run',action='store_true'); g.add_argument('--inspect-live-readonly',action='store_true')
    args=p.parse_args()
    if args.dry_run:
        print(json.dumps({'mode':'OFFLINE_DESIGN','roles':ROLES,'recovery_executor':'DISABLED'}));return 0
    root=Path(__file__).resolve().parents[2]
    try:
        require(root==Path.cwd().resolve() and (root/'.git').exists())
        report=inspect_live(root)
    except Exception as exc:
        print(json.dumps({'status':'NOT_OBSERVABLE','error_class':type(exc).__name__,
                          'root_cause_confirmed':False,'recovery_executor':'DISABLED'}));return 2
    print(json.dumps(report,indent=2,sort_keys=True,allow_nan=False));return 0

if __name__=='__main__':
    raise SystemExit(main())
