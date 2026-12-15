"""Corrected read-only five-family safety entry point. Reuses installed safety rules."""
import argparse
import json
from pathlib import Path
import sys
import time
from . import l3_r41_five_recovery as five
from . import l3_r41_five_safety as safety
from .native_dell_observer import NS, EXPECTED_CONTEXT
ROOT=five.ROOT
gate=five.gate

def inspect_live():
    from .kubernetes import KubernetesReader
    from .l3_r36_research_protocol_bridge import governance
    from .locking import exclusive
    sys.path.insert(0,str(ROOT/'scripts'))
    from runtime_config import load_config
    from state_schema import validate_state
    from scenario_registry import load_registry
    import yaml
    cfg=load_config(require=('kubernetes','osm'))
    def state():
        s=validate_state(yaml.safe_load(Path(cfg['ACTIVE_STATE_PATH']).read_text()),load_registry())
        gate(s['context']['namespace']==NS,'ACTIVE_NAMESPACE_MISMATCH'); return s
    safe={'mode':'OBSERVE_ONLY','emergency_stop':False,'executor':'DISABLED'}
    with exclusive(Path(cfg['RUNTIME_DIR'])/'.l3-collection.lock'):
        gate(governance()==safe,'GOVERNANCE_BLOCKED'); before=state()
        reader=KubernetesReader(cfg,NS,budget=4)
        def context():
            r=reader.run_json(['kubectl','--kubeconfig',cfg['OSM_KUBECONFIG_PATH'],'config','view','--minify','-o','json'])
            gate(r.get('current-context')==EXPECTED_CONTEXT,'CONTEXT_MISMATCH')
        context(); args=['get','pods','-n',NS,'-o','json']; nodes=['get','nodes','-o','json']
        p1=reader(args); t1=time.time(); n1=reader(nodes); time.sleep(10)
        n2=reader(nodes); p2=reader(args); t2=time.time(); context()
        snap=safety.read_snapshot(ROOT/'.runtime/assurance.sqlite')
        gate(state()==before and governance()==safe,'STATE_OR_GOVERNANCE_DRIFT')
        now=time.time(); evidence=five.current_evidence(p1,p2,n1,n2,t1,t2,now)
        return safety.review_with_safety(snap,evidence,now=now,cluster=before['context']['cluster_uid'],service=before['osm'].get('active_instance_id'),core_service=before['osm'].get('core_instance_id'),origin='LOCAL_READ_ONLY_COLLECTION', lifecycle=before['osm'])


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inspect-live-readonly',action='store_true',required=True)
    parser.parse_args(argv)
    try:
        gate(Path.cwd().resolve()==ROOT and (ROOT/'.git').exists(),'REPOSITORY_ROOT_MISMATCH')
        result=inspect_live()
        print(json.dumps(result,indent=2,sort_keys=True,allow_nan=False))
        return 0
    except Exception as e:
        # Only fixed, reviewed source function/line metadata; never exception text
        # from external collectors or local filesystem paths.
        frames=[]
        tb=e.__traceback__
        while tb:
            f=tb.tb_frame
            if f.f_code.co_filename==__file__:
                frames.append({'function':f.f_code.co_name,'line':tb.tb_lineno})
            tb=tb.tb_next
        print(json.dumps({'status':'BLOCKED_EVIDENCE_UNAVAILABLE','error_class':type(e).__name__,
            'failed_gate':str(e) if isinstance(e,five.ReviewGate) else 'SOURCE_VALIDATION_OR_READ_FAILED',
            'source_frames':frames,'recovery_executor':'DISABLED'}))
        return 2

if __name__=='__main__':raise SystemExit(main())
