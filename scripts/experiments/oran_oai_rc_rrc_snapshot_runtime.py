#!/usr/bin/env python3
"""Run existing multi-flow gates plus exact live RRC task snapshot evidence."""
import json
from pathlib import Path
import re
import oran_k8s_oai_rc_multiflow as base

original=base.preview.run
def verified(*args,**kwargs):
    proof=original(*args,**kwargs)
    mapping=proof["mapping_before"]
    ue,session=map(int,(mapping["ue"],mapping["session"]))
    candidate=proof["candidates"][0]
    _,_,qfi,source,target,_=map(int,candidate)
    logs=base.k.kub("logs","deployment/oran-oai-cu")
    ready=re.findall(r"OAI_RC_RRC_SNAPSHOT_READY ue=(\d+) session=(\d+) assoc=-1 count=(\d+) mutation=0",logs)
    flows=re.findall(r"OAI_RC_RRC_SNAPSHOT_FLOW qfi=(\d+) drb=(\d+) fiveqi=(\d+)",logs)
    plans=re.findall(r"OAI_RC_RRC_PLAN reverse=(\d+) drb=(\d+) qfi=(\d+)",logs)
    expected={(int(v["qfi"]),int(v["drb"]),int(k)) for k,v in mapping["flows"].items()}
    reverse={(1,d,q) for q,d,_ in expected if d in (source,target)}
    forward={(0,target if q==qfi else d,q) for q,d,_ in expected if d in (source,target)}
    if (ready!=[(str(ue),str(session),"4")] or len(flows)!=4 or
        {tuple(map(int,x)) for x in flows}!=expected or len(plans)!=6 or
        {tuple(map(int,x)) for x in plans}!=forward|reverse):
        raise RuntimeError("Live RRC snapshot or exact forward/reverse mapping plan mismatch")
    proof["rrc_snapshot"]={"identity":[ue,session],"flows":sorted(expected),"forward":sorted(forward),"reverse":sorted(reverse),"association":-1,"mutation":False,"exclusive_ownership_qualified":False}
    print("OAI_RC_RRC_SNAPSHOT_RUNTIME_PASS="+json.dumps(proof["rrc_snapshot"]),flush=True)
    return proof
base.preview.run=verified
if __name__=="__main__":
    base.main()
