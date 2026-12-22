#!/usr/bin/env python3
"""Run existing multi-flow gates plus exact live RRC task snapshot evidence."""
import json
from pathlib import Path
import re
import oran_k8s_oai_rc_multiflow as base


def verify_async(logs, identity):
    """Require one ordered, correlated three-dispatch receipt, not log presence alone."""
    prefix=r"ue=(\d+) session=(\d+) generation=(\d+) token=(\d+) "
    patterns=[
        r"OAI_RC_ASYNC_BEGIN "+prefix+r"mutation=0",
        r"OAI_RC_ASYNC_STALE "+prefix+r"conflict=1 stale=1 mutation=0",
        r"OAI_RC_ASYNC_PASS "+prefix+r"stable=1 released=1 mutation=0",
    ]
    matches=[list(re.finditer(p,logs)) for p in patterns]
    if "OAI_RC_ASYNC_ABORT" in logs or any(len(m)!=1 for m in matches):
        raise RuntimeError("missing, duplicate or aborted asynchronous shadow dispatch")
    a,b,c=(m[0] for m in matches)
    if not (a.start()<b.start()<c.start() and a.groups()==b.groups()==c.groups()
            and tuple(map(int,a.groups()[:3]))==tuple(identity) and int(a.group(4))>1):
        raise RuntimeError("asynchronous shadow identity, token or dispatch order mismatch")
    return {"identity":list(identity[:2]),"generation":identity[2],
            "token":int(a.group(4)),"dispatches":3,"conflict_rejected":True,
            "stale_rejected":True,"stable_readback":True,"released":True,
            "mutation":False,"async_shadow_qualified":True,
            "exclusive_ownership_qualified":False}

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
    owners=re.findall(r"OAI_RC_OWNER_READONLY_PROBE ue=(\d+) session=(\d+) generation=(\d+) count=(\d+) stable=1 mutation=0",logs)
    if len(owners)!=1 or tuple(map(int,owners[0][:2]))!=(ue,session) or int(owners[0][2])<=0 or int(owners[0][3])!=4:
        raise RuntimeError("missing or ambiguous actual RRC/SDAP generation agreement")
    if __import__("os").environ.get("ORAN_REQUIRE_SHADOW_RESERVATION")=="1":
        shadow=re.findall(r"OAI_RC_SHADOW_RESERVATION_PASS ue=(\d+) session=(\d+) generation=(\d+) conflict=1 stale=1 release=1 mutation=0",logs)
        if shadow!=[owners[0][:3]]:
            raise RuntimeError("missing exact RRC-task shadow reservation evidence")
        proof["shadow_reservation"]={"identity":[ue,session],"generation":int(owners[0][2]),"conflict_rejected":True,"stale_rejected":True,"released":True,"mutation":False,"async_ownership_qualified":False}
        print("OAI_RC_SHADOW_RESERVATION_RUNTIME_PASS="+json.dumps(proof["shadow_reservation"]),flush=True)
    proof["async_shadow"]=verify_async(logs,(ue,session,int(owners[0][2])))
    print("OAI_RC_ASYNC_SHADOW_RUNTIME_PASS="+json.dumps(proof["async_shadow"]),flush=True)
    # Destination-first ordering must hold in the actual generated plan.
    order=[tuple(map(int,x)) for x in plans]
    if [x[1] for x in order]!=[target,target,source,source,source,target]:
        raise RuntimeError("actual destination-first plan ordering mismatch")
    proof["rrc_owner_probe"]={"identity":[ue,session],"sdap_generation":int(owners[0][2]),"full_mapping_agreement":True,"stable":True,"mutation":False,"exclusive_ownership_qualified":False}
    print("OAI_RC_OWNER_READONLY_RUNTIME_PASS="+json.dumps(proof["rrc_owner_probe"]),flush=True)
    proof["rrc_snapshot"]={"identity":[ue,session],"flows":sorted(expected),"forward":sorted(forward),"reverse":sorted(reverse),"association":-1,"mutation":False,"exclusive_ownership_qualified":False}
    print("OAI_RC_RRC_SNAPSHOT_RUNTIME_PASS="+json.dumps(proof["rrc_snapshot"]),flush=True)
    return proof
base.preview.run=verified
if __name__=="__main__":
    base.main()
