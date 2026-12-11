#!/usr/bin/env python3
"""Experimental signaling and socket-bind preflight, not a production profile."""
import os
import sys
import yaml

def main():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("Disposable runner required")
    docs=[d for d in yaml.safe_load_all(sys.stdin) if d]
    if sorted(d["kind"] for d in docs)!=["ConfigMap","Deployment","Service"]:
        raise RuntimeError("Unexpected chart resources")
    cm=next(d for d in docs if d["kind"]=="ConfigMap")
    svc=next(d for d in docs if d["kind"]=="Service")
    role={"srsran-cu-config":"cu","srsran-du-config":"du"}[cm["metadata"]["name"]]
    cfg=yaml.safe_load(cm["data"][role+".yml"])
    e2=cfg.get("e2",{})
    if not e2.get("enable_cu_cp_e2" if role=="cu" else "enable_du_e2") or e2.get("e2sm_rc_enabled") is not False:
        raise RuntimeError("Require E2 KPM profile with RC disabled")
    f1u=cfg["cu_up"]["f1u"] if role=="cu" else cfg["f1u"]
    if (f1u["bind_port"],f1u["peer_port"])!=(2152,2152):
        raise RuntimeError("Canonical port drift")
    f1u["bind_port"]=38472
    f1u["peer_port"]=38472
    if role=="cu":
        if "ngu" in cfg["cu_up"]: raise RuntimeError("Canonical N3 drift")
        cfg["cu_up"]["ngu"]={"socket":[{"bind_addr":"POD_IP"}]}
    cm["data"][role+".yml"]=yaml.safe_dump(cfg,sort_keys=False)
    ports=[p for p in svc["spec"]["ports"] if p["name"]=="f1u" and p["protocol"]=="UDP"]
    if len(ports)!=1 or ports[0]["port"]!=2152:
        raise RuntimeError("Unexpected F1-U Service")
    ports[0]["port"]=38472
    ports[0]["targetPort"]=38472
    yaml.safe_dump_all(docs,sys.stdout,sort_keys=False,explicit_start=True)
if __name__=="__main__":
    main()
