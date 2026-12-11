#!/usr/bin/env python3
"""Disposable signaling-only CU overlay, separating F1-U from unused N3 socket."""
import os
import sys
import yaml

def main():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("Disposable runner required")
    docs=[d for d in yaml.safe_load_all(sys.stdin) if d]
    if sorted(d["kind"] for d in docs)!=["ConfigMap","Deployment","Service"]:
        raise RuntimeError("Unexpected resources")
    maps=[d for d in docs if d["kind"]=="ConfigMap" and d["metadata"]["name"]=="srsran-cu-config"]
    if len(maps)!=1: raise RuntimeError("Unexpected CU ConfigMap")
    cm=maps[0]
    cfg=yaml.safe_load(cm["data"]["cu.yml"])
    if "ngu" in cfg["cu_up"] or "e2" in cfg:
        raise RuntimeError("Review canonical config drift")
    # This is the already-qualified signaling-only overlay, not a routable N3.
    cfg["cu_up"]["ngu"]={"socket":[{"bind_addr":"127.0.3.1"}]}
    cm["data"]["cu.yml"]=yaml.safe_dump(cfg,sort_keys=False)
    yaml.safe_dump_all(docs,sys.stdout,sort_keys=False,explicit_start=True)
if __name__=="__main__":
    main()
