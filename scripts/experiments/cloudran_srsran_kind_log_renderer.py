#!/usr/bin/env python3
"""Info-level F1AP/NGAP log evidence only, no deployment changes."""
import os
import sys
import yaml
if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
    raise RuntimeError("Disposable hosted runner only")
docs=[d for d in yaml.safe_load_all(sys.stdin) if d]
if sorted(d["kind"] for d in docs)!=["ConfigMap","Deployment","Service"]:
    raise RuntimeError("Unexpected RAN chart objects")
for d in docs:
    if d["kind"]=="ConfigMap":
        keys=[k for k in ("cu.yml","du.yml") if k in d["data"]]
        if len(keys)!=1:
            raise RuntimeError("Expected a single RAN config")
        key=keys[0]
        content=d["data"][key]
        if content.count("all_level: warning")!=1:
            raise RuntimeError("Log level drift")
        d["data"][key]=content.replace("all_level: warning","all_level: info")
yaml.safe_dump_all(docs,sys.stdout,sort_keys=False,explicit_start=True)
