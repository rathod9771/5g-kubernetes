#!/usr/bin/env python3
"""Helm post-render only; no canonical chart mutation."""
import sys
import yaml
docs=list(yaml.safe_load_all(sys.stdin))
found=0
for d in docs:
    if d and d.get("kind")=="Deployment" and d["metadata"]["name"]=="oran-oai-cu":
        containers=d["spec"]["template"]["spec"]["containers"]
        c=[c for c in containers if c["name"]=="cu"]
        if len(c)!=1: raise RuntimeError("CU container missing")
        c[0].setdefault("env",[]).append({"name":"OAI_RC_MAPPING_PREVIEW","value":"1"})
        found+=1
if found!=1: raise RuntimeError("Expected exactly one CU deployment")
yaml.safe_dump_all([d for d in docs if d],sys.stdout,sort_keys=False)
