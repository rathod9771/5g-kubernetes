#!/usr/bin/env python3
"""Actual Helm release lifecycle against ephemeral Kubernetes, zero replicas only."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import yaml

ROOT=Path(__file__).resolve().parents[2]
CLUSTER="oran-ci"
CTX="kind-"+CLUSTER

def sh(*args):
    return subprocess.run(args,text=True,capture_output=True,check=True,timeout=180).stdout

def kub(*args):
    return sh("kubectl","--context",CTX,*args)
def helm(*args):
    return sh("helm","--kube-context",CTX,*args)

def main():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("Disposable runner only")
    if sh("kubectl","config","current-context").strip()!=CTX:
        raise RuntimeError("Wrong Kubernetes context")
    if sh("kind","get","clusters").splitlines()!=[CLUSTER]:
        raise RuntimeError("Unexpected kind cluster inventory")
    renderer=ROOT/"scripts/experiments/oran_kind_zero_renderer.py"
    renderer.chmod(0o755)
    result=[]
    for implementation,chart_base,release_prefix,images in (
        ("oai","oran-oai","oran-oai",("oaisoftwarealliance/oai-gnb:2026.w13","oaisoftwarealliance/oai-gnb:2026.w25")),
        ("srsran","srsran-oran","srsran",("localhost/5g-kubernetes/srsran:25.04.0-11c9bbabb6",)*2)):
        ns="oran-"+implementation+"-ci"
        kub("create","namespace",ns)
        # Address allocated by Kubernetes, but no RIC backend or traffic in this trial.
        kub("-n",ns,"create","service","clusterip","qualification-ric","--tcp=36421:36421")
        ric=json.loads(kub("-n",ns,"get","svc","qualification-ric","-o","json"))["spec"]["clusterIP"]
        records=[]
        for role,image in zip(("cu","du"),images):
            release=release_prefix+"-"+role
            chart=str(ROOT/"helm"/chart_base/role)
            common=["-n",ns,"--set-string","image.reference="+image,"--set-string","image.pullPolicy=Never",
                    "--post-renderer",str(renderer)]
            def snapshot():
                deploy=json.loads(kub("-n",ns,"get","deployment",release,"-o","json"))
                cm=json.loads(kub("-n",ns,"get","configmap",release+"-config","-o","json"))
                svc=json.loads(kub("-n",ns,"get","service",release,"-o","json"))
                if deploy["spec"]["replicas"]!=0 or json.loads(kub("-n",ns,"get","pods","-o","json"))["items"]:
                    raise RuntimeError("No workload execution permitted")
                return {"template":deploy["spec"]["template"],"data":cm["data"],"ports":svc["spec"]["ports"],
                        "service_ip":svc["spec"]["clusterIP"]}
            rendered=helm("template",release,chart,*common)
            subprocess.run(["kubectl","--context",CTX,"-n",ns,"apply","--dry-run=server","-f","-"],
                           input=rendered,text=True,check=True,timeout=60)
            helm("install",release,chart,*common,"--wait","--timeout","120s")
            base=snapshot()
            if "e2_agent" in str(base["data"]) or "enable_du_e2: true" in str(base["data"]) or "enable_cu_cp_e2: true" in str(base["data"]):
                raise RuntimeError("Baseline unexpectedly enabled E2")
            helm("upgrade",release,chart,*common,"--set","e2.enabled=true","--set-string","e2.ricAddress="+ric,
                 "--wait","--timeout","120s")
            upgraded=snapshot()
            if upgraded["data"]==base["data"] or ric not in str(upgraded["data"]) or upgraded["service_ip"]!=base["service_ip"]:
                raise RuntimeError("Upgrade did not produce expected E2 profile")
            helm("rollback",release,"1","-n",ns,"--wait","--timeout","120s")
            restored=snapshot()
            if restored!=base:
                raise RuntimeError("Rollback failed exact template, config or service comparison")
            history=json.loads(helm("history",release,"-n",ns,"-o","json"))
            if [str(h["revision"]) for h in history]!=["1","2","3"] or history[-1]["status"]!="deployed":
                raise RuntimeError("Helm revision history not as expected")
            records.append({"role":role,"release":release,"server_dry_run":True,
                            "revisions":[1,2,3],"rollback_exact":True,
                            "baseline_sha256":hashlib.sha256(json.dumps(base,sort_keys=True).encode()).hexdigest(),
                            "replicas":0})
        for rec in reversed(records):
            helm("uninstall",rec["release"],"-n",ns,"--wait","--timeout","120s")
        remaining=json.loads(kub("-n",ns,"get","deployment,configmap,service","-o","json"))["items"]
        if any(x["metadata"]["name"].startswith(release_prefix+"-") for x in remaining):
            raise RuntimeError("Uninstall left chart resources")
        kub("delete","namespace",ns,"--wait=true","--timeout=120s")
        result.append({"implementation":implementation,"releases":records,"cleanup":True})
    receipt={"status":"KUBERNETES_HELM_ZERO_REPLICA_LIFECYCLE_PASS","source_sha":os.getenv("GITHUB_SHA"),
             "kubernetes_version":json.loads(kub("version","-o","json"))["serverVersion"]["gitVersion"],
             "implementations":result,"workload_runtime":False,"osm_runtime":False,"production_decision":"NO_GO"}
    path=Path(os.environ["RUNNER_TEMP"])/"oran-kind-receipt.json"
    path.write_text(json.dumps(receipt,indent=2)+"\n")
    print(json.dumps(receipt),flush=True)
if __name__=="__main__":
    main()
