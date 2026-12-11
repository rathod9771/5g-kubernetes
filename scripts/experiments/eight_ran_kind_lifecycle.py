#!/usr/bin/env python3
"""Disposable API-server qualification; no RAN pods, traffic or HP access."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import yaml

ROOT=Path(__file__).resolve().parents[2]
CLUSTER="eight-ran-ci"
CTX="kind-"+CLUSTER
NATIVE_RUNS={"cloudran-oai":48710736390,"vcran-oai":48712396682,
             "fran-oai":48713507712,"hcran-oai":48715018659,
             "cloudran-srsran":48718656905,"vcran-srsran":48722421665,
             "fran-srsran":48727076152,"hcran-srsran":48745137497}

def sh(*args):
    return subprocess.run(args,text=True,capture_output=True,check=True,timeout=180).stdout
def kub(*args):
    return sh("kubectl","--context",CTX,*args)
def helm(*args):
    return sh("helm","--kube-context",CTX,*args)
def main():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("Disposable GitHub-hosted runner only")
    if sh("kubectl","config","current-context").strip()!=CTX or sh("kind","get","clusters").splitlines()!=[CLUSTER]:
        raise RuntimeError("Wrong disposable Kubernetes cluster")
    profile=os.environ["QUALIFICATION_PROFILE"]
    if profile not in NATIVE_RUNS:
        raise RuntimeError("Unsupported profile")
    scenario,implementation=profile.split("-")
    chart_root=ROOT/"helm"/("cran-"+implementation)
    image_cu="oaisoftwarealliance/oai-gnb:2026.w13" if implementation=="oai" else "localhost/5g-kubernetes/srsran:25.04.0-11c9bbabb6"
    image_du="oaisoftwarealliance/oai-gnb:2026.w25" if implementation=="oai" else image_cu
    roles=[("cu",chart_root/"cu","values-"+scenario+".yaml",image_cu)]
    if scenario=="hcran":
        roles += [(role,chart_root/"du","values-hcran-"+role+".yaml",image_du) for role in ("macro","small")]
    else:
        roles.append(("du",chart_root/"du","values-"+scenario+".yaml",image_du))
    if scenario=="fran":
        roles.append(("fog",ROOT/"helm/fog-compute","values-"+implementation+".yaml",
                      "docker.io/library/python@sha256:2f17fc044b579bab302c2e8054d3a686e2cb9a83de48e70534b94cd8ebbe06a9"))
    ns=profile+"-ci"
    renderer=ROOT/"scripts/experiments/eight_ran_kind_zero_renderer.py"
    renderer.chmod(0o755)
    kub("create","namespace",ns)
    records=[]
    def snapshot(release):
        dep=json.loads(kub("-n",ns,"get","deployment",release,"-o","json"))
        cm=json.loads(kub("-n",ns,"get","configmap",release+"-config","-o","json"))
        svc=json.loads(kub("-n",ns,"get","service",release,"-o","json"))
        if dep["spec"]["replicas"]!=0 or json.loads(kub("-n",ns,"get","pods","-o","json"))["items"]:
            raise RuntimeError("No workload execution permitted")
        return {"template":dep["spec"]["template"],"data":cm["data"],"ports":svc["spec"]["ports"],"service_ip":svc["spec"]["clusterIP"]}
    for role,chart,values,image in roles:
        file=chart/values
        release=yaml.safe_load(file.read_text())["fullname"]
        common=["-n",ns,"-f",str(file),"--set-string","image.reference="+image,"--post-renderer",str(renderer)]
        if role=="fog":
            # Prometheus CRDs are not installed in the disposable API-only trial.
            common+=["--set","monitoring.enabled=false"]
        original=["--set-string","image.pullPolicy=Never"]
        rendered=helm("template",release,str(chart),*common,*original)
        subprocess.run(["kubectl","--context",CTX,"-n",ns,"apply","--dry-run=server","-f","-"],input=rendered,text=True,check=True,timeout=60)
        helm("install",release,str(chart),*common,*original,"--wait","--timeout","120s")
        before=snapshot(release)
        # Benign, reversible template mutation; no pods are ever started.
        helm("upgrade",release,str(chart),*common,"--set-string","image.pullPolicy=IfNotPresent","--wait","--timeout","120s")
        after=snapshot(release)
        if before["template"]==after["template"] or before["data"]!=after["data"] or before["service_ip"]!=after["service_ip"]:
            raise RuntimeError("Upgrade did not preserve config and service while changing pod template")
        if after["template"]["spec"]["containers"][0]["imagePullPolicy"]!="IfNotPresent":
            raise RuntimeError("Upgrade policy not applied")
        helm("rollback",release,"1","-n",ns,"--wait","--timeout","120s")
        if snapshot(release)!=before:
            raise RuntimeError("Rollback did not exactly restore template/config/service")
        history=json.loads(helm("history",release,"-n",ns,"-o","json"))
        if [str(h["revision"]) for h in history]!=["1","2","3"] or history[-1]["status"]!="deployed":
            raise RuntimeError("Unexpected release history")
        record={"role":role,"release":release,"server_dry_run":True,"revisions":[1,2,3],"rollback_exact":True,"replicas":0,
                "baseline_sha256":hashlib.sha256(json.dumps(before,sort_keys=True).encode()).hexdigest()}
        records.append(record)
        print(json.dumps(record),flush=True)
    for rec in reversed(records):
        helm("uninstall",rec["release"],"-n",ns,"--wait","--timeout","120s")
    remaining=json.loads(kub("-n",ns,"get","deployment,configmap,service,pods","-o","json"))["items"]
    names={r["release"] for r in records}|{r["release"]+"-config" for r in records}
    if any(x["metadata"]["name"] in names or x["kind"]=="Pod" for x in remaining):
        raise RuntimeError("Uninstall left workload resources")
    kub("delete","namespace",ns,"--wait=true","--timeout=120s")
    receipt={"status":"KUBERNETES_HELM_ZERO_REPLICA_LIFECYCLE_PASS","profile":profile,"source_sha":os.getenv("GITHUB_SHA"),
             "initial_native_run_id":NATIVE_RUNS[profile],"kubernetes_version":json.loads(kub("version","-o","json"))["serverVersion"]["gitVersion"],
             "releases":records,"cleanup":True,"workload_runtime":False,"osm_runtime":False,"prometheus_crds":"NOT_TESTED","production_decision":"NO_GO"}
    (Path(os.environ["RUNNER_TEMP"])/"eight-ran-kind-receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
    print(json.dumps(receipt),flush=True)
if __name__=="__main__":
    main()
