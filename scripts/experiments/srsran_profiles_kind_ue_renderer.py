#!/usr/bin/env python3
"""Experimental ZMQ UE sidecar and separate F1-U/N3 sockets; disposable CI only."""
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
    profile=os.environ.get("QUALIFICATION_PROFILE","")
    if profile not in ("vcran","fran"):
        raise RuntimeError("Unsupported profile")
    role={profile+"-srsran-cu-config":"cu",profile+"-srsran-du-config":"du"}[cm["metadata"]["name"]]
    cfg=yaml.safe_load(cm["data"][role+".yml"])
    if "e2" in cfg: raise RuntimeError("Unexpected E2 profile")
    f1u=cfg["cu_up"]["f1u"] if role=="cu" else cfg["f1u"]
    if (f1u["bind_port"],f1u["peer_port"])!=(2152,2152):
        raise RuntimeError("Canonical port drift")
    f1u["bind_port"]=38472
    f1u["peer_port"]=38472
    if role=="cu":
        if "ngu" in cfg["cu_up"]: raise RuntimeError("Canonical N3 drift")
        cfg["cu_up"]["ngu"]={"socket":[{"bind_addr":"POD_IP"}]}
    if role=="du":
        cell=cfg["cell_cfg"]
        if (cell["band"],cell["channel_bandwidth_MHz"],cell["common_scs"],cell["dl_arfcn"])!=(78,20,30,632628):
            raise RuntimeError("Unexpected radio profile")
        cfg["ru_sdr"].update(tx_gain=-12,rx_gain=0)
    cm["data"][role+".yml"]=yaml.safe_dump(cfg,sort_keys=False)
    if role=="du":
        deployment=next(d for d in docs if d["kind"]=="Deployment")
        pod=deployment["spec"]["template"]["spec"]
        if [c["name"] for c in pod["containers"]]!=["du"]:
            raise RuntimeError("Unexpected canonical DU containers")
        pod["containers"].append({"name":"ue","image":"localhost/cloudran-srs-ue/oai-nr-ue:zmq-w25","imagePullPolicy":"Never",
            "command":["/bin/sh","-ec","sleep 8; exec /opt/oai-nr-ue/bin/nr-uesoftmodem -O /input/ue.conf"],
            "securityContext":{"privileged":True,"runAsUser":0},
            "volumeMounts":[{"name":"ue-input","mountPath":"/input","readOnly":True},{"name":"tun","mountPath":"/dev/net/tun"}]})
        pod["volumes"].extend([{"name":"ue-input","secret":{"secretName":"qualification-ue"}},
                               {"name":"tun","hostPath":{"path":"/dev/net/tun","type":"CharDevice"}}])
    ports=[p for p in svc["spec"]["ports"] if p["name"]=="f1u" and p["protocol"]=="UDP"]
    if len(ports)!=1 or ports[0]["port"]!=2152:
        raise RuntimeError("Unexpected F1-U Service")
    ports[0]["port"]=38472
    ports[0]["targetPort"]=38472
    yaml.safe_dump_all(docs,sys.stdout,sort_keys=False,explicit_start=True)
if __name__=="__main__":
    main()
