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
    peer={"hcran-srsran-cu-config":"cu","hcran-srsran-macro-config":"macro","hcran-srsran-small-config":"small"}[cm["metadata"]["name"]]
    role="cu" if peer=="cu" else "du"
    cfg=yaml.safe_load(cm["data"][role+".yml"])
    if "e2" in cfg or cfg.get("gnb_id")!=3585: raise RuntimeError("Unexpected H-CRAN identity/E2 profile")
    f1u=cfg["cu_up"]["f1u"] if role=="cu" else cfg["f1u"]
    if (f1u["bind_port"],f1u["peer_port"])!=(2152,2152):
        raise RuntimeError("Canonical port drift")
    f1u["bind_port"]=38472
    f1u["peer_port"]=38472
    if role=="cu":
        if "ngu" in cfg["cu_up"] or cfg["cu_cp"]["max_nof_dus"]!=2: raise RuntimeError("Canonical N3 or two-DU capacity drift")
        cfg["cu_up"]["ngu"]={"socket":[{"bind_addr":"POD_IP"}]}
    if role=="du":
        cell=cfg["cell_cfg"]
        expected=(100,101,1,20,23.04) if peer=="macro" else (101,102,2,10,15.36)
        du_id,pci,sector,bw,srate=expected
        if (cfg["gnb_du_id"],cell["pci"],cell["sector_id"],cell["band"],cell["channel_bandwidth_MHz"],cell["common_scs"],cell["dl_arfcn"])!=(du_id,pci,sector,78,bw,30,632628):
            raise RuntimeError("Unexpected H-CRAN radio identity")
        cell["csi"]={"csi_rs_enabled":False}
        cell["pucch"]={"pucch_set1_format":2,"f2_or_f3_or_f4_nof_cell_res_csi":0}
        if peer=="small":
            cell["pucch"].update(nof_ue_res_harq_per_set=4,nof_cell_harq_pucch_res_sets=1,f0_or_f1_nof_cell_res_sr=2)
            if cell.get("prach",{}).get("prach_frequency_start") is not None:
                raise RuntimeError("Small PRACH placement must be automatic")
        cfg["ru_sdr"].update(tx_gain=-12,rx_gain=0,srate=srate)
    # Retain canonical log settings used in successful readiness trials.
    # Observe decoded wire messages independently of logging overhead.
    cm["data"][role+".yml"]=yaml.safe_dump(cfg,sort_keys=False)
    if role=="du":
        deployment=next(d for d in docs if d["kind"]=="Deployment")
        pod=deployment["spec"]["template"]["spec"]
        if [c["name"] for c in pod["containers"]]!=["du"]:
            raise RuntimeError("Unexpected canonical DU containers")
        pod["containers"].append({"name":"ue","image":"localhost/cloudran-srs-ue/oai-nr-ue:zmq-w25","imagePullPolicy":"Never",
            "command":["/bin/sh","-ec",
                """sleep 8
i=0
until awk '$2 == "0100007F:07D0" && $4 == "0A" {found=1} END {exit !found}' /proc/net/tcp; do
  i=$((i+1))
  if [ "$i" -ge 60 ]; then echo ZMQ_DU_LISTENER_TIMEOUT; exit 1; fi
  sleep 1
done
echo ZMQ_DU_LISTENER_READY=PASS
exec /opt/oai-nr-ue/bin/nr-uesoftmodem -O /input/ue.conf"""],
            "securityContext":{"privileged":True,"runAsUser":0},
            "volumeMounts":[{"name":"ue-input","mountPath":"/input","readOnly":True},{"name":"tun","mountPath":"/dev/net/tun"}]})
        pod["volumes"].extend([{"name":"ue-input","secret":{"secretName":"qualification-ue-"+peer}},
                               {"name":"tun","hostPath":{"path":"/dev/net/tun","type":"CharDevice"}}])
    ports=[p for p in svc["spec"]["ports"] if p["name"]=="f1u" and p["protocol"]=="UDP"]
    if len(ports)!=1 or ports[0]["port"]!=2152:
        raise RuntimeError("Unexpected F1-U Service")
    ports[0]["port"]=38472
    ports[0]["targetPort"]=38472
    yaml.safe_dump_all(docs,sys.stdout,sort_keys=False,explicit_start=True)
if __name__=="__main__":
    main()
