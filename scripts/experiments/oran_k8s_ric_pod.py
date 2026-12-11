#!/usr/bin/env python3
"""Isolated pod-hosted FlexRIC runtime, shared by the OAI and srsRAN experiments."""
import ipaddress
import json
import os
import subprocess
import time
import oran_k8s_oai_signaling as k

LABEL="qualification-ric"
IMAGE="localhost/oran-ci/flexric:pod-runtime"

def start():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("GitHub-hosted runner required")
    if k.sh("kubectl","config","current-context").strip()!=k.CTX or k.sh("kind","get","clusters").splitlines()!=["oran-ci"]:
        raise RuntimeError("Unexpected Kubernetes context")
    k.apply({"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":LABEL},
        "spec":{"replicas":1,"selector":{"matchLabels":{"app":LABEL}},
        "template":{"metadata":{"labels":{"app":LABEL}},"spec":{"hostNetwork":False,
        "automountServiceAccountToken":False,"containers":[{"name":"ric","image":IMAGE,
        "imagePullPolicy":"Never","env":[{"name":"POD_IP","valueFrom":{"fieldRef":{"fieldPath":"status.podIP"}}}],
        "command":["/bin/sh","-ec",'exec /opt/ric/run /opt/ric/nearRT-RIC -a "$POD_IP"'],
        "ports":[{"name":"e2","containerPort":36421,"protocol":"SCTP"}],
        "securityContext":{"allowPrivilegeEscalation":False,"capabilities":{"drop":["ALL"]}},
        "readinessProbe":{"exec":{"command":["/bin/sh","-ec","ss -H -lnS | grep -q ':36421'"]},
        "initialDelaySeconds":2,"periodSeconds":2,"failureThreshold":10}}]}}}})
    k.kub("rollout","status","deployment/"+LABEL,"--timeout=120s",timeout=135)
    k.wait_pod(LABEL)
    pod=k.pod_for(LABEL)
    ip=pod["status"]["podIP"]
    ipaddress.IPv4Address(ip)
    if pod["spec"].get("hostNetwork") or ip==pod["status"].get("hostIP"):
        raise RuntimeError("RIC is not in a distinct pod network")
    status=pod["status"]["containerStatuses"][0]
    expected=k.sh("docker","image","inspect",IMAGE,"--format","{{.Id}}").strip()
    actual=json.loads(k.sh("docker","exec","oran-ci-control-plane","crictl","inspecti",IMAGE))["status"]["id"]
    if expected!=actual or not status.get("imageID") or status["restartCount"]:
        raise RuntimeError("RIC image provenance or restart check failed")
    proof={"uid":pod["metadata"]["uid"],"pod_ip":ip,"host_ip":pod["status"]["hostIP"],
           "image_id":status["imageID"],"loaded_image_id":actual,"host_network":False,
           "listener":k.kub("exec","deployment/"+LABEL,"--","ss","-H","-lnS").strip(),
           "transport_scope":"direct pod IP; no Service qualification"}
    if ":36421" not in proof["listener"]: raise RuntimeError("Missing E2 SCTP listener")
    print("RIC_POD_PROOF="+json.dumps(proof),flush=True)
    return ip,proof

def check(proof):
    k.demand([LABEL])
    pod=k.pod_for(LABEL)
    if pod["metadata"]["uid"]!=proof["uid"] or pod["status"]["podIP"]!=proof["pod_ip"]:
        raise RuntimeError("RIC pod identity changed")

def monitor(ip):
    return subprocess.run(["kubectl","--context",k.CTX,"-n",k.NS,"exec","deployment/"+LABEL,
        "--","env","XAPP_DURATION=30","/opt/ric/run","/opt/ric/xapp_kpm_moni","-a",ip],
        stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=85)
