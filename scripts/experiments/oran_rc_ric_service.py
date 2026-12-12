#!/usr/bin/env python3
"""Qualify stable SCTP Service and separate monitoring Job in disposable kind."""
import ipaddress
import json
import subprocess
import time
import oran_k8s_oai_signaling as k
import oran_k8s_ric_pod as pod

LABEL=pod.LABEL
JOB="qualification-kpm-xapp"
SERVICE="qualification-ric"

def start():
    ip,proof=pod.start()
    k.apply({"apiVersion":"v1","kind":"Service","metadata":{"name":SERVICE},
        "spec":{"type":"ClusterIP","selector":{"app":LABEL},"ports":[
        {"name":"e2","port":36421,"targetPort":36421,"protocol":"SCTP"},
        {"name":"e42","port":36422,"targetPort":36422,"protocol":"SCTP"}]}})
    svc=json.loads(k.kub("get","service",SERVICE,"-o","json"))
    address=svc["spec"]["clusterIP"]
    ipaddress.IPv4Address(address)
    if address in (ip,proof["host_ip"]): raise RuntimeError("Service address not distinct")
    proof.update(service_ip=address,service_uid=svc["metadata"]["uid"],
                 transport_scope="ClusterIP SCTP Service; E2 and E42")
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        try:
            check(proof)
            break
        except RuntimeError:
            time.sleep(1)
    else: raise RuntimeError("RIC Service endpoint not ready")
    print("RIC_SERVICE_PROOF="+json.dumps(proof),flush=True)
    return address,proof

def check(proof):
    pod.check(proof)
    svc=json.loads(k.kub("get","service",SERVICE,"-o","json"))
    if svc["metadata"]["uid"]!=proof["service_uid"] or svc["spec"]["clusterIP"]!=proof["service_ip"]:
        raise RuntimeError("RIC Service identity changed")
    ports={(p["name"],p["protocol"],p["port"],p["targetPort"]) for p in svc["spec"]["ports"]}
    if ports!={("e2","SCTP",36421,36421),("e42","SCTP",36422,36422)}:
        raise RuntimeError("Unexpected SCTP service ports")
    slices=json.loads(k.kub("get","endpointslices","-l","kubernetes.io/service-name="+SERVICE,"-o","json"))["items"]
    ready=[(e["addresses"],e.get("targetRef",{}).get("uid")) for s in slices for e in s["endpoints"] if e.get("conditions",{}).get("ready") is True]
    if ready!=[([proof["pod_ip"]],proof["uid"])]:
        raise RuntimeError("Service does not uniquely target live RIC pod")

def monitor(ip,proof,ue_id):
    check(proof)
    k.apply({"apiVersion":"batch/v1","kind":"Job","metadata":{"name":JOB},
       "spec":{"backoffLimit":0,"activeDeadlineSeconds":95,"template":{"metadata":{"labels":{"app":JOB}},
       "spec":{"restartPolicy":"Never","hostNetwork":False,"automountServiceAccountToken":False,
       "containers":[{"name":"xapp","image":pod.IMAGE,"imagePullPolicy":"Never",
       "env":[{"name":"ORAN_RC_CU_UE_ID","value":str(ue_id)}],
       "command":["/bin/sh","-ec",'test -s /opt/ric/28_552_kpm_meas.txt; exec /opt/ric/run /opt/ric/xapp_rc_prb -a "$1"',"xapp",ip],
       "securityContext":{"allowPrivilegeEscalation":False,"capabilities":{"drop":["ALL"]}}}]}}}})
    deadline=time.monotonic()+110
    while time.monotonic()<deadline:
        job=json.loads(k.kub("get","job",JOB,"-o","json"))
        if job["status"].get("succeeded") or job["status"].get("failed"):
            break
        time.sleep(2)
    else: raise RuntimeError("Independent xApp Job timed out")
    x=k.pod_for(JOB)
    status=x["status"]["containerStatuses"][0]
    termination=status["state"].get("terminated")
    if not termination or status["restartCount"] or x["spec"].get("hostNetwork") or x["status"]["podIP"] in (proof["pod_ip"],ip,proof["host_ip"]):
        raise RuntimeError("Invalid independent xApp pod identity or lifecycle")
    if status["imageID"]!=proof["image_id"]:
        raise RuntimeError("xApp image provenance differs from RIC")
    proof["xapp_job"]={"uid":job["metadata"]["uid"],"pod_uid":x["metadata"]["uid"],
        "pod_ip":x["status"]["podIP"],"image_id":status["imageID"],
        "exit_code":termination["exitCode"],"restart_count":status["restartCount"]}
    print("XAPP_JOB_PROOF="+json.dumps(proof["xapp_job"]),flush=True)
    logs=k.kub("logs",x["metadata"]["name"],"-c","xapp")
    return subprocess.CompletedProcess([JOB],termination["exitCode"],stdout=logs)

def wire(pcap,proof):
    # Capture both the pre-DNAT Service endpoint and actual RIC pod endpoint.
    # E42 framing is not asserted as E2AP; check SCTP DATA transport both ways.
    x=proof["xapp_job"]["pod_ip"]
    r=proof["pod_ip"]
    svc=proof["service_ip"]
    result={}
    for label,expr in (("request",f"ip.src=={x} && (ip.dst=={r} || ip.dst=={svc}) && sctp.dstport==36422"),
                       ("response",f"(ip.src=={r} || ip.src=={svc}) && ip.dst=={x} && sctp.srcport==36422")):
        raw=k.sh("tshark","-n","-r",str(pcap),"-Y",f"sctp.chunk_type==0 && ({expr})","-T","fields","-e","frame.number")
        result[label]=sorted(set(map(int,raw.splitlines())))
        if not result[label]: raise RuntimeError("Missing independent E42 SCTP DATA "+label)
    proof["e42_sctp_data"]=result
    print("E42_JOB_WIRE="+json.dumps({key:len(value) for key,value in result.items()}),flush=True)
