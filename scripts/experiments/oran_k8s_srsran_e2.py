#!/usr/bin/env python3
"""Live OAI CU/DU Helm pods and Open5GS NRF/AMF on an isolated kind cluster."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import time
import yaml

ROOT=Path(__file__).resolve().parents[2]
CTX="kind-oran-ci"
NS="oran-srsran-e2-ci"
CORE="localhost/oran-ci/open5gs:2.7.2-f8a3aa0115c5"
CU="localhost/oran-ci/srsran:25.04.0-11c9bbabb6-e2plmn"
DU=CU

def sh(*args,timeout=180,check=True):
    p=subprocess.run(args,text=True,capture_output=True,timeout=timeout)
    if p.returncode and check:
        raise RuntimeError(f"{args[0]} {args[1:4]}: {p.stderr[-3000:]}")
    return p.stdout
def kub(*args,**kwargs):
    return sh("kubectl","--context",CTX,"-n",NS,*args,**kwargs)
def apply(obj):
    subprocess.run(["kubectl","--context",CTX,"-n",NS,"apply","-f","-"],
                   input=yaml.safe_dump(obj),text=True,check=True,timeout=60)
def helm(*args):
    return sh("helm","--kube-context",CTX,"-n",NS,*args)
def pod_for(label):
    data=json.loads(kub("get","pods","-l","app="+label,"-o","json"))
    if len(data["items"])!=1: raise RuntimeError("Unexpected pod count: "+label)
    return data["items"][0]
def demand(labels):
    for label in labels:
        pod=pod_for(label)
        if pod["status"].get("phase")!="Running":
            raise RuntimeError(label+" pod not running")
        for status in pod["status"].get("containerStatuses",[]):
            if status["restartCount"] or "running" not in status["state"]:
                raise RuntimeError(label+" container not continuously running")
def wait_pod(label):
    kub("wait","--for=condition=Ready","pod","-l","app="+label,"--timeout=120s",timeout=135)
def service(name,app,port,proto):
    apply({"apiVersion":"v1","kind":"Service","metadata":{"name":name},
           "spec":{"selector":{"app":app},"ports":[{"name":"transport","port":port,"targetPort":port,"protocol":proto}]}})
    return json.loads(kub("get","svc",name,"-o","json"))["spec"]["clusterIP"]
def core(role,nrf_ip=None):
    raw=(ROOT/"experiments/oran-signaling"/(role+".yaml")).read_text()
    raw=raw.replace('mcc: "001"','mcc: "208"').replace('mnc: "01"','mnc: "93"')
    raw=raw.replace("172.29.73.11","POD_IP" if role=="nrf" else nrf_ip)
    if role=="amf":
        raw=raw.replace("172.29.73.10","POD_IP").replace("        - sst: 1",'        - sst: 1\n          sd: "010203"')
    label="qualification-"+role
    apply({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":label},"data":{"config.yaml":raw}})
    apply({"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":label},
        "spec":{"replicas":1,"selector":{"matchLabels":{"app":label}},
        "template":{"metadata":{"labels":{"app":label}},"spec":{"containers":[{
        "name":role,"image":CORE,"imagePullPolicy":"Never",
        "env":[{"name":"POD_IP","valueFrom":{"fieldRef":{"fieldPath":"status.podIP"}}}],
        "command":["/bin/sh","-ec",f'sed "s/POD_IP/${{POD_IP}}/g" /input/config.yaml > /tmp/core.yaml; exec /opt/open5gs/bin/open5gs-{role}d -c /tmp/core.yaml'],
        "volumeMounts":[{"name":"config","mountPath":"/input","readOnly":True}]}],
        "volumes":[{"name":"config","configMap":{"name":label}}]}}}})
    wait_pod(label)
def main():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("Disposable GitHub-hosted runner required")
    if sh("kubectl","config","current-context").strip()!=CTX or sh("kind","get","clusters").splitlines()!=["oran-ci"]:
        raise RuntimeError("Unexpected Kubernetes context/cluster")
    kub("create","namespace",NS)
    labels=["qualification-nrf","qualification-amf","srsran-cu","srsran-du"]
    capture=None
    ric=None
    ric_log=None
    out=Path(os.environ["RUNNER_TEMP"])
    pcap=out/"oran-k8s-setup.pcap"
    try:
        nrf_ip=service("qualification-nrf","qualification-nrf",7777,"TCP")
        amf_service=service("amf-ngap-stable","qualification-amf",38412,"SCTP")
        core("nrf")
        core("amf",nrf_ip)
        time.sleep(5)
        demand(labels[:2])
        # Inspect only the isolated kind node; capture via its network namespace.
        pid=sh("docker","inspect","--format","{{.State.Pid}}","oran-ci-control-plane").strip()
        if not pid.isdecimal() or int(pid)<=1: raise RuntimeError("Invalid kind node PID")
        node_ns=sh("sudo","-n","stat","-Lc","%i","/proc/"+pid+"/ns/net").strip()
        host_ns=sh("sudo","-n","stat","-Lc","%i","/proc/1/ns/net").strip()
        if not node_ns.isdecimal() or node_ns==host_ns: raise RuntimeError("Node is not isolated")
        # RIC runs as a separate runner-local process in the disposable kind node network namespace.
        # This stage does not claim RIC pod or Service lifecycle qualification.
        ric_ip=json.loads(sh("docker","inspect","oran-ci-control-plane"))[0]["NetworkSettings"]["Networks"]["kind"]["IPAddress"]
        ipaddress.IPv4Address(ric_ip)
        if not ric_ip: raise RuntimeError("Missing kind node IPv4")
        ric_bin=Path(os.environ["RUNNER_TEMP"])/"flexric/build/examples/ric/nearRT-RIC"
        ric_log=(out/"oran-k8s-ric.log").open("w")
        ric=subprocess.Popen(["sudo","-n","nsenter","-t",pid,"-n","env","LD_LIBRARY_PATH="+os.environ["LD_LIBRARY_PATH"],"stdbuf","-oL","-eL",str(ric_bin),"-a",ric_ip],stdout=ric_log,stderr=subprocess.STDOUT)
        time.sleep(3)
        if ric.poll() is not None: raise RuntimeError("RIC startup failed")
        with pcap.open("wb") as stream, (out/"oran-k8s-capture.log").open("w") as log:
            capture=subprocess.Popen(["sudo","-n","nsenter","-t",pid,"-n","tcpdump","-i","any","-s","0","-U","-w","-",
                                      "sctp port 38412 or sctp port 38472 or sctp port 36421"],stdout=stream,stderr=log)
            try:
                time.sleep(3)
                if capture.poll() is not None: raise RuntimeError("Packet capture failed")
                for role,image in (("cu",CU),("du",DU)):
                    release="srsran-"+role
                    renderer=ROOT/"scripts/experiments/oran_k8s_srsran_e2_renderer.py"
                    renderer.chmod(0o755)
                    helm("install",release,str(ROOT/"helm/srsran-oran"/role),"--set-string","image.reference="+image,
                         "--set-string","image.pullPolicy=Never","--set","e2.enabled=true","--set-string","e2.ricAddress="+ric_ip,"--set","e2.rcEnabled=false","--post-renderer",str(renderer),"--wait","--timeout","120s")
                    wait_pod(release)
                deadline=time.monotonic()+25
                while time.monotonic()<deadline:
                    demand(labels)
                    if ric.poll() is not None or capture.poll() is not None: raise RuntimeError("RIC or capture stopped")
                    time.sleep(2)
            finally:
                if capture.poll() is None:
                    capture.terminate()
                    try: capture.wait(timeout=8)
                    except subprocess.TimeoutExpired: capture.kill();capture.wait(timeout=5)
        demand(labels)
        ips={l:pod_for(l)["status"]["podIP"] for l in labels}
        cu_svc=json.loads(kub("get","svc","srsran-cu","-o","json"))["spec"]["clusterIP"]
        # Capture may contain both service and translated endpoint addresses.
        pairs=(("ngap","NGSetupRequest","NGSetupResponse",ips["srsran-cu"],ips["qualification-amf"],amf_service),
               ("f1ap","F1SetupRequest","F1SetupResponse",ips["srsran-du"],ips["srsran-cu"],cu_svc))
        proof={}
        for proto,req,rsp,client,server,svc in pairs:
            def frames(msg,expr):
                raw=sh("tshark","-n","-r",str(pcap),"-Y",f"{proto}.{msg}_element && ({expr})",
                       "-T","fields","-e","frame.number")
                return sorted(set(map(int,raw.splitlines())))
            requests=frames(req,f"ip.src=={client} && (ip.dst=={server} || ip.dst=={svc})")
            responses=frames(rsp,f"(ip.src=={server} || ip.src=={svc}) && ip.dst=={client}")
            if not requests or not responses or min(requests)>=min(responses):
                raise RuntimeError("Missing ordered "+proto+" packet exchange")
            proof[proto]={"request":requests,"response":responses}
        # Full tshark E2AP decoding with SCTP reassembly, distinct peer IPs.
        fields=sh("tshark","-G","fields")
        def field(name):
            matches=[line.split("\t")[2] for line in fields.splitlines() if line.startswith("F\t") and len(line.split("\t"))>2 and line.split("\t")[2].lower()==name.lower()]
            if len(matches)!=1: raise RuntimeError("Missing E2AP decoder field "+name)
            return matches[0]
        req_field=field("e2ap.E2setupRequest_element")
        rsp_field=field("e2ap.E2setupResponse_element")
        fail_field=field("e2ap.E2setupFailure_element")
        e2={}
        for role in ("cu","du"):
            peer=ips["srsran-"+role]
            def e2frames(f,src,dst):
                raw=sh("tshark","-n","-r",str(pcap),"-d","sctp.port==36421,e2ap","-Y",f"{f} && ip.src=={src} && ip.dst=={dst}","-T","fields","-e","frame.number")
                return sorted(set(map(int,raw.splitlines())))
            req=e2frames(req_field,peer,ric_ip)
            rsp=e2frames(rsp_field,ric_ip,peer)
            fail=e2frames(fail_field,ric_ip,peer)
            e2[role]={"request":req,"response":rsp,"failure":fail}
        print("E2_WIRE_OBSERVATION="+json.dumps(e2),flush=True)
        if any(not v["request"] or not v["response"] or v["failure"] or min(v["request"])>=min(v["response"]) for v in e2.values()):
            raise RuntimeError("Missing ordered E2 Setup proof")
        if ric.poll() is not None: raise RuntimeError("RIC exited")
        ric_log.flush()
        if not re.search(r"E2.?SETUP.?REQUEST|E2.?Setup.?Req",(out/"oran-k8s-ric.log").read_text(errors="replace"),re.I):
            raise RuntimeError("RIC log lacks E2 setup corroboration")
        ric_text=(out/"oran-k8s-ric.log").read_text(errors="replace")
        if not re.search(r"PLMN\s+208\.93\s+Node ID.*RAN type ngran_gNB(?:\s|$)",ric_text) or not re.search(r"PLMN\s+208\.93\s+Node ID.*RAN type ngran_gNB_DU",ric_text):
            raise RuntimeError("Incorrect or absent E2 PLMN identity")
        image_ids={l:pod_for(l)["status"]["containerStatuses"][0]["imageID"] for l in labels}
        for role in ("du","cu"):
            helm("uninstall","srsran-"+role,"--wait","--timeout","120s")
        kub("delete","namespace",NS,"--wait=true","--timeout=120s")
        receipt={"status":"SRSRAN_KUBERNETES_NGAP_F1AP_E2_EXTERNAL_RIC_PASS","source_sha":os.getenv("GITHUB_SHA"),
            "kubernetes_version":json.loads(sh("kubectl","--context",CTX,"version","-o","json"))["serverVersion"]["gitVersion"],
            "wire_frames":proof,"capture_sha256":hashlib.sha256(pcap.read_bytes()).hexdigest(),
            "pod_image_ids":image_ids,"core_source_digest":"sha256:f8a3aa0115c5cf97a7a757e35a7ee78f5f8dae0d842e0f09c14d4d7597ad6ff3","no_container_restarts":True,"cleanup":True,
            "scope":"NRF AMF CU DU signaling and E2 setup to node-network RIC; no UE, PDU, KPM, RC or OSM",
            "e2_setup":e2,"PLMN":"20893","cu_reported_node_type":"ngran_gNB","experimental_F1U_port":38472,"ric_location":"disposable kind node network namespace, runner process; not a Kubernetes pod",
            "production_decision":"NO_GO"}
        (out/"oran-k8s-srsran-e2-receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
        print(json.dumps(receipt),flush=True)
    except Exception:
        print(kub("get","pods,svc,endpoints","-o","wide",check=False),flush=True)
        print(kub("get","events","--sort-by=.lastTimestamp",check=False),flush=True)
        print(sh("docker","exec","oran-ci-control-plane","crictl","images",check=False),flush=True)
        for label in labels:
            print(label+" diagnostics:\n"+kub("logs","-l","app="+label,"--tail=80",check=False)[-6000:],flush=True)
        raise
    finally:
        if ric is not None and ric.poll() is None:
            ric.terminate()
            try: ric.wait(timeout=8)
            except subprocess.TimeoutExpired: ric.kill();ric.wait(timeout=5)
        if ric_log is not None:
            ric_log.close()
            print("RIC bounded diagnostics:\n"+(out/"oran-k8s-ric.log").read_text(errors="replace")[-8000:],flush=True)
if __name__=="__main__":
    main()
