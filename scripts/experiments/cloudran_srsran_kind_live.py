#!/usr/bin/env python3
"""Live Cloud-RAN srsRAN control-plane pilot on disposable hosted kind."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import yaml
from cloudran_oai_one_ue import align_core_session

ROOT = Path(__file__).resolve().parents[2]
CLUSTER = "cloudran-srs-live"
CTX = "kind-" + CLUSTER
NS = "cloudran-srs-live-ci"
CU = "cloud-ran-srsran-cu"
DU = "cloud-ran-srsran-du"
IMAGES = {
    "srs": (os.environ.get("SRS_IMAGE",""), None),
    "core": ("docker.io/gradiant/open5gs@sha256:f8a3aa0115c5cf97a7a757e35a7ee78f5f8dae0d842e0f09c14d4d7597ad6ff3", None),
    "mongo": ("docker.io/library/mongo@sha256:8b6d8f5bbedb25cb73517b65cf99f13aeb75ad5b157a56c479287a840bbad3ac", None),
}
NFS = {"nrfd":"nrf","scpd":"scp","ausfd":"ausf","udmd":"udm","udrd":"udr","nssfd":"nssf","pcfd":"pcf","bsfd":"bsf","smfd":"smf","upfd":"upf","amfd":"amf"}

def sh(*args, input=None, timeout=180):
    p = subprocess.run(args, input=input, text=True, capture_output=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError("command failed "+str(args[:5])+": "+p.stderr[-2500:]+" "+p.stdout[-1500:])
    return p.stdout
def kub(*args, **kwargs):
    return sh("kubectl","--context",CTX,"-n",NS,*args,**kwargs)
def helm(*args):
    return sh("helm","--kube-context",CTX,"-n",NS,*args)
def apply(doc):
    kub("apply","-f","-",input=yaml.safe_dump(doc))
def pod(name, image, command, **extra):
    return {"apiVersion":"v1","kind":"Pod","metadata":{"name":name,"labels":{"app":name}},
            "spec":{"restartPolicy":"Never","automountServiceAccountToken":False,
                    "containers":[{"name":name,"image":image,"imagePullPolicy":"Never","command":command,**extra}]}}
def service(name, app, ports):
    apply({"apiVersion":"v1","kind":"Service","metadata":{"name":name},
           "spec":{"selector":{"app":app},"ports":[{"name":n,"port":p,"targetPort":p,"protocol":proto} for n,p,proto in ports]}})
    return json.loads(kub("get","svc",name,"-o","json"))["spec"]["clusterIP"]
def wait_log(release, pattern, timeout=120):
    end = time.monotonic()+timeout
    log = ""
    while time.monotonic()<end:
        try:
            log=kub("exec","deployment/"+release,"--","cat","/tmp/cu.log",timeout=20)
            if re.search(pattern,log,re.I):
                print("PROTOCOL PASS",release,pattern,flush=True)
                return
        except RuntimeError:
            pass
        time.sleep(2)
    raise RuntimeError("Missing protocol milestone "+release+" "+pattern+" "+log[-2500:])

def main():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("Disposable hosted runner only")
    if sh("kubectl","config","current-context").strip()!=CTX or sh("kind","get","clusters").splitlines()!=[CLUSTER]:
        raise RuntimeError("Unexpected cluster identity")
    kub("create","namespace",NS)
    ids={}
    tags={}
    for role,(image,expected) in IMAGES.items():
        if role!="srs":
            sh("docker","pull",image,timeout=300)
        elif image!="cloudran-srsran:25.04.0-11c9bbabb6":
            raise RuntimeError("Unexpected source-build image")
        ident=sh("docker","image","inspect",image,"--format","{{.Id}}").strip()
        if expected and ident!=expected:
            raise RuntimeError("HP-matched OAI image identity drift")
        ids[role]=ident
        tag="qualification-local/"+role+":pinned"
        sh("docker","tag",image,tag)
        sh("kind","load","docker-image",tag,"--name",CLUSTER,timeout=300)
        tags[role]=tag
    apply(pod("mongo",tags["mongo"],["mongod","--bind_ip_all"]))
    mongo=service("mongo","mongo",[("mongo",27017,"TCP")])
    kub("wait","--for=condition=Ready","pod/mongo","--timeout=120s")
    with tempfile.TemporaryDirectory(prefix="cloudran-kind-core-") as d:
        folder=Path(d)
        cid=sh("docker","create","--entrypoint","/bin/true",tags["core"]).strip()
        try:
            sh("docker","cp",cid+":/opt/open5gs/etc/open5gs/.",str(folder))
        finally:
            sh("docker","rm",cid)
        sh(sys.executable,str(ROOT/"baseline/experiments/oai-ngap-2026w13/stage4k/core_config.py"),"--directory",str(folder),"--core-ip","CORE_POD_IP","--mongo-ip",mongo)
        align_core_session(folder)
        config={nf+".yaml":(folder/(nf+".yaml")).read_text() for nf in NFS.values()}
    launch="""set -euo pipefail
mkdir -p /tmp/core-conf /tmp/core-log
for f in /source/*.yaml; do sed "s/CORE_POD_IP/$POD_IP/g" "$f" > "/tmp/core-conf/$(basename "$f")"; done
test -c /dev/net/tun
ip tuntap add dev ogstun mode tun
ip addr add 10.45.0.1/16 dev ogstun
ip link set ogstun up
"""
    for daemon,nf in NFS.items():
        launch+="open5gs-"+daemon+" -c /tmp/core-conf/"+nf+".yaml > /tmp/core-log/"+nf+".log 2>&1 &\nsleep .5\n"
    launch+="wait\n"
    config["start.sh"]=launch
    apply({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"core-config"},"data":config})
    obj=pod("core",tags["core"],["/bin/bash","/source/start.sh"],
            securityContext={"privileged":True,"runAsUser":0},
            env=[{"name":"POD_IP","valueFrom":{"fieldRef":{"fieldPath":"status.podIP"}}},{"name":"DB_URI","value":"mongodb://"+mongo+"/open5gs"}],
            volumeMounts=[{"name":"config","mountPath":"/source","readOnly":True}])
    obj["spec"]["volumes"]=[{"name":"config","configMap":{"name":"core-config"}}]
    apply(obj)
    amf=service("amf-ngap-stable","core",[("ngap",38412,"SCTP"),("n3",2152,"UDP")])
    kub("wait","--for=condition=Ready","pod/core","--timeout=120s")
    end=time.monotonic()+90
    while time.monotonic()<end:
        comm=kub("exec","core","--","/bin/sh","-c","cat /proc/[0-9]*/comm 2>/dev/null || true")
        if all("open5gs-"+n in comm.splitlines() for n in NFS):
            break
        time.sleep(2)
    else:
        raise RuntimeError("Core NF processes not all ready")
    print("CORE_NF_PROCESSES=PASS (11)",flush=True)
    # Start the capture before CU deployment. Packet evidence is independent
    # of file-sink buffering and logger format, as in the passing O-RAN gate.
    node_pid=sh("docker","inspect","--format","{{.State.Pid}}",CLUSTER+"-control-plane").strip()
    if not node_pid.isdecimal() or int(node_pid)<=1:
        raise RuntimeError("Invalid kind PID")
    node_ns=sh("sudo","-n","stat","-Lc","%i","/proc/"+node_pid+"/ns/net").strip()
    host_ns=sh("sudo","-n","stat","-Lc","%i","/proc/1/ns/net").strip()
    if not node_ns.isdecimal() or node_ns==host_ns:
        raise RuntimeError("Capture namespace not isolated")
    with tempfile.TemporaryDirectory(prefix="cloudran-srs-setup-") as private:
        pcap=Path(private)/"setup.pcap"
        err=Path(private)/"capture.stderr"
        with pcap.open("wb") as stream,err.open("wb") as stderr:
            capture=subprocess.Popen(["sudo","-n","timeout","--signal=INT","220s","nsenter","-t",node_pid,"-n",
                "tcpdump","-i","any","-s","0","-U","-w","-","sctp port 38412 or sctp port 38472"],
                stdout=stream,stderr=stderr)
            try:
                deadline=time.monotonic()+6
                while time.monotonic()<deadline and b"listening on" not in err.read_bytes():
                    if capture.poll() is not None:
                        raise RuntimeError("Capture stopped before startup")
                    time.sleep(.2)
                if b"listening on" not in err.read_bytes():
                    raise RuntimeError("Capture not ready")
                for role,release in (("cu",CU),("du",DU)):
                    chart=ROOT/"helm/cran-srsran"/role
                    extra=["--set","validationRadio.enabled=true"] if role=="du" else []
                    renderer=ROOT/"scripts/experiments/cloudran_srsran_kind_log_renderer.py"
                    renderer.chmod(0o755)
                    helm("install",release,str(chart),"-f",str(chart/"values-cloudran.yaml"),
                         "--set","experimentalTransport=true",*extra,"--post-renderer",str(renderer),
                         "--set-string","image.reference="+tags["srs"],"--set-string","image.pullPolicy=Never","--wait","--timeout","150s")
                    kub("rollout","status","deployment/"+release,"--timeout=150s")
                # Bounded stability observation, not an optimistic readiness check.
                deadline=time.monotonic()+25
                while time.monotonic()<deadline:
                    if capture.poll() is not None:
                        raise RuntimeError("Capture stopped during setup")
                    data=json.loads(kub("get","pods","-o","json"))["items"]
                    if len(data)!=4 or any(p["status"]["phase"]!="Running" or not p["status"].get("containerStatuses") or any(c["restartCount"] or "running" not in c["state"] for c in p["status"]["containerStatuses"]) for p in data):
                        raise RuntimeError("Setup workload not continuously running")
                    time.sleep(2)
            finally:
                # Signal only the isolated capture process group via timeout.
                if capture.poll() is None:
                    capture.send_signal(2)
                    try:
                        capture.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        capture.terminate()
                        capture.wait(timeout=10)
        if not 120<=pcap.stat().st_size<=8*1024*1024:
            raise RuntimeError("Invalid setup capture size")
        by_app={p["metadata"]["labels"].get("app"):p for p in json.loads(kub("get","pods","-o","json"))["items"]}
        ips={app:by_app[app]["status"]["podIP"] for app in (CU,DU,"core")}
        cu_service=json.loads(kub("get","svc",CU,"-o","json"))["spec"]["clusterIP"]
        def frames(expr):
            raw=sh("tshark","-n","-r",str(pcap),"-Y",expr,"-T","fields","-e","frame.number",timeout=45)
            return sorted(set(map(int,raw.splitlines())))
        setup={}
        for proto,req,rsp,fail,client,server,svc in (
                ("ngap","NGSetupRequest","NGSetupResponse","NGSetupFailure",ips[CU],ips["core"],amf),
                ("f1ap","F1SetupRequest","F1SetupResponse","F1SetupFailure",ips[DU],ips[CU],cu_service)):
            request=frames(f"{proto}.{req}_element && ip.src=={client} && (ip.dst=={server} || ip.dst=={svc})")
            response=frames(f"{proto}.{rsp}_element && (ip.src=={server} || ip.src=={svc}) && ip.dst=={client}")
            failure=frames(f"{proto}.{fail}_element && (ip.src=={server} || ip.src=={svc}) && ip.dst=={client}")
            setup[proto]={"request":request,"response":response,"failure":failure}
        print("WIRE_OBSERVATION="+json.dumps(setup),flush=True)
        if any(not p["request"] or not p["response"] or p["failure"] or min(p["request"])>=min(p["response"]) for p in setup.values()):
            raise RuntimeError("Missing ordered successful NGAP/F1AP wire evidence")
        capture_sha=hashlib.sha256(pcap.read_bytes()).hexdigest()
    # Check established SCTP association tables and pod identity, not merely readiness.
    pods=json.loads(kub("get","pods","-o","json"))["items"]
    by_app={p["metadata"]["labels"].get("app"):p for p in pods}
    for app in ("core","mongo",CU,DU):
        p=by_app[app]
        if p["status"]["phase"]!="Running" or any(c["restartCount"] for c in p["status"]["containerStatuses"]):
            raise RuntimeError("Unhealthy or restarted workload "+app)
    cu_assoc=kub("exec","deployment/"+CU,"--","cat","/proc/net/sctp/assocs")
    du_assoc=kub("exec","deployment/"+DU,"--","cat","/proc/net/sctp/assocs")
    if by_app[DU]["status"]["podIP"] not in cu_assoc or len(cu_assoc.splitlines())<3 or len(du_assoc.splitlines())<2:
        raise RuntimeError("Missing simultaneous SCTP association evidence")
    # The previous run received NG Setup briefly, then died on a UDP bind
    # collision. Require both real sockets on the exact running Pod IP.
    sockets={}
    for role,release,expected in (("cu",CU,(2152,38472)),("du",DU,(38472,))):
        raw=kub("exec","deployment/"+release,"--","cat","/proc/net/udp")
        local=[line.split()[1].upper() for line in raw.splitlines()[1:] if len(line.split())>2]
        ip=by_app[release]["status"]["podIP"]
        addr=ipaddress.IPv4Address(ip).packed[::-1].hex().upper()
        for port in expected:
            if local.count(f"{addr}:{port:04X}")!=1 or f"00000000:{port:04X}" in local:
                raise RuntimeError("Missing unique explicit UDP bind "+role+" "+str(port))
        svc=json.loads(kub("get","svc",release,"-o","json"))
        f1u=[p for p in svc["spec"]["ports"] if p["name"]=="f1u"]
        if len(f1u)!=1 or (f1u[0]["port"],f1u[0]["targetPort"],f1u[0]["protocol"])!=(38472,38472,"UDP"):
            raise RuntimeError("F1-U Service drift "+role)
        sockets[role]={"pod_ip":ip,"udp_ports":list(expected),"f1u_service_port":38472}
    print("GTP_SOCKET_OBSERVATION="+json.dumps(sockets),flush=True)
    # Recheck pod continuity after a short stability window.
    time.sleep(15)
    for p in json.loads(kub("get","pods","-o","json"))["items"]:
        app=p["metadata"]["labels"].get("app")
        if app not in by_app or p["metadata"]["uid"]!=by_app[app]["metadata"]["uid"] or p["status"]["phase"]!="Running" or any(c["restartCount"] or "running" not in c["state"] for c in p["status"]["containerStatuses"]):
            raise RuntimeError("Workload did not remain continuously running")
    evidence={"status":"CLOUDRAN_SRSRAN_KUBERNETES_NGAP_F1AP_PASS","socket_proof":sockets,"wire_setup":setup,"setup_pcap_sha256":capture_sha,"experimental_f1u_port":38472,"n3_port":2152,"transport_overlay":True,"source_image_scope":"pinned source equivalent CI build, not exact HP bytes","source_sha":os.getenv("GITHUB_SHA"),
              "kubernetes_version":json.loads(kub("version","-o","json"))["serverVersion"]["gitVersion"],
              "image_ids":ids,"core_nf_processes":11,"ngap_setup":True,"f1ap_setup":True,
              "sctp_peer_tables_sha256":hashlib.sha256((cu_assoc+du_assoc).encode()).hexdigest(),
              "ran_pods_running":2,"container_restarts":0,"ue_pdu_gtpu":"NOT_RUN","osm":"NOT_RUN","production_decision":"NO_GO"}
    helm("uninstall",DU,"--wait","--timeout","120s")
    helm("uninstall",CU,"--wait","--timeout","120s")
    kub("delete","namespace",NS,"--wait=true","--timeout=120s")
    evidence["cleanup"]=True
    (Path(os.environ["RUNNER_TEMP"])/"cloudran-srs-live-receipt.json").write_text(json.dumps(evidence,indent=2)+"\n")
    print(json.dumps(evidence),flush=True)

if __name__=="__main__":
    try:
        main()
    except Exception:
        # No subscriber records in this pilot; emit bounded Kubernetes diagnostics.
        if os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("RUNNER_ENVIRONMENT")=="github-hosted":
            for args in [("get","pods","-o","wide"),("get","events","--sort-by=.lastTimestamp"),
                         ("logs","deployment/"+CU,"--tail=80"),("logs","deployment/"+DU,"--tail=80"),("exec","deployment/"+CU,"--","tail","-n","80","/tmp/cu.log"),("exec","deployment/"+DU,"--","tail","-n","80","/tmp/du.log"),
                         ("exec","core","--","/bin/sh","-c","tail -n 50 /tmp/core-log/amf.log")]:
                try:
                    print(sh("kubectl","--context",CTX,"-n",NS,*args,timeout=20)[-6000:],flush=True)
                except Exception:
                    pass
        raise
