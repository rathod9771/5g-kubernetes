#!/usr/bin/env python3
"""Live vC-RAN/Fog-RAN OAI Kubernetes UE qualification; hosted kind only."""
import hashlib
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
from oai_context_capture import context_capture

ROOT = Path(__file__).resolve().parents[2]
PROFILE = os.environ.get("QUALIFICATION_PROFILE", "")
CLUSTER = "oai-profile-ue"
CTX = "kind-" + CLUSTER
NS = "oai-profile-ue-ci"
CU = PROFILE + "-oai-cu"
DU = PROFILE + "-oai-du"
FOG = "fran-oai-fog"
DU_ID = 100 if PROFILE == "fran" else 3584
IMAGES = {
    "cu": ("oaisoftwarealliance/oai-gnb:2026.w13", "sha256:d9857ec16affbad2f6d142365e56c360e96344a297d7f1651f8d815cc95a3ffd"),
    "du": ("oaisoftwarealliance/oai-gnb:2026.w25", "sha256:baba005b4e05570353bbfa8e765667c8b3d735f002d5e430a82db19dd53124c9"),
    "ue": ("oaisoftwarealliance/oai-nr-ue@sha256:e4e1b50b83c167128996e0b3e2d2dd3ebfe10fb823da1a1314e3978edd87365f", "sha256:9a45b50063dcb1199ec72815476d5b20b20b6810c0a1b5ef0e89c71cf08c6560"),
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
            log=kub("logs","deployment/"+release,"--tail=250",timeout=20)
            if re.search(pattern,log,re.I):
                print("PROTOCOL PASS",release,pattern,flush=True)
                return
        except RuntimeError:
            pass
        time.sleep(2)
    raise RuntimeError("Missing protocol milestone "+release+" "+pattern+" "+log[-2500:])

def wait_ue(pattern, timeout=180):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        state=json.loads(kub("get","pod","ue","-o","json"))
        if state["status"]["phase"] in ("Failed","Succeeded"):
            raise RuntimeError("UE terminated before expected protocol milestone")
        try:
            log=kub("logs","ue",timeout=20)
            if pattern.search(log):
                print("UE_PROTOCOL_PASS",pattern.pattern,flush=True)
                return
        except RuntimeError:
            pass
        time.sleep(2)
    raise RuntimeError("Missing UE protocol milestone "+pattern.pattern)

def capture_and_ping(peers, frames):
    """Observe real G-PDUs in the disposable kind node network namespace."""
    node_pid=sh("docker","inspect","--format","{{.State.Pid}}",CLUSTER+"-control-plane").strip()
    if not node_pid.isdigit() or int(node_pid)<2:
        raise RuntimeError("Invalid node PID")
    with tempfile.TemporaryDirectory(prefix="cloudran-ue-pcap-") as d:
        pcap=Path(d)/"gtpu.pcap"
        err=Path(d)/"tcpdump.stderr"
        with pcap.open("wb") as output,err.open("wb") as stderr:
            proc=subprocess.Popen(["sudo","timeout","--signal=INT","25s","nsenter","-t",node_pid,"-n",
                                   "tcpdump","-i","any","-nn","-U","-s","0","-w","-","udp port 2152 or udp port 38472"],
                                  stdout=output,stderr=stderr)
            try:
                deadline=time.monotonic()+5
                while time.monotonic()<deadline and b"listening on" not in err.read_bytes():
                    if proc.poll() is not None:
                        raise RuntimeError("Capture process exited before traffic")
                    time.sleep(.2)
                if b"listening on" not in err.read_bytes():
                    raise RuntimeError("Packet capture not ready")
                ping=kub("exec","ue","--","ping","-I","oaitun_ue1","-c","6","-W","2","10.45.0.1",timeout=20)
                if not re.search(r"6 packets transmitted,\s*6 (?:packets )?received",ping) or "0% packet loss" not in ping:
                    raise RuntimeError("Six loss-free UE tunnel ICMP replies required")
                print("UE_TUN_ICMP=PASS (6/6)",flush=True)
            finally:
                try:
                    rc=proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    proc.wait(timeout=5)
                    raise RuntimeError("Capture timeout cleanup failed")
        if rc not in (0,124,130):
            raise RuntimeError("Capture failed: "+err.read_text(errors="replace")[-500:])
        if not 120 <= pcap.stat().st_size <= 16*1024*1024:
            raise RuntimeError("Unexpected packet capture size")
        counts=dict.fromkeys(peers.values(),0)
        teids={k:set() for k in counts}
        for src,dst,sport,dport,teid,length in frames(pcap):
            key=peers.get((src,dst,dport))
            if key:
                counts[key]+=1
                teids[key].add(f"{teid:08x}")
        if min(counts.values())<6:
            raise RuntimeError("Missing bidirectional G-PDU evidence: "+str(counts))
        return {"G_PDU_counts":counts,"TEIDs":{k:sorted(v) for k,v in teids.items()},
                "pcap_sha256":hashlib.sha256(pcap.read_bytes()).hexdigest()}

def main():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("Disposable hosted runner only")
    if PROFILE not in ("vcran","fran"):
        raise RuntimeError("Unsupported profile")
    if sh("kubectl","config","current-context").strip()!=CTX or sh("kind","get","clusters").splitlines()!=[CLUSTER]:
        raise RuntimeError("Unexpected cluster identity")
    kub("create","namespace",NS)
    ids={}
    tags={}
    if PROFILE=="fran":
        IMAGES["fog"]=("docker.io/library/python@sha256:2f17fc044b579bab302c2e8054d3a686e2cb9a83de48e70534b94cd8ebbe06a9",None)
    for role,(image,expected) in IMAGES.items():
        sh("docker","pull",image,timeout=300)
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
    # The frozen Stage4K fixture is a public, synthetic test subscriber only.
    sys.path.insert(0,str(ROOT/"baseline/experiments/oai-ngap-2026w13/stage4k"))
    import run_ue_registration as fixture
    import gtpu_wire
    record=fixture.db_record()
    mongo_script="const t=db.getSiblingDB('open5gs').subscribers; t.insertOne("+json.dumps(record)+"); if(t.countDocuments({imsi:"+json.dumps(record["imsi"])+"})!==1) quit(1); print('SYNTHETIC_SUBSCRIBER_READY');"
    # Transfer only to the disposable Mongo pod via stdin; never log subscriber data.
    result=kub("exec","-i","mongo","--","/bin/sh","-ec",
               "umask 077; trap 'rm -f /tmp/qualification-subscriber.js' EXIT; cat >/tmp/qualification-subscriber.js; mongosh --quiet --file /tmp/qualification-subscriber.js",
               input=mongo_script)
    if "SYNTHETIC_SUBSCRIBER_READY" not in result:
        raise RuntimeError("Synthetic subscriber initialization failed")
    print("SYNTHETIC_SUBSCRIBER=PASS",flush=True)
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
    for role,release in (("cu",CU),("du",DU)):
        chart=ROOT/"helm/cran-oai"/role
        helm("install",release,str(chart),"-f",str(chart/("values-"+PROFILE+".yaml")),
             "--set","experimentalTransport=true","--set-string","image.reference="+tags[role],"--set-string","image.pullPolicy=Never","--wait","--timeout","150s")
        kub("rollout","status","deployment/"+release,"--timeout=150s")
        if role=="cu":
            wait_log(CU,r"Received NGSetupResponse from AMF")
        else:
            wait_log(CU,rf"Received F1 Setup Request from gNB_DU {DU_ID}")
            wait_log(CU,rf"DU {DU_ID} .*sending F1 Setup Response")
    resources={}
    for release,expected in ((CU,{"cpu":"500m","memory":"512Mi"} if PROFILE=="vcran" else {"cpu":"1","memory":"2Gi"}),
                             (DU,{"cpu":"1","memory":"1Gi"} if PROFILE=="vcran" else {"cpu":"1","memory":"2Gi"})):
        dep=json.loads(kub("get","deployment",release,"-o","json"))
        limits=dep["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]
        if limits!=expected:
            raise RuntimeError("Resource ceiling drift "+release)
        # Privileged containers may see the node cgroup root, not their own.
        # Bind the observer to the live Pod UID and exact CRI container ID.
        selected=json.loads(kub("get","pods","-l","app="+release,"-o","json"))["items"]
        if len(selected)!=1 or selected[0]["status"]["phase"]!="Running":
            raise RuntimeError("Expected exactly one running RAN pod "+release)
        p=selected[0]
        status=p["status"]["containerStatuses"]
        if len(status)!=1 or not status[0]["ready"] or status[0]["restartCount"]!=0:
            raise RuntimeError("Unexpected container state "+release)
        container_id=status[0]["containerID"]
        if not re.fullmatch(r"containerd://[0-9a-f]{64}",container_id):
            raise RuntimeError("Unexpected CRI container identity "+release)
        cid=container_id.split("://",1)[1]
        node=CLUSTER+"-control-plane"
        if p["spec"]["nodeName"]!=node:
            raise RuntimeError("Unexpected workload node "+release)
        def node_exec(*args):
            return sh("docker","exec",node,*args)
        inspect=json.loads(node_exec("crictl","inspect",cid))
        if inspect["status"]["id"]!=cid or inspect["status"]["state"]!="CONTAINER_RUNNING":
            raise RuntimeError("CRI container identity/state mismatch "+release)
        pid=int(inspect["info"]["pid"])
        if pid<2:
            raise RuntimeError("Invalid CRI container PID")
        entries=node_exec("cat","/proc/"+str(pid)+"/cgroup").splitlines()
        unified=[line.split(":",2)[2] for line in entries if line.startswith("0::")]
        if len(unified)!=1:
            raise RuntimeError("Expected cgroup v2 on hosted Ubuntu runner: "+str(entries))
        cg=unified[0]
        if not cg.startswith("/") or ".." in Path(cg).parts or cid not in Path(cg).name:
            raise RuntimeError("Container-specific cgroup identity mismatch: "+cg)
        uid=p["metadata"]["uid"]
        if uid not in cg and uid.replace("-","_") not in cg:
            raise RuntimeError("Pod UID missing from runtime cgroup: "+cg)
        root="/sys/fs/cgroup"+cg
        raw=node_exec("cat",root+"/cpu.max",root+"/memory.max")
        print("CGROUP_RUNTIME",release,repr(raw.strip()),flush=True)
        vals=raw.split()
        if len(vals)!=3 or not all(v.isdigit() for v in vals):
            raise RuntimeError("Unbounded or unreadable container-specific cgroup "+release+": "+repr(raw))
        quota,period,mem=map(int,vals)
        expected_cpu=.5 if expected["cpu"]=="500m" else 1
        expected_mem={"512Mi":512*1024**2,"1Gi":1024**3,"2Gi":2*1024**3}[expected["memory"]]
        if period<=0 or abs(quota/period-expected_cpu)>1e-6 or mem!=expected_mem:
            raise RuntimeError("Runtime cgroup ceiling differs from profile "+release)
        resources[release]={"limits":limits,"cpu_quota_cores":quota/period,"memory_bytes":mem,
                            "observer":"kind-node CRI PID cgroup v2","pod_uid":uid,"container_id":cid,"cgroup_path":cg}
    fog_proof=None
    if PROFILE=="fran":
        chart=ROOT/"helm/fog-compute"
        helm("install",FOG,str(chart),"-f",str(chart/"values-oai.yaml"),
             "--set","monitoring.enabled=false","--set-string","image.reference="+tags["fog"],
             "--set-string","image.pullPolicy=Never","--wait","--timeout","150s")
        kub("rollout","status","deployment/"+FOG,"--timeout=150s")
        # Independent application gate via the actual Kubernetes Service.
        # No claim of UE-to-fog routing: that needs a separate N6 routing test.
        client="""import urllib.request,json
base='http://fran-oai-fog:8080'
def get(path):
    return urllib.request.urlopen(base+path,timeout=5).read().decode()
def metric(body,key):
    return float(next(line.split()[1] for line in body.splitlines() if line.startswith(key+' ')))
before=get('/metrics')
req=urllib.request.Request(base+'/process',data=json.dumps({'values':[2,4,6,8]}).encode(),headers={'Content-Type':'application/json'})
result=json.loads(urllib.request.urlopen(req,timeout=5).read())
after=get('/metrics')
print(json.dumps({'health':json.loads(get('/health')),'result':result,'processed_delta':metric(after,'fog_processed_values_total')-metric(before,'fog_processed_values_total'),'du_dns_resolved':metric(after,'fog_du_dns_resolved')}))
"""
        fog_proof=json.loads(kub("exec","deployment/"+FOG,"--","python3","-B","-c",client))
        expected={"health":{"healthy":True,"mode":"logical-fog"},"result":{"count":4,"mean":5,"minimum":2,"maximum":8},"processed_delta":4,"du_dns_resolved":1}
        if fog_proof!=expected:
            raise RuntimeError("Fog application proof mismatch")
        print("FOG_KUBERNETES_SERVICE_PROCESS=PASS",flush=True)
    # Check established SCTP association tables and pod identity, not merely readiness.
    pods=json.loads(kub("get","pods","-o","json"))["items"]
    by_app={p["metadata"]["labels"].get("app"):p for p in pods}
    for app in ("core","mongo",CU,DU)+((FOG,) if PROFILE=="fran" else ()):
        p=by_app[app]
        if p["status"]["phase"]!="Running" or any(c["restartCount"] for c in p["status"]["containerStatuses"]):
            raise RuntimeError("Unhealthy or restarted workload "+app)
    cu_assoc=kub("exec","deployment/"+CU,"--","cat","/proc/net/sctp/assocs")
    du_assoc=kub("exec","deployment/"+DU,"--","cat","/proc/net/sctp/assocs")
    if by_app[DU]["status"]["podIP"] not in cu_assoc or len(cu_assoc.splitlines())<3 or len(du_assoc.splitlines())<2:
        raise RuntimeError("Missing simultaneous SCTP association evidence")
    # Use the canonical RAN pods plus the same public synthetic RFsim UE.
    sim=fixture.SIM
    ueconf='uicc0 = { imsi = "'+sim["imsi"]+'"; key = "'+sim["key"]+'"; opc = "'+sim["opc"]+'"; pdu_sessions = ({ dnn = "internet"; nssai_sst = 1; nssai_sd = 0x010203; }); };\n'
    apply({"apiVersion":"v1","kind":"Secret","metadata":{"name":"ue-synthetic-config"},"type":"Opaque","stringData":{"ue.conf":ueconf}})
    du_ip=by_app[DU]["status"]["podIP"]
    cu_ip=by_app[CU]["status"]["podIP"]
    core_ip=by_app["core"]["status"]["podIP"]
    ue=pod("ue",tags["ue"],["/opt/oai-nr-ue/bin/nr-uesoftmodem","-O","/run/ue/ue.conf",
                           "--rfsim","-r","106","--numerology","1","--band","78","-C","3450720000","--ssb","516",
                           "--rfsimulator.serveraddr",du_ip],
           securityContext={"privileged":True,"runAsUser":0},
           resources={"requests":{"cpu":"500m","memory":"512Mi"},"limits":{"cpu":"2","memory":"3Gi"}},
           volumeMounts=[{"name":"ue-config","mountPath":"/run/ue","readOnly":True}])
    ue["spec"]["volumes"]=[{"name":"ue-config","secret":{"secretName":"ue-synthetic-config","defaultMode":256}}]
    cu_service=json.loads(kub("get","svc",CU,"-o","json"))["spec"]["clusterIP"]
    with context_capture(sh,CLUSTER,cu_ip,core_ip,amf,cu_service,{DU:du_ip}) as context_proof:
        apply(ue)
        wait_ue(fixture.REG)
        wait_ue(fixture.PDU,120)
        # Allow context response to be flushed to the private capture.
        if os.getenv("QUALIFY_UE_CONTEXT")=="1":
            time.sleep(2)
    tun=kub("exec","ue","--","ip","-o","-4","addr","show","dev","oaitun_ue1")
    found=re.findall(r"\binet (10\.45\.\d+\.\d+)/",tun)
    if len(found)!=1:
        raise RuntimeError("UE PDU IPv4 missing")
    peers={(du_ip,cu_ip,38472):"f1u_ul",(cu_ip,du_ip,38472):"f1u_dl",
           (cu_ip,core_ip,2152):"ngu_ul",(core_ip,cu_ip,2152):"ngu_dl"}
    wire=capture_and_ping(peers,gtpu_wire.frames)
    # Verify workload continuity and identity after the actual traffic.
    for p in json.loads(kub("get","pods","-o","json"))["items"]:
        if p["status"]["phase"]!="Running" or any(c["restartCount"] for c in p["status"]["containerStatuses"]):
            raise RuntimeError("Unhealthy or restarted pod after data-plane traffic")
        app=p["metadata"]["labels"].get("app")
        if app in by_app and p["metadata"]["uid"]!=by_app[app]["metadata"]["uid"]:
            raise RuntimeError("Pod identity changed during experiment")
    evidence={"status":"OAI_PROFILE_KUBERNETES_NAS_PDU_GTPU_PASS","profile":PROFILE+"-oai","source_sha":os.getenv("GITHUB_SHA"),
              "kubernetes_version":json.loads(kub("version","-o","json"))["serverVersion"]["gitVersion"],
              "image_ids":ids,"core_nf_processes":11,"ngap_setup":True,"f1ap_setup":True,
              "sctp_peer_tables_sha256":hashlib.sha256((cu_assoc+du_assoc).encode()).hexdigest(),
              "ran_pods_running":2,"container_restarts":0,"ue_registration":True,"pdu_session":True,"ue_ipv4":found[0],"icmp":"6/6","data_plane":wire,"ue_context_wire":context_proof,
              "experimental_transport_overlay":True,"resource_cgroup_evidence":resources,"fog_service_evidence":fog_proof,"ue_to_fog_http":"NOT_RUN","osm":"NOT_RUN","production_decision":"NO_GO"}
    kub("delete","pod","ue","--wait=true","--timeout=120s")
    kub("delete","secret","ue-synthetic-config")
    if PROFILE=="fran":
        helm("uninstall",FOG,"--wait","--timeout","120s")
    helm("uninstall",DU,"--wait","--timeout","120s")
    helm("uninstall",CU,"--wait","--timeout","120s")
    kub("delete","namespace",NS,"--wait=true","--timeout=120s")
    evidence["cleanup"]=True
    (Path(os.environ["RUNNER_TEMP"])/"oai-profile-ue-receipt.json").write_text(json.dumps(evidence,indent=2)+"\n")
    print(json.dumps(evidence),flush=True)

if __name__=="__main__":
    try:
        main()
    except Exception:
        # Emit infrastructure/RAN diagnostics only; no UE or core subscriber logs.
        if os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("RUNNER_ENVIRONMENT")=="github-hosted":
            for args in [("get","pods","-o","wide"),("get","events","--sort-by=.lastTimestamp"),
                         ("logs","deployment/"+CU,"--tail=80"),("logs","deployment/"+DU,"--tail=80")]:
                try:
                    print(sh("kubectl","--context",CTX,"-n",NS,*args,timeout=20)[-6000:],flush=True)
                except Exception:
                    pass
        raise
