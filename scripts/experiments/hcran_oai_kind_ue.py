#!/usr/bin/env python3
"""H-CRAN OAI two-UE live Kubernetes qualification; hosted kind only."""
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import secrets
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
CLUSTER = "hcran-ue"
CTX = "kind-" + CLUSTER
NS = "hcran-ue-ci"
CU = "hcran-oai-cu"
DU = "hcran-oai-macro"
SMALL = "hcran-oai-small"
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

def ue_diagnostics(peer):
    state=json.loads(kub("get","pod",peer,"-o","json"))
    statuses=state.get("status",{}).get("containerStatuses",[])
    safe=[]
    for entry in statuses:
        term=entry.get("state",{}).get("terminated",{})
        safe.append({"name":entry["name"],"restart_count":entry["restartCount"],
                     "reason":term.get("reason"),"exit_code":term.get("exitCode"),
                     "signal":term.get("signal")})
    print("UE_TERMINATION_STATE",peer,json.dumps(safe),flush=True)
    # Do not emit raw subscriber-bearing logs. Report protocol/error indicators
    # as counts, including the specific class of failed procedure.
    patterns={
        "ssb_sync":r"initial sync successful|sync success|synchronization successful",
        "sib1":r"SIB1 decoded",
        "random_access":r"random access.*success|RA procedure succeeded|contention resolution.*success",
        "rrc_setup":r"Received NR_RRCSetup|RRC_CONNECTED",
        "registration_request":r"Registration Request",
        "authentication_failure":r"authentication failure|MAC failure",
        "registration_reject":r"Registration Reject",
        "rrc_release":r"RRCRelease|RRC Release",
        "rf_timeout":r"rfsim.*(?:timeout|disconnect|error)|connection refused|connection reset|broken pipe",
        "assertion":r"assertion.*failed|AssertFatal|_Assert_Exit_",
        "pbch_error":r"Error decoding PBCH",
        "sib1_error":r"Got NACK \(SIB1\)",
        "out_of_sync":r"out.of.sync|radio link failure",
        "nas_timer":r"T3510|T3511|T3502",
        "memory_error":r"out of memory|cannot allocate memory|bad_alloc",
        "fatal":r"fatal|segmentation fault|exiting execution",
    }
    try:
        log=kub("logs",peer,timeout=45)
        clean=re.sub(r"\x1b\[[0-9;]*m","",log)
        counts={k:len(re.findall(v,clean,re.I)) for k,v in patterns.items()}
        # OAI 2026.w13 assertions.h emits "In <function>() <file>:<line>".
        # Emit only structured source coordinates and allowlisted error codes.
        for match in re.finditer(r"(?m)^In ([A-Za-z_][A-Za-z0-9_]{0,100})\(\) (?:[^\r\n:]{0,300}/)?([A-Za-z0-9_.-]{1,100}\.(?:c|cpp|h|hpp)):(\d{1,6})\s*$",clean):
            function,filename,line=match.groups()
            print("UE_ASSERTION_LOCATION",peer,json.dumps({"function":function,"file":filename,"line":int(line)}),flush=True)
        for match in re.finditer(r"Error in (pthread_(?:create|setname_np|getaffinity_np|setaffinity_np|attr_init|attr_setinheritsched|attr_setschedpolicy|attr_setschedparam)|cap_get_flag)\(\): ret:?\s*(-?\d{1,6}),?\s*errno:?\s*(-?\d{1,6})",clean):
            function,ret,err=match.groups()
            print("UE_THREAD_ERROR",peer,json.dumps({"function":function,"ret":int(ret),"errno":int(err)}),flush=True)
        print("UE_SCHEDULING_LOG_COUNTS",peer,json.dumps({
            "default_priority":clean.count("creating thread (no affinity, default priority)"),
            "explicit_priority":len(re.findall(r"creating thread with affinity [0-9a-fA-F]+, priority \d+",clean))}),flush=True)
        print("UE_PROTOCOL_DIAGNOSTICS",peer,json.dumps(counts,sort_keys=True),flush=True)
        # Only emit assertion expression and source location, not arbitrary
        # log lines or authentication material.
        for match in re.finditer(r"Assertion \(([^\r\n]{1,150})\) failed!",log):
            expr=match.group(1)
            if re.fullmatch(r"[A-Za-z0-9_ .!<>=&|+*/%()\[\]-]+",expr) and not re.search(r"[0-9a-f]{16,}|imsi|key|opc|rand|autn",expr,re.I):
                print("UE_ASSERTION",peer,expr,flush=True)
    except RuntimeError:
        print("UE_DIAGNOSTICS_LOG_UNAVAILABLE",peer,flush=True)

def wait_ue(peer, pattern, timeout=180):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        state=json.loads(kub("get","pod",peer,"-o","json"))
        if state["status"]["phase"] in ("Failed","Succeeded"):
            ue_diagnostics(peer)
            raise RuntimeError("UE terminated before expected protocol milestone: "+peer)
        try:
            log=kub("logs",peer,timeout=20)
            if pattern.search(log):
                print("UE_PROTOCOL_PASS",peer,pattern.pattern,flush=True)
                return
        except RuntimeError:
            pass
        time.sleep(2)
    ue_diagnostics(peer)
    raise RuntimeError("Missing UE protocol milestone "+peer+" "+pattern.pattern)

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
                def ping(peer):
                    out=kub("exec",peer,"--","ping","-I","oaitun_ue1","-c","6","-W","2","10.45.0.1",timeout=20)
                    if not re.search(r"6 packets transmitted,\s*6 (?:packets )?received",out) or "0% packet loss" not in out:
                        raise RuntimeError("Six loss-free tunnel replies required: "+peer)
                    print("UE_TUN_ICMP=PASS (6/6)",peer,flush=True)
                with ThreadPoolExecutor(max_workers=2) as pool:
                    list(pool.map(ping,("ue","ue-small")))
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
        if min(len(teids[k]) for k in ("ngu_ul","ngu_dl"))<2:
            raise RuntimeError("Two independent NG-U TEIDs required in both directions")
        return {"G_PDU_counts":counts,"TEIDs":{k:sorted(v) for k,v in teids.items()},
                "pcap_sha256":hashlib.sha256(pcap.read_bytes()).hexdigest()}

def main():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("Disposable hosted runner only")
    if sh("kubectl","config","current-context").strip()!=CTX or sh("kind","get","clusters").splitlines()!=[CLUSTER]:
        raise RuntimeError("Unexpected cluster identity")
    kub("create","namespace",NS)
    ids={}
    tags={}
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
    second=copy.deepcopy(record)
    sim2={"imsi":"208930000000002","key":secrets.token_hex(16),"opc":secrets.token_hex(16)}
    second["imsi"]=sim2["imsi"]
    second["security"]["k"]=sim2["key"]
    second["security"]["opc"]=sim2["opc"]
    def insert_subscriber(doc, expected_total):
        # Verify the exact identity and count, but never expose the record.
        mongo_script="const t=db.getSiblingDB('open5gs').subscribers; const d="+json.dumps(doc)+"; t.insertOne(d); if(t.countDocuments({imsi:d.imsi,'security.k':d.security.k,'security.opc':d.security.opc})!==1 || t.countDocuments({})!=="+str(expected_total)+") quit(1); print('SYNTHETIC_SUBSCRIBER_READY');"
        try:
            result=kub("exec","-i","mongo","--","/bin/sh","-ec",
                       "umask 077; trap 'rm -f /tmp/qualification-subscriber.js' EXIT; cat >/tmp/qualification-subscriber.js; mongosh --quiet --file /tmp/qualification-subscriber.js",
                       input=mongo_script)
        except RuntimeError:
            raise RuntimeError("Synthetic subscriber initialization failed") from None
        if "SYNTHETIC_SUBSCRIBER_READY" not in result:
            raise RuntimeError("Synthetic subscriber readback failed")
        print("SYNTHETIC_SUBSCRIBER=PASS",expected_total,flush=True)
    insert_subscriber(record,1)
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
    for role,release,values,du_id in (("cu",CU,"values-hcran.yaml",None),("du",DU,"values-hcran-macro.yaml",100),("du",SMALL,"values-hcran-small.yaml",101)):
        chart=ROOT/"helm/cran-oai"/role
        helm("install",release,str(chart),"-f",str(chart/values),
             "--set","experimentalTransport=true","--set-string","image.reference="+tags[role],"--set-string","image.pullPolicy=Never","--wait","--timeout","150s")
        kub("rollout","status","deployment/"+release,"--timeout=150s")
        if role=="cu":
            wait_log(CU,r"Received NGSetupResponse from AMF")
        else:
            wait_log(CU,rf"Received F1 Setup Request from gNB_DU {du_id}")
            wait_log(CU,rf"DU {du_id} .*sending F1 Setup Response")
    resources={}
    for release in (CU,DU,SMALL):
        expected={"cpu":"1","memory":"2Gi"}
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
    # Check established SCTP association tables and pod identity, not merely readiness.
    pods=json.loads(kub("get","pods","-o","json"))["items"]
    by_app={p["metadata"]["labels"].get("app"):p for p in pods}
    for app in ("core","mongo",CU,DU,SMALL):
        p=by_app[app]
        if p["status"]["phase"]!="Running" or any(c["restartCount"] for c in p["status"]["containerStatuses"]):
            raise RuntimeError("Unhealthy or restarted workload "+app)
    cu_assoc=kub("exec","deployment/"+CU,"--","cat","/proc/net/sctp/assocs")
    du_assoc=kub("exec","deployment/"+DU,"--","cat","/proc/net/sctp/assocs")
    small_assoc=kub("exec","deployment/"+SMALL,"--","cat","/proc/net/sctp/assocs")
    for release,assoc in ((DU,du_assoc),(SMALL,small_assoc)):
        if by_app[release]["status"]["podIP"] not in cu_assoc or len(assoc.splitlines())<2:
            raise RuntimeError("Missing live F1 association "+release)
    if len(cu_assoc.splitlines())<4:
        raise RuntimeError("Expected CU NGAP and two F1 associations")
    cu_ip=by_app[CU]["status"]["podIP"]
    core_ip=by_app["core"]["status"]["podIP"]
    peers={(cu_ip,core_ip,2152):"ngu_ul",(core_ip,cu_ip,2152):"ngu_dl"}
    ue_ips={}
    for peer,release,sim,role in (("ue",DU,fixture.SIM,"macro"),("ue-small",SMALL,sim2,"small")):
        if role=="small":
            insert_subscriber(second,2)
        ueconf='uicc0 = { imsi = "'+sim["imsi"]+'"; key = "'+sim["key"]+'"; opc = "'+sim["opc"]+'"; pdu_sessions = ({ dnn = "internet"; nssai_sst = 1; nssai_sd = 0x010203; }); };\n'
        secret=peer+"-synthetic-config"
        apply({"apiVersion":"v1","kind":"Secret","metadata":{"name":secret},"type":"Opaque","stringData":{"ue.conf":ueconf}})
        du_ip=by_app[release]["status"]["podIP"]
        ue=pod(peer,tags["ue"],["/opt/oai-nr-ue/bin/nr-uesoftmodem","-O","/run/ue/ue.conf",
                               "--rfsim","-r","106","--numerology","1","--band","78","-C","3450720000","--ssb","516",
                               "--rfsimulator.serveraddr",du_ip],
               securityContext={"privileged":True,"runAsUser":0},
               resources={"requests":{"cpu":"500m","memory":"512Mi"},"limits":{"cpu":"1500m" if role=="small" else "2","memory":"3Gi"}},
               volumeMounts=[{"name":"ue-config","mountPath":"/run/ue","readOnly":True}])
        ue["spec"]["volumes"]=[{"name":"ue-config","secret":{"secretName":secret,"defaultMode":256}}]
        apply(ue)
        wait_ue(peer,fixture.REG)
        wait_ue(peer,fixture.PDU,120)
        tun=kub("exec",peer,"--","ip","-o","-4","addr","show","dev","oaitun_ue1")
        found=re.findall(r"\binet (10\.45\.\d+\.\d+)/",tun)
        if len(found)!=1:
            raise RuntimeError("UE PDU IPv4 missing: "+peer)
        ue_ips[peer]=found[0]
        if role=="macro":
            ping=kub("exec",peer,"--","ping","-I","oaitun_ue1","-c","4","-W","2","10.45.0.1",timeout=20)
            if not re.search(r"4 packets transmitted,\s*4 (?:packets )?received",ping) or "0% packet loss" not in ping:
                raise RuntimeError("Macro-only positive control failed")
            print("HCRAN_MACRO_ONLY_ICMP=PASS (4/4)",flush=True)
        peers[(du_ip,cu_ip,38472)]=role+"_f1u_ul"
        peers[(cu_ip,du_ip,38472)]=role+"_f1u_dl"
    if len(set(ue_ips.values()))!=2:
        raise RuntimeError("Distinct UE PDU addresses required")
    wire=capture_and_ping(peers,gtpu_wire.frames)
    # Verify workload continuity and identity after the actual traffic.
    for p in json.loads(kub("get","pods","-o","json"))["items"]:
        if p["status"]["phase"]!="Running" or any(c["restartCount"] for c in p["status"]["containerStatuses"]):
            raise RuntimeError("Unhealthy or restarted pod after data-plane traffic")
        app=p["metadata"]["labels"].get("app")
        if app in by_app and p["metadata"]["uid"]!=by_app[app]["metadata"]["uid"]:
            raise RuntimeError("Pod identity changed during experiment")
    evidence={"status":"HCRAN_OAI_KUBERNETES_DUAL_UE_GTPU_PASS","profile":"hcran-oai","source_sha":os.getenv("GITHUB_SHA"),
              "kubernetes_version":json.loads(kub("version","-o","json"))["serverVersion"]["gitVersion"],
              "image_ids":ids,"core_nf_processes":11,"ngap_setup":True,"f1ap_setup":True,
              "sctp_peer_tables_sha256":hashlib.sha256((cu_assoc+du_assoc+small_assoc).encode()).hexdigest(),
              "ran_pods_running":3,"container_restarts":0,"ue_registration":True,"pdu_session":True,"ue_ipv4":ue_ips,"each_ue_icmp":"6/6","data_plane":wire,
              "two_ngu_teids_each_direction":True,"macro_only_positive_control":"4/4","small_ue_cpu_limit":"1500m","resource_cgroup_evidence":resources,"ric":"NOT_USED","mobility":"NOT_RUN",
              "experimental_transport_overlay":True,"osm":"NOT_RUN","production_decision":"NO_GO"}
    for peer in ("ue-small","ue"):
        kub("delete","pod",peer,"--wait=true","--timeout=120s")
        kub("delete","secret",peer+"-synthetic-config")
    helm("uninstall",SMALL,"--wait","--timeout","120s")
    helm("uninstall",DU,"--wait","--timeout","120s")
    helm("uninstall",CU,"--wait","--timeout","120s")
    kub("delete","namespace",NS,"--wait=true","--timeout=120s")
    evidence["cleanup"]=True
    (Path(os.environ["RUNNER_TEMP"])/"hcran-ue-receipt.json").write_text(json.dumps(evidence,indent=2)+"\n")
    print(json.dumps(evidence),flush=True)

if __name__=="__main__":
    try:
        main()
    except Exception:
        # Emit infrastructure/RAN diagnostics only; no UE or core subscriber logs.
        if os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("RUNNER_ENVIRONMENT")=="github-hosted":
            for args in [("get","pods","-o","wide"),("get","events","--sort-by=.lastTimestamp"),
                         ("logs","deployment/"+CU,"--tail=80"),("logs","deployment/"+DU,"--tail=80"),("logs","deployment/"+SMALL,"--tail=80")]:
                try:
                    print(sh("kubectl","--context",CTX,"-n",NS,*args,timeout=20)[-6000:],flush=True)
                except Exception:
                    pass
        raise
