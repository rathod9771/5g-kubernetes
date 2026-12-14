#!/usr/bin/env python3
"""H-CRAN srsRAN dual cell and dual ZMQ UE Kubernetes experiment."""
import hashlib
from concurrent.futures import ThreadPoolExecutor
from hcran_srsran_dual_ue import small_ue_capability
import copy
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
import cloudran_srsran_kind_ue_helpers as k
from ue_context_wire import qualify as qualify_context
from ue_tunnel_readiness import observe_tunnel, wait_tunnel
from cloudran_oai_one_ue import align_core_session

k.NS="hcran-srs-ue-ci"
CU_LABEL="hcran-srsran-cu"
DU_LABELS=("hcran-srsran-macro","hcran-srsran-small")
CAUSE_VARIANT=os.getenv("SRS_CONTEXT_CAUSE_FIX")=="1"
CU_WIDE_VARIANT=os.getenv("SRS_CU_WIDE_ID_FIX")=="1"
k.CU="localhost/cloudran-srs-ue/srsran:25.04.0-cu-wide-id-ci" if CU_WIDE_VARIANT else ("localhost/cloudran-srs-ue/srsran:25.04.0-context-cause-ci" if CAUSE_VARIANT else "localhost/cloudran-srs-ue/srsran:25.04.0-11c9bbabb6")
k.DU=k.CU
MONGO="localhost/cloudran-srs-ue/mongo:6-frozen"
UE="localhost/cloudran-srs-ue/oai-nr-ue:zmq-w25"
CORE=k.CORE
# Workflow checks out the frozen harness inside the qualification workspace.
BASELINE=k.ROOT/"baseline"/"experiments/oai-ngap-2026w13/stage4k"

def deploy(name,image,command,*,env=(),volumes=(),mounts=(),privileged=False,resources=None):
    container={"name":name,"image":image,"imagePullPolicy":"Never","command":command,
               "env":list(env),"volumeMounts":list(mounts)}
    if privileged: container["securityContext"]={"privileged":True,"runAsUser":0}
    if resources: container["resources"]=resources
    k.apply({"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":name},
             "spec":{"replicas":1,"selector":{"matchLabels":{"app":name}},
             "template":{"metadata":{"labels":{"app":name}},"spec":{"containers":[container],"volumes":list(volumes)}}}})
    k.wait_pod(name)

def secret(name,data):
    # Submit synthetic credentials on stdin, not command-line arguments/logs.
    k.apply({"apiVersion":"v1","kind":"Secret","metadata":{"name":name},"type":"Opaque","stringData":data})

def wait_log(label,pattern,peers,timeout):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        k.demand(peers)
        raw=k.kub("logs","deployment/"+label,"--tail=300",check=False)
        if pattern.search(raw):
            return
        time.sleep(2)
    raise RuntimeError("Timed out waiting for "+label+" "+pattern.pattern)

def timeout_diagnostics(release,fixture):
    """Bounded structured evidence only; never publish raw UE/core logs."""
    patterns={
        "zmq_listener_ready":r"ZMQ_DU_LISTENER_READY=PASS",
        "zmq_listener_timeout":r"ZMQ_DU_LISTENER_TIMEOUT",
        "zmq_error":r"zmq[^\n]*(?:error|timeout|disconnect)",
        "sync":r"initial sync successful|sync success|synchronization successful",
        "mib":r"MIB decoded|received MIB",
        "sib1":r"SIB1 decoded|received SIB1",
        "random_access":r"random access.*success|RA procedure succeeded|contention resolution.*success",
        "rrc_setup":r"Received NR_RRCSetup|RRC_CONNECTED|RRC Setup Complete",
        "registration_request":r"Registration Request",
        "registration_accept":fixture.REG.pattern,
        "pdu_accept":fixture.PDU.pattern,
        "registration_reject":r"Registration Reject",
        "authentication_failure":r"authentication failure|MAC failure",
        "prach":r"PRACH|random access preamble",
        "out_of_sync":r"out.of.sync|radio link failure",
        "late_samples":r"late sample|underflow|overflow|late event",
        "assertion":r"assertion.*failed|AssertFatal|_Assert_Exit_",
        "nas_timer":r"T3510|T3511|T3502",
    }
    for label,role in ((release,"ue"),(release,"du"),(CU_LABEL,"cu")):
        try:
            raw=k.kub("logs","deployment/"+label,"-c",role,check=False,timeout=20)
            if role in ("cu","du"):
                raw+="\n"+k.kub("exec","deployment/"+label,"-c",role,"--","tail","-n","3000","/tmp/"+role+".log",check=False,timeout=20)
            counts={name:len(re.findall(expr,raw,re.I)) for name,expr in patterns.items()}
            print("HCRAN_TIMEOUT_PROTOCOL",label,role,json.dumps(counts,sort_keys=True),flush=True)
        except Exception:
            print("HCRAN_TIMEOUT_LOG_OBSERVER_UNAVAILABLE",label,role,flush=True)
    try:
        raw=k.kub("exec","deployment/"+release,"-c","du","--","cat","/proc/net/tcp",timeout=20)
        pairs=[]
        for line in raw.splitlines()[1:]:
            parts=line.split()
            if len(parts)>3 and (parts[1].endswith((":07D0",":07D1")) or parts[2].endswith((":07D0",":07D1"))):
                pairs.append({"local":parts[1],"remote":parts[2],"state":parts[3]})
        print("HCRAN_ZMQ_SOCKET_STATE",release,json.dumps(pairs),flush=True)
        assoc=k.kub("exec","deployment/"+CU_LABEL,"-c","cu","--","cat","/proc/net/sctp/assocs",timeout=20)
        peer=k.pod_for(release)["status"]["podIP"]
        print("HCRAN_TIMEOUT_SCTP",release,json.dumps({"cu_associations":max(0,len(assoc.splitlines())-1),"du_peer_present":peer in assoc}),flush=True)
    except Exception:
        print("HCRAN_TIMEOUT_SOCKET_OBSERVER_UNAVAILABLE",release,flush=True)

def timeout_wire_diagnostics(pcap,release,started):
    """Decode only message-type counts, never export raw captures or NAS data."""
    if not pcap.is_file() or not 24<pcap.stat().st_size<=32*1024*1024:
        print("HCRAN_TIMEOUT_WIRE_CAPTURE_UNAVAILABLE",flush=True)
        return
    cu=k.pod_for(CU_LABEL)["status"]["podIP"]
    du=k.pod_for(release)["status"]["podIP"]
    core=k.pod_for("qualification-core")["status"]["podIP"]
    service=json.loads(k.kub("get","svc",CU_LABEL,"-o","json"))["spec"]["clusterIP"]
    amf=json.loads(k.kub("get","svc","amf-ngap-stable","-o","json"))["spec"]["clusterIP"]
    catalog=k.sh("tshark","-G","fields",timeout=40)
    names={row.split("\t")[2] for row in catalog.splitlines() if row.startswith("F\t") and len(row.split("\t"))>2}
    f1=f"ip.addr=={du} && (ip.addr=={cu} || ip.addr=={service})"
    n2=f"ip.addr=={cu} && (ip.addr=={core} || ip.addr=={amf})"
    proof={"scope":"F1 filtered to failing DU; N2 aggregate CU/core after DU launch, not UE-correlated","counts":{}}
    for proto,scope,fields in (
        ("f1ap",f1,("InitialULRRCMessageTransfer","ULRRCMessageTransfer","DLRRCMessageTransfer","UEContextSetupRequest","UEContextSetupResponse","UEContextSetupFailure","UEContextReleaseCommand","UEContextReleaseComplete")),
        ("ngap",n2,("InitialUEMessage","UplinkNASTransport","DownlinkNASTransport","InitialContextSetupRequest","InitialContextSetupResponse","InitialContextSetupFailure","UEContextReleaseCommand","UEContextReleaseComplete","PDUSessionResourceSetupRequest","PDUSessionResourceSetupResponse"))):
        for field in fields:
            name=f"{proto}.{field}_element"
            if name not in names:
                proof["counts"][name]="DECODER_FIELD_UNAVAILABLE"
                continue
            try:
                raw=k.sh("tshark","-n","-r",str(pcap),"-Y",f"({scope}) && frame.time_epoch >= {started:.6f} && {name}","-T","fields","-e","frame.number",timeout=25)
                proof["counts"][name]=len(set(raw.splitlines()))
            except Exception:
                proof["counts"][name]="DECODE_FAILED"
    print("HCRAN_TIMEOUT_WIRE",json.dumps(proof,sort_keys=True),flush=True)
    # Only decoded temporary context IDs, message names, and enumerated causes.
    # Never print NAS payloads, permanent subscriber IDs or authentication data.
    fields=("ngap.RAN_UE_NGAP_ID","ngap.AMF_UE_NGAP_ID","ngap.radioNetwork",
            "ngap.transport","ngap.nas","ngap.protocol","ngap.misc")
    available=[field for field in fields if field in names]
    records=[]
    for procedure in ("InitialUEMessage","InitialContextSetupRequest","InitialContextSetupFailure",
                      "InitialContextSetupResponse","UEContextReleaseRequest","UEContextReleaseCommand",
                      "UEContextReleaseComplete"):
        element="ngap."+procedure+"_element"
        if element not in names:
            continue
        args=["tshark","-n","-r",str(pcap),"-Y",
              f"({n2}) && frame.time_epoch >= {started:.6f} && {element}",
              "-T","fields","-E","occurrence=f","-e","frame.number"]
        for field in available:
            args.extend(("-e",field))
        try:
            for line in k.sh(*args,timeout=25).splitlines()[:64]:
                parts=line.split("\t")
                if len(parts)!=len(available)+1 or not parts[0].isdigit():
                    continue
                row={"frame":int(parts[0]),"procedure":procedure}
                for field,value in zip(available,parts[1:]):
                    if re.fullmatch(r"[0-9]{1,16}",value):
                        row[field]=int(value)
                records.append(row)
        except Exception:
            print("HCRAN_NGAP_CAUSE_DECODE_UNAVAILABLE",procedure,flush=True)
    records.sort(key=lambda row:row["frame"])
    print("HCRAN_NGAP_CONTEXT_CAUSES",json.dumps({"scope":"N2 temporary context IDs only; no automatic F1-to-NGAP UE mapping","available_fields":available,"records":records}),flush=True)

def main():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("Disposable GitHub-hosted runner only")
    if k.sh("kubectl","config","current-context").strip()!=k.CTX or k.sh("kind","get","clusters").splitlines()!=["cloudran-srs-ue"]:
        raise RuntimeError("Unexpected Kubernetes context")
    sys.path.insert(0,str(BASELINE))
    import run_ue_registration as frozen
    ns=k.NS
    k.kub("create","namespace",ns)
    labels=["qualification-mongo","qualification-core",CU_LABEL,*DU_LABELS]
    out=Path(os.environ["RUNNER_TEMP"])
    pcap=out/"hcran-srsran-kind-ue.pcap"
    capture=None
    failed_peer=None
    peer_started=None
    launch_times={}
    tunnel_evidence={}
    private=tempfile.TemporaryDirectory(prefix="oran-k8s-core-")
    config=Path(private.name)
    try:
        mongo_ip=k.service("qualification-mongo","qualification-mongo",27017,"TCP")
        k.service("amf-ngap-stable","qualification-core",38412,"SCTP")
        deploy("qualification-mongo",MONGO,["mongod","--bind_ip_all"])
        # Exact frozen synthetic subscriber schema, no production database access.
        first=frozen.db_record()
        second=copy.deepcopy(first)
        sim2={"imsi":"208930000000002","key":secrets.token_hex(16),"opc":secrets.token_hex(16)}
        second["imsi"]=sim2["imsi"]
        second["security"].update(k=sim2["key"],opc=sim2["opc"])
        js="const d=db.getSiblingDB('open5gs').subscribers; d.insertMany("+json.dumps([first,second])+"); if(d.countDocuments({})!==2) quit(2); print('DUAL_SYNTHETIC_READY');"
        deadline=time.monotonic()+40
        while time.monotonic()<deadline:
            r=subprocess.run(["kubectl","--context",k.CTX,"-n",ns,"exec","-i","deployment/qualification-mongo",
                              "--","mongosh","--quiet","--nodb"],input="db=connect('mongodb://127.0.0.1:27017/admin'); db.adminCommand({ping:1});\n",
                              text=True,capture_output=True,timeout=15)
            if r.returncode==0 and "ok: 1" in r.stdout: break
            time.sleep(2)
        else: raise RuntimeError("MongoDB readiness failed")
        r=subprocess.run(["kubectl","--context",k.CTX,"-n",ns,"exec","-i","deployment/qualification-mongo",
                          "--","mongosh","--quiet","mongodb://127.0.0.1:27017/admin"],
                         input=js+"\n",text=True,capture_output=True,timeout=20)
        if r.returncode or "Error" in r.stderr or "DUAL_SYNTHETIC_READY" not in r.stdout: raise RuntimeError("Synthetic subscriber insertion failed")
        # Extract the approved image defaults, then reuse frozen core_config and alignment.
        tmp=k.sh("docker","create","--entrypoint","/bin/true",CORE).strip()
        try: k.sh("docker","cp",tmp+":/opt/open5gs/etc/open5gs/.",str(config))
        finally: k.sh("docker","rm",tmp)
        k.sh(sys.executable,str(BASELINE/"core_config.py"),"--directory",str(config),
             "--core-ip","POD_IP","--mongo-ip",mongo_ip)
        align_core_session(config)
        nfs=("nrf","scp","ausf","udm","udr","nssf","pcf","bsf","smf","upf","amf")
        cfg={nf+".yaml":(config/(nf+".yaml")).read_text() for nf in nfs}
        cfg["start.sh"]="""set -euo pipefail
mkdir -p /tmp/core-config /tmp/stage4k-log
for f in /input/*.yaml; do sed "s/POD_IP/${POD_IP}/g" "$f" > "/tmp/core-config/$(basename "$f")"; done
ip tuntap add dev ogstun mode tun
ip addr add 10.45.0.1/16 dev ogstun
ip link set ogstun up
for nf in nrf scp ausf udm udr nssf pcf bsf smf upf amf; do
  /opt/open5gs/bin/open5gs-${nf}d -c /tmp/core-config/$nf.yaml > /tmp/stage4k-log/$nf.log 2>&1 &
  sleep .5
done
wait -n
exit 1
"""
        k.apply({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"qualification-core"},"data":cfg})
        tunvol={"name":"tun","hostPath":{"path":"/dev/net/tun","type":"CharDevice"}}
        tunmount={"name":"tun","mountPath":"/dev/net/tun"}
        deploy("qualification-core",CORE,["/bin/bash","/input/start.sh"],
            env=[{"name":"POD_IP","valueFrom":{"fieldRef":{"fieldPath":"status.podIP"}}},{"name":"DB_URI","value":"mongodb://"+mongo_ip+"/open5gs"}],
            volumes=[{"name":"core-config","configMap":{"name":"qualification-core"}},tunvol],
            mounts=[{"name":"core-config","mountPath":"/input","readOnly":True},tunmount],privileged=True)
        deadline=time.monotonic()+60
        while time.monotonic()<deadline:
            k.demand(labels[:2])
            running=k.kub("exec","deployment/qualification-core","--","/bin/sh","-c","cat /proc/[0-9]*/comm 2>/dev/null || true")
            if all("open5gs-"+nf+"d" in running.splitlines() for nf in nfs):
                break
            time.sleep(2)
        else: raise RuntimeError("Not all eleven core processes present")
        time.sleep(4)
        pid=k.sh("docker","inspect","--format","{{.State.Pid}}","cloudran-srs-ue-control-plane").strip()
        if not pid.isdecimal() or int(pid)<=1: raise RuntimeError("Invalid kind PID")
        node_ns=k.sh("sudo","-n","stat","-Lc","%i","/proc/"+pid+"/ns/net").strip()
        host_ns=k.sh("sudo","-n","stat","-Lc","%i","/proc/1/ns/net").strip()
        if not node_ns.isdecimal() or node_ns==host_ns: raise RuntimeError("Wrong network namespace")
        with pcap.open("wb") as stream, (out/"hcran-srsran-kind-ue-capture.log").open("w") as log:
            capture=subprocess.Popen(["sudo","-n","nsenter","-t",pid,"-n","tcpdump","-i","any","-s","0","-U","-w","-",
                    "sctp port 38412 or sctp port 38472 or udp port 2152 or udp port 38472"],stdout=stream,stderr=log)
            try:
                time.sleep(2)
                if capture.poll() is not None: raise RuntimeError("Capture startup failed")
                cap=k.ROOT/"ue-source/targets/PROJECTS/GENERIC-NR-5GC/CONF/uecap_ports1.xml"
                small_cap=config/"uecap-small.xml"
                cap_sha=small_ue_capability(cap,small_cap)
                renderer=k.ROOT/"scripts/experiments/hcran_srsran_kind_ue_renderer.py"
                renderer.chmod(0o755)
                def install(release,role,values,image):
                    k.helm("install",release,str(k.ROOT/"helm/cran-srsran"/role),
                        "-f",str(k.ROOT/"helm/cran-srsran"/role/values),
                        "--set","experimentalTransport=true",
                        "--set-string","image.reference="+image,"--set-string","image.pullPolicy=Never",
                        "--post-renderer",str(renderer),"--wait","--timeout","150s")
                    k.wait_pod(release)
                install(CU_LABEL,"cu","values-hcran.yaml",k.CU)
                ue_ips={}
                for peer,sim,rb,fs,capfile in (("macro",frozen.SIM,51,1,cap),("small",sim2,24,0,small_cap)):
                    release="hcran-srsran-"+peer
                    conf='uicc0 = { imsi = "'+sim["imsi"]+'"; key = "'+sim["key"]+'"; opc = "'+sim["opc"]+'"; pdu_sessions = ({ dnn = "internet"; nssai_sst = 1; nssai_sd = 0x010203; }); };\n'
                    conf+='device = { name = "oai_zmqdevif"; };\n'
                    conf+='zmq = ({ tx_channels = ("tcp://127.0.0.1:2001"); rx_channels = ("tcp://127.0.0.1:2000"); });\n'
                    conf+='r = '+str(rb)+'; numerology = 1; band = 78; C = 3489420000L; ue-scan-carrier = 1; E = '+str(fs)+'; uecap_file = "/input/uecap.xml";\n'
                    secret("qualification-ue-"+peer,{"ue.conf":conf,"uecap.xml":capfile.read_text()})
                    peer_started=time.time()
                    launch_times[release]=peer_started
                    install(release,"du","values-hcran-"+peer+".yaml",k.DU)
                    deadline=time.monotonic()+180
                    while time.monotonic()<deadline:
                        k.demand(labels[:3]+list(DU_LABELS[:1 if peer=="macro" else 2]))
                        raw=k.kub("logs","deployment/"+release,"-c","ue",check=False)
                        if frozen.REG.search(raw) and frozen.PDU.search(raw):
                            break
                        time.sleep(2)
                    else:
                        failed_peer=release
                        timeout_diagnostics(release,frozen)
                        raise RuntimeError("ZMQ UE NAS/PDU timeout "+peer)
                    try:
                        state=wait_tunnel(k.kub,release)
                    except Exception:
                        failed_peer=release
                        timeout_diagnostics(release,frozen)
                        raise
                    ue_ips[peer]=state["ipv4"]
                    tunnel_evidence[release]={"initial":state}
                    print("HCRAN_TUNNEL_INITIAL",release,json.dumps(state),flush=True)
                    if "ZMQ_DU_LISTENER_READY=PASS" not in raw:
                        raise RuntimeError("Missing explicit ZMQ startup readiness evidence "+peer)
                    print("HCRAN_UE_NAS_PDU=PASS",peer,flush=True)
                if len(set(ue_ips.values()))!=2:
                    raise RuntimeError("Duplicate PDU session addresses")
                import ipaddress
                for role,release,ports in (("cu",CU_LABEL,(2152,38472)),("du",DU_LABELS[0],(38472,)),("du",DU_LABELS[1],(38472,))):
                    addr=ipaddress.IPv4Address(k.pod_for(release)["status"]["podIP"]).packed[::-1].hex().upper()
                    raw=k.kub("exec","deployment/"+release,"-c",role,"--","cat","/proc/net/udp")
                    local=[line.split()[1].upper() for line in raw.splitlines()[1:] if len(line.split())>2]
                    if any(local.count(f"{addr}:{port:04X}")!=1 or f"00000000:{port:04X}" in local for port in ports):
                        raise RuntimeError("Invalid explicit GTP sockets "+release)
                def check_tunnel(release,stage):
                    state=observe_tunnel(k.kub,release)
                    expected=ue_ips[release.rsplit("-",1)[1]]
                    tunnel_evidence[release][stage]=state
                    print("HCRAN_TUNNEL_"+stage.upper(),release,json.dumps(state),flush=True)
                    if not state["ready"] or state["ipv4"]!=expected:
                        raise RuntimeError("UE tunnel continuity failed "+release+" "+stage)
                def ping(release):
                    check_tunnel(release,"before_ping")
                    raw=k.kub("exec","deployment/"+release,"-c","ue","--","ping","-I","oaitun_ue1","-c","6","-W","2","10.45.0.1",timeout=30)
                    if not re.search(r"6 packets transmitted,\s*6 (?:packets )?received",raw) or "0% packet loss" not in raw:
                        raise RuntimeError("Concurrent UE connectivity failed "+release)
                    check_tunnel(release,"after_ping")
                    print("HCRAN_CONCURRENT_ICMP=PASS",release,flush=True)
                # Preserve the failing peer identity, including command failures.
                with ThreadPoolExecutor(max_workers=2) as pool:
                    futures={pool.submit(ping,release):release for release in DU_LABELS}
                    for future,release in futures.items():
                        try:
                            future.result()
                        except Exception:
                            failed_peer=release
                            peer_started=launch_times[release]
                            print("HCRAN_FAILED_TRAFFIC_PEER",release,flush=True)
                            try:
                                state=observe_tunnel(k.kub,release)
                                print("HCRAN_FAILED_TUNNEL",release,json.dumps(state),flush=True)
                            except Exception:
                                print("HCRAN_TUNNEL_OBSERVER_UNAVAILABLE",release,flush=True)
                            timeout_diagnostics(release,frozen)
                            raise
                time.sleep(2)
            finally:
                if capture.poll() is None:
                    capture.terminate()
                    try: capture.wait(timeout=8)
                    except subprocess.TimeoutExpired: capture.kill();capture.wait(timeout=5)
        k.demand(labels)
        ips={label:k.pod_for(label)["status"]["podIP"] for label in labels}
        cu=ips[CU_LABEL]; core=ips["qualification-core"]
        def fields(expr,field):
            return k.sh("tshark","-n","-r",str(pcap),"-d","udp.port==38472,gtp","-Y",expr,"-T","fields","-e",field).splitlines()
        def frames(expr):
            return sorted(set(map(int,fields(expr,"frame.number"))))
        per_du={}
        for label in DU_LABELS:
            du=ips[label]
            counts={}
            for name,src,dst in (("ul",du,cu),("dl",cu,du)):
                expr=f"gtp.message==255 && gtp.teid!=0 && ip.src=={src} && ip.dst=={dst} && udp.dstport==38472"
                counts[name]=len(frames(expr))
                if counts[name]<6:
                    raise RuntimeError("Missing per-DU G-PDU "+label+" "+name)
            per_du[label]=counts
        ngu={}
        for name,src,dst in (("ul",cu,core),("dl",core,cu)):
            expr=f"gtp.message==255 && gtp.teid!=0 && ip.src=={src} && ip.dst=={dst} && udp.dstport==2152"
            count=len(frames(expr))
            teids=set(fields(expr,"gtp.teid"))-{""}
            if count<12 or len(teids)<2:
                raise RuntimeError("Missing dual-UE NG-U evidence "+name)
            ngu[name]={"packets":count,"distinct_teids":len(teids)}
        amf_service=json.loads(k.kub("get","svc","amf-ngap-stable","-o","json"))["spec"]["clusterIP"]
        cu_service=json.loads(k.kub("get","svc",CU_LABEL,"-o","json"))["spec"]["clusterIP"]
        setup={}
        for name,proto,req,rsp,fail,src,dst,svc in (
                ("ngap","ngap","NGSetupRequest","NGSetupResponse","NGSetupFailure",cu,core,amf_service),
                *[(label,"f1ap","F1SetupRequest","F1SetupResponse","F1SetupFailure",ips[label],cu,cu_service) for label in DU_LABELS]):
            request=frames(f"{proto}.{req}_element && ip.src=={src} && (ip.dst=={dst} || ip.dst=={svc})")
            response=frames(f"{proto}.{rsp}_element && (ip.src=={dst} || ip.src=={svc}) && ip.dst=={src}")
            failure=frames(f"{proto}.{fail}_element && (ip.src=={dst} || ip.src=={svc}) && ip.dst=={src}")
            if not request or not response or failure or min(request)>=min(response):
                raise RuntimeError("Missing ordered successful setup "+name)
            setup[name]={"request":request,"response":response,"failure":failure}
        context_proof=qualify_context(k.sh,pcap,cu,core,amf_service,cu_service,{label:ips[label] for label in DU_LABELS}) if os.getenv("QUALIFY_UE_CONTEXT")=="1" else None
        assoc=k.kub("exec","deployment/"+CU_LABEL,"-c","cu","--","cat","/proc/net/sctp/assocs")
        if len(assoc.splitlines())<4 or any(ips[label] not in assoc for label in DU_LABELS):
            raise RuntimeError("Missing simultaneous CU SCTP associations")
        k.demand(labels)
        images={l:{c["name"]:c["imageID"] for c in k.pod_for(l)["status"]["containerStatuses"]} for l in labels}
        for label in (*reversed(DU_LABELS),CU_LABEL):
            k.helm("uninstall",label,"--wait","--timeout","120s")
        k.kub("delete","namespace",ns,"--wait=true","--timeout=120s")
        receipt={"status":"HCRAN_SRSRAN_KUBERNETES_DUAL_UE_GTPU_PASS","source_sha":os.getenv("GITHUB_SHA"),
                 "scenario":"hcran-srsran","source_image_scope":"pinned source plus cause reporting and experimental CU-wide ID allocator, diagnostic CI only" if CU_WIDE_VARIANT else ("pinned source plus NGAP cause-reporting correction, diagnostic CI only" if CAUSE_VARIANT else "pinned source equivalent CI build, not exact HP bytes"),
                 "context_cause_reporting_variant":CAUSE_VARIANT,"cu_wide_id_variant":CU_WIDE_VARIANT,
                 "setup":setup,"ue_context_wire":context_proof,"tunnel_evidence":tunnel_evidence,"ue_ips":ue_ips,"NAS_registration":True,"PDU_session":True,"each_ue_icmp":[6,6],
                 "per_du_f1u":per_du,"ngu":ngu,"capture_sha256":hashlib.sha256(pcap.read_bytes()).hexdigest(),
                 "image_ids":images,"F1U_port":38472,"N3_port":2152,"experimental_port_overlay":True,
                 "radio_validation_overlay":True,"zmq_listener_readiness":True,"small_capability_sha256":cap_sha,
                 "macro_bandwidth_mhz":20,"small_bandwidth_mhz":10,"no_container_restarts":True,
                 "cleanup":True,"ric":"NOT_USED","mobility":"NOT_RUN","OSM":False,"production_decision":"NO_GO"}
        (out/"hcran-srsran-kind-ue-receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
        print(json.dumps(receipt),flush=True)
    except Exception:
        if failed_peer is not None and peer_started is not None:
            try:
                timeout_wire_diagnostics(pcap,failed_peer,peer_started)
            except Exception:
                print("HCRAN_TIMEOUT_WIRE_OBSERVER_UNAVAILABLE",flush=True)
        # Do not expose raw subscriber-bearing logs or packet captures.
        print(k.kub("get","pods,svc,endpoints","-o","wide",check=False),flush=True)
        print(k.kub("get","events","--sort-by=.lastTimestamp",check=False),flush=True)
        raise
    finally:
        private.cleanup()
if __name__=="__main__":
    main()
