#!/usr/bin/env python3
"""srsRAN Helm CU/DU, isolated full 5GC and ZMQ UE sidecar."""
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
import cloudran_srsran_kind_ue_helpers as k
from ue_context_wire import qualify as qualify_context
from cloudran_oai_one_ue import align_core_session

k.NS="cloudran-srs-ue-ci"
k.CU="localhost/cloudran-srs-ue/srsran:25.04.0-11c9bbabb6"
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

def main():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("Disposable GitHub-hosted runner only")
    if k.sh("kubectl","config","current-context").strip()!=k.CTX or k.sh("kind","get","clusters").splitlines()!=["cloudran-srs-ue"]:
        raise RuntimeError("Unexpected Kubernetes context")
    sys.path.insert(0,str(BASELINE))
    import run_ue_registration as frozen
    ns=k.NS
    k.kub("create","namespace",ns)
    labels=["qualification-mongo","qualification-core","cloud-ran-srsran-cu","cloud-ran-srsran-du"]
    out=Path(os.environ["RUNNER_TEMP"])
    pcap=out/"cloudran-srsran-kind-ue.pcap"
    capture=None
    private=tempfile.TemporaryDirectory(prefix="oran-k8s-core-")
    config=Path(private.name)
    try:
        mongo_ip=k.service("qualification-mongo","qualification-mongo",27017,"TCP")
        k.service("amf-ngap-stable","qualification-core",38412,"SCTP")
        deploy("qualification-mongo",MONGO,["mongod","--bind_ip_all"])
        # Exact frozen synthetic subscriber schema, no production database access.
        doc=json.dumps(frozen.db_record())
        js="const d=db.getSiblingDB('open5gs').subscribers; d.insertOne("+doc+"); if(d.countDocuments({})!==1) quit(2);"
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
        if r.returncode or "Error" in r.stderr: raise RuntimeError("Synthetic subscriber insertion failed")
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
        with pcap.open("wb") as stream, (out/"cloudran-srsran-kind-ue-capture.log").open("w") as log:
            capture=subprocess.Popen(["sudo","-n","nsenter","-t",pid,"-n","tcpdump","-i","any","-s","0","-U","-w","-",
                    "sctp port 38412 or sctp port 38472 or udp port 2152 or udp port 38472"],stdout=stream,stderr=log)
            try:
                time.sleep(2)
                if capture.poll() is not None: raise RuntimeError("Capture startup failed")
                sim=frozen.SIM
                conf='uicc0 = { imsi = "'+sim["imsi"]+'"; key = "'+sim["key"]+'"; opc = "'+sim["opc"]+'"; pdu_sessions = ({ dnn = "internet"; nssai_sst = 1; nssai_sd = 0x010203; }); };\n'
                conf+='device = { name = "oai_zmqdevif"; };\n'
                conf+='zmq = ({ tx_channels = ("tcp://127.0.0.1:2001"); rx_channels = ("tcp://127.0.0.1:2000"); });\n'
                conf+='r = 51; numerology = 1; band = 78; C = 3489420000L; ue-scan-carrier = 1; E = 1; uecap_file = "/input/uecap.xml";\n'
                cap=k.ROOT/"ue-source/targets/PROJECTS/GENERIC-NR-5GC/CONF/uecap_ports1.xml"
                secret("qualification-ue",{"ue.conf":conf,"uecap.xml":cap.read_text()})
                renderer=k.ROOT/"scripts/experiments/cloudran_srsran_kind_ue_renderer.py"
                renderer.chmod(0o755)
                for role,image in (("cu",k.CU),("du",k.DU)):
                    release="cloud-ran-srsran-"+role
                    k.helm("install",release,str(k.ROOT/"helm/cran-srsran"/role),
                        "-f",str(k.ROOT/"helm/cran-srsran"/role/"values-cloudran.yaml"),
                        "--set","experimentalTransport=true",*(["--set","validationRadio.enabled=true"] if role=="du" else []),
                        "--set-string","image.reference="+image,"--set-string","image.pullPolicy=Never",
                        "--post-renderer",str(renderer),"--wait","--timeout","120s")
                    k.wait_pod(release)
                import ipaddress
                for role,ports in (("cu",(2152,38472)),("du",(38472,))):
                    label="cloud-ran-srsran-"+role
                    addr=ipaddress.IPv4Address(k.pod_for(label)["status"]["podIP"]).packed[::-1].hex().upper()
                    raw=k.kub("exec","deployment/"+label,"-c",role,"--","cat","/proc/net/udp")
                    local=[line.split()[1].upper() for line in raw.splitlines()[1:] if len(line.split())>2]
                    if not all(f"{addr}:{port:04X}" in local for port in ports):
                        raise RuntimeError("Missing routable GTP socket "+role)
                    if any(f"00000000:{port:04X}" in local for port in ports):
                        raise RuntimeError("Unexpected wildcard GTP socket")
                deadline=time.monotonic()+180
                while time.monotonic()<deadline:
                    k.demand(labels)
                    raw=k.kub("logs","deployment/cloud-ran-srsran-du","-c","ue",check=False)
                    if frozen.REG.search(raw) and frozen.PDU.search(raw): break
                    time.sleep(2)
                else: raise RuntimeError("ZMQ UE NAS/PDU timeout")
                tun=k.kub("exec","deployment/cloud-ran-srsran-du","-c","ue","--","ip","-o","-4","addr","show","dev","oaitun_ue1")
                if not re.search(r"\binet 10\.45\.\d+\.\d+/",tun): raise RuntimeError("UE IPv4 missing")
                ping=k.kub("exec","deployment/cloud-ran-srsran-du","-c","ue","--","ping","-I","oaitun_ue1","-c","6","-W","2","10.45.0.1")
                if not re.search(r"6 packets transmitted,\s*6 (?:packets )?received",ping) or "0% packet loss" not in ping:
                    raise RuntimeError("ICMP not loss-free")
                time.sleep(2)
            finally:
                if capture.poll() is None:
                    capture.terminate()
                    try: capture.wait(timeout=8)
                    except subprocess.TimeoutExpired: capture.kill();capture.wait(timeout=5)
        k.demand(labels)
        ips={label:k.pod_for(label)["status"]["podIP"] for label in labels}
        cu=ips["cloud-ran-srsran-cu"];du=ips["cloud-ran-srsran-du"];core=ips["qualification-core"]
        def frames(expr):
            raw=k.sh("tshark","-n","-r",str(pcap),"-d","udp.port==38472,gtp","-Y",expr,"-T","fields","-e","frame.number")
            return sorted(set(map(int,raw.splitlines())))
        counts={}
        for name,src,dst,port in (("f1u_ul",du,cu,38472),("f1u_dl",cu,du,38472),("ngu_ul",cu,core,2152),("ngu_dl",core,cu,2152)):
            observed=frames(f"gtp.message==255 && gtp.teid!=0 && ip.src=={src} && ip.dst=={dst} && udp.dstport=={port}")
            if len(observed)<6: raise RuntimeError("Insufficient G-PDU evidence "+name)
            counts[name]=len(observed)
        amf_service=json.loads(k.kub("get","svc","amf-ngap-stable","-o","json"))["spec"]["clusterIP"]
        cu_service=json.loads(k.kub("get","svc","cloud-ran-srsran-cu","-o","json"))["spec"]["clusterIP"]
        setup={}
        for proto,req,rsp,src,dst,svc in (
                ("ngap","NGSetupRequest","NGSetupResponse",cu,core,amf_service),
                ("f1ap","F1SetupRequest","F1SetupResponse",du,cu,cu_service)):
            request=frames(f"{proto}.{req}_element && ip.src=={src} && (ip.dst=={dst} || ip.dst=={svc})")
            response=frames(f"{proto}.{rsp}_element && (ip.src=={dst} || ip.src=={svc}) && ip.dst=={src}")
            failure=frames(f"{proto}.{('NG' if proto=='ngap' else 'F1')}SetupFailure_element && (ip.src=={dst} || ip.src=={svc}) && ip.dst=={src}")
            setup[proto]={"request":request,"response":response,"failure":failure}
        print("WIRE_OBSERVATION="+json.dumps(setup),flush=True)
        if any(not p["request"] or not p["response"] or p["failure"] or min(p["request"])>=min(p["response"]) for p in setup.values()):
            raise RuntimeError("Missing ordered successful NGAP/F1AP setup")
        context_proof=qualify_context(k.sh,pcap,cu,core,amf_service,cu_service,{"du":du}) if os.getenv("QUALIFY_UE_CONTEXT")=="1" else None
        images={l:{c["name"]:c["imageID"] for c in k.pod_for(l)["status"]["containerStatuses"]} for l in labels}
        for role in ("du","cu"): k.helm("uninstall","cloud-ran-srsran-"+role,"--wait","--timeout","120s")
        k.kub("delete","namespace",ns,"--wait=true","--timeout=120s")
        receipt={"status":"CLOUDRAN_SRSRAN_KUBERNETES_NAS_PDU_GTPU_PASS","source_sha":os.getenv("GITHUB_SHA"),
                 "scenario":"cloudran-srsran","source_image_scope":"pinned source equivalent CI build, not exact HP image bytes","radio_validation_overlay":True,"setup":setup,"ue_context_wire":context_proof,"NAS_registration":True,"PDU_session":True,"UE_ipv4":True,"icmp":[6,6],
                 "G_PDU_counts":counts,"capture_sha256":hashlib.sha256(pcap.read_bytes()).hexdigest(),
                 "image_ids":images,"F1U_port":38472,"N3_port":2152,"experimental_port_overlay":True,"no_container_restarts":True,"cleanup":True,"E2":False,"OSM":False,"production_decision":"NO_GO"}
        (out/"cloudran-srsran-kind-ue-receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
        print(json.dumps(receipt),flush=True)
    except Exception:
        # Do not expose raw subscriber-bearing logs or packet captures.
        print(k.kub("get","pods,svc,endpoints","-o","wide",check=False),flush=True)
        print(k.kub("get","events","--sort-by=.lastTimestamp",check=False),flush=True)
        raise
    finally:
        private.cleanup()
if __name__=="__main__":
    main()
