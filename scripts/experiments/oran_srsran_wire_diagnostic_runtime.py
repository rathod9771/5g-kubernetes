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
import oran_k8s_oai_signaling as k
from oran_oai_one_ue import align_core_session
import oran_k8s_ric_service as rp
from oran_srsran_kpm_callback_evidence import callback_sequences

k.NS="oran-srsran-cuup-du-ci"
k.CU="localhost/oran-ci/srsran:25.04.0-11c9bbabb6"
k.DU=k.CU
MONGO="localhost/oran-ci/mongo:6-frozen"
UE="localhost/oran-ci/oai-nr-ue:zmq-w25"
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
    if k.sh("kubectl","config","current-context").strip()!=k.CTX or k.sh("kind","get","clusters").splitlines()!=["oran-ci"]:
        raise RuntimeError("Unexpected Kubernetes context")
    sys.path.insert(0,str(BASELINE))
    import run_ue_registration as frozen
    ns=k.NS
    k.kub("create","namespace",ns)
    labels=["qualification-mongo","qualification-core","srsran-cu","srsran-du"]
    out=Path(os.environ["RUNNER_TEMP"])
    pcap=out/"oran-k8s-srsran-cuup-du-kpm.pcap"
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
        pid=k.sh("docker","inspect","--format","{{.State.Pid}}","oran-ci-control-plane").strip()
        if not pid.isdecimal() or int(pid)<=1: raise RuntimeError("Invalid kind PID")
        node_ns=k.sh("sudo","-n","stat","-Lc","%i","/proc/"+pid+"/ns/net").strip()
        host_ns=k.sh("sudo","-n","stat","-Lc","%i","/proc/1/ns/net").strip()
        if not node_ns.isdecimal() or node_ns==host_ns: raise RuntimeError("Wrong network namespace")
        ric_ip,ric_proof=rp.start()
        labels.append(rp.LABEL)
        with pcap.open("wb") as stream, (out/"oran-k8s-srsran-cuup-du-kpm-capture.log").open("w") as log:
            capture=subprocess.Popen(["sudo","-n","nsenter","-t",pid,"-n","tcpdump","-i","any","-s","0","-U","-w","-",
                    "sctp port 38412 or sctp port 38472 or sctp port 36421 or sctp port 36422 or udp port 2152 or udp port 38472"],stdout=stream,stderr=log)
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
                renderer=k.ROOT/"scripts/experiments/oran_k8s_srsran_cuup_kpm_renderer.py"
                renderer.chmod(0o755)
                for role,image in (("cu",k.CU),("du",k.DU)):
                    release="srsran-"+role
                    extra=["--set","e2.enabled=true","--set-string","e2.ricAddress="+ric_ip,"--set","e2.rcEnabled=false"]
                    k.helm("install",release,str(k.ROOT/"helm/srsran-oran"/role),
                        "--set-string","image.reference="+image,"--set-string","image.pullPolicy=Never",
                        "--post-renderer",str(renderer),*extra,"--wait","--timeout","120s")
                    k.wait_pod(release)
                import ipaddress
                for role,ports in (("cu",(2152,38472)),("du",(38472,))):
                    label="srsran-"+role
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
                    raw=k.kub("logs","deployment/srsran-du","-c","ue",check=False)
                    if frozen.REG.search(raw) and frozen.PDU.search(raw): break
                    time.sleep(2)
                else: raise RuntimeError("ZMQ UE NAS/PDU timeout")
                tun=k.kub("exec","deployment/srsran-du","-c","ue","--","ip","-o","-4","addr","show","dev","oaitun_ue1")
                if not re.search(r"\binet 10\.45\.\d+\.\d+/",tun): raise RuntimeError("UE IPv4 missing")
                ping=k.kub("exec","deployment/srsran-du","-c","ue","--","ping","-I","oaitun_ue1","-c","4","-W","2","10.45.0.1")
                if not re.search(r"4 packets transmitted,\s*4 (?:packets )?received",ping) or "0% packet loss" not in ping:
                    raise RuntimeError("ICMP not loss-free")
                rp.check(ric_proof)
                ping_proc=subprocess.Popen(["kubectl","--context",k.CTX,"-n",ns,"exec","deployment/srsran-du","-c","ue","--","ping","-I","oaitun_ue1","-c","48","-i","0.5","-W","2","10.45.0.1"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
                try:
                    x=rp.monitor(ric_ip,ric_proof)
                finally:
                    try: traffic,_=ping_proc.communicate(timeout=40)
                    except subprocess.TimeoutExpired:
                        ping_proc.kill()
                        traffic,_=ping_proc.communicate(timeout=8)
                logs=x.stdout
                for value in frozen.SIM.values(): logs=re.sub(re.escape(value),"[SYNTH]",logs,flags=re.I)
                print("KPM xApp bounded diagnostics:\n"+logs[-12000:],flush=True)
                subs=logs.count("Successfully subscribed to RAN_FUNC_ID 2")
                sequences=callback_sequences(x.stdout)
                inds=len(sequences)
                timestamp_records=len(re.findall(r"^KPM_TIMESTAMP_UNQUALIFIED ",x.stdout,re.M))
                print("KPM_CALLBACK_EVIDENCE="+json.dumps({"completed":inds,"sequence":sequences,"raw_timestamp_records":timestamp_records,"latency_qualified":False}),flush=True)
                match=re.search(r"48 packets transmitted,\s*(\d+) (?:packets )?received",traffic)
                selected=x.stdout.count("KPM_SELECTED_REPORT_STYLE_1")
                skipped=x.stdout.count("KPM_SKIP_REPORT_STYLE_ENUM")
                numeric=len(re.findall(r"^KPM_NUMERIC_VALUE ",x.stdout,re.M))
                missing=len(re.findall(r"^KPM_MISSING_VALUE ",x.stdout,re.M))
                deletes=x.stdout.count("E42 SUBSCRIPTION DELETE RESPONSE rx")
                cu_metrics={name:len(re.findall(r"^KPM_NUMERIC_VALUE "+re.escape(name)+r"$",x.stdout,re.M)) for name in ("DRB.PdcpReordDelayUl","DRB.PacketSuccessRateUlgNBUu")}
                print("CU_UP_NUMERIC_EVIDENCE="+json.dumps(cu_metrics),flush=True)
                if not all(cu_metrics.values()):
                    raise RuntimeError("Missing numeric CU-UP PDCP metrics")
                gates={"xapp_exit_zero":x.returncode==0,"selected_style_1":selected==2,"subscriptions":subs==2,"indications":inds>=3,"timestamps":timestamp_records==inds,"numeric":numeric>=1,"deletions":deletes>=2,"ping_48":bool(match and int(match.group(1))==48)}
                print("SRSRAN_RUNTIME_GATES="+json.dumps({"checks":gates,"selected":selected,"subscriptions":subs,"indications":inds,"timestamps":timestamp_records,"numeric":numeric,"deletions":deletes,"ping_received":int(match.group(1)) if match else None,"ping_process_rc":ping_proc.returncode}),flush=True)
                if not all(gates.values()):
                    raise RuntimeError(f"KPM gates failed: xApp={x.returncode}, subscriptions={subs}, indications={inds}")
                rp.check(ric_proof)
                time.sleep(2)
            finally:
                if capture.poll() is None:
                    capture.terminate()
                    try: capture.wait(timeout=8)
                    except subprocess.TimeoutExpired: capture.kill();capture.wait(timeout=5)
        rp.check(ric_proof)
        k.demand(labels)
        ips={label:k.pod_for(label)["status"]["podIP"] for label in labels}
        cu=ips["srsran-cu"];du=ips["srsran-du"];core=ips["qualification-core"]
        def frames(expr):
            raw=k.sh("tshark","-n","-r",str(pcap),"-d","udp.port==38472,gtp","-Y",expr,"-T","fields","-e","frame.number")
            return sorted(set(map(int,raw.splitlines())))
        counts={}
        for name,src,dst,port in (("f1u_ul",du,cu,38472),("f1u_dl",cu,du,38472),("ngu_ul",cu,core,2152),("ngu_dl",core,cu,2152)):
            observed=frames(f"gtp.message==255 && gtp.teid!=0 && ip.src=={src} && ip.dst=={dst} && udp.dstport=={port}")
            if not observed: raise RuntimeError("Missing G-PDU direction "+name)
            counts[name]=len(observed)
        amf_service=json.loads(k.kub("get","svc","amf-ngap-stable","-o","json"))["spec"]["clusterIP"]
        cu_service=json.loads(k.kub("get","svc","srsran-cu","-o","json"))["spec"]["clusterIP"]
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
        fields=k.sh("tshark","-G","fields")
        def field(name):
            matches=[line.split("\t")[2] for line in fields.splitlines() if line.startswith("F\t") and len(line.split("\t"))>2 and line.split("\t")[2].lower()==("e2ap."+name+"_element").lower()]
            if len(matches)!=1: raise RuntimeError("Missing E2AP field "+name)
            return matches[0]
        rp.wire(pcap,ric_proof)
        def e2frames(msg,src,dst):
            def endpoint(direction,ip):
                return f"(ip.{direction}=={ip} || ip.{direction}=={ric_proof['pod_ip']})" if ip==ric_ip else f"ip.{direction}=={ip}"
            raw=k.sh("tshark","-n","-r",str(pcap),"-d","sctp.port==36421,e2ap","-Y",f"{field(msg)} && {endpoint('src',src)} && {endpoint('dst',dst)}","-T","fields","-e","frame.number")
            return sorted(set(map(int,raw.splitlines())))
        e2={}
        for role,peer in (("cu_up",cu),("du",du)):
            proof={"setup_request":e2frames("E2setupRequest",peer,ric_ip),
                   "setup_response":e2frames("E2setupResponse",ric_ip,peer),
                   "setup_failure":e2frames("E2setupFailure",ric_ip,peer),
                   "subscription_response":e2frames("RICsubscriptionResponse",peer,ric_ip),
                   "indication":e2frames("RICindication",peer,ric_ip),
                   "deletion_response":e2frames("RICsubscriptionDeleteResponse",peer,ric_ip)}
            e2[role]=proof
            if len(proof["indication"])<3: raise RuntimeError("Insufficient per-peer indication frames "+role)
            if not all(proof[key] for key in ("setup_request","setup_response","subscription_response","indication","deletion_response")) or proof["setup_failure"]:
                raise RuntimeError("Incomplete E2/KPM wire proof "+role)
            if not min(proof["setup_request"])<min(proof["setup_response"])<min(proof["subscription_response"])<min(proof["indication"])<min(proof["deletion_response"]):
                raise RuntimeError("Unordered E2/KPM evidence "+role)
        print("KPM_WIRE_OBSERVATION="+json.dumps({role:{key:len(values) for key,values in proof.items()} for role,proof in e2.items()}),flush=True)
        images={l:{c["name"]:c["imageID"] for c in k.pod_for(l)["status"]["containerStatuses"]} for l in labels}
        for role in ("du","cu"): k.helm("uninstall","srsran-"+role,"--wait","--timeout","120s")
        k.kub("delete","namespace",ns,"--wait=true","--timeout=120s")
        receipt={"status":"SRSRAN_KUBERNETES_RIC_SERVICE_JOB_LIVE_UE_CUUP_DU_KPM_PASS","source_sha":os.getenv("GITHUB_SHA"),
                 "setup":setup,"NAS_registration":True,"PDU_session":True,"UE_ipv4":True,"icmp":[4,4],
                 "G_PDU_counts":counts,"capture_sha256":hashlib.sha256(pcap.read_bytes()).hexdigest(),
                 "image_ids":images,"F1U_port":38472,"N3_port":2152,"experimental_port_overlay":True,"no_container_restarts":True,"cleanup":True,"E2":True,"KPM":True,"KPM_scope":"CU-UP and DU report style 1; CU-CP excluded","CU_UP_numeric_metrics":cu_metrics,"CU_UP_experimental_PLMN":"20893","CU_UP_configured_id":1,"CU_CP_KPM":"NOT_SUPPORTED_BY_PINNED_PROVIDER","E2_identity_scope":"peer-bound E2AP procedures; full Global E2 Node ID IE audit pending","kpm_subscription_callbacks":subs,"kpm_indication_callbacks":inds,"kpm_callback_sequence":sequences,"kpm_latency_qualified":False,"kpm_raw_timestamp_records":timestamp_records,"numeric_measurements":numeric,"missing_measurements":missing,"skipped_styles":skipped,"subscription_deletions":deletes,"active_ping":[48,48],"e2_wire":e2,"RIC_location":"Kubernetes Deployment via SCTP ClusterIP Service; separate xApp Job","RIC_pod":ric_proof,"OSM":False,"production_decision":"NO_GO"}
        (out/"oran-k8s-srsran-cuup-du-kpm-receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
        print(json.dumps(receipt),flush=True)
    except Exception:
        print(k.kub("get","pods,svc,endpoints","-o","wide",check=False),flush=True)
        for l in labels:
            raw=k.kub("logs","deployment/"+l,"--tail=80",check=False)
            for value in frozen.SIM.values(): raw=re.sub(re.escape(value),"[SYNTH]",raw,flags=re.I)
            print(l+" redacted diagnostics:\n"+raw[-6000:],flush=True)
        for role in ("cu","du"):
            raw=k.kub("exec","deployment/srsran-"+role,"-c",role,"--","tail","-n","100","/tmp/"+role+".log",check=False)
            for value in frozen.SIM.values(): raw=re.sub(re.escape(value),"[SYNTH]",raw,flags=re.I)
            print(role+" redacted file diagnostics:\n"+raw[-10000:],flush=True)
        raw=k.kub("logs","deployment/srsran-du","-c","ue","--tail=100",check=False)
        for value in frozen.SIM.values(): raw=re.sub(re.escape(value),"[SYNTH]",raw,flags=re.I)
        print("UE redacted diagnostics:\n"+raw[-10000:],flush=True)
        raw=k.kub("exec","deployment/qualification-core","--","/bin/sh","-c","for f in /tmp/stage4k-log/*.log; do echo ====; tail -n 30 \"$f\"; done",check=False)
        for value in frozen.SIM.values(): raw=re.sub(re.escape(value),"[SYNTH]",raw,flags=re.I)
        print("Core redacted diagnostics:\n"+raw[-15000:],flush=True)
        raise
    finally:
        private.cleanup()
if __name__=="__main__":
    main()
