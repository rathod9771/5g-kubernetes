#!/usr/bin/env python3
"""Actual OAI Helm CU/DU with isolated full 5GC and RFsim UE pods."""
import hashlib
import base64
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
import oran_multiflow_ci_api as api
from oran_oai_one_ue import align_core_session
from oran_oai_direct_nrf import configure_direct_nrf, SBI_NFS
import oran_k8s_ric_service as rp
import oran_oai_rc_multiflow_job as preview
from oran_oai_rc_multiflow_evidence import policy, assignments, candidate, echo_traffic, udp_wire
from oran_oai_multidrb_evidence import registry_check, ordered, QFI
from oran_rc_wire_identity import preflight, identity_query, unique_alias_pair, complete_snapshot

k.NS="oran-oai-w25-multidrb-ci"
W25="localhost/oran-ci/oai-gnb:w25-pinned"
W25_DIGEST="sha256:3ed04495f627aa631758ee5d522fe9895a0466402101f57eabc896fdf48f1cc0"
W25_IMAGE_ID="sha256:baba005b4e05570353bbfa8e765667c8b3d735f002d5e430a82db19dd53124c9"
W50_DU="localhost/oran-ci/oai-gnb:w50-du"
PATCHED_CU="localhost/oran-ci/oai-gnb:w25-nssai-preserved"
k.CU=PATCHED_CU
k.DU=W50_DU
MONGO="localhost/oran-ci/mongo:6-frozen"
UE="localhost/oran-ci/oai-nr-ue:frozen"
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
        raw=k.kub("logs","deployment/"+label)
        if pattern.search(raw):
            return
        time.sleep(2)
    raise RuntimeError("Timed out waiting for "+label+" "+pattern.pattern)

CORE_NFS=("nrf","scp","ausf","udm","udr","nssf","pcf","bsf","smf","upf","amf")

def core_exec(*args, timeout=20):
    return subprocess.run(["kubectl","--context",k.CTX,"-n",k.NS,"exec","deployment/qualification-core","--",*args],
                          text=True,capture_output=True,timeout=timeout)

def core_health(out, phase, require=True):
    # Validate actual process identities and AMF listening endpoint, not pod phase alone.
    command="""for nf in nrf scp ausf udm udr nssf pcf bsf smf upf amf; do
      pid=$(cat /tmp/stage4k-log/$nf.pid 2>/dev/null || true)
      if [ -n "$pid" ] && [ -r /proc/$pid/comm ] && [ "$(cat /proc/$pid/comm)" = "open5gs-${nf}d" ]; then
        state=$(awk '/^State:/{print $2}' /proc/$pid/status)
        printf 'NF %s %s %s\\n' "$nf" "$pid" "$state"
      else printf 'NF %s 0 MISSING\\n' "$nf"; fi
    done
    if awk 'NR>1 && $6==38412 {found=1} END{exit !found}' /proc/net/sctp/eps; then echo 'AMF_SCTP_LISTEN yes'; else echo 'AMF_SCTP_LISTEN no'; fi
    """
    # /proc/net/sctp/eps uses column 6 for LPORT on Linux.
    try:
        result=core_exec("/bin/sh","-c",command)
        rows={nf:{"pid":int(pid),"state":state} for nf,pid,state in re.findall(r"^NF (\w+) (\d+) (\w+)$",result.stdout,re.M)}
        listening="AMF_SCTP_LISTEN yes" in result.stdout
        ok=result.returncode==0 and set(rows)==set(CORE_NFS) and all(v["pid"]>1 and v["state"] in ("R","S","D","I") for v in rows.values()) and listening
        snapshot={"phase":phase,"exec_returncode":result.returncode,"processes":rows,"amf_sctp_listener":listening,"ok":ok}
        if result.returncode:
            snapshot["exec_error_present"]=bool(result.stderr)
    except subprocess.TimeoutExpired:
        snapshot={"phase":phase,"exec_timeout":True,"ok":False}
    path=out/"oran-k8s-oai-w25-multidrb-core-health.json"
    history=json.loads(path.read_text()) if path.exists() else []
    history.append(snapshot)
    path.write_text(json.dumps(history,indent=2)+"\n")
    if not snapshot["ok"] or phase!="session_poll":
        print("OAI_CORE_HEALTH="+json.dumps(snapshot),flush=True)
    if require and not snapshot["ok"]:
        raise RuntimeError("Core process/listener health failed: "+phase)
    return snapshot

def wait_core_registration(out, timeout=60):
    # Verify direct NRF registrations and PFCP association before attaching the UE.
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        result=core_exec("/bin/sh","-c", "for nf in ausf udm udr nssf pcf bsf smf amf; do "
            "if grep -q 'NF registered \\[Heartbeat:' /tmp/stage4k-log/$nf.log; then echo REG:$nf; fi; done; "
            "if grep -q 'PFCP associated' /tmp/stage4k-log/smf.log; then echo PFCP:associated; fi")
        registered=set(re.findall(r"^REG:(\w+)$",result.stdout,re.M))
        if result.returncode==0 and registered==set(SBI_NFS) and "PFCP:associated" in result.stdout:
            proof={"registered":sorted(registered),"pfcp_associated":True,"routing":"direct_nrf"}
            print("OAI_CORE_REGISTRATION="+json.dumps(proof),flush=True)
            return proof
        time.sleep(2)
    raise RuntimeError("Direct NRF registration or PFCP readiness incomplete")

def require_core_session_signaling():
    # Fail on the actual service error rather than waiting for an impossible TUN.
    result=core_exec("/bin/sh","-c","grep -E 'create_sm_context failed|HTTP response error \\[400\\]|Failed to connect to 127\\.0\\.0\\.14 port 80' /tmp/stage4k-log/amf.log /tmp/stage4k-log/smf.log /tmp/stage4k-log/scp.log || test $? -eq 1")
    if result.returncode!=0:
        raise RuntimeError("Core session signaling check unavailable")
    if result.stdout.strip():
        raise RuntimeError("Core SBI session signaling failure; see per-NF diagnostics")

def wait_session_ipv4(peers, timeout, out):
    # w50 NAS has several dispatch paths into handle_pdu_session_accept;
    # not all print the legacy Accept string. Verify the actual NAS-created
    # interface against the independently assigned SMF session address.
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        k.demand(peers)
        core_health(out,"session_poll")
        require_core_session_signaling()
        cu_log=k.kub("logs","deployment/oran-oai-cu",check=False)
        if "Received SCTP SHUTDOWN EVENT" in cu_log or "NGAP_DEREGISTERED_GNB_IND" in cu_log:
            raise RuntimeError("AMF SCTP association lost before UE session qualification")
        tun=k.kub("exec","deployment/qualification-ue","--","ip","-o","-4","addr","show","dev","oaitun_ue1",check=False)
        addresses=re.findall(r"\binet (10\.45\.\d+\.\d+)/\d+\b",tun)
        smf=k.kub("exec","deployment/qualification-core","--","cat","/tmp/stage4k-log/smf.log")
        assigned=re.findall(r"DNN\[internet\] IPv4\[(10\.45\.\d+\.\d+)\]",smf)
        if len(addresses)==1 and set(assigned)==set(addresses):
            ue=k.kub("logs","deployment/qualification-ue")
            if re.search(r"Received PDU Session Establishment reject|decode_pdu_session_establishment_accept_msg failure|PDU session establishment accept for ID .*abort transaction",ue,re.I):
                raise RuntimeError("UE NAS session reject or decode failure")
            proof={"ue_tun":"oaitun_ue1","ue_ipv4":addresses[0],"smf_ipv4":addresses[0],
                   "legacy_accept_log_observed":bool(re.search(r"PDU Session Establishment Accept|PDU session established",ue)),
                   "method":"UE NAS-created TUN and independent SMF allocation; NGAP setup and live user plane remain mandatory"}
            print("OAI_W50_SESSION_IPV4_PROOF="+json.dumps(proof),flush=True)
            return proof
        time.sleep(2)
    raise RuntimeError("Timed out waiting for UE NAS-created IPv4 TUN matching SMF allocation")

def main():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("Disposable GitHub-hosted runner only")
    if k.sh("kubectl","config","current-context").strip()!=k.CTX or k.sh("kind","get","clusters").splitlines()!=["oran-ci"]:
        raise RuntimeError("Unexpected Kubernetes context")
    image=json.loads(k.sh("docker","image","inspect",W25))[0]
    if image["Id"]!=W25_IMAGE_ID or not any(d.endswith("@"+W25_DIGEST) for d in image.get("RepoDigests",[])):
        raise RuntimeError("Unexpected pinned w25 runtime image")
    loaded=json.loads(k.sh("docker","exec","oran-ci-control-plane","crictl","inspecti",W25))["status"]["id"]
    if loaded!=W25_IMAGE_ID: raise RuntimeError("w25 kind image identity mismatch")
    print("OAI_W25_IMAGE_PROOF="+json.dumps({"manifest":W25_DIGEST,"image_id":loaded}),flush=True)
    cu_id=os.environ["ORAN_PATCHED_CU_IMAGE_ID"]
    cu_binary=os.environ["ORAN_PATCHED_CU_BINARY_SHA"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}",cu_id) or not re.fullmatch(r"[0-9a-f]{64}",cu_binary):
        raise RuntimeError("Invalid patched CU provenance")
    patched=json.loads(k.sh("docker","image","inspect",PATCHED_CU))[0]
    if patched["Id"]!=cu_id or cu_id==W25_IMAGE_ID:
        raise RuntimeError("Patched CU image identity mismatch")
    if json.loads(k.sh("docker","exec","oran-ci-control-plane","crictl","inspecti",PATCHED_CU))["status"]["id"]!=cu_id:
        raise RuntimeError("Patched CU kind image mismatch")
    binary_hash=k.sh("docker","run","--rm","--network","none","--entrypoint","sha256sum",PATCHED_CU,"/opt/oai-gnb/bin/nr-softmodem").split()[0]
    if binary_hash!=cu_binary:
        raise RuntimeError("Patched CU executable checksum mismatch")
    du_pin=os.environ["ORAN_DU_PIN"]
    du_id=os.environ["ORAN_DU_IMAGE_ID"]
    if not re.fullmatch(r"oaisoftwarealliance/oai-gnb@sha256:[0-9a-f]{64}",du_pin) or not re.fullmatch(r"sha256:[0-9a-f]{64}",du_id):
        raise RuntimeError("Invalid w50 DU image provenance")
    du_image=json.loads(k.sh("docker","image","inspect",W50_DU))[0]
    if du_image["Id"]!=du_id or du_pin not in du_image.get("RepoDigests",[]):
        raise RuntimeError("Unexpected w50 DU image")
    if json.loads(k.sh("docker","exec","oran-ci-control-plane","crictl","inspecti",W50_DU))["status"]["id"]!=du_id:
        raise RuntimeError("w50 DU kind image identity mismatch")
    print("OAI_W50_DU_IMAGE_PROOF="+json.dumps({"manifest":du_pin,"image_id":du_id}),flush=True)
    ue_pin=os.environ["ORAN_UE_PIN"]
    ue_id=os.environ["ORAN_UE_IMAGE_ID"]
    if not re.fullmatch(r"oaisoftwarealliance/oai-nr-ue@sha256:[0-9a-f]{64}",ue_pin) or not re.fullmatch(r"sha256:[0-9a-f]{64}",ue_id):
        raise RuntimeError("Invalid UE image provenance")
    ue_image=json.loads(k.sh("docker","image","inspect",UE))[0]
    if ue_image["Id"]!=ue_id or ue_pin not in ue_image.get("RepoDigests",[]):
        raise RuntimeError("Unexpected w50 UE image")
    if json.loads(k.sh("docker","exec","oran-ci-control-plane","crictl","inspecti",UE))["status"]["id"]!=ue_id:
        raise RuntimeError("w50 UE kind image identity mismatch")
    sys.path.insert(0,str(BASELINE))
    import run_ue_registration as frozen
    registry_check(k.sh("tshark","-G","fields"))
    ns=k.NS
    api.install(k,Path(os.environ["RUNNER_TEMP"])/"oran-multiflow-api-health.jsonl")
    k.kub("create","namespace",ns)
    labels=["qualification-mongo","qualification-core","oran-oai-cu","oran-oai-du","qualification-ue"]
    out=Path(os.environ["RUNNER_TEMP"])
    pcap=out/"oran-k8s-oai-w25-multidrb.pcap"
    capture=None
    private=tempfile.TemporaryDirectory(prefix="oran-k8s-core-")
    config=Path(private.name)
    try:
        echo_binary=(out/"oran-udp-echo").read_bytes()
        if len(echo_binary)>900000: raise RuntimeError("Echo binary exceeds conservative ConfigMap limit")
        # Create directly: client-side apply would duplicate the large binary
        # in the last-applied annotation and exceed its 256 KiB limit.
        subprocess.run(["kubectl","--context",k.CTX,"-n",ns,"create","-f","-"],
                       input=json.dumps({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"qualification-echo"},
                           "binaryData":{"echo":base64.b64encode(echo_binary).decode()}}),
                       text=True,check=True,timeout=60)
        echovol={"name":"echo","configMap":{"name":"qualification-echo","defaultMode":365}}
        echomount={"name":"echo","mountPath":"/opt/qualification-echo","readOnly":True}
        mongo_ip=k.service("qualification-mongo","qualification-mongo",27017,"TCP")
        k.service("amf-ngap-stable","qualification-core",38412,"SCTP")
        deploy("qualification-mongo",MONGO,["mongod","--bind_ip_all"])
        # Exact frozen synthetic subscriber schema, no production database access.
        doc=json.dumps(policy(frozen.db_record()))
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
        sbi_proof=configure_direct_nrf(config)
        (out/"oran-k8s-oai-w25-multidrb-sbi-routing.json").write_text(json.dumps(sbi_proof,indent=2)+"\n")
        print("OAI_CORE_SBI_ROUTING="+json.dumps(sbi_proof),flush=True)
        nfs=CORE_NFS
        cfg={nf+".yaml":(config/(nf+".yaml")).read_text() for nf in nfs}
        cfg["start.sh"]="""set -euo pipefail
mkdir -p /tmp/core-config /tmp/stage4k-log
for f in /input/*.yaml; do sed "s/POD_IP/${POD_IP}/g" "$f" > "/tmp/core-config/$(basename "$f")"; done
ip tuntap add dev ogstun mode tun
ip addr add 10.45.0.1/16 dev ogstun
ip link set ogstun up
pids=()
for nf in nrf scp ausf udm udr nssf pcf bsf smf upf amf; do
  /opt/open5gs/bin/open5gs-${nf}d -c /tmp/core-config/$nf.yaml > /tmp/stage4k-log/$nf.log 2>&1 &
  pid=$!
  echo "$pid" > /tmp/stage4k-log/$nf.pid
  pids+=("$pid")
  sleep .5
  kill -0 "$pid"
done
set +e
wait -n "${pids[@]}"
rc=$?
echo "CORE_NF_EXIT wait_rc=$rc"
for nf in nrf scp ausf udm udr nssf pcf bsf smf upf amf; do
  pid=$(cat /tmp/stage4k-log/$nf.pid)
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "CORE_NF_EXITED nf=$nf pid=$pid"
    tail -n 25 "/tmp/stage4k-log/$nf.log"
  fi
done
exit 1
"""
        k.apply({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"qualification-core"},"data":cfg})
        tunvol={"name":"tun","hostPath":{"path":"/dev/net/tun","type":"CharDevice"}}
        tunmount={"name":"tun","mountPath":"/dev/net/tun"}
        deploy("qualification-core",CORE,["/bin/bash","/input/start.sh"],
            env=[{"name":"POD_IP","valueFrom":{"fieldRef":{"fieldPath":"status.podIP"}}},{"name":"DB_URI","value":"mongodb://"+mongo_ip+"/open5gs"}],
            volumes=[{"name":"core-config","configMap":{"name":"qualification-core"}},tunvol,echovol],
            mounts=[{"name":"core-config","mountPath":"/input","readOnly":True},tunmount,echomount],privileged=True,
            resources={"requests":{"cpu":"1","memory":"512Mi"}})
        deadline=time.monotonic()+60
        while time.monotonic()<deadline:
            k.demand(labels[:2])
            running=k.kub("exec","deployment/qualification-core","--","/bin/sh","-c","cat /proc/[0-9]*/comm 2>/dev/null || true")
            if all("open5gs-"+nf+"d" in running.splitlines() for nf in nfs):
                break
            time.sleep(2)
        else: raise RuntimeError("Not all eleven core processes present")
        time.sleep(4)
        core_health(out,"core_startup")
        core_registration=wait_core_registration(out)
        pid=k.sh("docker","inspect","--format","{{.State.Pid}}","oran-ci-control-plane").strip()
        if not pid.isdecimal() or int(pid)<=1: raise RuntimeError("Invalid kind PID")
        node_ns=k.sh("sudo","-n","stat","-Lc","%i","/proc/"+pid+"/ns/net").strip()
        host_ns=k.sh("sudo","-n","stat","-Lc","%i","/proc/1/ns/net").strip()
        if not node_ns.isdecimal() or node_ns==host_ns: raise RuntimeError("Wrong network namespace")
        ric_ip,ric_proof=rp.start()
        labels.append(rp.LABEL)
        with pcap.open("wb") as stream, (out/"oran-k8s-oai-w25-multidrb-capture.log").open("w") as log:
            capture=subprocess.Popen(["sudo","-n","nsenter","-t",pid,"-n","tcpdump","-i","any","-s","0","-U","-w","-",
                    "sctp port 38412 or sctp port 38472 or sctp port 36421 or sctp port 36422 or udp port 2152 or udp port 38472"],stdout=stream,stderr=log)
            try:
                time.sleep(2)
                if capture.poll() is not None: raise RuntimeError("Capture startup failed")
                for role,image in (("cu",k.CU),("du",k.DU)):
                    renderer=["--post-renderer",str(k.ROOT/"scripts/experiments/oran_oai_rc_preview_renderer.py")] if role=="cu" else []
                    k.helm("install","oran-oai-"+role,str(k.ROOT/"helm/oran-oai"/role),
                        "--set-string","image.reference="+image,"--set-string","image.pullPolicy=Never","--set","e2.enabled=true","--set-string","e2.ricAddress="+ric_ip,*renderer,"--wait","--timeout","120s")
                    k.wait_pod("oran-oai-"+role)
                    pod=k.pod_for("oran-oai-"+role)
                    statuses=pod["status"]["containerStatuses"]+pod["status"].get("initContainerStatuses",[])
                    expected_id=cu_id if role=="cu" else du_id
                    if len(statuses)!=2 or any(c["imageID"]!=expected_id or c["restartCount"] for c in statuses):
                        raise RuntimeError("main/init image mismatch or restart "+role)
                wait_log("oran-oai-du",re.compile(r"Version:.*3d5e648816bfeea5f7c05f3672fbf174b22c04d7"),labels[:4],60)
                wait_log("oran-oai-cu",re.compile(r"DU 3584 .*sending F1 Setup Response",re.I),labels[:4],90)
                core_health(out,"before_ue_start")
                core_registration=wait_core_registration(out)
                du_ip=k.pod_for("oran-oai-du")["status"]["podIP"]
                sim=frozen.SIM
                conf='uicc0 = { imsi = "'+sim["imsi"]+'"; key = "'+sim["key"]+'"; opc = "'+sim["opc"]+'"; pdu_sessions = ({ dnn = "internet"; nssai_sst = 1; nssai_sd = 0x010203; ifname = "oaitun_ue1"; }); };\n'
                secret("qualification-ue",{"ue.conf":conf})
                deploy("qualification-ue",UE,["/opt/oai-nr-ue/bin/nr-uesoftmodem","-O","/input/ue.conf",
                    "--rfsim","-r","106","--numerology","1","--band","78","-C","3450720000","--ssb","516",
                    "--rfsimulator.[0].serveraddr",du_ip],volumes=[{"name":"ue-config","secret":{"secretName":"qualification-ue"}},tunvol,echovol],
                    mounts=[{"name":"ue-config","mountPath":"/input","readOnly":True},tunmount,echomount],privileged=True)
                ue_status=k.pod_for("qualification-ue")["status"]["containerStatuses"][0]
                if ue_status["imageID"]!=ue_id or ue_status["restartCount"]:
                    raise RuntimeError("w50 UE pod image mismatch or restart")
                api.health("ue_started")
                wait_log("qualification-ue",re.compile(r"Version:.*3d5e648816bfeea5f7c05f3672fbf174b22c04d7"),labels,90)
                wait_log("qualification-ue",frozen.REG,labels,180)
                session_proof=wait_session_ipv4(labels,120,out)
                api.health("session_established")
                core_health(out,"session_established")
                # Open5GS installs the dedicated flow after initial session setup.
                # Require actual CU assignment and the later RRC completion, not just a DB rule.
                deadline=time.monotonic()+90
                while time.monotonic()<deadline:
                    k.demand(labels)
                    cu_log=k.kub("logs","deployment/oran-oai-cu")
                    try: mapping=assignments(cu_log)
                    except RuntimeError:
                        time.sleep(2); continue
                    if len(re.findall(r"Received RRCReconfigurationComplete",cu_log))>=2: break
                    time.sleep(2)
                else: raise RuntimeError("Timed out waiting for same-session distinct DRBs and RRC completion")
                print("OAI_MULTIDRB_MAPPING="+json.dumps(mapping),flush=True)
                api.health("multiflow_mapping")
                # Source correction must execute for the actual modified session and slice.
                preserved=rf"OAI_NSSAI_PRESERVED session={mapping['session']} sst=1 sd=010203\b"
                wait_log("oran-oai-cu",re.compile(preserved),labels,60)
                print("OAI_MULTIDRB_NSSAI_PRESERVATION_VERIFIED",flush=True)
                tun=k.kub("exec","deployment/qualification-ue","--","ip","-o","-4","addr","show","dev","oaitun_ue1")
                if not re.search(r"\binet 10\.45\.\d+\.\d+/",tun): raise RuntimeError("UE IPv4 missing")
                ping=k.kub("exec","deployment/qualification-ue","--","ping","-I","oaitun_ue1","-c","4","-W","2","10.45.0.1")
                if not re.search(r"4 packets transmitted,\s*4 (?:packets )?received",ping) or "0% packet loss" not in ping:
                    raise RuntimeError("ICMP not loss-free")
                core_health(out,"before_kpm_traffic")
                rp.check(ric_proof)
                ping_proc=subprocess.Popen(["kubectl","--context",k.CTX,"-n",ns,"exec","deployment/qualification-ue","--","ping","-I","oaitun_ue1","-c","48","-i","0.5","-W","2","10.45.0.1"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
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
                inds=len(re.findall(r"\bKPM ind_msg latency\s*=\s*-?\d+",logs,re.I))
                match=re.search(r"48 packets transmitted,\s*(\d+) (?:packets )?received",traffic)
                if x.returncode or subs<3 or inds<3 or not match or int(match.group(1))!=48:
                    raise RuntimeError(f"KPM gates failed: xApp={x.returncode}, subscriptions={subs}, indications={inds}")
                rp.check(ric_proof)
                rc_preview=preview.run(ric_ip,ric_proof,mapping,config,labels,out)
                echo_proof=echo_traffic(k,session_proof["ue_ipv4"],labels)
                time.sleep(2)
            finally:
                if capture.poll() is None:
                    capture.terminate()
                    try: capture.wait(timeout=8)
                    except subprocess.TimeoutExpired: capture.kill();capture.wait(timeout=5)
        rp.check(ric_proof)
        k.demand(labels)
        api.health("after_traffic")
        core_health(out,"after_kpm_traffic")
        require_core_session_signaling()
        ips={label:k.pod_for(label)["status"]["podIP"] for label in labels}
        cu=ips["oran-oai-cu"];du=ips["oran-oai-du"];core=ips["qualification-core"]
        def frames(expr):
            raw=k.sh("tshark","-n","-r",str(pcap),"-d","udp.port==38472,gtp","-Y",expr,"-T","fields","-e","frame.number")
            return sorted(set(map(int,raw.splitlines())))
        counts={}
        for name,src,dst,port in (("f1u_ul",du,cu,38472),("f1u_dl",cu,du,38472),("ngu_ul",cu,core,2152),("ngu_dl",core,cu,2152)):
            observed=frames(f"gtp.message==255 && gtp.teid!=0 && ip.src=={src} && ip.dst=={dst} && udp.dstport=={port}")
            if not observed: raise RuntimeError("Missing G-PDU direction "+name)
            counts[name]=len(observed)
        amf_service=json.loads(k.kub("get","svc","amf-ngap-stable","-o","json"))["spec"]["clusterIP"]
        cu_service=json.loads(k.kub("get","svc","oran-oai-cu","-o","json"))["spec"]["clusterIP"]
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
        registry_check(fields)
        ids=preflight(fields)
        peer=f"((ip.src=={du} && (ip.dst=={cu} || ip.dst=={cu_service})) || ((ip.src=={cu} || ip.src=={cu_service}) && ip.dst=={du}))"
        expr,columns=identity_query(ids,peer)
        pair=unique_alias_pair(k.sh("tshark","-n","-r",str(pcap),"-d","sctp.port==38472,f1ap","-Y",expr,"-T","fields",*columns),ids)
        n3_req=f"ip.src=={core} && (ip.dst=={cu} || ip.dst=={cu_service})"
        n3_rsp=f"ip.src=={cu} && (ip.dst=={core} || ip.dst=={amf_service})"
        f1_req=f"(ip.src=={cu} || ip.src=={cu_service}) && ip.dst=={du}"
        f1_rsp=f"ip.src=={du} && (ip.dst=={cu} || ip.dst=={cu_service})"
        def protocol_frames(proto,port,expr):
            raw=k.sh("tshark","-n","-r",str(pcap),"-d",f"sctp.port=={port},{proto}","-Y",expr,"-T","fields","-e","frame.number")
            return sorted(set(map(int,raw.splitlines())))
        def ng(msg,expr): return protocol_frames("ngap",38412,f"ngap.{msg}_element && ({expr})")
        def f1(msg,expr): return protocol_frames("f1ap",38472,f"f1ap.{msg}_element && ({expr})")
        default=mapping["flows"]["9"]; dedicated=mapping["flows"]["1"]
        n2={}
        for name,flow,procedure in (("default",default,"Setup"),("dedicated",dedicated,"Modify"),
                                     ("gbr2",mapping["flows"]["2"],"Modify"),("gbr3",mapping["flows"]["3"],"Modify")):
            q=flow["qfi"]
            n2[name]=ordered(ng("PDUSessionResource"+procedure+"Request",n3_req+f" && ngap.qosFlowIdentifier=={q}"),
                             ng("PDUSessionResource"+procedure+"Response",n3_rsp+f" && ngap.qosFlowIdentifier=={q}"),"NGAP "+name)
        f1proof={}
        for name,flow in (("default",default),("dedicated",dedicated),("gbr2",mapping["flows"]["2"]),("gbr3",mapping["flows"]["3"])):
            d=flow["drb"]
            req=sorted(set(f1("UEContextSetupRequest",f1_req+f" && f1ap.dRBID=={d}")+
                f1("UEContextModificationRequest",f1_req+f" && f1ap.DRBs_ToBeSetupMod_Item_element && f1ap.dRBID=={d}")))
            resp=sorted(set(f1("UEContextSetupResponse",f1_rsp+f" && f1ap.dRBID=={d}")+
                f1("UEContextModificationResponse",f1_rsp+f" && f1ap.DRBs_SetupMod_Item_element && f1ap.dRBID=={d}")))
            f1proof[name]=ordered(req,resp,"F1AP "+name)
        if f1("UEContextModificationFailure",f1_rsp): raise RuntimeError("F1 modification failed")
        # A reused DRB need not have a second F1 setup for its next QFI.
        # Demand an actual creation window per distinct non-default DRB,
        # and individually ordered NGAP request/response for every QFI.
        classes={"dedicated":"1","gbr2":"2","gbr3":"3"}
        drb_groups={}
        for name,cls in classes.items():
            drb_groups.setdefault(mapping["flows"][cls]["drb"],[]).append(name)
        for d,names in drb_groups.items():
            first=min(names,key=lambda n:min(n2[n]["request"]))
            if not min(n2[first]["request"])<min(f1proof[first]["request"])<max(f1proof[first]["response"])<max(n2[first]["response"]):
                raise RuntimeError("DRB creation not causally ordered "+str(d))
        udp_proof=udp_wire(frames,cu,core,mapping,echo_proof)
        # Independent N3 QFI evidence for actual dedicated-flow ICMP traffic.
        q=dedicated["qfi"]
        user_plane={}
        qfi_diag={}
        for direction,src,dst in (("UL",cu,core),("DL",core,cu)):
            base=f"gtp.message==255 && udp.dstport==2152 && ip.src=={src} && ip.dst=={dst} && icmp"
            observed=frames(base+f" && {QFI}=={q}")
            user_plane[direction]=len(observed)
            qfi_diag[direction]={"icmp_total":len(frames(base)),
                "default_qfi":len(frames(base+f" && {QFI}=={default['qfi']}")),
                "dedicated_qfi":len(observed),"without_qfi":len(frames(base+f" && !{QFI}"))}
        ue_log=k.kub("logs","deployment/qualification-ue")
        rule_pattern=rf"PDU session {mapping['session']}: CREATE new QoS rule \d+ with QFI {q}\b"
        rule_installed=all(re.search(rf"PDU session {mapping['session']}: CREATE new QoS rule \d+ with QFI {mapping['flows'][c]['qfi']}\b",ue_log) for c in ("1","2","3"))
        diag={"mapping":mapping,"ngap":n2,"f1ap":f1proof,"n3_icmp":qfi_diag,
              "ue_dedicated_rule_observed":rule_installed,"ue_image":ue_pin,"ue_image_id":ue_id,
              "du_image":du_pin,"du_image_id":du_id,"reference_source":"3d5e648816bfeea5f7c05f3672fbf174b22c04d7"}
        (out/"oran-k8s-oai-w25-multidrb-qfi-diagnostics.json").write_text(json.dumps(diag,indent=2)+"\n")
        print("OAI_MULTIDRB_QFI_DIAGNOSTICS="+json.dumps(diag),flush=True)
        if not rule_installed: raise RuntimeError("UE dedicated NAS QoS rule installation not observed")
        for direction,count in user_plane.items():
            if not count: raise RuntimeError("No dedicated-QFI N3 ICMP "+direction)
        multi={"mapping":mapping,"wire_f1_ue_pair":pair,"ngap":n2,"f1ap":f1proof,"dedicated_qfi_icmp":user_plane}
        print("OAI_MULTIDRB_WIRE_PROOF="+json.dumps(multi),flush=True)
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
        rc_wire={"request":e2frames("RICcontrolRequest",ric_ip,cu),
                 "ack":e2frames("RICcontrolAcknowledge",cu,ric_ip),
                 "failure":e2frames("RICcontrolFailure",cu,ric_ip),
                 "du_request":e2frames("RICcontrolRequest",ric_ip,du)}
        rc_preview["wire"]=rc_wire
        (out/"oran-rc-preview-runtime.json").write_text(json.dumps(rc_preview,indent=2)+"\n")
        if len(rc_wire["request"])!=4 or len(rc_wire["ack"])!=4 or rc_wire["failure"] or rc_wire["du_request"]:
            raise RuntimeError("Incomplete or misrouted RC preview wire evidence")
        if not all(a<b for a,b in zip(rc_wire["request"],rc_wire["ack"])) or not all(a<b for a,b in zip(rc_wire["ack"][:-1],rc_wire["request"][1:])):
            raise RuntimeError("Unordered RC request/acknowledgement")
        e2={}
        for role,peer in (("cu",cu),("du",du)):
            proof={"setup_request":e2frames("E2setupRequest",peer,ric_ip),
                   "setup_response":e2frames("E2setupResponse",ric_ip,peer),
                   "setup_failure":e2frames("E2setupFailure",ric_ip,peer),
                   "subscription_response":e2frames("RICsubscriptionResponse",peer,ric_ip),
                   "indication":e2frames("RICindication",peer,ric_ip),
                   "deletion_response":e2frames("RICsubscriptionDeleteResponse",peer,ric_ip)}
            e2[role]=proof
        (out/"oran-k8s-oai-w25-multidrb-e2-diagnostics.json").write_text(json.dumps(e2,indent=2)+"\n")
        print("KPM_WIRE_OBSERVATION="+json.dumps({role:{key:len(values) for key,values in proof.items()} for role,proof in e2.items()}),flush=True)
        for role,proof in e2.items():
            if not all(proof[key] for key in ("setup_request","setup_response","subscription_response","indication","deletion_response")) or proof["setup_failure"]:
                raise RuntimeError("Incomplete E2/KPM wire proof "+role)
            if not min(proof["setup_request"])<min(proof["setup_response"])<min(proof["subscription_response"])<min(proof["indication"])<min(proof["deletion_response"]):
                raise RuntimeError("Unordered E2/KPM evidence "+role)
        if any(len(e2[role]["indication"])<3 or len(e2[role]["subscription_response"])!=len(e2[role]["deletion_response"]) for role in ("cu","du")):
            raise RuntimeError("Missing per-peer KPM lifecycle evidence")
        images={l:k.pod_for(l)["status"]["containerStatuses"][0]["imageID"] for l in labels}
        for role in ("du","cu"): k.helm("uninstall","oran-oai-"+role,"--wait","--timeout","120s")
        k.kub("delete","namespace",ns,"--wait=true","--timeout=120s")
        receipt={"status":"OAI_RC_MULTIFLOW_READ_ONLY_CANDIDATE_PASS","rc_preview":rc_preview,"udp_proof":udp_proof,"source_sha":os.getenv("GITHUB_SHA"),
                 "setup":setup,"NAS_registration":True,"PDU_session":True,"UE_ipv4":True,"ue_session_proof":session_proof,"core_sbi_routing":sbi_proof,"core_registration":core_registration,"icmp":[4,4],
                 "G_PDU_counts":counts,"capture_sha256":hashlib.sha256(pcap.read_bytes()).hexdigest(),
                 "image_ids":images,"cu_version":"2026.w25 locally rebuilt with S-NSSAI preservation","cu_reference_source":"31eb466a7d598a7f0a8850b0a7405dca16290b9a","cu_base_manifest_digest":W25_DIGEST,"cu_base_image_id":W25_IMAGE_ID,"cu_expected_image_id":cu_id,"cu_binary_sha256":cu_binary,"cu_session_nssai_preserved":True,"du_version":"2026.w50","du_manifest":du_pin,"du_expected_image_id":du_id,"du_ue_reference_source":"3d5e648816bfeea5f7c05f3672fbf174b22c04d7","ue_version":"2026.w50 release image","ue_manifest":ue_pin,"ue_expected_image_id":ue_id,"ue_dedicated_rule_observed":rule_installed,"n3_qfi_diagnostics":qfi_diag,"KPM_latency_qualified":False,"live_RC":False,"multi_DRB":True,"multi_DRB_proof":multi,"default_flow_independent_traffic_qualified":True,"no_container_restarts":True,"cleanup":True,"E2":True,"KPM":True,"kpm_subscription_callbacks":subs,"kpm_indication_callbacks":inds,"active_ping":[48,48],"e2_wire":e2,"RIC_location":"Kubernetes Deployment via SCTP ClusterIP Service; separate xApp Job","RIC_pod":ric_proof,"OSM":False,"production_decision":"NO_GO"}
        (out/"oran-k8s-oai-w25-multidrb-receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
        print(json.dumps(receipt),flush=True)
    except Exception:
        api.health("failure")
        # Keep structured termination state; do not export pod specs or credentials.
        try:
            failure_pods=json.loads(k.kub("get","pods","-o","json"))
            failure_status={}
            for pod in failure_pods.get("items",[]):
                status=pod.get("status",{})
                rows=[]
                for c in status.get("containerStatuses",[])+status.get("initContainerStatuses",[]):
                    row={key:c.get(key) for key in ("name","imageID","restartCount","ready")}
                    for key in ("state","lastState"):
                        row[key]={kind:{field:details.get(field) for field in ("reason","exitCode","signal","startedAt","finishedAt") if field in details} for kind,details in c.get(key,{}).items()}
                    rows.append(row)
                failure_status[pod["metadata"]["name"]]={"phase":status.get("phase"),"containers":rows}
            (out/"oran-k8s-oai-w25-multidrb-failure-status.json").write_text(json.dumps(failure_status,indent=2)+"\n")
            print("OAI_MULTIDRB_FAILURE_STATUS="+json.dumps(failure_status),flush=True)
        except Exception as diag_error:
            print("Failure status collection failed: "+type(diag_error).__name__,flush=True)
        print(k.kub("get","pods,svc,endpoints","-o","wide",check=False),flush=True)
        for l in labels:
            raw=k.kub("logs","deployment/"+l,check=False)
            if l=="qualification-ue":
                # Preserve early NAS/SDAP messages instead of only late MAC counters.
                protocol_lines=[line for line in raw.splitlines() if re.search(r"\[(?:NAS|SDAP|NR_RRC|SIM)\]|RFsim: Number of antennas|Version:",line,re.I)]
                raw="\n".join(protocol_lines[-150:])+"\n--- recent runtime ---\n"+"\n".join(raw.splitlines()[-30:])
            else:
                raw="\n".join(raw.splitlines()[-80:])
            for value in frozen.SIM.values(): raw=re.sub(re.escape(value),"[SYNTH]",raw,flags=re.I)
            print(l+" redacted diagnostics:\n"+raw[-(24000 if l=="qualification-ue" else 6000):],flush=True)
        try:
            core_health(out,"failure",require=False)
        except Exception as exc:
            print("Core failure health collection: "+type(exc).__name__,flush=True)
        # Collect critical NF logs separately; surface failed exec instead of hiding stderr.
        for nf in ("amf","smf","upf","nrf","scp","ausf","udm","udr","pcf","nssf","bsf"):
            try:
                result=core_exec("tail","-n","35","/tmp/stage4k-log/"+nf+".log")
                raw=result.stdout+"\n"+result.stderr
                for value in frozen.SIM.values(): raw=re.sub(re.escape(value),"[SYNTH]",raw,flags=re.I)
                print("Core "+nf+" redacted diagnostics rc="+str(result.returncode)+":\n"+raw[-6500:],flush=True)
            except Exception as exc:
                print("Core "+nf+" diagnostics unavailable: "+type(exc).__name__,flush=True)
        # No raw capture or NAS credentials published; retain SCTP control-frame numbers.
        if pcap.exists() and pcap.stat().st_size:
            try:
                summary=k.sh("tshark","-n","-r",str(pcap),"-Y","sctp.port==38412 && (sctp.chunk_type==6 || sctp.chunk_type==7 || sctp.chunk_type==8 || sctp.chunk_type==14)","-T","fields","-e","frame.number","-e","ip.src","-e","ip.dst","-e","sctp.chunk_type",timeout=60)
                print("NGAP_SCTP_TERMINATION_WIRE="+summary[:6000],flush=True)
            except Exception as exc:
                print("NGAP termination decode unavailable: "+type(exc).__name__,flush=True)
        raise
    finally:
        private.cleanup()
if __name__=="__main__":
    main()
