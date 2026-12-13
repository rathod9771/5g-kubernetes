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
import oran_rc_ric_service as rp
from oran_rc_wire_identity import preflight, complete_snapshot, unique_alias_pair, identity_query, resolve_field
from oran_rc_grant_evidence import qualify, traffic_summary, LOAD_MBPS

k.NS="oran-srsran-rc-grants-ci"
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
    containers=[container]
    if name=="qualification-core":
        containers.append({"name":"traffic","image":"localhost/oran-ci/rc-udp:ubuntu24","imagePullPolicy":"Never",
            "command":["/bin/sh","-ec","exec sleep infinity"],
            "securityContext":{"allowPrivilegeEscalation":False,"capabilities":{"drop":["ALL"]}}})
    if resources: container["resources"]=resources
    k.apply({"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":name},
             "spec":{"replicas":1,"selector":{"matchLabels":{"app":name}},
             "template":{"metadata":{"labels":{"app":name}},"spec":{"containers":containers,"volumes":list(volumes)}}}})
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
    pcap=out/"oran-k8s-srsran-rc-grants.pcap"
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
        with pcap.open("wb") as stream, (out/"oran-k8s-srsran-rc-grants-capture.log").open("w") as log:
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
                renderer=k.ROOT/"scripts/experiments/oran_rc_grant_renderer.py"
                renderer.chmod(0o755)
                for role,image in (("cu",k.CU),("du",k.DU)):
                    release="srsran-"+role
                    extra=["--set","e2.enabled=true","--set-string","e2.ricAddress="+ric_ip,"--set","e2.rcEnabled=true"] if role=="du" else []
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
                # Only a single synthetic UE is permitted; bind control to F1AP wire identity.
                snapshot=out/"rc-precontrol.pcap"
                complete_snapshot(pcap,snapshot)
                fields=k.sh("tshark","-G","fields")
                ids=preflight(fields)
                cu_peer=k.pod_for("srsran-cu")["status"]["podIP"]
                du_peer=k.pod_for("srsran-du")["status"]["podIP"]
                cu_svc=json.loads(k.kub("get","svc","srsran-cu","-o","json"))["spec"]["clusterIP"]
                peer_filter=f"((ip.src=={du_peer} && (ip.dst=={cu_peer} || ip.dst=={cu_svc})) || ((ip.src=={cu_peer} || ip.src=={cu_svc}) && ip.dst=={du_peer}))"
                expr,columns=identity_query(ids,peer_filter)
                raw=k.sh("tshark","-n","-r",str(snapshot),"-d","sctp.port==38472,f1ap","-Y",expr,"-T","fields",*columns)
                ue_id,du_ue_id=unique_alias_pair(raw,ids)
                print("RC_F1AP_UE_IDENTITY="+json.dumps({"cu_ue_id":ue_id,"du_ue_id":du_ue_id,"cu_ip":cu_peer,"du_ip":du_peer,"decoder_fields":ids}),flush=True)
                ue_ip=re.search(r"\binet (10\.45\.\d+\.\d+)/",tun).group(1)
                endpoints={"core":("qualification-core","10.45.0.1",ue_ip,"ogstun"),
                           "ue":("srsran-du",ue_ip,"10.45.0.1","oaitun_ue1")}
                for role,(deploy_name,local,peer,dev) in endpoints.items():
                    route=k.kub("exec","deployment/"+deploy_name,"-c","traffic","--","ip","route","get",peer,"from",local)
                    if not re.search(r"\bdev "+re.escape(dev)+r"\b",route):
                        raise RuntimeError("Traffic route not via expected tunnel: "+role+" "+route)
                    print("RC_UDP_ROUTE "+role+" "+route.strip(),flush=True)
                before_ue_log=k.kub("logs","deployment/srsran-du","-c","ue")
                before_reg=len(frozen.REG.findall(before_ue_log)); before_pdu=len(frozen.PDU.findall(before_ue_log))
                start_at=time.time()+6
                procs={}
                try:
                    for role,(deploy_name,local,peer,_) in endpoints.items():
                        with (k.ROOT/"scripts/experiments/oran_rc_udp_load.py").open("r") as code, \
                             (out/("rc-grants-"+role+".jsonl")).open("w") as stdout, \
                             (out/("rc-grants-"+role+".stderr")).open("w") as stderr:
                            procs[role]=subprocess.Popen(["kubectl","--context",k.CTX,"-n",ns,"exec","-i","deployment/"+deploy_name,
                                "-c","traffic","--","timeout","--kill-after=3s","75s","python3","-u","-",local,peer,
                                str(start_at),"55",str(LOAD_MBPS[role])],stdin=code,stdout=stdout,stderr=stderr,text=True)
                    deadline=start_at-0.5
                    while time.time()<deadline:
                        if any(p.poll() is not None for p in procs.values()): raise RuntimeError("UDP endpoint exited during startup")
                        if all('"event": "ready"' in (out/("rc-grants-"+r+".jsonl")).read_text() for r in procs): break
                        time.sleep(0.15)
                    else: raise RuntimeError("UDP endpoint readiness timeout")
                    time.sleep(max(0,start_at+3-time.time()))
                    control_start=time.time()
                    x=rp.monitor(ric_ip,ric_proof,ue_id)
                    control_end=time.time()
                    print(x.stdout,flush=True)
                    if any(p.poll() is not None for p in procs.values()): raise RuntimeError("UDP traffic exited before RC xApp completed")
                    data={}
                    for role,p in procs.items():
                        if p.wait(timeout=max(5,start_at+70-time.time())):
                            raise RuntimeError("UDP endpoint failed "+role+" "+(out/("rc-grants-"+role+".stderr")).read_text()[-2000:])
                        lines=(out/("rc-grants-"+role+".jsonl")).read_text().splitlines()
                        data[role]=json.loads(lines[-1])
                    (out/"rc-grants-udp.json").write_text(json.dumps(data,indent=2))
                    load=traffic_summary(data,control_start,control_end)
                    print("RC_BIDIRECTIONAL_DEMAND="+json.dumps(load),flush=True)
                finally:
                    for p in procs.values():
                        if p.poll() is None:
                            p.kill(); p.wait(timeout=8)
                    # Preserve the filtered scheduler log even if traffic or xApp fails.
                    raw=k.kub("exec","deployment/srsran-du","-c","du","--","grep","-E","ORAN_RC_(SCHED_STATE|NEW_GRANT)","/tmp/du.log",check=False)
                    (out/"rc-grants-scheduler.log").write_text(raw)
                print(x.stdout,flush=True)
                expected=[(1,ue_id,100),(2,ue_id,25),(3,ue_id,100)]
                outcomes=[tuple(map(int,m)) for m in re.findall(r"^RC_API_SUCCESS step=(\d+) ue=(\d+) max=(\d+)$",x.stdout,re.M)]
                if x.returncode or outcomes!=expected:
                    raise RuntimeError("RC xApp acceptance failed")
                # Use only the grant evidence collected at the end of the load, before post-load pings.
                raw=(out/"rc-grants-scheduler.log").read_text()
                states=[tuple(map(int,m)) for m in re.findall(r"ORAN_RC_SCHED_STATE ue=(\d+) dl_min=(\d+) dl_max=(\d+) ul_min=(\d+) ul_max=(\d+)",raw)]
                # n78 20 MHz 30kHz -> 51 PRBs, floor(25% * 51)=12.
                seq=[(0,51,0,51),(0,12,0,12),(0,51,0,51)]
                target=None; phase=0
                for state in states:
                    if phase<len(seq) and state[1:]==seq[phase] and (target is None or target==state[0]):
                        target=state[0]; phase+=1
                if phase!=3: raise RuntimeError("Missing same-UE applied scheduler baseline/restrict/restore: "+str(states))
                print("RC_SCHED_STATE_PROOF="+json.dumps({"scheduler_ue":target,"wire_cu_ue_f1ap_id":ue_id,"observations":states,"expected":seq}),flush=True)
                grant_proof=qualify(raw,target)
                print("RC_ACTUAL_GRANT_PROOF="+json.dumps(grant_proof),flush=True)
                # Record immediate connectivity separately from recovery after a fixed drain interval.
                # Never restart the UE, reinstall a chart, or retry the mandatory 48-packet gate.
                probe=k.kub("exec","deployment/srsran-du","-c","ue","--","ping","-I","oaitun_ue1","-c","4","-i","0.5","-W","2","10.45.0.1",check=False)
                print("RC_IMMEDIATE_POST_LOAD_PING:\n"+probe,flush=True)
                pm=re.search(r"4 packets transmitted,\s*(\d+) (?:packets )?received",probe)
                if not pm: raise RuntimeError("Immediate probe result missing")
                time.sleep(30)
                k.demand(labels)
                traffic=k.kub("exec","deployment/srsran-du","-c","ue","--","ping","-I","oaitun_ue1","-c","48","-i","0.5","-W","2","10.45.0.1",check=False)
                print("RC_AFTER_FIXED_DRAIN_PING:\n"+traffic,flush=True)
                match=re.search(r"48 packets transmitted,\s*(\d+) (?:packets )?received",traffic)
                after_log=k.kub("logs","deployment/srsran-du","-c","ue")
                after_tun=k.kub("exec","deployment/srsran-du","-c","ue","--","ip","-o","-4","addr","show","dev","oaitun_ue1")
                recovery={"immediate_received":int(pm.group(1)),"fixed_drain_seconds":30,
                          "after_drain_received":int(match.group(1)) if match else None,
                          "same_tunnel_ip":bool(re.search(r"\binet "+re.escape(ue_ip)+r"/",after_tun)),
                          "registration_count_before":before_reg,"registration_count_after":len(frozen.REG.findall(after_log)),
                          "pdu_count_before":before_pdu,"pdu_count_after":len(frozen.PDU.findall(after_log))}
                (out/"rc-grants-recovery.json").write_text(json.dumps(recovery,indent=2))
                print("RC_POST_LOAD_RECOVERY="+json.dumps(recovery),flush=True)
                if not match or int(match.group(1))!=48 or not recovery["same_tunnel_ip"] or recovery["registration_count_before"]!=recovery["registration_count_after"] or recovery["pdu_count_before"]!=recovery["pdu_count_after"]:
                    raise RuntimeError("Post-load recovery gate failed")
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
            return resolve_field(fields,"e2ap."+name+"_element")
        rp.wire(pcap,ric_proof)
        def e2frames(msg,src,dst):
            def endpoint(direction,ip):
                return f"(ip.{direction}=={ip} || ip.{direction}=={ric_proof['pod_ip']})" if ip==ric_ip else f"ip.{direction}=={ip}"
            raw=k.sh("tshark","-n","-r",str(pcap),"-d","sctp.port==36421,e2ap","-Y",f"{field(msg)} && {endpoint('src',src)} && {endpoint('dst',dst)}","-T","fields","-e","frame.number")
            return sorted(set(map(int,raw.splitlines())))
        e2={"setup_request":e2frames("E2setupRequest",du,ric_ip),
            "setup_response":e2frames("E2setupResponse",ric_ip,du),
            "setup_failure":e2frames("E2setupFailure",ric_ip,du),
            "control_request":e2frames("RICcontrolRequest",ric_ip,du),
            "control_ack":e2frames("RICcontrolAcknowledge",du,ric_ip),
            "control_failure":e2frames("RICcontrolFailure",du,ric_ip)}
        if not e2["setup_request"] or not e2["setup_response"] or e2["setup_failure"] or e2["control_failure"] or len(e2["control_request"])!=3 or len(e2["control_ack"])!=3:
            raise RuntimeError("Incomplete E2 control wire proof "+str(e2))
        if not min(e2["setup_request"])<min(e2["setup_response"])<e2["control_request"][0] or not all(a<b for a,b in zip(e2["control_request"],e2["control_ack"])) or not all(a<b for a,b in zip(e2["control_ack"][:2],e2["control_request"][1:])):
            raise RuntimeError("Unordered E2 control request/outcome")
        print("RC_WIRE_PROOF="+json.dumps(e2),flush=True)
        images={l:{c["name"]:c["imageID"] for c in k.pod_for(l)["status"]["containerStatuses"]} for l in labels}
        for role in ("du","cu"): k.helm("uninstall","srsran-"+role,"--wait","--timeout","120s")
        k.kub("delete","namespace",ns,"--wait=true","--timeout=120s")
        receipt={"status":"SRSRAN_K8S_LIVE_RC_NEW_TRANSMISSION_GRANT_PASS","source_sha":os.getenv("GITHUB_SHA"),
                 "setup":setup,"NAS_registration":True,"PDU_session":True,"UE_ipv4":True,"icmp":[4,4],"post_load_ping":[48,48],
                 "G_PDU_counts":counts,"capture_sha256":hashlib.sha256(pcap.read_bytes()).hexdigest(),"image_ids":images,
                 "no_container_restarts":True,"cleanup":True,"E2":True,"RC_style":2,"RC_action":6,"e2_wire":e2,
                 "wire_cu_ue_f1ap_id":ue_id,"wire_du_ue_f1ap_id":du_ue_id,"scheduler_ue":target,"applied_scheduler_states":states,
                 "policy_ratios":[100,25,100],"baseline_scope":"explicit 100 percent policy, not default config",
                 "scheduler_state_readback":True,"actual_grant_effect":True,"grant_scope":"scheduler allocated new-transmission PDSCH/PUSCH RBs; not RF air measurement","grant_proof":grant_proof,"bidirectional_load":load,"post_load_recovery":recovery,"uninterrupted_post_load_connectivity":recovery["immediate_received"]==4,"aggregate_slice_control":False,
                 "RIC_pod":ric_proof,"OSM":False,"production_decision":"NO_GO"}
        (out/"oran-k8s-srsran-rc-grants-receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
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
