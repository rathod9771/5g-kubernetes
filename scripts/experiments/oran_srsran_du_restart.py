#!/usr/bin/env python3
"""Supervised disposable srsRAN DU and ZMQ UE replacement with fresh F1AP."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import subprocess
import time
import yaml
from oran_oai_one_ue import build as build_common

N3_NET = "oran-srsran-ue-n3"
N3_CU = "172.29.79.20"
N3_CORE = "172.29.79.10"

def analyze_user_plane(path, frames, ips):
    peers = {(ips["macro"], ips["cu"]): "f1u_ul",
             (ips["cu"], ips["macro"]): "f1u_dl",
             (N3_CU, N3_CORE): "ngu_ul",
             (N3_CORE, N3_CU): "ngu_dl"}
    counts = dict.fromkeys(peers.values(), 0)
    teids = {k: set() for k in counts}
    for src, dst, sport, dport, teid, length in frames(path):
        if (src, dst) in peers and dport == 2152 and teid > 0:
            k = peers[(src, dst)]
            counts[k] += 1
            teids[k].add(f"{teid:08x}")
    return {"G_PDU_counts": counts, "TEIDs": {k: sorted(v) for k, v in teids.items()},
            "pcap_sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest()}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("baseline", "rendered", "output", "cu-image", "du-image", "ue-image", "core-image", "mongo-image", "uecap"):
        p.add_argument("--" + key, required=True)
    a = p.parse_args()
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted":
        p.error("Disposable GitHub-hosted runner only")
    a.verify_gtpu = True
    prototype = build_common(a)
    import run_ue_registration as old
    import gtpu_wire
    old.NETWORK = "oran-srsran-du-restart"
    sh0 = old.sh
    def sh(*args, **kwargs):
        if len(args) > 3 and str(args[1]).endswith("/core_config.py") and "--directory" in args:
            out = sh0(*args, **kwargs)
            upf_path = Path(args[args.index("--directory")+1]) / "upf.yaml"
            cfg = yaml.safe_load(upf_path.read_text())
            cfg["upf"]["gtpu"]["server"] = [{"address": N3_CORE}]
            upf_path.write_text(yaml.safe_dump(cfg, sort_keys=False))
            return out
        if args[:3] == ("docker", "run", "-d") and "--name" in args and args[args.index("--name")+1] == old.name("core"):
            cmd = ["docker", "create", *args[3:]]
            out = sh0(*cmd, **kwargs)
            sh0("docker", "network", "connect", "--ip", N3_CORE, N3_NET, old.name("core"))
            sh0("docker", "start", old.name("core"))
            return out
        return sh0(*args, **kwargs)
    old.sh = sh
    old.analyze = lambda path: analyze_user_plane(path, gtpu_wire.frames, old.IPS)

    class SrsTrial(type(prototype)):
        def bootstrap(self):
            sh("docker", "network", "create", "--driver", "bridge", "--internal",
               "--subnet", "172.29.79.0/24", N3_NET)
            super().bootstrap()

        def ran(self):
            for role, peer, image in (("cu", "cu", a.cu_image), ("du", "macro", a.du_image)):
                doc = Path(a.rendered)/(role+".yaml")
                name = "srsran-"+role
                dep = old.configmap(doc, "Deployment", name)
                if dep["metadata"]["labels"]["ran-type"] != "oran":
                    raise RuntimeError("Wrong O-RAN chart")
                raw = old.configmap(doc, "ConfigMap", name+"-config")["data"][role+".yml"]
                cfg = yaml.safe_load(raw.replace("POD_IP", old.IPS[peer]).replace("AMF_IP", old.IPS["core"]).replace("CU_IP", old.IPS["cu"]))
                if "e2" in cfg:
                    raise RuntimeError("E2 outside this trial")
                cfg["log"].update(filename="stdout", all_level="info")
                if role == "cu":
                    cfg["cu_up"]["ngu"] = {"socket": [{"bind_addr": N3_CU}]}
                else:
                    cell = cfg["cell_cfg"]
                    if (cell["band"], cell["common_scs"], cell["channel_bandwidth_MHz"], cell["dl_arfcn"]) != (78, 30, 20, 632628):
                        raise RuntimeError("Canonical n78 profile drift")
                    # RFsim amplitude backoff for fixed-point OAI receiver; not a production setting.
                    cfg["ru_sdr"].update(tx_gain=-12, rx_gain=0)
                conf = self.priv/(role+".yaml")
                conf.write_text(yaml.safe_dump(cfg, sort_keys=False))
                args = ["docker", "create" if role == "cu" else "run"]
                if role == "du":
                    args.append("-d")
                args += ["--name", old.name(peer), "--network", old.NETWORK, "--ip", old.IPS[peer],
                         "--memory", "3g", "-v", str(conf)+":/tmp/ran.yaml:ro",
                         "--entrypoint", "/usr/local/bin/srs"+role, image, "-c", "/tmp/ran.yaml"]
                sh(*args)
                if role == "cu":
                    sh("docker", "network", "connect", "--ip", N3_CU, N3_NET, old.name(peer))
                    sh("docker", "start", old.name(peer))
                self.record("T4-"+peer+"-started", "PASS")
            self.wait_log("T5-real-NGSetupResponse", "cu", re.compile("Rx PDU: NGSetupResponse"), 90, ("core","cu","macro"))
            self.wait_log("T6-F1SetupRequest", "cu", re.compile("Rx PDU.*F1SetupRequest"), 90, ("core","cu","macro"))
            self.wait_log("T7-F1SetupResponse", "cu", re.compile("Tx PDU.*F1SetupResponse"), 60, ("core","cu","macro"))

        def ue(self):
            self.start_capture()
            conf = self.priv/"ue.conf"
            sim = old.SIM
            conf.write_text('uicc0 = { imsi = "'+sim["imsi"]+'"; key = "'+sim["key"]+'"; opc = "'+sim["opc"]+'"; pdu_sessions = ({ dnn = "internet"; nssai_sst = 1; nssai_sd = 0x010203; }); };\n'
                            'device = { name = "oai_zmqdevif"; };\n'
                            'zmq = ({ tx_channels = ("tcp://127.0.0.1:2001"); rx_channels = ("tcp://127.0.0.1:2000"); });\n'
                            'r = 51; numerology = 1; band = 78; C = 3489420000L; ue-scan-carrier = 1; E = 1; uecap_file = "/tmp/uecap.xml";\n')
            conf.chmod(0o600)
            sh("docker", "run", "-d", "--name", old.name("ue"), "--network", "container:"+old.name("macro"),
               "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", "--memory", "3g",
               "-v", str(conf)+":/tmp/ue.conf:ro", "-v", str(Path(a.uecap).resolve())+":/tmp/uecap.xml:ro",
               "--entrypoint", "/opt/oai-nr-ue/bin/nr-uesoftmodem", a.ue_image, "-O", "/tmp/ue.conf")
            self.record("T8-real-synthetic-UE-started", "PASS")
            self.wait_log("T9-real-NAS-RegistrationAccept", "ue", old.REG, 180, ("core","cu","macro","ue"))
            self.wait_log("T10-real-PDU-SessionEstablishmentAccept", "ue", old.PDU, 120, ("core","cu","macro","ue"))
            tun = sh("docker","exec",old.name("ue"),"ip","-o","-4","addr","show","dev","oaitun_ue1")
            if not re.search(r"\binet 10\.45\.\d+\.\d+/", tun):
                raise RuntimeError("Missing UE PDU IPv4")
            (self.out/"UE-PDU-interface.txt").write_text(tun)
            self.record("T11-UE-assigned-IP","PASS")
            self.verify_gtpu()
            self.demand("mongo","core","cu","macro","ue")
            evidence = analyze_user_plane(self.out/"gtpu.pcap", gtpu_wire.frames, old.IPS)
            if not all(evidence["G_PDU_counts"].values()):
                raise RuntimeError("Missing independent user-plane direction")
            ping = (self.out/"UE-internal-ping.txt").read_text()
            if not re.search(r"4 packets transmitted,\s*4 (?:packets )?received",ping) or "0% packet loss" not in ping:
                raise RuntimeError("Expected four ICMP echo replies")
            result = {"scenario":"oran-srsran","status":"ONE_UE_NAS_PDU_TUN_F1U_NGU_ICMP_RUNTIME_PASS",
                      "source_sha":os.getenv("GITHUB_SHA"),"ue_reference_source":"31eb466a7d598a7f0a8850b0a7405dca16290b9a",
                      "data_plane":evidence,"icmp_4_sent_4_received":True,"n3_separate_routable_endpoint":True,
                      "production_decision":"NO_GO","not_run":["E2","KPM","RC","RF hardware","Kubernetes","OSM"]}
            (self.out/"baseline-phase-receipt.json").write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps(result),flush=True)

        def run(self):
            # The base run invokes bootstrap, ran and ue with cleanup in finally.
            # Interpose only the UE stage, preserving the qualified initial setup.
            initial_ue=self.ue
            def recovery():
                initial_ue()
                (self.out/"baseline-phase-receipt.json").unlink()
                def state(peer):
                    return json.loads(sh("docker","inspect","--format","{{json .State}}",old.name(peer)))
                def cid(peer):
                    return sh("docker","inspect","--format","{{.Id}}",old.name(peer)).strip()
                peers=("cu","core","mongo")
                before={p:(cid(p),state(p)["Pid"],state(p)["StartedAt"]) for p in peers}
                old_ids={p:cid(p) for p in ("macro","ue")}
                baseline=analyze_user_plane(self.out/"gtpu.pcap",gtpu_wire.frames,old.IPS)
                for f in ("gtpu.pcap","GTPU-GPDU-evidence.json","UE-internal-ping.txt","UE-PDU-interface.txt"):
                    (self.out/f).rename(self.out/("baseline-"+f))
                began=time.monotonic()
                # UE shares DU network namespace. Stop and remove UE first.
                for p in ("ue","macro"):
                    sh("docker","stop","--time","5",old.name(p))
                    stopped=state(p)
                    if stopped["Running"] or stopped["Pid"]!=0:
                        raise RuntimeError("Process did not stop: "+p)
                    sh("docker","rm",old.name(p))
                    self.record(p+"-disposable-process-stopped","PASS")
                self.demand(*peers)
                wire=self.priv/"replacement-f1.pcap"
                with (self.priv/"replacement-f1-capture.log").open("w") as log:
                    capture=subprocess.Popen(["sudo","-n","tcpdump","-i","any","-s","0","-U","-w",str(wire),"sctp port 38472"],stdout=subprocess.DEVNULL,stderr=log)
                    try:
                        time.sleep(2)
                        if capture.poll() is not None: raise RuntimeError("F1 capture failed")
                        sh("docker","run","-d","--name",old.name("macro"),"--network",old.NETWORK,
                           "--ip",old.IPS["macro"],"--memory","3g","-v",str(self.priv/"du.yaml")+":/tmp/ran.yaml:ro",
                           "--entrypoint","/usr/local/bin/srsdu",a.du_image,"-c","/tmp/ran.yaml")
                        started=state("macro")["StartedAt"]
                        deadline=time.monotonic()+90
                        while time.monotonic()<deadline:
                            self.demand(*peers,"macro")
                            raw=sh("docker","logs","--since",started,old.name("cu"))
                            if re.search(r"Tx PDU.*F1SetupResponse",raw): break
                            time.sleep(1)
                        else: raise RuntimeError("Fresh F1 Setup Response missing")
                        time.sleep(2)
                    finally:
                        if capture.poll() is None:
                            capture.terminate()
                            try: capture.wait(timeout=8)
                            except subprocess.TimeoutExpired: capture.kill();capture.wait(timeout=5)
                def frames(msg,src,dst):
                    raw=subprocess.run(["tshark","-n","-r",str(wire),"-Y",
                        f"f1ap.{msg}_element && ip.src=={src} && ip.dst=={dst}",
                        "-T","fields","-e","frame.number"],capture_output=True,text=True,timeout=30,check=True).stdout
                    return sorted(set(map(int,raw.splitlines())))
                req=frames("F1SetupRequest",old.IPS["macro"],old.IPS["cu"])
                rsp=frames("F1SetupResponse",old.IPS["cu"],old.IPS["macro"])
                if not req or not rsp or min(req)>=min(rsp):
                    raise RuntimeError("Fresh F1AP request/response wire evidence missing")
                self.record("DU-fresh-F1-setup-wire","PASS",request_frames=req,response_frames=rsp)
                initial_ue()
                # Do not let the intermediate one-UE receipt survive a failed recovery gate.
                (self.out/"baseline-phase-receipt.json").unlink()
                after=analyze_user_plane(self.out/"gtpu.pcap",gtpu_wire.frames,old.IPS)
                if not all(after["G_PDU_counts"].values()) or any(cid(p)==old_ids[p] for p in old_ids):
                    raise RuntimeError("Fresh identity or restored user-plane evidence missing")
                for p in peers:
                    st=state(p)
                    if not st["Running"] or (cid(p),st["Pid"],st["StartedAt"])!=before[p]:
                        raise RuntimeError("Unexpected restart of "+p)
                self.demand(*peers,"macro","ue")
                receipt={"scenario":"oran-srsran","status":"SUPERVISED_DU_UE_REPLACEMENT_RUNTIME_PASS",
                    "source_sha":os.getenv("GITHUB_SHA"),"fresh_du_container":True,"fresh_ue_container":True,
                    "fresh_NAS_PDU":True,"fresh_F1_setup_request_frames":req,"fresh_F1_setup_response_frames":rsp,
                    "f1_capture_sha256":hashlib.sha256(wire.read_bytes()).hexdigest(),
                    "baseline":baseline,"restored":after,"baseline_icmp":[4,4],"restored_icmp":[4,4],
                    "core_cu_mongo_continuity":True,"experiment_seconds":round(time.monotonic()-began,2),
                    "autonomous_recovery":False,"e2_enabled":False,"production_decision":"NO_GO"}
                (self.out/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
                print(json.dumps(receipt),flush=True)
            self.ue=recovery
            return super().run()

        def cleanup(self):
            # Stop the UE sharing the DU network namespace first.
            sh("docker","rm","-f",old.name("ue"),check=False)
            try:
                super().cleanup()
            finally:
                sh("docker","network","rm",N3_NET,check=False)
    return SrsTrial(a).run()

if __name__ == "__main__":
    sys.exit(main())
