#!/usr/bin/env python3
"""Isolated live srsRAN DU KPM with OAI ZMQ NR UE, E2AP V3 and KPM V3.00."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import sys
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
    for key in ("baseline", "rendered", "output", "cu-image", "du-image", "ue-image", "core-image", "mongo-image", "uecap", "ric-binary", "xapp-kpm"):
        p.add_argument("--" + key, required=True)
    a = p.parse_args()
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted":
        p.error("Disposable GitHub-hosted runner only")
    a.verify_gtpu = True
    prototype = build_common(a)
    import run_ue_registration as old
    import gtpu_wire
    old.NETWORK = "oran-srsran-kpm"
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
            self.ric_log = (self.out/"ric.log").open("w")
            self.ric = subprocess.Popen(["stdbuf","-oL","-eL",a.ric_binary,"-a","172.29.76.1"],
                                        stdout=self.ric_log,stderr=subprocess.STDOUT)
            self.e2_log = (self.out/"e2-capture.log").open("w")
            self.e2 = subprocess.Popen(["sudo","-n","tcpdump","-i","any","-s","0","-U",
                                        "-w",str(self.out/"e2.pcap"),"sctp port 36421"],
                                       stdout=subprocess.DEVNULL,stderr=self.e2_log)
            time.sleep(3)
            self.check_ric()

        def check_ric(self):
            if self.ric.poll() is not None or self.e2.poll() is not None:
                raise RuntimeError(f"RIC exit={self.ric.poll()} capture exit={self.e2.poll()}")

        def e2_frames(self, message, direction):
            src, dst = (old.IPS["macro"],"172.29.76.1") if direction=="up" else ("172.29.76.1",old.IPS["macro"])
            filt = f"e2ap.{message}_element && ip.src == {src} && ip.dst == {dst}"
            result = subprocess.run(["tshark","-n","-r",str(self.out/"e2.pcap"),"-d","sctp.port==36421,e2ap",
                                     "-Y",filt,"-T","fields","-e","frame.number"],capture_output=True,text=True,timeout=30)
            if result.returncode:
                raise RuntimeError("E2 dissector failed: "+result.stderr[-1000:])
            return sorted(set(map(int,result.stdout.splitlines())))

        def ran(self):
            for role, peer, image in (("cu", "cu", a.cu_image), ("du", "macro", a.du_image)):
                doc = Path(a.rendered)/(role+".yaml")
                name = "srsran-"+role
                dep = old.configmap(doc, "Deployment", name)
                if dep["metadata"]["labels"]["ran-type"] != "oran":
                    raise RuntimeError("Wrong O-RAN chart")
                raw = old.configmap(doc, "ConfigMap", name+"-config")["data"][role+".yml"]
                cfg = yaml.safe_load(raw.replace("POD_IP", old.IPS[peer]).replace("AMF_IP", old.IPS["core"]).replace("CU_IP", old.IPS["cu"]))
                if role == "du":
                    e2=cfg.get("e2",{})
                    if not e2.get("enable_du_e2") or e2.get("addr")!="172.29.76.1" or not e2.get("e2sm_kpm_enabled") or e2.get("e2sm_rc_enabled"):
                        raise RuntimeError("DU E2 KPM profile invalid")
                elif "e2" in cfg:
                    raise RuntimeError("CU E2 is deliberately disabled for this DU-only qualification")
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
            self.wait_log("E2-DU-setup", "macro", re.compile("E2 Setup procedure successful"), 60, ("core","cu","macro"))
            self.check_ric()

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
            traffic = subprocess.Popen(["docker","exec",old.name("ue"),"ping","-I","oaitun_ue1","-c","48","-i","0.5","-W","2","10.45.0.1"],
                                       stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
            try:
                x = subprocess.run(["stdbuf","-oL","-eL","gdb","--batch","--return-child-result","-ex","set pagination off","-ex","run","-ex","thread apply all bt","--args",a.xapp_kpm,"-a","172.29.76.1"],
                                   stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=85,
                                   env=dict(os.environ,XAPP_DURATION="30"))
            finally:
                try: ping_live,_=traffic.communicate(timeout=40)
                except subprocess.TimeoutExpired:
                    traffic.kill()
                    ping_live,_=traffic.communicate(timeout=8)
            def clean(raw):
                for value in old.SIM.values():
                    raw=re.sub(re.escape(str(value)),"[SYNTH]",raw,flags=re.I)
                return raw
            print("KPM xApp diagnostics:\n"+clean(x.stdout)[-14000:],flush=True)
            print("RIC diagnostics:\n"+clean((self.out/"ric.log").read_text(errors="replace"))[-10000:],flush=True)
            du_log=old.sh("docker","logs",old.name("macro"),check=False)
            print("DU E2 diagnostics:\n"+clean("\n".join(l for l in du_log.splitlines() if re.search(r"E2|KPM|subscription|assert",l,re.I)))[-10000:],flush=True)
            self.check_ric()
            subs=x.stdout.count("Successfully subscribed to RAN_FUNC_ID 2")
            indications=len(re.findall(r"\bKPM ind_msg latency\s*=\s*\d+",x.stdout,re.I))
            deletes=x.stdout.count("E42 SUBSCRIPTION DELETE RESPONSE rx")
            selected=x.stdout.count("KPM_SELECTED_REPORT_STYLE_1")
            skipped=x.stdout.count("KPM_SKIP_REPORT_STYLE_ENUM")
            numeric=len(re.findall(r"^KPM_NUMERIC_VALUE ",x.stdout,re.M))
            missing=len(re.findall(r"^KPM_MISSING_VALUE ",x.stdout,re.M))
            self.demand("core","cu","macro","ue")
            req=self.e2_frames("E2setupRequest","up")
            rsp=self.e2_frames("E2setupResponse","down")
            ind=self.e2_frames("RICindication","up")
            srsp=self.e2_frames("RICsubscriptionResponse","up")
            drsp=self.e2_frames("RICsubscriptionDeleteResponse","up")
            if not req or not rsp or min(req)>=min(rsp):
                raise RuntimeError("Missing ordered DU E2 Setup wire proof")
            if x.returncode or selected!=1 or subs!=1 or indications<3 or deletes<subs or numeric<1 or len(ind)<3 or not srsp or not drsp:
                raise RuntimeError(f"DU KPM acceptance failed: xApp={x.returncode}, subscriptions={subs}, indications={indications}, deletes={deletes}, numeric={numeric}, missing={missing}, wire={len(ind)}")
            if not re.search(r"48 packets transmitted,\s*48 (?:packets )?received",ping_live):
                raise RuntimeError("Expected loss-free active UE during KPM")
            result={"scenario":"oran-srsran","status":"DU_KPM_LIVE_UE_PASS","source_sha":os.getenv("GITHUB_SHA"),
                    "data_plane":evidence,"e2_setup_frames":{"request":req,"response":rsp},
                    "report_style":1,"unsupported_or_unselected_styles_skipped":skipped,"subscriptions":subs,"decoded_kpm_callbacks":indications,"numeric_measurement_records":numeric,"missing_measurement_records":missing,"subscription_deletions":deletes,
                    "wire_indication_frames":len(ind),"active_ping_replies":48,"e2ap_version":"V3","kpm_version":"V3.00",
                    "not_run":["CU-CP KPM metrics","CU-UP KPM","RC","RF hardware","Kubernetes","OSM"],"production_decision":"NO_GO"}
            (self.out/"receipt.json").write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps(result),flush=True)

        def cleanup(self):
            for attr in ("ric","e2"):
                proc=getattr(self,attr,None)
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                    try: proc.wait(timeout=8)
                    except subprocess.TimeoutExpired: proc.kill();proc.wait(timeout=5)
            for attr in ("ric_log","e2_log"):
                log=getattr(self,attr,None)
                if log is not None: log.close()
            # Stop the UE sharing the DU network namespace first.
            sh("docker","rm","-f",old.name("ue"),check=False)
            try:
                super().cleanup()
            finally:
                sh("docker","network","rm",N3_NET,check=False)
    return SrsTrial(a).run()

if __name__ == "__main__":
    sys.exit(main())
