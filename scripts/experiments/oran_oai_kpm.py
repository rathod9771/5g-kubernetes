#!/usr/bin/env python3
"""Real O-RAN OAI KPM indications under one active synthetic NR UE."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from oran_oai_one_ue import build
from oran_e2_wire import parse_e2_setup_sctp

RIC_IP = "172.29.76.1"

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("baseline", "rendered", "output", "cu-image", "du-image", "ue-image", "core-image", "mongo-image", "ric-binary", "xapp-kpm"):
        p.add_argument("--"+key, required=True)
    p.add_argument('--e2-role', choices=('cu','du','both'), required=True)
    a = p.parse_args()
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted":
        p.error("Disposable GitHub-hosted runner required")
    a.verify_gtpu = True
    base = build(a)
    import run_ue_registration as old
    sh0 = old.sh

    def sh(*args, **kwargs):
        # Reproduce the actual chart init-container plugin mount for both agents.
        if args[:3] == ("docker", "run", "-d") and "--name" in args and "--entrypoint" in args:
            name = args[args.index("--name")+1]
            if name in ([old.name("cu"),old.name("macro")] if a.e2_role == "both" else [old.name("cu" if a.e2_role == "cu" else "macro")]):
                role = "cu" if name == old.name("cu") else "du"
                sm = base.priv/(role+"-sm")
                sm.mkdir(mode=0o755)
                image = args[args.index("--entrypoint")+2]
                sh0("docker","run","--rm","--network","none","--entrypoint","/bin/sh",
                    "-v",str(sm)+":/sm-out",image,"-ec",
                    "cp /usr/local/lib/flexric/libkpm_sm.so /usr/local/lib/flexric/librc_sm.so /sm-out/ && chmod 755 /sm-out/*.so")
                i = args.index("--entrypoint")
                args = (*args[:i], "-v", str(sm)+":/tmp/flexric-sm-kpm-rc:ro", *args[i:])
        return sh0(*args, **kwargs)
    old.sh = sh

    class KpmTrial(type(base)):
        def bootstrap(self):
            super().bootstrap()
            self.ric_log = (self.out/"ric.log").open("w")
            self.ric = subprocess.Popen(["stdbuf","-oL","-eL",a.ric_binary,"-a",RIC_IP],stdout=self.ric_log,stderr=subprocess.STDOUT)
            self.capture_log = (self.out/"e2-capture.log").open("w")
            self.e2 = subprocess.Popen(["sudo","-n","tcpdump","-i","any","-s","0","-U","-w",str(self.out/"e2.pcap"),"sctp port 36421"],stdout=subprocess.DEVNULL,stderr=self.capture_log)
            time.sleep(3)
            self.check_ric()

        def check_ric(self):
            ric_rc = self.ric.poll()
            cap_rc = self.e2.poll()
            if ric_rc is not None or cap_rc is not None:
                raise RuntimeError(f"RIC exit={ric_rc}, capture exit={cap_rc}")

        def diagnostics(self):
            def clean(raw):
                for val in old.SIM.values():
                    raw = re.sub(re.escape(str(val)), "[SYNTH]", raw, flags=re.I)
                return raw
            for fn in ("ric.log", "e2-capture.log"):
                path = self.out/fn
                if path.exists():
                    print(fn+":\n"+clean(path.read_text(errors="replace"))[-12000:],flush=True)
            for peer in ("cu","macro"):
                raw = clean(old.sh("docker","logs",old.name(peer),check=False))
                lines = [line for line in raw.splitlines() if re.search(r"E2|KPM|RIC|assert|fatal|segmentation|subscription",line,re.I)]
                print(peer+" E2 diagnostics:\n"+"\n".join(lines[-100:])[-12000:],flush=True)
            print("RIC rc="+str(self.ric.poll())+" capture rc="+str(self.e2.poll()),flush=True)

        def ran(self):
            super().ran()
            deadline = time.monotonic()+60
            while time.monotonic()<deadline:
                self.check_ric()
                proof = {role:parse_e2_setup_sctp(self.out/"e2.pcap",old.IPS[peer],RIC_IP)
                         for role,peer in ((("cu","cu"),("du","macro")) if a.e2_role == "both" else ((a.e2_role,"cu" if a.e2_role == "cu" else "macro"),))}
                if all(v["e2_setup_requests"] and v["e2_setup_responses"] and
                       min(x["frame"] for x in v["e2_setup_requests"]) < min(x["frame"] for x in v["e2_setup_responses"])
                       for v in proof.values()):
                    self.record("E2-setup-"+a.e2_role,"PASS")
                    return
                time.sleep(2)
            raise RuntimeError("Missing selected role E2 Setup request/response")

        def ue(self):
            super().ue()
            self.check_ric()
            ping = subprocess.Popen(["docker","exec",old.name("ue"),"ping","-I","oaitun_ue1","-c","48","-i","0.5","-W","2","10.45.0.1"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
            try:
                env = dict(os.environ,XAPP_DURATION="30")
                x = subprocess.run(["stdbuf","-oL","-eL",a.xapp_kpm,"-a",RIC_IP],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=85,env=env)
            finally:
                try:
                    traffic,_ = ping.communicate(timeout=40)
                except subprocess.TimeoutExpired:
                    ping.kill()
                    traffic,_ = ping.communicate(timeout=8)
            logs = x.stdout
            for val in old.SIM.values():
                logs = re.sub(re.escape(val),"[SYNTH]",logs,flags=re.I)
            print("KPM xApp bounded diagnostics:\n"+logs[-12000:],flush=True)
            subs = logs.count("Successfully subscribed to RAN_FUNC_ID 2")
            inds = len(re.findall(r"\bKPM ind_msg latency\s*=\s*\d+",logs,re.I))
            self.diagnostics()
            self.check_ric()
            self.demand("core","cu","macro","ue")
            match = re.search(r"48 packets transmitted,\s*(\d+) (?:packets )?received",traffic)
            required_subs = 3 if a.e2_role == "both" else 1
            if x.returncode or subs < required_subs or inds < 3 or not match or int(match.group(1)) != 48:
                raise RuntimeError(f"KPM gate failed: xApp={x.returncode}, subscriptions={subs}, indications={inds}, traffic={traffic[-500:]}")
            self.record("KPM-live-UE-indications","PASS",subscriptions=subs,indications=inds)
            result = {"scenario":"oran-oai","status":"KPM_LIVE_UE_INDICATIONS_PASS",
                      "source_sha":os.getenv("GITHUB_SHA"),"ue_count":1,
                      "e2_role":a.e2_role,"e2_setup_selected_role":True,"ric_e2ap_version":"V3","ric_kpm_version":"V3.00","kpm_subscription_responses":subs,
                      "kpm_indication_callbacks":inds,"active_ping_replies":int(match.group(1)),
                      "scope":"one synthetic UE with real PDU and bidirectional GTP-U, KPM callbacks; aggregate count when both nodes enabled",
                      "not_run":["RC control effect","all measurement types","Kubernetes","OSM"],"production_decision":"NO_GO"}
            (self.out/"kpm-receipt.json").write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps(result),flush=True)

        def cleanup(self):
            for name in ("ric","e2"):
                proc=getattr(self,name,None)
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                    try: proc.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        proc.kill();proc.wait(timeout=5)
            for name in ("ric_log","capture_log"):
                f=getattr(self,name,None)
                if f is not None: f.close()
            super().cleanup()

    # The prototype and actual instance share the same runner-local directory.
    return KpmTrial(a).run()

if __name__=="__main__":
    sys.exit(main())
