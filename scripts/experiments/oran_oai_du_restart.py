#!/usr/bin/env python3
"""Supervised OAI DU and UE replacement; fresh F1 Setup and NAS/PDU evidence."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from oran_oai_one_ue import build

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("baseline","rendered","output","cu-image","du-image","ue-image","core-image","mongo-image"):
        p.add_argument("--"+k,required=True)
    a=p.parse_args()
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        p.error("Disposable GitHub-hosted runner required")
    a.verify_gtpu=True
    base=build(a)
    import run_ue_registration as old
    def identity(peer):
        return json.loads(old.sh("docker","inspect","--format","{{json .State}}",old.name(peer)))
    def ping_counts(raw):
        m=re.search(r"(\d+) packets transmitted,\s*(\d+) (?:packets )?received",raw)
        if not m: raise RuntimeError("ICMP statistics missing")
        return tuple(map(int,m.groups()))
    class Trial(type(base)):
        def ue(self):
            super().ue()
            peers=("cu","core","mongo")
            previous={peer:identity(peer) for peer in peers}
            ue_before=identity("ue")
            du_before=identity("macro")
            old_du=old.sh("docker","inspect","--format","{{.Id}}",old.name("macro")).strip()
            baseline=json.loads((self.out/"GTPU-GPDU-evidence.json").read_text())
            pre=ping_counts((self.out/"UE-internal-ping.txt").read_text())
            if pre!=(4,4) or not all(baseline["G_PDU_counts"].values()):
                raise RuntimeError("Invalid baseline")
            for f in ("gtpu.pcap","GTPU-GPDU-evidence.json","UE-internal-ping.txt","UE-PDU-interface.txt"):
                (self.out/f).rename(self.out/("baseline-"+f))
            began=time.monotonic()
            old.sh("docker","stop","--time","5",old.name("ue"))
            stopped=identity("ue")
            if stopped["Running"] or stopped["Pid"]!=0:
                raise RuntimeError("UE process did not stop")
            self.record("UE-disposable-process-stopped","PASS")
            self.demand(*peers)
            # Remove old disposable container so registration proof cannot match stale logs.
            old_id=old.sh("docker","inspect","--format","{{.Id}}",old.name("ue")).strip()
            old.sh("docker","rm",old.name("ue"))
            old.sh("docker","stop","--time","5",old.name("macro"))
            stopped_du=identity("macro")
            if stopped_du["Running"] or stopped_du["Pid"]!=0:
                raise RuntimeError("DU process did not stop")
            old.sh("docker","rm",old.name("macro"))
            self.demand(*peers)
            self.record("DU-disposable-process-stopped","PASS")
            wire=self.priv/"replacement-f1.pcap"
            with (self.priv/"replacement-f1-capture.log").open("w") as log:
                capture=subprocess.Popen(["sudo","-n","tcpdump","-i","any","-s","0","-U","-w",str(wire),"sctp port 38472"],
                                         stdout=subprocess.DEVNULL,stderr=log)
                try:
                    time.sleep(2)
                    if capture.poll() is not None: raise RuntimeError("F1 capture failed")
                    old.sh("docker","run","-d","--name",old.name("macro"),
                           "--network",old.NETWORK,"--ip",old.IPS["macro"],"--cpus","1.5","--memory","3g",
                           "-v",str(self.priv/"macro.conf")+":/opt/oai-gnb/etc/gnb.conf:ro",
                           "--entrypoint","/opt/oai-gnb/bin/nr-softmodem",a.du_image,
                           "-O","/opt/oai-gnb/etc/gnb.conf","--rfsim")
                    du_after=identity("macro")
                    new_du=old.sh("docker","inspect","--format","{{.Id}}",old.name("macro")).strip()
                    if old_du==new_du or not du_after["Running"] or du_before["StartedAt"]==du_after["StartedAt"]:
                        raise RuntimeError("Fresh DU identity not established")
                    # Use CU log since replacement started, not stale F1 Setup from baseline.
                    deadline=time.monotonic()+90
                    while time.monotonic()<deadline:
                        self.demand(*peers,"macro")
                        raw=old.sh("docker","logs","--since",du_after["StartedAt"],old.name("cu"))
                        if re.search(r"DU 3584 .*sending F1 Setup Response",raw,re.I): break
                        time.sleep(1)
                    else: raise RuntimeError("Fresh CU F1 Setup Response not observed")
                    time.sleep(2)
                finally:
                    if capture.poll() is None:
                        capture.terminate()
                        try: capture.wait(timeout=8)
                        except subprocess.TimeoutExpired: capture.kill(); capture.wait(timeout=5)
            def frames(msg,src,dst):
                return [int(x) for x in old.sh("tshark","-n","-r",str(wire),"-Y",
                         f"f1ap.{msg}_element && ip.src=={src} && ip.dst=={dst}",
                         "-T","fields","-e","frame.number").splitlines() if x.isdecimal()]
            req=frames("F1SetupRequest",old.IPS["macro"],old.IPS["cu"])
            rsp=frames("F1SetupResponse",old.IPS["cu"],old.IPS["macro"])
            if not req or not rsp or min(req)>=min(rsp):
                raise RuntimeError("Missing ordered replacement F1AP wire exchange")
            f1_hash=hashlib.sha256(wire.read_bytes()).hexdigest()
            self.record("DU-fresh-F1-setup-wire","PASS",request_frames=req,response_frames=rsp)
            super().ue()
            new_id=old.sh("docker","inspect","--format","{{.Id}}",old.name("ue")).strip()
            new=identity("ue")
            if old_id==new_id or not new["Running"] or new["StartedAt"]==ue_before["StartedAt"]:
                raise RuntimeError("Fresh UE identity not established")
            restored=json.loads((self.out/"GTPU-GPDU-evidence.json").read_text())
            post=ping_counts((self.out/"UE-internal-ping.txt").read_text())
            if post!=(4,4) or not all(restored["G_PDU_counts"].values()):
                raise RuntimeError("Restored traffic evidence missing")
            for peer in peers:
                now=identity(peer)
                if not now["Running"] or now["Pid"]!=previous[peer]["Pid"] or now["StartedAt"]!=previous[peer]["StartedAt"]:
                    raise RuntimeError("Unexpected restart of "+peer)
            self.demand(*peers,"ue")
            result={"scenario":"oran-oai","status":"SUPERVISED_DU_UE_REPLACEMENT_RUNTIME_PASS",
                    "source_sha":os.getenv("GITHUB_SHA"),"baseline_icmp":pre,"restored_icmp":post,
                    "fresh_ue_container":True,"fresh_du_container":True,"fresh_NAS_PDU":True,"core_cu_mongo_continuity":True,
                    "fresh_F1_setup_request_frames":req,"fresh_F1_setup_response_frames":rsp,"f1_capture_sha256":f1_hash,
                    "baseline_gtpu_counts":baseline["G_PDU_counts"],"restored_gtpu_counts":restored["G_PDU_counts"],
                    "baseline_pcap_sha256":hashlib.sha256((self.out/"baseline-gtpu.pcap").read_bytes()).hexdigest(),
                    "restored_pcap_sha256":hashlib.sha256((self.out/"gtpu.pcap").read_bytes()).hexdigest(),
                    "experiment_seconds":round(time.monotonic()-began,2),
                    "recovery_mode":"supervised disposable DU and UE replacement; fresh F1 Setup, registration and PDU",
                    "autonomous_recovery":False,"production_decision":"NO_GO"}
            (self.out/"receipt.json").write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps(result),flush=True)
    return Trial(a).run()

if __name__=="__main__":
    sys.exit(main())
