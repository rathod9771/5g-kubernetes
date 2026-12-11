#!/usr/bin/env python3
"""Supervised OAI CU, DU and UE replacement, preserving core and fresh wire setup."""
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
            peers=("core","mongo")
            previous={peer:identity(peer) for peer in peers}
            ue_before=identity("ue")
            original_ran_ids={p:old.sh("docker","inspect","--format","{{.Id}}",old.name(p)).strip() for p in ("cu","macro")}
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
            for p in ("macro","cu"):
                old.sh("docker","stop","--time","5",old.name(p))
                stopped=identity(p)
                if stopped["Running"] or stopped["Pid"]!=0: raise RuntimeError("RAN process did not stop")
                old.sh("docker","rm",old.name(p))
                self.record(p+"-disposable-process-stopped","PASS")
            self.demand(*peers)
            wire=self.priv/"replacement-ng-f1.pcap"
            with (self.priv/"replacement-ng-f1-capture.log").open("w") as log:
                capture=subprocess.Popen(["sudo","-n","tcpdump","-i","any","-s","0","-U","-w",str(wire),
                                          "sctp port 38412 or sctp port 38472"],stdout=subprocess.DEVNULL,stderr=log)
                try:
                    time.sleep(2)
                    if capture.poll() is not None: raise RuntimeError("Setup packet capture failed")
                    self.ran()
                    for p in ("cu","macro"):
                        if old.sh("docker","inspect","--format","{{.Id}}",old.name(p)).strip()==original_ran_ids[p]:
                            raise RuntimeError("Fresh RAN identity missing")
                    time.sleep(2)
                finally:
                    if capture.poll() is None:
                        capture.terminate()
                        try: capture.wait(timeout=8)
                        except subprocess.TimeoutExpired: capture.kill();capture.wait(timeout=5)
            wire_frames={}
            for proto,request,response,src,dst in (
                    ("ngap","NGSetupRequest","NGSetupResponse","cu","core"),
                    ("f1ap","F1SetupRequest","F1SetupResponse","macro","cu")):
                def frames(msg,sp,dp):
                    out=subprocess.run(["tshark","-n","-r",str(wire),"-Y",
                       f"{proto}.{msg}_element && ip.src=={old.IPS[sp]} && ip.dst=={old.IPS[dp]}",
                       "-T","fields","-e","frame.number"],capture_output=True,text=True,timeout=30,check=True).stdout
                    return sorted(set(map(int,out.splitlines())))
                req=frames(request,src,dst)
                rsp=frames(response,dst,src)
                if not req or not rsp or min(req)>=min(rsp):
                    raise RuntimeError("Missing ordered fresh setup: "+proto)
                wire_frames[proto]={"request":req,"response":rsp}
            self.record("CU-DU-fresh-NG-F1-wire","PASS",wire_frames=wire_frames)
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
            self.demand(*peers,"cu","macro","ue")
            result={"scenario":"oran-oai","status":"SUPERVISED_CU_DU_UE_REPLACEMENT_RUNTIME_PASS",
                    "source_sha":os.getenv("GITHUB_SHA"),"baseline_icmp":pre,"restored_icmp":post,
                    "fresh_ue_container":True,"fresh_CU_DU_containers":True,"fresh_NAS_PDU":True,"core_mongo_continuity":True,
                    "fresh_setup_wire":wire_frames,"setup_capture_sha256":hashlib.sha256(wire.read_bytes()).hexdigest(),
                    "baseline_gtpu_counts":baseline["G_PDU_counts"],"restored_gtpu_counts":restored["G_PDU_counts"],
                    "baseline_pcap_sha256":hashlib.sha256((self.out/"baseline-gtpu.pcap").read_bytes()).hexdigest(),
                    "restored_pcap_sha256":hashlib.sha256((self.out/"gtpu.pcap").read_bytes()).hexdigest(),
                    "experiment_seconds":round(time.monotonic()-began,2),
                    "recovery_mode":"supervised CU, DU and UE replacement; fresh NGAP, F1AP, registration and PDU",
                    "autonomous_recovery":False,"production_decision":"NO_GO"}
            (self.out/"receipt.json").write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps(result),flush=True)
    return Trial(a).run()

if __name__=="__main__":
    sys.exit(main())
