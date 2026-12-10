#!/usr/bin/env python3
"""Supervised restart of a disposable OAI UE, with independently decoded restored GTP-U."""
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
            peers=("cu","macro","core","mongo")
            previous={peer:identity(peer) for peer in peers}
            ue_before=identity("ue")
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
            result={"scenario":"oran-oai","status":"SUPERVISED_UE_RESTART_RUNTIME_PASS",
                    "source_sha":os.getenv("GITHUB_SHA"),"baseline_icmp":pre,"restored_icmp":post,
                    "fresh_ue_container":True,"fresh_NAS_PDU":True,"core_cu_du_mongo_continuity":True,
                    "baseline_gtpu_counts":baseline["G_PDU_counts"],"restored_gtpu_counts":restored["G_PDU_counts"],
                    "baseline_pcap_sha256":hashlib.sha256((self.out/"baseline-gtpu.pcap").read_bytes()).hexdigest(),
                    "restored_pcap_sha256":hashlib.sha256((self.out/"gtpu.pcap").read_bytes()).hexdigest(),
                    "experiment_seconds":round(time.monotonic()-began,2),
                    "recovery_mode":"supervised disposable UE replacement; fresh registration and PDU",
                    "autonomous_recovery":False,"production_decision":"NO_GO"}
            (self.out/"receipt.json").write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps(result),flush=True)
    return Trial(a).run()

if __name__=="__main__":
    sys.exit(main())
