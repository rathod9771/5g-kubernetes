#!/usr/bin/env python3
"""Isolated F1-U uplink impairment and rollback; no autonomous repair claim."""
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

def ping_counts(raw):
    m = re.search(r"(\d+) packets transmitted,\s*(\d+) (?:packets )?received", raw)
    if not m:
        raise RuntimeError("No actual ICMP statistics")
    return tuple(map(int,m.groups()))

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for k in ("baseline","rendered","output","cu-image","du-image","ue-image","core-image","mongo-image"):
        p.add_argument("--"+k,required=True)
    a=p.parse_args()
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        p.error("Disposable GitHub-hosted runner required")
    a.verify_gtpu=True
    base=build(a)
    import run_ue_registration as old
    import gtpu_wire

    class Recovery(type(base)):
        def ue(self):
            super().ue()
            ids = {peer: old.sh("docker","inspect","--format","{{.Id}} {{.State.Pid}} {{.RestartCount}}",old.name(peer)).strip()
                   for peer in ("cu","macro","core","ue")}
            pid=int(ids["cu"].split()[1])
            if pid <= 1:
                raise RuntimeError("Invalid core container PID")
            target=f"/proc/{pid}/ns/net"
            # Privileged namespace inspection is required for root-owned containers.
            ns=old.sh("sudo","-n","stat","-Lc","%i",target).strip()
            host_ns=old.sh("sudo","-n","stat","-Lc","%i","/proc/1/ns/net").strip()
            if not ns.isdecimal() or not host_ns.isdecimal() or ns==host_ns:
                raise RuntimeError("Core namespace not isolated")
            def firewall(*args):
                live=old.sh("docker","inspect","--format","{{.Id}} {{.State.Pid}} {{.RestartCount}}",old.name("cu")).strip()
                if live!=ids["cu"]:
                    raise RuntimeError("Core container identity changed")
                return old.sh("sudo","-n","nsenter","--net="+target,"/bin/sh","-ec",
                              'expected="$1"; shift; test "$(stat -Lc %i /proc/self/ns/net)" = "$expected"; exec iptables -w 5 "$@"',
                              "sh",ns,*args)
            def ping():
                raw=old.sh("docker","exec",old.name("ue"),"ping","-I","oaitun_ue1","-c","4","-W","2","10.45.0.1",check=False,timeout=40)
                print(raw[-2000:],flush=True)
                return ping_counts(raw)
            pre=ping_counts((self.out/"UE-internal-ping.txt").read_text())
            if pre!=(4,4): raise RuntimeError("Baseline ICMP failed")
            baseline=json.loads((self.out/"GTPU-GPDU-evidence.json").read_text())
            # Preserve the original proof; subsequent capture uses the original filenames.
            for f in ("gtpu.pcap","GTPU-GPDU-evidence.json","UE-internal-ping.txt"):
                (self.out/f).rename(self.out/("baseline-"+f))
            rule=["-s",old.IPS["macro"],"-d",old.IPS["cu"],"-p","udp","--dport","38472","-m","comment","--comment","oran-ci-f1u-test","-j","DROP"]
            installed=False
            began=time.monotonic()
            try:
                firewall("-I","INPUT","1",*rule)
                installed=True
                firewall("-C","INPUT",*rule)
                bad=ping()
                counters=firewall("-L","INPUT","-n","-v","-x")
                rows=[l for l in counters.splitlines() if "oran-ci-f1u-test" in l]
                if len(rows)!=1 or int(rows[0].split()[0])<4:
                    raise RuntimeError("F1-U rule did not observe at least four packets")
                dropped=int(rows[0].split()[0])
                if bad!=(4,0):
                    raise RuntimeError("Expected 4 sent/0 received during controlled impairment")
                self.record("F1-U-uplink-impairment","PASS",icmp=bad,dropped_packets=dropped)
            finally:
                if installed:
                    firewall("-D","INPUT",*rule)
                    if "oran-ci-f1u-test" in firewall("-S","INPUT"):
                        raise RuntimeError("F1-U impairment rollback failed")
            self.start_capture()
            self.verify_gtpu()
            post=ping_counts((self.out/"UE-internal-ping.txt").read_text())
            after=json.loads((self.out/"GTPU-GPDU-evidence.json").read_text())
            if post!=(4,4) or not all(after["G_PDU_counts"].values()):
                raise RuntimeError("Restoration evidence incomplete")
            now={peer:old.sh("docker","inspect","--format","{{.Id}} {{.State.Pid}} {{.RestartCount}}",old.name(peer)).strip()
                 for peer in ids}
            if now!=ids: raise RuntimeError("Unexpected RAN, core or UE process/container restart")
            self.demand("mongo","core","cu","macro","ue")
            result={"scenario":"oran-oai","status":"F1U_IMPAIRMENT_ROLLBACK_RUNTIME_PASS","source_sha":os.getenv("GITHUB_SHA"),
                    "baseline_icmp":pre,"impaired_icmp":bad,"restored_icmp":post,"drop_rule_packets":dropped,
                    "baseline_gtpu_counts":baseline["G_PDU_counts"],"restored_gtpu_counts":after["G_PDU_counts"],
                    "baseline_capture_sha256":hashlib.sha256((self.out/"baseline-gtpu.pcap").read_bytes()).hexdigest(),
                    "restored_capture_sha256":hashlib.sha256((self.out/"gtpu.pcap").read_bytes()).hexdigest(),
                    "same_container_processes":True,"rollback_verified":True,"experiment_seconds":round(time.monotonic()-began,2),
                    "recovery_mode":"test-supervisor removes temporary F1-U input rule","e2_enabled":False,
                    "autonomous_recovery":False,"production_decision":"NO_GO"}
            self.record("F1-U-restored-user-plane","PASS")
            (self.out/"receipt.json").write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps(result),flush=True)
    return Recovery(a).run()

if __name__=="__main__":
    sys.exit(main())
