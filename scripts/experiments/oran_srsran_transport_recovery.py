#!/usr/bin/env python3
"""Sequential isolated srsRAN N3 and F1-U uplink impairment and rollback."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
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
    old.NETWORK = "oran-srsran-recovery"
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
            def identity(peer):
                return sh("docker","inspect","--format","{{.Id}} {{.State.Pid}} {{.RestartCount}}",old.name(peer)).strip()
            peers=("mongo","core","cu","macro","ue")
            ids={peer:identity(peer) for peer in peers}
            def ping_counts(raw):
                m=re.search(r"(\d+) packets transmitted,\s*(\d+) (?:packets )?received",raw)
                if not m: raise RuntimeError("Missing ICMP statistics")
                return tuple(map(int,m.groups()))
            host_ns=sh("sudo","-n","stat","-Lc","%i","/proc/1/ns/net").strip()
            receipts=[]
            current=evidence
            for label,peer,src,dst in (
                    ("N3","core",N3_CU,N3_CORE),
                    ("F1U","cu",old.IPS["macro"],old.IPS["cu"])):
                pid=int(ids[peer].split()[1])
                if pid<=1: raise RuntimeError("Invalid container PID")
                target=f"/proc/{pid}/ns/net"
                ns=sh("sudo","-n","stat","-Lc","%i",target).strip()
                if not ns.isdecimal() or not host_ns.isdecimal() or ns==host_ns:
                    raise RuntimeError("Namespace is not isolated")
                def firewall(*args):
                    if identity(peer)!=ids[peer]:
                        raise RuntimeError("Container identity changed")
                    return sh("sudo","-n","nsenter","--net="+target,"/bin/sh","-ec",
                              'expected="$1"; shift; test "$(stat -Lc %i /proc/self/ns/net)" = "$expected"; exec iptables -w 5 "$@"',
                              "sh",ns,*args)
                pre=ping_counts((self.out/"UE-internal-ping.txt").read_text())
                if pre!=(4,4): raise RuntimeError("Baseline ICMP not loss-free")
                for f in ("gtpu.pcap","GTPU-GPDU-evidence.json","UE-internal-ping.txt"):
                    (self.out/f).rename(self.out/(label+"-baseline-"+f))
                marker="oran-ci-"+label.lower()+"-test"
                # Both srsRAN interfaces use UDP/2152, but distinct peer addresses.
                rule=["-s",src,"-d",dst,"-p","udp","--dport","2152","-m","comment","--comment",marker,"-j","DROP"]
                installed=False
                began=time.monotonic()
                try:
                    firewall("-I","INPUT","1",*rule)
                    installed=True
                    firewall("-C","INPUT",*rule)
                    raw=sh("docker","exec",old.name("ue"),"ping","-I","oaitun_ue1","-c","4","-W","2","10.45.0.1",check=False,timeout=40)
                    bad=ping_counts(raw)
                    rows=[l for l in firewall("-L","INPUT","-n","-v","-x").splitlines() if marker in l]
                    if len(rows)!=1 or int(rows[0].split()[0])<4 or bad!=(4,0):
                        raise RuntimeError(label+" impairment not independently confirmed")
                    dropped=int(rows[0].split()[0])
                    self.record(label+"-uplink-impairment","PASS",icmp=bad,dropped_packets=dropped)
                finally:
                    if installed:
                        firewall("-D","INPUT",*rule)
                        if marker in firewall("-S","INPUT"):
                            raise RuntimeError(label+" rollback failed")
                self.start_capture()
                self.verify_gtpu()
                post=ping_counts((self.out/"UE-internal-ping.txt").read_text())
                after=analyze_user_plane(self.out/"gtpu.pcap",gtpu_wire.frames,old.IPS)
                if post!=(4,4) or not all(after["G_PDU_counts"].values()):
                    raise RuntimeError(label+" restoration evidence missing")
                if {p:identity(p) for p in peers}!=ids:
                    raise RuntimeError("Unexpected process/container restart")
                self.demand(*peers)
                receipts.append({"interface":label,"baseline_icmp":pre,"impaired_icmp":bad,
                    "restored_icmp":post,"drop_rule_packets":dropped,"baseline":current,"restored":after,
                    "same_teids":current["TEIDs"]==after["TEIDs"],"rollback_verified":True,
                    "experiment_seconds":round(time.monotonic()-began,2)})
                self.record(label+"-restored-user-plane","PASS")
                current=after
            result={"scenario":"oran-srsran","status":"N3_F1U_IMPAIRMENT_ROLLBACK_RUNTIME_PASS",
                    "source_sha":os.getenv("GITHUB_SHA"),"experiments":receipts,
                    "same_container_processes":True,"recovery_mode":"supervised temporary rule removal",
                    "e2_enabled":False,"autonomous_recovery":False,"production_decision":"NO_GO"}
            (self.out/"receipt.json").write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps(result),flush=True)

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
