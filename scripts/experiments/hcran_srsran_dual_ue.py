#!/usr/bin/env python3
"""H-CRAN: one CU, 20 MHz macro and 10 MHz small DU, two ZMQ NR UEs."""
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
import xml.etree.ElementTree as ET
from cloudran_oai_one_ue import build as build_common

N3_NET = "hcran-srsran-ue-n3"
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

def small_ue_capability(source, destination):
    """Adapt only the 30 kHz/20 MHz feature-set pair to the 10 MHz trial.

    OAI handle_mac_uecap_info uses matching SCS and channel bandwidth.
    Preserve feature-set indices and all other fields. Do not change the
    binary or bypass its PDSCH/TBS-LBRM assertion.
    """
    tree = ET.parse(source)
    root = tree.getroot()
    for direction, suffix in (("Downlink", "DL"), ("Uplink", "UL")):
        entries = root.findall(".//FeatureSet"+direction+"PerCC")
        matching = []
        for index, entry in enumerate(entries, 1):
            scs = entry.find("supportedSubcarrierSpacing"+suffix)
            band = entry.find("supportedBandwidth"+suffix+"/fr1")
            if scs is None or band is None or scs.find("kHz30") is None:
                continue
            if band.find("mhz10") is not None:
                raise RuntimeError("Unexpected existing 10 MHz capability")
            if band.find("mhz20") is not None:
                matching.append((index, band.find("mhz20")))
        if len(matching) != 1 or matching[0][0] != 7:
            raise RuntimeError("Pinned 30 kHz capability feature-set identity drift")
        matching[0][1].tag = "mhz10"
    tree.write(destination, encoding="UTF-8", xml_declaration=True)
    destination.chmod(0o644)
    return hashlib.sha256(destination.read_bytes()).hexdigest()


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
    old.NETWORK = "hcran-srsran-ue"
    old.IPS["small"] = "172.29.76.31"
    from pymongo import MongoClient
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
            peers = (("cu", "cu", a.cu_image),
                     ("macro", "du", a.du_image), ("small", "du", a.du_image))
            radio = {"macro": (100, 101, 1, 20, 23.04), "small": (101, 102, 2, 10, 15.36)}
            for peer, role, image in peers:
                doc = Path(a.rendered)/(peer+".yaml")
                name = "hcran-srsran-"+peer
                dep = old.configmap(doc, "Deployment", name)
                if dep["metadata"]["labels"]["ran-type"] != "hcran":
                    raise RuntimeError("Wrong H-CRAN chart")
                raw = old.configmap(doc, "ConfigMap", name+"-config")["data"][role+".yml"]
                cfg = yaml.safe_load(raw.replace("POD_IP", old.IPS[peer]).replace("AMF_IP", old.IPS["core"]).replace("CU_IP", old.IPS["cu"]))
                if "e2" in cfg:
                    raise RuntimeError("RIC/E2 outside H-CRAN scope")
                if cfg.get("gnb_id") != 3585:
                    raise RuntimeError("Unexpected H-CRAN gNB identity")
                cfg["log"].update(filename="stdout", all_level="info")
                if role == "cu":
                    if cfg["cu_cp"]["max_nof_dus"] != 2:
                        raise RuntimeError("Two-DU CU capacity required")
                    cfg["cu_up"]["ngu"] = {"socket": [{"bind_addr": N3_CU}]}
                else:
                    du_id, pci, sector, bw, sample_rate = radio[peer]
                    cell = cfg["cell_cfg"]
                    if (cfg["gnb_du_id"], cell["pci"], cell["sector_id"],
                        cell["band"], cell["common_scs"], cell["channel_bandwidth_MHz"],
                        cell["dl_arfcn"]) != (du_id, pci, sector, 78, 30, bw, 632628):
                        raise RuntimeError("Canonical H-CRAN cell identity drift: "+peer)
                    # Test-only radio overlay: match OAI UE sampling and capabilities.
                    # Run 48734143440: B4 PRACH rejects 11.52 Msps. The pinned
                    # OAI nr_common.c mu=1, 24-RB case supports 15.36 Msps
                    # with threequarter_fs disabled. Macro retains 23.04 Msps.
                    # Retain heterogeneous 20/10 MHz bandwidths and distinct identities.
                    cell["csi"] = {"csi_rs_enabled": False}
                    cell["pucch"] = {"pucch_set1_format": 2, "f2_or_f3_or_f4_nof_cell_res_csi": 0}
                    if peer == "small":
                        # Run 48737803213: 8 PUCCH PRBs fit the aggregate
                        # limit but leave insufficient contiguous spectrum for
                        # 12-PRB B4 PRACH and its three-PRB guardbands.
                        # The pinned validator/resource generator uses two F1
                        # cyclic shifts, F2 one RB and seven F2 blocks/slot.
                        # With 4 HARQ resources, 1 set, 2 SR, no CSI, no hopping:
                        # F1=ceil((4+2)/2)=3, F2=ceil(4/7)=1; total 4 PRBs.
                        # 24-4-2*3=14 PRBs remain for 12-PRB PRACH.
                        # Let the original resource generator choose PRACH start.
                        cell["pucch"].update(nof_ue_res_harq_per_set=4,
                                             nof_cell_harq_pucch_res_sets=1,
                                             f0_or_f1_nof_cell_res_sr=2)
                        if cell.get("prach", {}).get("prach_frequency_start") is not None:
                            raise RuntimeError("Small-cell PRACH must use automatic placement")
                        self.record("HCRAN-SMALL-PUCCH-CANDIDATE", "PASS",
                                    bwp_prbs=24, estimated_pucch_prbs=4,
                                    prach_prbs=12, guardband_prbs_each_side=3,
                                    estimated_remaining_prbs=14,
                                    scope="configuration estimate; DU runtime validator authoritative")
                    cfg["ru_sdr"].update(tx_gain=-12, rx_gain=0, srate=sample_rate)
                conf = self.priv/(peer+".yaml")
                conf.write_text(yaml.safe_dump(cfg, sort_keys=False))
                args = ["docker", "create" if role == "cu" else "run"]
                if role == "du":
                    args.append("-d")
                args += ["--name", old.name(peer), "--network", old.NETWORK, "--ip", old.IPS[peer],
                         "--cpus", "1", "--memory", "3g", "-v", str(conf)+":/tmp/ran.yaml:ro",
                         "--entrypoint", "/usr/local/bin/srs"+role, image, "-c", "/tmp/ran.yaml"]
                sh(*args)
                if role == "cu":
                    sh("docker", "network", "connect", "--ip", N3_CU, N3_NET, old.name(peer))
                    sh("docker", "start", old.name(peer))
                self.record("T4-"+peer+"-started", "PASS", radio=radio.get(peer))
            self.wait_log("T5-real-NGSetupResponse", "cu", re.compile("Rx PDU: NGSetupResponse"), 90, ("core","cu","macro","small"))
            self.wait_log("T6-F1SetupRequest", "cu", re.compile("Rx PDU.*F1SetupRequest"), 90, ("core","cu","macro","small"))
            self.wait_log("T7-F1SetupResponse", "cu", re.compile("Tx PDU.*F1SetupResponse"), 60, ("core","cu","macro","small"))
            deadline = time.monotonic()+60
            while time.monotonic()<deadline:
                self.demand("core","cu","macro","small")
                log = self.logs("cu")
                assoc = sh("docker","exec",old.name("cu"),"cat","/proc/net/sctp/assocs")
                if len(re.findall("Tx PDU.*F1SetupResponse",log))>=2 and all(old.IPS[p] in assoc for p in ("core","macro","small")):
                    break
                time.sleep(1)
            else:
                raise RuntimeError("Both DU F1 setup responses and three SCTP peers required")
            self.record("HCRAN-DUAL-F1-ASSOCIATION","PASS",du_ids=[100,101])

        def launch_ue(self, peer, du, sim, rb):
            if (du, rb) not in (("macro", 51), ("small", 24)):
                raise RuntimeError("Unexpected cell-specific UE bandwidth")
            threequarter_fs = 1 if du == "macro" else 0
            expected_rate = 23.04 if du == "macro" else 15.36
            du_config = yaml.safe_load((self.priv/(du+".yaml")).read_text())
            if du_config["ru_sdr"]["srate"] != expected_rate:
                raise RuntimeError("DU and UE sample rates must match")
            capability = Path(a.uecap).resolve()
            if du == "small":
                source = capability
                capability = self.priv/"uecap-small-10mhz.xml"
                self.small_capability_sha = small_ue_capability(source, capability)
                self.record("HCRAN-SMALL-UE-CAPABILITY", "PASS", feature_set_id=7,
                            bandwidth_mhz=10, scs_khz=30, sha256=self.small_capability_sha,
                            scope="test capability adaptation, not independent RF capability certification")
            conf = self.priv/(peer+".conf")
            conf.write_text('uicc0 = { imsi = "'+sim["imsi"]+'"; key = "'+sim["key"]+'"; opc = "'+sim["opc"]+'"; pdu_sessions = ({ dnn = "internet"; nssai_sst = 1; nssai_sd = 0x010203; }); };\n'
                            'device = { name = "oai_zmqdevif"; };\n'
                            'zmq = ({ tx_channels = ("tcp://127.0.0.1:2001"); rx_channels = ("tcp://127.0.0.1:2000"); });\n'
                            'r = '+str(rb)+'; numerology = 1; band = 78; C = 3489420000L; ue-scan-carrier = 1; E = '+str(threequarter_fs)+'; uecap_file = "/tmp/uecap.xml";\n')
            conf.chmod(0o600)
            sh("docker", "run", "-d", "--name", old.name(peer), "--network", "container:"+old.name(du),
               "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", "--memory", "3g",
               "-v", str(conf)+":/tmp/ue.conf:ro", "-v", str(capability)+":/tmp/uecap.xml:ro",
               "--entrypoint", "/opt/oai-nr-ue/bin/nr-uesoftmodem", a.ue_image, "-O", "/tmp/ue.conf")
            self.record("HCRAN-"+peer+"-started", "PASS", prbs=rb,
                        threequarter_fs=threequarter_fs, sample_rate_msps=expected_rate)
            others=("core","cu","macro","small",peer)
            if peer=="ue-small":
                others+=("ue",)
            self.wait_log("HCRAN-"+peer+"-RegistrationAccept",peer,old.REG,180,others)
            self.wait_log("HCRAN-"+peer+"-PDUSessionAccept",peer,old.PDU,120,others)
            tun=sh("docker","exec",old.name(peer),"ip","-o","-4","addr","show","dev","oaitun_ue1")
            ips=re.findall(r"\binet (10\.45\.\d+\.\d+)/",tun)
            if len(ips)!=1:
                raise RuntimeError("Missing unique PDU IPv4: "+peer)
            self.record("HCRAN-"+peer+"-PDU-IP","PASS",address=ips[0])
            return ips[0]

        def ue(self):
            first=self.launch_ue("ue","macro",old.SIM,51)
            # Generate a disposable second subscriber from the same frozen schema.
            import secrets
            sim2={"imsi":"208930000000002","key":secrets.token_hex(16),"opc":secrets.token_hex(16)}
            with MongoClient(old.IPS["mongo"],27017,serverSelectionTimeoutMS=2500) as client:
                table=client["open5gs"]["subscribers"]
                subscriber=old.db_record()
                subscriber["imsi"]=sim2["imsi"]
                subscriber["security"].update(k=sim2["key"],opc=sim2["opc"])
                table.insert_one(subscriber)
                if table.count_documents({"imsi":sim2["imsi"]})!=1:
                    raise RuntimeError("Second subscriber insertion failed")
            second=self.launch_ue("ue-small","small",sim2,24)
            if first==second:
                raise RuntimeError("PDU address collision")
            self.demand("core","cu","macro","small","ue","ue-small")
            self.start_capture()
            procs=[]
            try:
                for peer in ("ue","ue-small"):
                    procs.append((peer,subprocess.Popen(
                        ["docker","exec",old.name(peer),"ping","-I","oaitun_ue1","-c","6","-i","0.5","-W","2","10.45.0.1"],
                        stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)))
                for peer,proc in procs:
                    out,_=proc.communicate(timeout=40)
                    if proc.returncode or not re.search(r"6 packets transmitted,\s*6 (?:packets )?received",out) or "0% packet loss" not in out:
                        raise RuntimeError("Concurrent ICMP failed: "+peer)
                time.sleep(2)
            finally:
                for _,proc in procs:
                    if proc.poll() is None:
                        proc.kill()
                        proc.communicate(timeout=5)
                self.stop_capture()
            path=self.out/"gtpu.pcap"
            if not 120 <= path.stat().st_size <= 8*1024*1024:
                raise RuntimeError("Invalid capture")
            per_du={}
            for role in ("macro","small"):
                ips=dict(old.IPS,macro=old.IPS[role])
                proof=analyze_user_plane(path,gtpu_wire.frames,ips)
                counts=proof["G_PDU_counts"]
                if min(counts["f1u_ul"],counts["f1u_dl"])<6:
                    raise RuntimeError("Insufficient per-DU F1-U evidence: "+role)
                if min(counts["ngu_ul"],counts["ngu_dl"])<12:
                    raise RuntimeError("Insufficient concurrent NG-U evidence")
                if min(len(proof["TEIDs"][k]) for k in ("ngu_ul","ngu_dl"))<2:
                    raise RuntimeError("Two independent NG-U TEIDs required")
                per_du[role]=proof
            self.demand("core","cu","macro","small","ue","ue-small")
            assoc=sh("docker","exec",old.name("cu"),"cat","/proc/net/sctp/assocs")
            if not all(old.IPS[p] in assoc for p in ("core","macro","small")):
                raise RuntimeError("Lost CU SCTP peer")
            result={"scenario":"hcran-srsran","status":"DUAL_UE_NATIVE_PROTOCOL_PASS",
                    "source_sha":os.getenv("GITHUB_SHA"),
                    "radio":{"macro":{"du_id":100,"pci":101,"bandwidth_MHz":20,"prbs":51,"sample_rate_MHz":23.04,"threequarter_fs":1},
                             "small":{"du_id":101,"pci":102,"bandwidth_MHz":10,"prbs":24,"sample_rate_MHz":15.36,"threequarter_fs":0}},
                    "ue_ips":[first,second],"each_ue_icmp":"6/6","per_du":per_du,
                    "two_ngu_teids_each_direction":True,"ric":"NOT_USED",
                    "srsran_image_scope":"pinned source equivalent CI build",
                    "radio_scope":"test-only CSI/PUCCH, gain, sample-rate and small UE capability adaptation; no production chart changes",
                    "small_ue_capability":{"feature_set_id":7,"bandwidth_mhz":10,"scs_khz":30,"sha256":self.small_capability_sha},
                    "small_pucch":{"harq_per_ue_set":4,"cell_harq_sets":1,"cell_sr_resources":2,"estimated_prbs":4,"bwp_prbs":24,"prach_prbs":12,"guardband_prbs_each_side":3,"prach_placement":"automatic"},
                    "mobility":"NOT_RUN","kubernetes_runtime":"NOT_RUN","production_decision":"NO_GO"}
            (self.out/"receipt.json").write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps(result),flush=True)

        def cleanup(self):
            sh("docker","rm","-f",old.name("ue-small"),check=False)
            # Stop the UE sharing the DU network namespace first.
            sh("docker","rm","-f",old.name("ue"),check=False)
            try:
                super().cleanup()
            finally:
                sh("docker","network","rm",N3_NET,check=False)
    return SrsTrial(a).run()

if __name__ == "__main__":
    sys.exit(main())
