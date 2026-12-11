#!/usr/bin/env python3
"""Repeat historical dual-DU/dual-UE H-CRAN experiment on HP-matched images.
Only disposable GitHub-hosted Docker; no E2, RIC, HP, Kubernetes, or OSM.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import sys

from cloudran_oai_one_ue import align_core_session


def verify(root, wire, old, small_ip):
    events = json.loads((root / "results.json").read_text())
    stages = ("T5-real-NGSetupResponse", "T6-F1SetupRequest",
              "T7-F1SetupResponse", "T15-F1SetupRequest-from-DU-101",
              "T16-F1SetupResponse-to-DU-101", "T9-real-NAS-RegistrationAccept",
              "T10-real-PDU-SessionEstablishmentAccept",
              "T26-second-UE-NAS-RegistrationAccept",
              "T27-second-UE-PDUSessionEstablishmentAccept",
              "T28-distinct-PDU-IPv4-addresses", "T29-two-simultaneous-UE-ping-streams",
              "T30-both-DUs-concurrent-F1U-and-two-NGU-TEIDs", "STAGE4O")
    selected = [e for e in events if e.get("stage") in stages]
    if tuple(e["stage"] for e in selected) != stages or any(e.get("status") != "PASS" for e in selected):
        raise RuntimeError("Missing or reordered dual UE milestones")
    if any(e.get("status") == "FAIL" for e in events):
        raise RuntimeError("Runtime failure")
    pcap = root / "gtpu.pcap"
    if not 120 <= pcap.stat().st_size <= 8 * 1024 * 1024:
        raise RuntimeError("Insufficient or oversized capture")
    capture_sha = hashlib.sha256(pcap.read_bytes()).hexdigest()
    per_du = {}
    for role, address in (("macro", old.IPS["macro"]), ("small", small_ip)):
        wire.DU = address
        decoded = wire.analyze(pcap)
        if decoded["pcap_sha256"] != capture_sha:
            raise RuntimeError("Capture identity disagreement")
        counts = decoded["G_PDU_counts"]
        if min(counts[k] for k in ("f1u_ul", "f1u_dl")) < 3:
            raise RuntimeError("Missing per-DU F1-U traffic")
        if min(counts[k] for k in ("ngu_ul", "ngu_dl")) < 6:
            raise RuntimeError("Missing NG-U traffic")
        if min(len(decoded["TEIDs"][k]) for k in ("ngu_ul", "ngu_dl")) < 2:
            raise RuntimeError("Two NG-U TEIDs required")
        per_du[role] = counts
    for peer in ("ue", "ue-small"):
        ping = (root / (peer + "-concurrent-ping.txt")).read_text()
        if not re.search(r"6 packets transmitted,\s*6 (?:packets )?received", ping):
            raise RuntimeError("Six successful replies per UE required")
    distinct = next(e for e in selected if e["stage"] == "T28-distinct-PDU-IPv4-addresses")
    if distinct["macro_ue"] == distinct["small_ue"]:
        raise RuntimeError("Duplicate PDU address")
    receipt = {
        "scenario": "hcran-oai", "status": "DUAL_UE_NATIVE_PROTOCOL_PASS",
        "distinct_pdu_ipv4": True, "each_ue_icmp": "6/6",
        "gtpu_per_du": per_du, "pcap_sha256": capture_sha,
        "two_ngu_teids_each_direction": True, "ric": "NOT_USED",
        "mobility": "NOT_RUN", "kubernetes_runtime": "NOT_RUN",
        "profile_resource_limits": "NOT_TESTED", "hp_cluster_touched": False,
        "production_decision": "NO_GO"
    }
    (root / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt), flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("baseline", "rendered", "output", "cu-image", "du-image",
                "ue-image", "core-image", "mongo-image"):
        p.add_argument("--" + key, required=True)
    p.add_argument("--verify-gtpu", action="store_true")
    a = p.parse_args()
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted" or not a.verify_gtpu:
        p.error("Disposable GitHub-hosted runner and packet verification required")
    baseline = pathlib.Path(a.baseline).resolve()
    sys.path.insert(0, str(baseline / "stage4o"))
    import run_two_ues as dual
    import run_ue_registration as old
    import gtpu_wire
    old.CORE_IMAGE = a.core_image
    old.MONGO_IMAGE = a.mongo_image
    original = old.sh
    def aligned(*args, **kwargs):
        out = original(*args, **kwargs)
        if len(args) > 3 and str(args[1]).endswith("/core_config.py") and "--directory" in args:
            align_core_session(args[args.index("--directory") + 1])
        return out
    old.sh = aligned
    # Inspect actual canonical manifests, no RIC or E2 in this scenario.
    for role in ("cu", "macro", "small"):
        cfg = old.configmap(pathlib.Path(a.rendered) / (role + ".yaml"),
                            "ConfigMap", "hcran-oai-" + role + "-config")["data"]["gnb.conf"]
        if re.search(r"\b(?:flexric|e2_agent|near_ric_ip_addr|E2SM[-_]KPM)\b", cfg, re.I):
            raise RuntimeError("Unexpected RIC/E2 configuration")
    if dual.DualUEProbe(a).run() != 0:
        return 1
    verify(pathlib.Path(a.output), gtpu_wire, old, dual.SMALL_IP)
    return 0


if __name__ == "__main__":
    sys.exit(main())
