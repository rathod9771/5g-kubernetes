#!/usr/bin/env python3
"""Phase 1B1: one REAL NR RFsim UE with O-RAN OAI and isolated Open5GS.

Reuse frozen, historically passing Stage4K/4L 5GC/UE/GT-PDU mechanics, but
render genuine *oran-oai* CU+one DU profiles (never H-CRAN macro/small).
The test fails without NAS accept, PDU accept, UE TUN IP and live four-way
F1-U/NG-U packets + ICMP. No fault injection, HP, Kubernetes, OSM, or SSH.
Synthetic subscriber data is confined to runner-only private material.
"""
import argparse
import pathlib
import re
import os
import sys


def build(opts):
    baseline = pathlib.Path(opts.baseline).resolve()
    stage4k = baseline / "stage4k"
    if not (stage4k / "run_ue_registration.py").is_file():
        raise RuntimeError("Frozen Stage4K synthetic UE baseline absent")
    sys.path.insert(0, str(stage4k))
    import run_ue_registration as old
    old.CORE_IMAGE = opts.core_image
    old.MONGO_IMAGE = opts.mongo_image

    # The original Stage4K harness is a disposable Docker-only runner.
    # Use a unique O-RAN prefix and keep the same isolated test subnet so
    # the existing independent GTPv1-U packet decoder remains valid.
    old.NETWORK = "oran-oai-ue"
    if set(old.IPS) != {"mongo", "core", "cu", "macro", "ue"}:
        raise RuntimeError("Unexpected frozen one-DU peer identity set")
    if (old.IPS["cu"], old.IPS["macro"], old.IPS["core"]) != (
            "172.29.76.20", "172.29.76.30", "172.29.76.10"):
        raise RuntimeError("Frozen GTP packet observer addresses changed")

    class ORANOneUE(old.Probe):
        def ran(self):
            rendered = pathlib.Path(self.opts.rendered)
            cu_map = old.configmap(rendered / "cu.yaml", "ConfigMap",
                                   "oran-oai-cu-config")
            du_map = old.configmap(rendered / "du.yaml", "ConfigMap",
                                   "oran-oai-du-config")
            for role, fn in (("cu", "cu.yaml"), ("du", "du.yaml")):
                deployment = old.configmap(rendered / fn, "Deployment",
                                           "oran-oai-" + role)
                if deployment.get("metadata", {}).get("labels", {}).get("ran-type") != "oran":
                    raise RuntimeError("Not a O-RAN deployment: " + role)
                if deployment["spec"]["template"]["metadata"]["labels"].get("ran-type") != "oran":
                    raise RuntimeError("Not a O-RAN pod: " + role)
            cu = cu_map["data"]["gnb.conf"]
            du = du_map["data"]["gnb.conf"]
            if not re.search(r"gNB_DU_ID\s*=\s*(?:0xe00|3584)\s*;", du, re.I):
                raise RuntimeError("Incorrect isolated single DU ID 3584")
            if not ("tr_s_preference = \"f1\"" in cu and "tr_n_preference     = \"f1\"" in du):
                raise RuntimeError("O-RAN F1 transport missing in rendered profiles")
            cu = cu.replace("POD_IP", old.IPS["cu"]).replace("AMF_IP", old.IPS["core"])
            du = du.replace("POD_IP", old.IPS["macro"]).replace("CU_IP", old.IPS["cu"])
            if "POD_IP" in cu + du or "AMF_IP" in cu + du or "CU_IP" in cu + du:
                raise RuntimeError("Missing isolated bridge address substitution")
            (self.priv / "cu.conf").write_text(cu)
            (self.priv / "macro.conf").write_text(du)
            for role, image, config, extra in (
                    ("cu", self.opts.cu_image, "cu.conf", []),
                    ("macro", self.opts.du_image, "macro.conf", ["--rfsim"])):
                old.sh("docker", "run", "-d", "--name", old.name(role),
                       "--network", old.NETWORK, "--ip", old.IPS[role],
                       "--cpus", "1.5", "--memory", "3g",
                       "-v", str(self.priv / config) + ":/opt/oai-gnb/etc/gnb.conf:ro",
                       "--entrypoint", "/opt/oai-gnb/bin/nr-softmodem",
                       image, "-O", "/opt/oai-gnb/etc/gnb.conf", *extra)
                self.record("T4-" + role + "-started", "PASS")
            self.wait_log("T5-real-NGSetupResponse", "cu", old.NGAP, 105,
                          ("core", "cu", "macro"))
            self.wait_log("T6-F1SetupRequest", "cu", re.compile(r'Received F1 Setup Request from gNB_DU 3584', re.I), 90,
                          ("core", "cu", "macro"))
            self.wait_log("T7-F1SetupResponse", "cu", re.compile(r'DU 3584 .*sending F1 Setup Response', re.I), 60,
                          ("core", "cu", "macro"))
            self.capture("before-UE")

        def ue(self):
            if not self.opts.verify_gtpu:
                raise RuntimeError("Real four-direction GTP-U and ICMP mandatory")
            super().ue()
            # super().ue() uses the independent Stage4K/4L NAS/PDU/TUN,
            # GTPv1-U PCAP analyzer and loss-free ICMP packet requirements.
            self.demand("mongo", "core", "cu", "macro", "ue")
            self.record(
                "PHASE1B1", "PASS",
                scope="actual one-UE O-RAN OAI registration/PDU/TUN, "
                      "bidirectional F1-U NG-U G-PDUs and loss-free ICMP; "
                      "no AMF fault, no H-CRAN, no production deployment",
                source="frozen-stage4k-stage4l-synthetic-UE-transport")

    return ORANOneUE(opts)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("baseline", "rendered", "output", "cu-image", "du-image", "ue-image", "core-image", "mongo-image"):
        p.add_argument("--" + key, required=True)
    p.add_argument("--verify-gtpu", action="store_true")
    opts = p.parse_args(argv)
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted":
        p.error("Disposable GitHub-hosted runner required")
    if not opts.verify_gtpu:
        p.error("Fail closed: --verify-gtpu required")
    return build(opts).run()


if __name__ == "__main__":
    sys.exit(main())
