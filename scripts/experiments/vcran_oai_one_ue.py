#!/usr/bin/env python3
"""Phase 1B1: one REAL NR RFsim UE with vC-RAN OAI and isolated Open5GS.

Reuse frozen, historically passing Stage4K/4L 5GC/UE/GT-PDU mechanics, but
render genuine vC-RAN OAI CU+one DU profiles (never H-CRAN macro/small).
The test fails without NAS accept, PDU accept, UE TUN IP and live four-way
F1-U/NG-U packets + ICMP. No fault injection, HP, Kubernetes, OSM, or SSH.
Synthetic subscriber data is confined to runner-only private material.
"""
import argparse
import pathlib
import re
import os
import sys
import yaml


def align_core_session(directory):
    """Align the isolated IPv4 pool and SMF/NSSF slice selection with the test SIM."""
    for nf in ("smf", "upf"):
        path = pathlib.Path(directory) / (nf + ".yaml")
        obj = yaml.safe_load(path.read_text())
        section = obj[nf]
        section["session"] = [{"subnet": "10.45.0.1/16", "dnn": "internet"}]
        if nf == "smf":
            section["info"] = [{"s_nssai": [{"sst": 1, "sd": "010203", "dnn": ["internet"]}],
                                "tai": [{"plmn_id": {"mcc": "208", "mnc": "93"}, "tac": 1}]}]
        else:
            section["session"][0]["dev"] = "ogstun"
        path.write_text(yaml.safe_dump(obj, sort_keys=False))
    # Open5GS 2.7.2 NSSF requires exact S-NSSAI -> NSI mapping.
    # Run 48505288037 explicitly failed "Cannot find NSI by S-NSSAI".
    # The isolated NRF binds 127.0.0.10:7777 in frozen core_config.py.
    path = pathlib.Path(directory) / "nssf.yaml"
    obj = yaml.safe_load(path.read_text())
    client = obj["nssf"]["sbi"].setdefault("client", {})
    client["nsi"] = [{"uri": "http://127.0.0.10:7777",
                      "s_nssai": {"sst": 1, "sd": "010203"}}]
    path.write_text(yaml.safe_dump(obj, sort_keys=False))


def build(opts):
    baseline = pathlib.Path(opts.baseline).resolve()
    stage4k = baseline / "stage4k"
    if not (stage4k / "run_ue_registration.py").is_file():
        raise RuntimeError("Frozen Stage4K synthetic UE baseline absent")
    sys.path.insert(0, str(stage4k))
    import run_ue_registration as old
    old.CORE_IMAGE = opts.core_image
    old.MONGO_IMAGE = opts.mongo_image
    # Reuse the frozen bootstrap, but align the extracted 2.7.2 config
    # immediately after the original core-config generator and before launch.
    original_sh = old.sh
    def sh_with_core_alignment(*args, **kwargs):
        out = original_sh(*args, **kwargs)
        if len(args) > 3 and str(args[1]).endswith("/core_config.py") and "--directory" in args:
            align_core_session(args[args.index("--directory") + 1])
        return out
    old.sh = sh_with_core_alignment

    # The original Stage4K harness is a disposable Docker-only runner.
    # Use a unique vC-RAN prefix and keep the same isolated test subnet so
    # the existing independent GTPv1-U packet decoder remains valid.
    old.NETWORK = "vcran-oai-ue"
    if set(old.IPS) != {"mongo", "core", "cu", "macro", "ue"}:
        raise RuntimeError("Unexpected frozen one-DU peer identity set")
    if (old.IPS["cu"], old.IPS["macro"], old.IPS["core"]) != (
            "172.29.76.20", "172.29.76.30", "172.29.76.10"):
        raise RuntimeError("Frozen GTP packet observer addresses changed")

    class VCRANOneUE(old.Probe):
        def bootstrap(self):
            super().bootstrap()
            # A running supervisor alone does not establish NF readiness.
            nfs = ("nrfd", "scpd", "ausfd", "udmd", "udrd", "nssfd", "pcfd", "bsfd", "smfd", "upfd", "amfd")
            for nf in nfs:
                old.sh("docker", "exec", old.name("core"), "/bin/sh", "-ec",
                       "for p in /proc/[0-9]*/comm; do read -r n < \"$p\" || continue; "
                       "if [ \"$n\" = \"open5gs-" + nf + "\" ]; then exit 0; fi; done; exit 1")
            print("All eleven isolated 5GC daemon processes present", flush=True)

        def wait_log(self, label, item, pattern, timeout, others):
            # Preserve relevant protocol diagnostics before frozen harness cleanup.
            try:
                return super().wait_log(label, item, pattern, timeout, others)
            except Exception:
                if label in ("T9-real-NAS-RegistrationAccept", "T10-real-PDU-SessionEstablishmentAccept"):
                    for peer in ("ue", "cu", "core"):
                        raw = self.core_logs() if peer == "core" else self.logs(peer)
                        for value in old.SIM.values():
                            raw = raw.replace(value, "[SYNTH]")
                            raw = re.sub(re.escape(value), "[SYNTH]", raw, flags=re.I)
                        selected = [line for line in raw.splitlines() if re.search(
                            r"registration|pdu.session|NSSAI|DNN|PFCP|SMContext|Nsmf|Nudm|reject|fail|error|warn|association|subscription|\[smf\]|\[upf\]",
                            line, re.I)]
                        print(peer + " redacted protocol diagnostics:\n" + "\n".join(selected[-120:])[-16000:], flush=True)
                raise

        def ran(self):
            rendered = pathlib.Path(self.opts.rendered)
            cu_map = old.configmap(rendered / "cu.yaml", "ConfigMap",
                                   "vcran-oai-cu-config")
            du_map = old.configmap(rendered / "du.yaml", "ConfigMap",
                                   "vcran-oai-du-config")
            budgets = {}
            for role, fn in (("cu", "cu.yaml"), ("du", "du.yaml")):
                deployment = old.configmap(rendered / fn, "Deployment",
                                           "vcran-oai-" + role)
                if deployment.get("metadata", {}).get("labels", {}).get("ran-type") != "vcran":
                    raise RuntimeError("Not a vC-RAN deployment: " + role)
                if deployment["spec"]["template"]["metadata"]["labels"].get("ran-type") != "vcran":
                    raise RuntimeError("Not a vC-RAN pod: " + role)
                spec = deployment["spec"]["template"]["spec"]
                limits = spec["containers"][0]["resources"]["limits"]
                expected = {"cu": {"cpu": "500m", "memory": "512Mi"},
                            "du": {"cpu": "1", "memory": "1Gi"}}[role]
                if limits != expected:
                    raise RuntimeError("Unexpected vC-RAN profile resource limits: " + role)
                budgets[role] = {"cu": ("0.5", "512m"), "du": ("1", "1g")}[role]
            cu = cu_map["data"]["gnb.conf"]
            du = du_map["data"]["gnb.conf"]
            if not re.search(r"gNB_DU_ID\s*=\s*(?:0xe00|3584)\s*;", du, re.I):
                raise RuntimeError("Incorrect isolated single DU ID 3584")
            if not ("tr_s_preference = \"f1\"" in cu and "tr_n_preference     = \"f1\"" in du):
                raise RuntimeError("vC-RAN F1 transport missing in rendered profiles")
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
                       "--cpus", budgets["cu" if role == "cu" else "du"][0],
                       "--memory", budgets["cu" if role == "cu" else "du"][1],
                       "-v", str(self.priv / config) + ":/opt/oai-gnb/etc/gnb.conf:ro",
                       "--entrypoint", "/opt/oai-gnb/bin/nr-softmodem",
                       image, "-O", "/opt/oai-gnb/etc/gnb.conf", *extra)
                import json
                raw = old.sh("docker", "inspect", old.name(role), "--format", "{{json .HostConfig}}")
                host = json.loads(raw)
                cpus, memory = {"cu": (500000000, 512*1024**2), "macro": (1000000000, 1024**3)}[role]
                if host["NanoCpus"] != cpus or host["Memory"] != memory:
                    raise RuntimeError("Docker resource ceilings not applied: " + role)
                self.record("T4-" + role + "-started", "PASS", nano_cpus=cpus, memory_bytes=memory)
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
                scope="actual one-UE vC-RAN OAI registration/PDU/TUN, "
                      "bidirectional F1-U NG-U G-PDUs and loss-free ICMP; "
                      "no AMF fault, no H-CRAN, no production deployment",
                source="frozen-stage4k-stage4l-synthetic-UE-transport")

    return VCRANOneUE(opts)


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
