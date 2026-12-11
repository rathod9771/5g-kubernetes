#!/usr/bin/env python3
"""Phase 1B1: one REAL NR RFsim UE with Fog-RAN OAI and isolated Open5GS.

Reuse frozen, historically passing Stage4K/4L 5GC/UE/GT-PDU mechanics, but
render genuine Fog-RAN OAI CU+one DU profiles (never H-CRAN macro/small).
The test fails without NAS accept, PDU accept, UE TUN IP and live four-way
F1-U/NG-U packets + ICMP. No fault injection, HP, Kubernetes, OSM, or SSH.
Synthetic subscriber data is confined to runner-only private material.
"""
import argparse
import json
import time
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
    # Use a unique Fog-RAN prefix and keep the same isolated test subnet so
    # the existing independent GTPv1-U packet decoder remains valid.
    old.NETWORK = "fran-oai-ue"
    if set(old.IPS) != {"mongo", "core", "cu", "macro", "ue"}:
        raise RuntimeError("Unexpected frozen one-DU peer identity set")
    if (old.IPS["cu"], old.IPS["macro"], old.IPS["core"]) != (
            "172.29.76.20", "172.29.76.30", "172.29.76.10"):
        raise RuntimeError("Frozen GTP packet observer addresses changed")

    class FogRANOneUE(old.Probe):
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
                                   "fran-oai-cu-config")
            du_map = old.configmap(rendered / "du.yaml", "ConfigMap",
                                   "fran-oai-du-config")
            for role, fn in (("cu", "cu.yaml"), ("du", "du.yaml")):
                deployment = old.configmap(rendered / fn, "Deployment",
                                           "fran-oai-" + role)
                if deployment.get("metadata", {}).get("labels", {}).get("ran-type") != "fran":
                    raise RuntimeError("Not a Fog-RAN deployment: " + role)
                if deployment["spec"]["template"]["metadata"]["labels"].get("ran-type") != "fran":
                    raise RuntimeError("Not a Fog-RAN pod: " + role)
            cu = cu_map["data"]["gnb.conf"]
            du = du_map["data"]["gnb.conf"]
            if not re.search(r"gNB_DU_ID\s*=\s*100\s*;", du, re.I):
                raise RuntimeError("Incorrect isolated single DU ID 100")
            if not ("tr_s_preference = \"f1\"" in cu and "tr_n_preference     = \"f1\"" in du):
                raise RuntimeError("Fog-RAN F1 transport missing in rendered profiles")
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
                       * (["--network-alias", "fran-oai-du"] if role == "macro" else []),
                       "--cpus", "1", "--memory", "2g",
                       "-v", str(self.priv / config) + ":/opt/oai-gnb/etc/gnb.conf:ro",
                       "--entrypoint", "/opt/oai-gnb/bin/nr-softmodem",
                       image, "-O", "/opt/oai-gnb/etc/gnb.conf", *extra)
                self.record("T4-" + role + "-started", "PASS")
            self.wait_log("T5-real-NGSetupResponse", "cu", old.NGAP, 105,
                          ("core", "cu", "macro"))
            self.wait_log("T6-F1SetupRequest", "cu", re.compile(r'Received F1 Setup Request from gNB_DU 100', re.I), 90,
                          ("core", "cu", "macro"))
            self.wait_log("T7-F1SetupResponse", "cu", re.compile(r'DU 100 .*sending F1 Setup Response', re.I), 60,
                          ("core", "cu", "macro"))
            self.capture("before-UE")
            self.start_fog()

        def start_fog(self):
            rendered = pathlib.Path(self.opts.rendered) / "fog.yaml"
            cm = old.configmap(rendered, "ConfigMap", "fran-oai-fog-config")
            dep = old.configmap(rendered, "Deployment", "fran-oai-fog")
            container = dep["spec"]["template"]["spec"]["containers"][0]
            if container["resources"]["limits"] != {"cpu": "200m", "memory": "128Mi"}:
                raise RuntimeError("Unexpected fog resource contract")
            if container["env"] != [{"name": "DU_SERVICE", "value": "fran-oai-du"}]:
                raise RuntimeError("Incorrect fog DU discovery target")
            if container["image"] != self.opts.fog_image:
                raise RuntimeError("Fog image mismatch")
            server = self.priv / "fog-server.py"
            server.write_text(cm["data"]["server.py"])
            server.chmod(0o644)
            # Separate application container, sharing the disposable core netns
            # solely to expose the TUN gateway to this logical fog application.
            # This does not establish edge placement or local breakout.
            old.sh("docker", "run", "-d", "--name", old.name("fog"),
                   "--network", "container:" + old.name("core"),
                   "--user", "10001:10001", "--read-only", "--cap-drop", "ALL",
                   "--security-opt", "no-new-privileges", "--cpus", "0.2", "--memory", "128m",
                   "-e", "DU_SERVICE=fran-oai-du",
                   "-v", str(server) + ":/app/server.py:ro",
                   "--entrypoint", "python3", self.opts.fog_image, "-B", "/app/server.py")
            probe = "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=2).read().decode())"
            for _ in range(30):
                try:
                    response = json.loads(old.sh("docker", "exec", old.name("fog"), "python3", "-B", "-c", probe))
                    if response == {"healthy": True, "mode": "logical-fog"}:
                        return
                except (RuntimeError, ValueError):
                    time.sleep(1)
            raise RuntimeError("Fog health endpoint unavailable")

        def verify_gtpu(self):
            # Execute HTTP from the UE network namespace, source-bound to the
            # actual PDU address. Verify the route uses the UE tunnel.
            tun = old.sh("docker", "exec", old.name("ue"), "ip", "-o", "-4", "addr", "show", "dev", "oaitun_ue1")
            match = re.search(r"\binet\s+(10\.45\.\d+\.\d+)/", tun)
            if not match:
                raise RuntimeError("Missing UE PDU address for fog request")
            source = match.group(1)
            route = old.sh("docker", "exec", old.name("ue"), "ip", "route", "get", "10.45.0.1", "from", source)
            if not re.search(r"\bdev\s+oaitun_ue1\b", route):
                raise RuntimeError("Fog traffic route is not the UE tunnel")
            client = """
import http.client,json,sys
def request(method,path,data=None):
    conn=http.client.HTTPConnection("10.45.0.1",8080,timeout=8,source_address=(sys.argv[1],0))
    try:
        conn.request(method,path,body=data,headers={"Content-Type":"application/json"})
        response=conn.getresponse()
        if response.status != 200:
            raise RuntimeError("Fog HTTP status "+str(response.status))
        return response.read().decode()
    finally:
        conn.close()
def metric(body,name):
    return float(next(line.split()[1] for line in body.splitlines() if line.startswith(name+" ")))
before=request("GET","/metrics")
result=json.loads(request("POST","/process",json.dumps({"values":[2,4,6,8]})))
after=request("GET","/metrics")
print(json.dumps({"result":result,"processed_delta":metric(after,"fog_processed_values_total")-metric(before,"fog_processed_values_total"),"du_dns_resolved":metric(after,"fog_du_dns_resolved")}))
"""
            raw = old.sh("docker", "run", "--rm", "--network", "container:" + old.name("ue"),
                         "--cap-drop", "ALL", "--read-only", "--entrypoint", "python3",
                         self.opts.fog_image, "-B", "-c", client, source, timeout=45)
            proof = json.loads(raw)
            if proof != {"result": {"count": 4, "mean": 5, "minimum": 2, "maximum": 8},
                         "processed_delta": 4, "du_dns_resolved": 1}:
                raise RuntimeError("Fog processing or DNS evidence mismatch")
            self.record("FOG-UE-TUN-HTTP", "PASS", result=proof["result"],
                        processed_delta=proof["processed_delta"], du_dns_resolved=proof["du_dns_resolved"],
                        tunnel_route=True)
            super().verify_gtpu()

        def cleanup(self):
            try:
                old.sh("docker", "rm", "-f", old.name("fog"), check=False)
            finally:
                super().cleanup()

        def ue(self):
            if not self.opts.verify_gtpu:
                raise RuntimeError("Real four-direction GTP-U and ICMP mandatory")
            super().ue()
            # super().ue() uses the independent Stage4K/4L NAS/PDU/TUN,
            # GTPv1-U PCAP analyzer and loss-free ICMP packet requirements.
            self.demand("mongo", "core", "cu", "macro", "ue")
            self.record(
                "PHASE1B1", "PASS",
                scope="actual one-UE Fog-RAN OAI registration/PDU/TUN, "
                      "bidirectional F1-U NG-U G-PDUs and loss-free ICMP; "
                      "no AMF fault, no H-CRAN, no production deployment",
                source="frozen-stage4k-stage4l-synthetic-UE-transport")

    return FogRANOneUE(opts)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("baseline", "rendered", "output", "cu-image", "du-image", "ue-image", "core-image", "mongo-image", "fog-image"):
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
