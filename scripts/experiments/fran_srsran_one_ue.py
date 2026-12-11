#!/usr/bin/env python3
"""Isolated srsRAN split CU/DU with OAI 2026.w25 ZMQ NR UE, not srsUE."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
import yaml
from cloudran_oai_one_ue import build as build_common

N3_NET = "fran-srsran-ue-n3"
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
    for key in ("baseline", "rendered", "output", "cu-image", "du-image", "ue-image", "core-image", "mongo-image", "uecap", "fog-image"):
        p.add_argument("--" + key, required=True)
    a = p.parse_args()
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted":
        p.error("Disposable GitHub-hosted runner only")
    a.verify_gtpu = True
    prototype = build_common(a)
    import run_ue_registration as old
    import gtpu_wire
    old.NETWORK = "fran-srsran-ue"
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
                name = "fran-srsran-"+role
                dep = old.configmap(doc, "Deployment", name)
                if dep["metadata"]["labels"]["ran-type"] != "fran":
                    raise RuntimeError("Wrong Fog-RAN chart")
                limits = dep["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]
                expected_cpu = "1"
                if limits != {"cpu":expected_cpu}:
                    raise RuntimeError("Unexpected Fog-RAN CPU limits")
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
                         *(["--network-alias", "fran-srsran-du"] if role == "du" else []),
                         "--cpus", "1", "--memory", "3g", "-v", str(conf)+":/tmp/ran.yaml:ro",
                         "--entrypoint", "/usr/local/bin/srs"+role, image, "-c", "/tmp/ran.yaml"]
                sh(*args)
                if role == "cu":
                    sh("docker", "network", "connect", "--ip", N3_CU, N3_NET, old.name(peer))
                    sh("docker", "start", old.name(peer))
                actual = json.loads(sh("docker", "inspect", old.name(peer), "--format", "{{json .HostConfig}}"))
                if actual["NanoCpus"] != 1000000000 or actual["Memory"] != 3*1024**3:
                    raise RuntimeError("Runtime resource controls differ from requested controls")
                self.record("T4-"+peer+"-started", "PASS", nano_cpus=actual["NanoCpus"], runner_memory_guard_bytes=actual["Memory"])
            self.wait_log("T5-real-NGSetupResponse", "cu", re.compile("Rx PDU: NGSetupResponse"), 90, ("core","cu","macro"))
            self.wait_log("T6-F1SetupRequest", "cu", re.compile("Rx PDU.*F1SetupRequest"), 90, ("core","cu","macro"))
            self.wait_log("T7-F1SetupResponse", "cu", re.compile("Tx PDU.*F1SetupResponse"), 60, ("core","cu","macro"))

            self.start_fog()

        def start_fog(self):
            rendered = Path(self.opts.rendered) / "fog.yaml"
            cm = old.configmap(rendered, "ConfigMap", "fran-srsran-fog-config")
            dep = old.configmap(rendered, "Deployment", "fran-srsran-fog")
            container = dep["spec"]["template"]["spec"]["containers"][0]
            if container["resources"]["limits"] != {"cpu": "200m", "memory": "128Mi"}:
                raise RuntimeError("Unexpected fog resource contract")
            if container["env"] != [{"name": "DU_SERVICE", "value": "fran-srsran-du"}]:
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
                   "-e", "DU_SERVICE=fran-srsran-du",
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
            fog = [e for e in self.events if e.get("stage") == "FOG-UE-TUN-HTTP"]
            if len(fog) != 1 or fog[0].get("status") != "PASS" or fog[0].get("tunnel_route") is not True:
                raise RuntimeError("Missing UE tunnel fog processing proof")
            result = {"scenario":"fran-srsran","status":"ONE_UE_NAS_PDU_TUN_F1U_NGU_ICMP_RUNTIME_PASS",
                      "source_sha":os.getenv("GITHUB_SHA"),"ue_reference_source":"31eb466a7d598a7f0a8850b0a7405dca16290b9a",
                      "data_plane":evidence,"icmp_4_sent_4_received":True,"n3_separate_routable_endpoint":True,
                      "srsran_image_scope":"pinned source equivalent CI build, not exact HP image bytes",
                      "fog_application":{"status":"PASS","ue_tunnel_http":True,"result":fog[0]["result"],"processed_delta":fog[0]["processed_delta"],"du_dns_resolved":fog[0]["du_dns_resolved"],"placement":"disposable core network namespace, not physical edge or local breakout"},
                      "native_transport_overlay":True,"ue_radio_validation_overlay":True,
                      "profile_resource_limits":{"cu_cpu":"1","du_cpu":"1","verified_docker_cpu":True,"runner_only_memory_guard":"3GiB per RAN container","profile_memory_limit":None,"kubernetes_requests_and_hpa":"NOT_TESTED"},"production_decision":"NO_GO","not_run":["E2","KPM","RC","RF hardware","Kubernetes","OSM"]}
            (self.out/"receipt.json").write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps(result),flush=True)

        def cleanup(self):
            sh("docker","rm","-f",old.name("fog"),check=False)
            # Stop the UE sharing the DU network namespace first.
            sh("docker","rm","-f",old.name("ue"),check=False)
            try:
                super().cleanup()
            finally:
                sh("docker","network","rm",N3_NET,check=False)
    return SrsTrial(a).run()

if __name__ == "__main__":
    sys.exit(main())
