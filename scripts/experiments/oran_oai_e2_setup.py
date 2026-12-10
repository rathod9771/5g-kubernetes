#!/usr/bin/env python3
"""Isolated E2 Setup plus NGAP/F1AP with exact O-RAN OAI profiles; no UE or KPM reports."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import time
import yaml
from oran_e2_wire import parse_e2_setup_sctp

IP = dict(nrf="172.29.78.11", amf="172.29.78.10", cu="172.29.78.20", du="172.29.78.30")
NET = "oran-ci-wire"
BRIDGE = "br-oranci"
RIC_IP = "172.29.78.1"
N3_NET = "oran-ci-n3"
N3_IP = {"cu": "172.29.79.20", "amf": "172.29.79.10"}
MESSAGES = (
    ("ngap", "NGSetupRequest", "cu", "amf", 38412),
    ("ngap", "NGSetupResponse", "amf", "cu", 38412),
    ("f1ap", "F1SetupRequest", "du", "cu", 38472),
    ("f1ap", "F1SetupResponse", "cu", "du", 38472),
)

def run(*args, check=True, timeout=30, combined=False):
    options = dict(stdout=subprocess.PIPE, stderr=subprocess.STDOUT) if combined else dict(capture_output=True)
    p = subprocess.run([str(x) for x in args], text=True, timeout=timeout, **options)
    if check and p.returncode:
        raise RuntimeError(f"{args[0]} {args[1:3]} exit {p.returncode}: {(p.stderr or p.stdout)[-2000:]}")
    return p.stdout

def frames(pcap, protocol, message, src, dst, port):
    expr = (f"{protocol}.{message}_element && ip.src == {IP[src]} && "
            f"ip.dst == {IP[dst]} && (sctp.srcport == {port} || sctp.dstport == {port})")
    out = run("tshark", "-n", "-r", pcap, "-Y", expr, "-T", "fields", "-e", "frame.number")
    values = out.splitlines()
    if any(not re.fullmatch("[1-9][0-9]*", x) for x in values):
        raise RuntimeError("Invalid tshark frame data")
    return sorted(set(map(int, values)))

def render_config(path, implementation, role, routable_n3=False):
    docs = [d for d in yaml.safe_load_all(path.read_text()) if d]
    name = ("oran-oai-" if implementation == "oai" else "srsran-") + role
    dep = [d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == name]
    cm = [d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == name + "-config"]
    if len(dep) != 1 or len(cm) != 1 or dep[0]["metadata"]["labels"]["ran-type"] != "oran":
        raise RuntimeError("Unexpected canonical O-RAN chart identity")
    raw = cm[0]["data"]["gnb.conf" if implementation == "oai" else role + ".yml"]
    raw = raw.replace("POD_IP", IP[role]).replace("AMF_IP", IP["amf"]).replace("CU_IP", IP["cu"])
    if any(x in raw for x in ("POD_IP", "AMF_IP", "CU_IP")):
        raise RuntimeError("Unresolved isolated addresses")
    if implementation == "oai":
        if "e2_agent" not in raw or RIC_IP not in raw:
            raise RuntimeError("Missing chart E2 profile or exact isolated RIC address")
        return raw
    cfg = yaml.safe_load(raw)
    if "e2" in cfg:
        raise RuntimeError("E2 is outside the signaling-only stage")
    cfg["log"].update(filename="stdout", all_level="info")
    if role == "cu":
        if "ngu" in cfg["cu_up"]:
            raise RuntimeError("Review changed N3 configuration")
        # Signaling-only overlay from historical H1 harness. No N3 traffic claim.
        cfg["cu_up"]["ngu"] = {"socket": [{"bind_addr": N3_IP["cu"] if routable_n3 else "127.0.3.1"}]}
    return yaml.safe_dump(cfg, sort_keys=False)

def udp2152_bind_addresses(proc_udp):
    """Decode kernel IPv4 UDP local endpoints, never infer traffic from a socket."""
    addresses = set()
    for line in proc_udp.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 2:
            continue
        host, port = fields[1].split(":")
        if int(port, 16) == 2152:
            addresses.add(socket.inet_ntoa(bytes.fromhex(host)[::-1]))
    return addresses


def config_target(implementation, role):
    if role in ("nrf", "amf") or implementation == "srsran":
        return "/tmp/ran-config.yaml"
    if implementation == "oai" and role in ("cu", "du"):
        return "/tmp/ran-config.conf"
    raise ValueError("Unknown implementation or role")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--implementation", choices=["oai"], required=True)
    for k in ("rendered", "out", "cu-image", "du-image", "core-image"):
        p.add_argument("--" + k, required=True)
    p.add_argument("--routable-n3", action="store_true")
    p.add_argument("--ric-binary", required=True)
    a = p.parse_args()
    if a.routable_n3 and a.implementation != "srsran":
        p.error("Routable N3 preflight applies only to srsRAN")
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted":
        p.error("Disposable GitHub-hosted runner required")
    out = Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    private = out / "runner-local"
    private.mkdir(mode=0o700)
    names = []
    network = False
    n3_network = False
    capture = None
    ric = None
    ric_output = None
    stage = "CONFIG"
    result = {"implementation": a.implementation, "status": "FAIL", "scope": "NGAP F1AP and E2 Setup envelope only",
              "source_sha": os.environ.get("GITHUB_SHA"), "not_run": ["KPM", "RC", "UE", "PDU", "GTP-U", "RF", "Kubernetes", "OSM"],
              "srsran_ngu_loopback_overlay": a.implementation == "srsran" and not a.routable_n3, "production_decision": "NO_GO"}
    def launch(role, image, entry, args, cfg):
        name = NET + "-" + role
        dual = a.routable_n3 and role in N3_IP
        command = ("create",) if dual else ("run", "-d")
        extra = []
        if role in ("cu", "du"):
            # Exact chart init-container behavior: copy only agent image KPM/RC plugins.
            sm = private / (role + "-sm")
            sm.mkdir(mode=0o755)
            run("docker", "run", "--rm", "--network", "none", "--entrypoint", "/bin/sh", "-v", str(sm)+":/sm-out", image, "-ec", "cp /usr/local/lib/flexric/libkpm_sm.so /usr/local/lib/flexric/librc_sm.so /sm-out/ && chmod 755 /sm-out/*.so")
            extra = ["-v", str(sm)+":/tmp/flexric-sm-kpm-rc:ro"]
        run("docker", *command, "--pull=never", "--name", name, "--network", NET,
            "--ip", IP[role], "--memory", "3g", "-v", str(cfg) + ":" + config_target(a.implementation, role) + ":ro",
            *extra, "--entrypoint", entry, image, *args)
        names.append(name)
        if dual:
            run("docker", "network", "connect", "--ip", N3_IP[role], N3_NET, name)
            run("docker", "start", name)
    def live():
        if ric is not None and ric.poll() is not None:
            raise RuntimeError("FlexRIC exited: " + (private/"ric.log").read_text(errors="replace")[-4000:])
        for name in names:
            if run("docker", "inspect", "--format", "{{.State.Running}}", name).strip() != "true":
                state = run("docker", "inspect", "--format", "{{json .State}}", name, check=False)
                logs = run("docker", "logs", "--tail", "80", name, check=False, combined=True)
                raise RuntimeError("Container exited: " + name + "\n" + state + "\n" + logs[-5000:])
    rc = 1
    try:
        root = Path(__file__).resolve().parents[2]
        for role in ("nrf", "amf"):
            raw = (root / "experiments/oran-signaling" / (role + ".yaml")).read_text()
            raw = raw.replace("172.29.73.", "172.29.78.").replace('mcc: "001"', 'mcc: "208"').replace('mnc: "01"', 'mnc: "93"')
            if role == "amf":
                raw = raw.replace("        - sst: 1", '        - sst: 1\n          sd: "010203"')
            cfg = private / (role + ".yaml")
            cfg.write_text(raw)
            cfg.chmod(0o644)
        for role in ("cu", "du"):
            (private / (role + ".conf")).write_text(render_config(Path(a.rendered)/(role+".yaml"), a.implementation, role, a.routable_n3))
        stage = "ISOLATED_NETWORK"
        run("docker", "network", "create", "--driver", "bridge", "--internal", "--subnet",
            "172.29.78.0/24", "--opt", "com.docker.network.bridge.name="+BRIDGE, NET)
        network = True
        if a.routable_n3:
            run("docker", "network", "create", "--driver", "bridge", "--internal", "--subnet", "172.29.79.0/24", N3_NET)
            n3_network = True
        stage = "RIC_START"
        ric_output = (private/"ric.log").open("w")
        ric = subprocess.Popen(["stdbuf", "-oL", "-eL", a.ric_binary, "-a", RIC_IP], stdout=ric_output, stderr=subprocess.STDOUT)
        time.sleep(3)
        live()
        stage = "CAPTURE"
        pcap = private/"setup.pcap"
        with pcap.open("wb") as stream, (private/"capture.log").open("w") as log:
            capture = subprocess.Popen(["sudo", "-n", "dumpcap", "-P", "-i", BRIDGE, "-f", "sctp",
                "-a", "duration:100", "-a", "filesize:4096", "-w", "-"], stdout=stream, stderr=log)
            time.sleep(3)
            if capture.poll() is not None:
                raise RuntimeError("Capture failed to start")
            stage = "CORE_START"
            for role in ("nrf", "amf"):
                launch(role, a.core_image, "/bin/sh", ["-ec", "test -r /tmp/ran-config.yaml; exec /opt/open5gs/bin/open5gs-"+role+"d -c /tmp/ran-config.yaml"], private/(role+".yaml"))
                time.sleep(3)
                live()
            time.sleep(5)
            live()
            for role, image in (("cu", a.cu_image), ("du", a.du_image)):
                stage = role.upper()+"_START"
                if a.implementation == "srsran":
                    entry = "/usr/local/bin/srs"+role
                    args = ["-c", config_target(a.implementation, role)]
                else:
                    entry = "/opt/oai-gnb/bin/nr-softmodem"
                    args = ["-O", config_target(a.implementation, role)] + (["--rfsim"] if role == "du" else [])
                launch(role, image, entry, args, private/(role+".conf"))
                time.sleep(5)
                live()
            stage = "WIRE_OBSERVATION"
            deadline = time.monotonic()+105
            while capture.poll() is None and time.monotonic() < deadline:
                live()
                time.sleep(2)
            if capture.poll() != 0:
                raise RuntimeError("Capture did not complete")
        live()
        if a.routable_n3:
            stage = "N3_F1U_SOCKET_CHECK"
            raw = run("docker", "exec", NET+"-cu", "cat", "/proc/net/udp")
            bound = udp2152_bind_addresses(raw)
            if not {IP["cu"], N3_IP["cu"]}.issubset(bound) or "0.0.0.0" in bound:
                raise RuntimeError("Missing independent CU UDP/2152 N3 and F1-U endpoints: "+str(sorted(bound)))
            for role in ("cu", "amf"):
                attached = run("docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", NET+"-"+role)
                if json.loads(attached)[N3_NET]["IPAddress"] != N3_IP[role]:
                    raise RuntimeError("Missing independent N3 test network endpoint")
            result["n3_f1u_distinct_udp2152_binds"] = True
            result["n3_f1u_test_addresses"] = {"n3": N3_IP["cu"], "f1u": IP["cu"]}
        stage = "DECODE"
        if not 128 <= pcap.stat().st_size <= 5*1024*1024:
            raise RuntimeError("Invalid bounded wire capture")
        observed = {m[1]: frames(pcap, *m) for m in MESSAGES}
        for m in (("ngap","NGSetupFailure","amf","cu",38412),("f1ap","F1SetupFailure","cu","du",38472)):
            if frames(pcap, *m):
                raise RuntimeError("Explicit setup failure: "+m[1])
        for request, response in (("NGSetupRequest","NGSetupResponse"),("F1SetupRequest","F1SetupResponse")):
            if not observed[request] or not observed[response] or min(observed[request]) >= min(observed[response]):
                raise RuntimeError("Missing ordered wire exchange: "+request)
        stage = "E2_SETUP"
        e2 = {}
        for role in ("cu", "du"):
            wire = parse_e2_setup_sctp(pcap, IP[role], RIC_IP)
            req = wire["e2_setup_requests"]; rsp = wire["e2_setup_responses"]
            if not req or not rsp or min(x["frame"] for x in req) >= min(x["frame"] for x in rsp):
                raise RuntimeError("Missing ordered E2 Setup wire exchange for "+role)
            e2[role] = {"request_count": len(req), "response_count": len(rsp)}
        ric_output.flush()
        if not re.search(r"E2.?SETUP.?REQUEST|E2.?Setup.?Req", (private/"ric.log").read_text(errors="replace"), re.I):
            raise RuntimeError("RIC log lacks E2 Setup request corroboration")
        result["e2_setup_wire"] = e2
        result.update(status="NGAP_F1AP_E2_SETUP_WIRE_PASS", frame_counts={k:len(v) for k,v in observed.items()},
                      capture_sha256=hashlib.sha256(pcap.read_bytes()).hexdigest())
        rc = 0
    except Exception as exc:
        result.update(stage=stage, error_type=type(exc).__name__)
        print(str(exc)[:2000], flush=True)
    finally:
        if capture is not None and capture.poll() is None:
            try:
                capture.send_signal(signal.SIGINT)
                capture.wait(timeout=8)
            except (OSError, subprocess.TimeoutExpired):
                capture.kill()
        for name in reversed(names):
            try:
                print(name+" bounded synthetic signaling log:\n"+run("docker","logs","--tail","80",name,check=False,combined=True)[-6000:], flush=True)
                run("docker","rm","-f",name)
            except Exception:
                rc = 1
                result.update(status="FAIL", stage="CLEANUP")
        if ric is not None:
            if ric.poll() is None:
                ric.terminate()
                try:
                    ric.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    ric.kill(); ric.wait(timeout=5)
            ric_output.close()
            print("RIC bounded log:\n" + (private/"ric.log").read_text(errors="replace")[-8000:], flush=True)
        if network:
            try:
                run("docker","network","rm",NET)
            except Exception:
                rc = 1
                result.update(status="FAIL", stage="CLEANUP")
        if n3_network:
            try:
                run("docker", "network", "rm", N3_NET)
            except Exception:
                rc = 1
                result.update(status="FAIL", stage="CLEANUP")
        (out/"receipt.json").write_text(json.dumps(result, indent=2)+"\n")
        print(json.dumps(result), flush=True)
    return rc

if __name__ == "__main__":
    raise SystemExit(main())
