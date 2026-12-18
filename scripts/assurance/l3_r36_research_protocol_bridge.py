"""Read-only Dell protocol provenance bridge. No capture, deployment or journal write."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import sqlite3
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
IMPORT = ROOT / "research/protocol-ci-import/v1"
JOURNAL = ROOT / ".runtime/assurance.sqlite"
PINS = {
    "cran": "9df92a6550f4c97966b9025d1e64b6fd82500e9c",
    "hcran": "4205b8747f0db84ad2eb387397917ee2608a146d",
    "matrix": "20d897ba6da5299a2e9086ab3863f9cd35e25621",
}
EXPECTED = {
    "NGSetupRequest": ("ngap", "cu", "amf", 38412),
    "NGSetupResponse": ("ngap", "amf", "cu", 38412),
    "F1SetupRequest": ("f1ap", "du", "cu", 38472),
    "F1SetupResponse": ("f1ap", "cu", "du", 38472),
}
ROLE_PATTERNS = {
    "cu": re.compile(r"^cran-srsran-cu-(?!.*(?:test|bench))", re.I),
    "du": re.compile(r"^cran-srsran-du-(?!.*(?:test|bench))", re.I),
    "amf": re.compile(r"^open5gs-[a-z0-9-]+-amf-[a-z0-9-]+$", re.I),
}

class NotQualified(RuntimeError):
    pass

def sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            b = fh.read(262144)
            if not b:
                break
            h.update(b)
    return h.hexdigest()

def verify_pins():
    manifest_file = IMPORT / "manifest.json"
    if manifest_file.is_symlink() or not manifest_file.is_file():
        raise NotQualified("L3-R34 research manifest absent or linked")
    manifest = json.loads(manifest_file.read_text())
    if (manifest.get("schema") != "l3-r34-pinned-experimental-sources-v1"
            or manifest.get("production_execution") != "DISABLED"
            or manifest.get("repository") != "rathod9771/5g-kubernetes"
            or set(manifest.get("kits", {})) != set(PINS)):
        raise NotQualified("L3-R34 manifest governance or provenance mismatch")
    total = 0
    for kit, pin in PINS.items():
        entry = manifest["kits"][kit]
        if entry.get("commit") != pin:
            raise NotQualified("Pinned commit mismatch")
        for name, info in entry["files"].items():
            rel = Path(name)
            if rel.is_absolute() or ".." in rel.parts:
                raise NotQualified("Unsafe source path")
            path = IMPORT / kit / rel
            if (path.is_symlink() or not path.is_file()
                    or path.stat().st_size != info.get("bytes")
                    or path.stat().st_size > 2_000_000
                    or sha(path) != info.get("sha256")):
                raise NotQualified("Pinned source integrity failed: " + kit)
            total += 1
    if total != 51:
        raise NotQualified("Unexpected pinned source count")
    source = IMPORT/"cran/scripts/experiments/phase1b2_srsran_ngf1.py"
    contract = runpy.run_path(str(source), run_name="l3_r36_loaded_source")
    if contract.get("MESSAGES") != EXPECTED or not callable(contract.get("validate")):
        raise NotQualified("Historical contract differs from expected vetted API")
    return contract

def governance():
    if JOURNAL.is_symlink() or not JOURNAL.is_file():
        raise NotQualified("Journal missing or linked")
    uri = JOURNAL.resolve().as_uri() + "?mode=ro"
    try:
        with sqlite3.connect(uri, uri=True, timeout=2) as con:
            con.execute("PRAGMA query_only=ON")
            row = con.execute("SELECT data FROM objects WHERE kind='control' AND id='governance'").fetchone()
    except sqlite3.Error as e:
        raise NotQualified("Journal read unavailable: " + type(e).__name__) from None
    if row is None:
        raise NotQualified("Explicit governance record absent")
    value = json.loads(row[0])
    if value.get("mode") != "OBSERVE_ONLY" or value.get("emergency_stop") is not False:
        raise NotQualified("Governance is not explicitly OBSERVE_ONLY with emergency_stop false")
    return {"mode":"OBSERVE_ONLY", "emergency_stop":False, "executor":"DISABLED"}

def iso_time(value: str):
    if not value or not isinstance(value, str):
        raise NotQualified("Pod start time unavailable")
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()

def select_roles(items, namespace=None):
    if not isinstance(items, list):
        raise NotQualified("Kubernetes pod inventory invalid")
    groups = {}
    for pod in items:
        if not isinstance(pod, dict):
            continue
        meta = pod.get("metadata") or {}
        ns = meta.get("namespace")
        name = meta.get("name", "")
        if not isinstance(ns,str) or not isinstance(name,str):
            continue
        if namespace and ns != namespace:
            continue
        role = next((r for r, pattern in ROLE_PATTERNS.items() if pattern.match(name)), None)
        if role is None:
            continue
        st = pod.get("status") or {}
        specs = (pod.get("spec") or {}).get("containers") or []
        statuses = st.get("containerStatuses") or []
        targets = [x for x in specs if x.get("name") == ("cu" if role=="cu" else "du" if role=="du" else "open5gs-0089280954-amf")]
        if role == "amf":
            targets = [x for x in specs if "amf" in x.get("name", "").lower() and x.get("name") != "istio-proxy"]
        if len(targets) != 1:
            raise NotQualified("Pod application-container identity ambiguous")
        container_name = targets[0]["name"]
        matching = [x for x in statuses if x.get("name") == container_name]
        if len(matching) != 1 or matching[0].get("ready") is not True or st.get("phase") != "Running":
            raise NotQualified("Application container not confirmed Ready")
        image = matching[0].get("imageID")
        uid = meta.get("uid")
        pod_ip = st.get("podIP")
        if not isinstance(image,str) or not image or not isinstance(uid,str) or len(uid)<12:
            raise NotQualified("Pod image identity or UID missing")
        try:
            ip = ipaddress.ip_address(pod_ip)
        except (ValueError, TypeError):
            raise NotQualified("Pod IP unavailable") from None
        if ip.version != 4:
            raise NotQualified("IPv6 Pod addresses need separate reviewed decoder")
        created=iso_time(meta.get("creationTimestamp"))
        started=matching[0].get("state",{}).get("running",{}).get("startedAt")
        if started:
            created=max(created,iso_time(started))
        row={"role":role,"namespace":ns,"uid":uid,"pod_name":name,
             "image_ref":str(targets[0].get("image", "")),"image_id":image,
             "ip":str(ip),"started":created}
        groups.setdefault(ns,{}).setdefault(role,[]).append(row)
    qualified=[(ns,roles) for ns,roles in groups.items() if all(k in roles for k in EXPECTED_ROLES)]
    if len(qualified) != 1:
        raise NotQualified("Unique CU/DU/AMF deployment not established; specify --namespace")
    ns, roles = qualified[0]
    if any(len(roles[k]) != 1 for k in EXPECTED_ROLES):
        raise NotQualified("Multiple candidate containers for current role")
    result = {role:roles[role][0] for role in EXPECTED_ROLES}
    if len({v["ip"] for v in result.values()}) != 3 or len({v["uid"] for v in result.values()}) != 3:
        raise NotQualified("Duplicate Pod identity/IP")
    if result["cu"]["image_id"] != result["du"]["image_id"]:
        raise NotQualified("CU and DU image IDs differ; review before binding")
    return result

EXPECTED_ROLES=("cu","du","amf")

def live_inventory(namespace=None):
    if not shutil.which("kubectl"):
        raise NotQualified("kubectl is unavailable")
    try:
        p = subprocess.run(["kubectl","get","pods","-A","-o","json","--request-timeout=8s"],
                           timeout=15, capture_output=True, check=False)
    except (subprocess.TimeoutExpired, OSError):
        raise NotQualified("Bounded Kubernetes read unavailable") from None
    if p.returncode != 0 or len(p.stdout) > 10_000_000:
        raise NotQualified("Kubernetes pod read failed or exceeded output bound")
    try:
        items = json.loads(p.stdout).get("items")
    except (ValueError, TypeError):
        raise NotQualified("Invalid Kubernetes pod JSON") from None
    return select_roles(items,namespace)

def public_identity(roles):
    return {role:{"pod_uid":data["uid"],"pod_name":data["pod_name"],
        "image":data["image_ref"].rsplit("/",1)[-1],"image_id":data["image_id"]}
        for role,data in roles.items()}

def display_filter(message,roles):
    protocol,src,dst,port=EXPECTED[message]
    return (f"{protocol}.{message}_element && ip.src == {roles[src]['ip']} && "
            f"ip.dst == {roles[dst]['ip']} && "
            f"(sctp.srcport == {port} || sctp.dstport == {port})")

def decoded_frames(pcap: Path, expr: str, runner=None):
    # Normal mode runs tshark only on an existing file; no live capture.
    cmd=["tshark","-n","-r",str(pcap),"-Y",expr,
         "-T","fields","-e","frame.number","-e","frame.time_epoch"]
    if runner is None:
        if not shutil.which("tshark"):
            raise NotQualified("tshark is unavailable")
        try:
            result=subprocess.run(cmd,capture_output=True,timeout=15,check=False)
        except (OSError,subprocess.TimeoutExpired):
            raise NotQualified("Bounded decoder invocation failed") from None
        if result.returncode != 0 or len(result.stdout)>80_000:
            raise NotQualified("Decoder failed or output exceeded safe bound")
        text=result.stdout.decode("ascii","strict")
    else:
        text=runner(cmd)
    output=[]
    for line in text.splitlines():
        values=line.split("\t")
        if len(values)!=2 or not re.fullmatch(r"[1-9][0-9]*", values[0]):
            raise NotQualified("Unexpected decoded frame data")
        try:
            when=float(values[1])
        except ValueError:
            raise NotQualified("Frame timestamp unavailable") from None
        if not (1_500_000_000 < when < 4_000_000_000):
            raise NotQualified("Frame timestamp implausible")
        output.append((int(values[0]),when))
    return sorted(set(output))

def validate_existing(pcap: Path, roles, contract, runner=None, clock=time.time):
    if pcap.is_symlink() or not pcap.is_file() or not stat.S_ISREG(pcap.stat().st_mode):
        raise NotQualified("Existing regular packet capture required")
    if not (128<=pcap.stat().st_size <= 5*1024*1024):
        raise NotQualified("Capture file missing or outside 128 B–5 MiB bound")
    rows={name:decoded_frames(pcap,display_filter(name,roles),runner) for name in EXPECTED}
    failures=[]
    for protocol,src,dst,port,msg in (
        ("ngap","amf","cu",38412,"NGSetupFailure"),
        ("f1ap","cu","du",38472,"F1SetupFailure")
    ):
        filter=(f"{protocol}.{msg}_element && ip.src == {roles[src]['ip']} && "
                f"ip.dst == {roles[dst]['ip']} && (sctp.srcport == {port} || sctp.dstport == {port})")
        failures.extend(decoded_frames(pcap,filter,runner))
    if failures:
        raise NotQualified("Decoded setup failure present in bound trace")
    frame_lists={name:[n for n,_ in vals] for name,vals in rows.items()}
    try:
        contract["validate"](frame_lists,[])
    except Exception:
        raise NotQualified("Imported F1AP/NGAP setup frame contract failed") from None
    # No reuse of a historical capture as proof for pods created after its packets.
    origin=max(roles[r]["started"] for r in EXPECTED_ROLES)
    latest=clock()
    for name,vals in rows.items():
        if any(t < origin-3 or t > latest+5 for _,t in vals):
            raise NotQualified("Packet timing cannot be bound to currently running Pod identities")
    if not (min(rows["NGSetupRequest"])[0] < min(rows["NGSetupResponse"])[0]
            and min(rows["F1SetupRequest"])[0] < min(rows["F1SetupResponse"])[0]):
        raise NotQualified("Response before request")
    return {"classification":"CURRENT_DECODED_ORDERED_SETUP_POD_IP_BOUND_NOT_FULL_3GPP_CONFORMANCE",
            "f1_setup":"ORDERED_PAIR", "ng_setup":"ORDERED_PAIR",
            "counts":{k:len(v) for k,v in rows.items()},"capture_sha256":sha(pcap),
            "peer_uids":{k:v["uid"] for k,v in roles.items()},
            "limitation":"No full 3GPP IE or transaction-ID conformance claim; no UE/NAS/PDU validation"}

def report(namespace=None,pcap=None):
    contract=verify_pins()
    control=governance()
    roles=live_inventory(namespace)
    summary={"status":"READ_ONLY", "source_integrity":"PINNED_51_FILES_PASS",
             "governance":control,"current_pods":public_identity(roles),
             "historical_ci_classification":"HISTORICAL_ISOLATED_ONLY",
             "runtime_f1ap_ngap":"PENDING_EXISTING_PCAP_DECODE", "executor":"DISABLED"}
    if pcap:
        summary["existing_capture_review"]=validate_existing(pcap,roles,contract)
        summary["runtime_f1ap_ngap"]=summary["existing_capture_review"]["classification"]
    return summary

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    flags=p.add_mutually_exclusive_group(required=True)
    flags.add_argument("--status",action="store_true",help="Read-only Dell Pod/source/governance report")
    flags.add_argument("--verify-existing-pcap",type=Path,
                       help="Decode an operator-owned existing <=5 MiB PCAP; no capture")
    p.add_argument("--namespace",help="Expected Kubernetes namespace for CU/DU/AMF")
    a=p.parse_args(argv)
    try:
        data=report(a.namespace,a.verify_existing_pcap)
        print(json.dumps(data,indent=2,sort_keys=True))
        print("L3_R36_READONLY_PROTOCOL_BRIDGE=COMPLETE")
    except (NotQualified,OSError,ValueError,KeyError,sqlite3.Error) as exc:
        # No raw stderr, packet data or credential-bearing stack trace.
        print("L3_R36=BLOCKED: " + str(exc),file=sys.stderr)
        return 1
    return 0

if __name__=="__main__":
    sys.exit(main())
