#!/usr/bin/env python3
"""Reconstruct historical srsRAN chart settings and pinned source defaults.
Matches retained APER evidence; not a live ConfigMap readback.
"""
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import yaml

SOURCE = "2cd8f807a5bd86bc0cc5cdcc30f3d4ee2ab8495f"
PIN = "11c9bbabb69873752500d676f55e0034f6caa5c5"
CAPTURE = "f6aa29ef03b8f71a6347cd7e4f1e9dc5cb21e606cf7275797d0d8c91f2bc662b"
SETUP = "2c731cdcb67068208a37b13ccbd9856ea8488743bf430f22dad3a8760796554e"
CU = "apps/units/o_cu_up/cu_up/cu_up_unit_config.h"
DU = "apps/units/flexible_o_du/o_du_high/du_high/du_high_config.h"
BUILDER = "apps/units/o_cu_up/o_cu_up_builder.cpp"
DU_FACTORY = "apps/units/flexible_o_du/o_du_high/o_du_high_unit_factory.cpp"

def need(ok, message):
    if not ok:
        raise ValueError(message)

def run(*args, **kwargs):
    return subprocess.check_output(args, text=True, timeout=90, **kwargs)

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def find(root, name):
    matches = list(root.rglob(name))
    need(len(matches) == 1 and matches[0].is_file(), "missing/duplicate artifact " + name)
    return matches[0]

def read(root, name):
    return json.loads(find(root, name).read_text())

def one(pattern, value):
    found = re.findall(pattern, value)
    need(len(found) == 1, "source pattern missing/ambiguous: " + pattern)
    return found[0]

def plmn_bcd(value):
    need(isinstance(value, str) and re.fullmatch(r"[0-9]{5,6}", value), "invalid PLMN")
    mcc, mnc = value[:3], value[3:]
    return (mcc[1] + mcc[0] + (mnc[2] if len(mnc) == 3 else "f") + mcc[2] + mnc[1] + mnc[0])

def default_identity(text):
    return tuple(map(int, one(r"gnb_id_t gnb_id = \{(\d+), (\d+)\};", text)))

def configuration(history, role, ric):
    release = "srsran-" + role
    renderer = history / "scripts/experiments/oran_k8s_srsran_cuup_kpm_renderer.py"
    raw = run("helm", "template", release, str(history / "helm/srsran-oran" / role),
              "--set-string", "image.reference=localhost/oran-ci/srsran:25.04.0-11c9bbabb6",
              "--set-string", "image.pullPolicy=Never",
              "--post-renderer", str(renderer),
              "--set", "e2.enabled=true", "--set-string", "e2.ricAddress=" + ric,
              "--set", "e2.rcEnabled=false")
    docs = [d for d in yaml.safe_load_all(raw) if d]
    cm = [d for d in docs if d["kind"] == "ConfigMap"]
    dep = [d for d in docs if d["kind"] == "Deployment"]
    need(len(cm) == len(dep) == 1, "unexpected Helm resources")
    cfg = yaml.safe_load(cm[0]["data"][role + ".yml"])
    init = cm[0]["data"][role + "-init.sh"]
    binary = {"cu": "srscu", "du": "srsdu"}[role]
    need("exec " + binary + " -c /etc/srsran/" + role + ".yml" in init, "startup argument drift")
    containers = dep[0]["spec"]["template"]["spec"]["containers"]
    need(containers[0]["command"] == ["bash", "/mnt/srsran/" + role + "-init.sh"], "startup command drift")
    need(cfg["e2"]["addr"] == ric and cfg["e2"]["e2sm_kpm_enabled"] is True and
         cfg["e2"]["e2sm_rc_enabled"] is False, "E2 configuration drift")
    if role == "cu":
        need(cfg["e2"]["enable_cu_up_e2"] is True and cfg["e2"]["enable_cu_cp_e2"] is False, "CU-UP scope drift")
    else:
        need(cfg["e2"]["enable_du_e2"] is True, "DU scope drift")
    return cfg, hashlib.sha256(cm[0]["data"][role + ".yml"].encode()).hexdigest()

def compare(expected, actual):
    need(set(expected) == set(actual) == {"cu_up", "du"}, "peer set mismatch")
    for role, ex in expected.items():
        ac = actual[role]
        for key, value in ex.items():
            need(type(ac.get(key)) is type(value) and ac[key] == value, f"{role} {key} mismatch")
        need(ac["aper_roundtrip"] is True, "roundtrip not proven")

def negative_controls(expected, actual):
    for role in expected:
        for key in ("gnb_id", "bit_length", "plmn", "cu_up", "du"):
            bad = copy.deepcopy(actual)
            value = bad[role][key]
            bad[role][key] = value + 1 if type(value) is int else ("ffffff" if isinstance(value, str) else [999])
            try:
                compare(expected, bad)
            except ValueError:
                continue
            raise ValueError("negative mutation accepted " + role + " " + key)
    return 10

def main():
    history, source, original, replay, output = map(Path, sys.argv[1:])
    need(run("git", "-C", str(history), "rev-parse", "HEAD").strip() == SOURCE, "historical chart source pin")
    need(run("git", "-C", str(source), "rev-parse", "HEAD").strip() == PIN, "upstream source pin")
    need(not run("git", "-C", str(source), "status", "--porcelain").strip(), "dirty upstream source")
    old = read(original, "oran-k8s-srsran-cuup-du-kpm-receipt.json")
    projection = read(original, "oran-wire-ie-projection.json")
    aper = read(replay, "aper-receipt.json")
    need(old["source_sha"] == projection["source_sha"] == aper["source_sha"] == SOURCE, "source mismatch")
    need(old["capture_sha256"] == projection["capture_sha256"] == aper["original_capture_sha256"] == CAPTURE, "capture mismatch")
    need(aper["status"] == "SRSRAN_APER_NODE_WIRE_PASS" and aper["setup_capture_sha256"] ==
         sha(find(original, "oran-e2-setup-only.pcapng")) == SETUP, "APER evidence mismatch")
    need(old["status"] == "SRSRAN_KUBERNETES_RIC_SERVICE_JOB_LIVE_UE_CUUP_DU_KPM_PASS" and
         old["active_ping"] == [48, 48] and old["cleanup"] is True and old["no_container_restarts"] is True, "runtime gates")
    image = old["image_ids"]["srsran-cu"]["cu"]
    need(image == old["image_ids"]["srsran-du"]["du"] and re.fullmatch(r"sha256:[0-9a-f]{64}", image), "CU/DU image mismatch")
    img_proof = find(original, "oran-k8s-image-proof.txt").read_text()
    need("localhost/oran-ci/srsran:25.04.0-11c9bbabb6 " + image in img_proof.splitlines(), "image evidence mismatch")
    # Reapply exact original experimental overlay and compare source hashes and diff.
    pre = sha(source / BUILDER)
    emitted = run(sys.executable, str(history / "scripts/experiments/oran_srsran_cuup_kpm_source.py"), str(source))
    post = sha(source / BUILDER)
    saved = find(original, "cuup-capability-audit.txt").read_text()
    for tag, value in (("CU_UP_BUILDER_BEFORE", pre), ("CU_UP_BUILDER_AFTER", post)):
        need(tag + "=" + value in emitted.splitlines() and tag + "=" + value in saved.splitlines(), "overlay hash mismatch")
    patch = run("git", "-C", str(source), "diff", "--", BUILDER)
    patch_path = find(original, "cuup-plmn.patch")
    need(patch.encode() == patch_path.read_bytes(), "historical overlay patch mismatch")
    cuplmn = one(r'config\.cu_up_cfg\.plmn = "([0-9]{5,6})";', (source / BUILDER).read_text())
    need(cuplmn == old["CU_UP_experimental_PLMN"], "CU PLMN receipt mismatch")
    # Check actual pinned E2 configuration propagation, not merely a default constant.
    builder = (source / BUILDER).read_text()
    need("unit_cfg.e2_cfg.base_config, unit_cfg.cu_up_cfg.gnb_id, config.cu_up_cfg.plmn, config.cu_up_cfg.cu_up_id" in builder, "CU E2 source path changed")
    factory = (source / DU_FACTORY).read_text()
    need(re.search(r"generate_e2_config\(o_du_high_unit_cfg.e2_cfg,\s*du_high_unit_cfg.gnb_id,\s*du_high_unit_cfg.cells_cfg.front\(\).cell.plmn,\s*du_hi_cfg.ran.gnb_du_id\)", factory), "DU E2 source path changed")
    cu_default = default_identity((source / CU).read_text())
    du_default = default_identity((source / DU).read_text())
    du_min = int(one(r"gnb_du_id_t : uint64_t \{ min = (\d+),", (source / "include/srsran/ran/gnb_du_id.h").read_text()))
    need("gnb_du_id_t gnb_du_id = gnb_du_id_t::min;" in (source / DU).read_text(), "DU default ID drift")
    ric = old["RIC_pod"]["service_ip"]
    need(ric in projection["endpoints"]["ric"], "RIC service not in retained endpoints")
    cu, cu_hash = configuration(history, "cu", ric)
    du, du_hash = configuration(history, "du", ric)
    plmns = [p["plmn"] for a in cu["cu_cp"]["amf"]["supported_tracking_areas"] for p in a["plmn_list"]]
    need(plmns == [cuplmn] and du["cell_cfg"]["plmn"] == cuplmn, "PLMN config mismatch")
    need(cu["gnb_cu_up_id"] == old["CU_UP_configured_id"], "CU-UP config receipt mismatch")
    expected = {
        "cu_up": {"gnb_id": cu.get("gnb_id", cu_default[0]), "bit_length": cu.get("gnb_id_bit_length", cu_default[1]),
                  "plmn": plmn_bcd(cuplmn), "cu_up": [cu["gnb_cu_up_id"]], "du": []},
        "du": {"gnb_id": du.get("gnb_id", du_default[0]), "bit_length": du.get("gnb_id_bit_length", du_default[1]),
               "plmn": plmn_bcd(du["cell_cfg"]["plmn"]), "cu_up": [], "du": [du.get("gnb_du_id", du_min)]}}
    compare(expected, aper["identities"])
    negatives = negative_controls(expected, aper["identities"])
    need(plmn_bcd("20893") == "02f839" and plmn_bcd("310260") == "130062", "PLMN conversion self-test")
    receipt = {"status": "SRSRAN_E2_HISTORICAL_CONFIG_WIRE_MATCH_PASS",
               "source_sha": SOURCE, "upstream_source": PIN, "capture_sha256": CAPTURE,
               "setup_capture_sha256": SETUP, "image_id": image, "overlay_patch_sha256": sha(patch_path),
               "reconstructed_config_sha256": {"cu": cu_hash, "du": du_hash}, "expected": expected,
               "actual": aper["identities"], "negative_controls_passed": negatives,
               "historical_config_reconstruction_match": True, "actual_runtime_config_readback": False,
               "formal_conformance": False, "production_decision": "NO_GO"}
    output.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt), flush=True)

if __name__ == "__main__":
    main()
