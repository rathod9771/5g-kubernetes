#!/usr/bin/env python3
"""Fail closed on missing native test groups. No live RC claim."""
import hashlib
import json
import os
import sys
from pathlib import Path
import xml.etree.ElementTree as ET

root=Path(sys.argv[1])
groups={
    "e2": {"ric_control_procedure_setup","ric_control_procedure_fail","ric_control_procedure_packed","ric_control_procedure_ho"},
    "du": {"when_new_ric_config_is_started_then_du_manager_starts_mac_config_and_waits_for_mac_response",
           "when_mac_finished_configuration_then_procedure_finishes",
           "when_new_ric_config_is_started_but_another_ue_procedure_is_running_then_ric_config_waits",
           "oran_rc_empty_policy_is_rejected_before_mac","oran_rc_mac_rejection_is_not_success",
           "oran_rc_restrictive_policy_maps_to_both_grant_limits","oran_rc_relaxed_policy_maps_to_full_grant_range"},
    "scheduler":{"single_ue_limited_to_max_rbs","multi_ue_limited_to_max_rbs"},
}
results={}
for group,required in groups.items():
    p=root/(group+".xml")
    cases=ET.parse(p).getroot().findall(".//testcase")
    names={c.attrib["name"] for c in cases}
    if not required<=names:
        raise RuntimeError(f"{group}: missing {sorted(required-names)}")
    if any(c.find("failure") is not None or c.find("error") is not None or c.find("skipped") is not None or c.get("status")!="run" or c.get("result")!="completed" for c in cases):
        raise RuntimeError(f"{group}: failed, skipped, or incomplete native tests")
    if group=="scheduler" and len(cases)<3:
        raise RuntimeError("Missing slice scheduler fixtures")
    results[group]={"passed":len(cases),"names":[c.attrib["classname"]+"."+c.attrib["name"] for c in cases],
                    "sha256":hashlib.sha256(p.read_bytes()).hexdigest()}
receipt={"status":"SRSRAN_RC_NATIVE_COMPONENT_TEST_PASS","source_sha":os.environ.get("GITHUB_SHA"),
         "srsran_pin":"11c9bbabb69873752500d676f55e0034f6caa5c5","groups":results,
         "live_e2_control":False,"same_ue_reversal":False,"mac_test_double":True,
         "scheduler_simulation":True,"production_decision":"NO_GO"}
(root/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
print(json.dumps(receipt))
