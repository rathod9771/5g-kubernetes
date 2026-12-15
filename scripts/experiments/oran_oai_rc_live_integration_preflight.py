#!/usr/bin/env python3
"""Pinned source preflight for RC transaction integration; no mutation."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

PIN = "31eb466a7d598a7f0a8850b0a7405dca16290b9a"
CHECKS = {
    "openair2/RRC/NR/cucp_cuup_direct.c": ["e1_bearer_context_modif(req);"],
    "openair2/RRC/NR/rrc_gNB_NGAP.c": ["static void nr_rrc_override_flow_mapping_info(", "mod->numQosFlowsMod = 0;", "fill_e1_qos_flow_to_setup(&q->qos)"],
    "openair2/LAYER2/nr_pdcp/cucp_cuup_handler.c": ["modified->numQosFlowSetup = to_modif->numQosFlowsMod;", "modified->qosFlows[q].qfi = qfi_list[q] = to_modif->qosFlows[q].qfi;", "nr_sdap_entity_update_qos_flows(req->gNB_cu_up_ue_id,"],
    "openair2/SDAP/nr_sdap/nr_sdap_entity.c": ["void nr_sdap_entity_update_qos_flows(", "gNB SDAP: no entity for UE", "entity->qfi2drb_map_update(entity, &sdap);"],
    "openair2/RRC/NR/rrc_gNB.c": ["case RRC_PDUSESSION_MODIFY:", "rrc_gNB_send_NGAP_PDUSESSION_MODIFY_RESP(rrc, UE, xid);", "if (pdu_session->status == PDU_SESSION_STATUS_TOMODIFY)", "fill_security_info(rrc, UE, req->secInfo);", "case E1AP_BEARER_CONTEXT_MODIFICATION_RESP:", "case E1AP_BEARER_CONTEXT_MODIFICATION_FAIL:"],
}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    args = parser.parse_args()
    def git(*cmd):
        return subprocess.check_output(["git", "-C", str(args.source), *cmd], text=True).strip()
    if git("rev-parse", "HEAD") != PIN or git("status", "--porcelain"):
        raise RuntimeError("Expected clean pinned OAI source")
    proof = {}
    for path, anchors in CHECKS.items():
        data = (args.source / path).read_bytes()
        source = data.decode("utf-8")
        for anchor in anchors:
            if anchor not in source:
                raise RuntimeError(f"Missing source anchor {path}: {anchor}")
        proof[path] = {"sha256": hashlib.sha256(data).hexdigest(), "anchors": len(anchors)}
    print(json.dumps({"status": "OAI_RC_LIVE_INTEGRATION_SOURCE_PREFLIGHT_PASS", "source": PIN, "files": proof, "independent_sdap_readback_qualified": False, "exclusive_ownership_qualified": False, "live_e1_dispatch": False, "live_rrc_completion": False, "production_decision": "NO_GO"}, sort_keys=True))

if __name__ == "__main__":
    main()
