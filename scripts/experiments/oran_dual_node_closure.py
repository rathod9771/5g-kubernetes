#!/usr/bin/env python3
"""Dual-RAN wire identity qualification from exact immutable GitHub artifacts.

Checks only bounded packet/config scenarios. NEVER claims formal conformance.
"""
import argparse,copy,hashlib,json,re
from pathlib import Path

SRS_SOURCE="11c9bbabb69873752500d676f55e0034f6caa5c5"
SRS_RUN=50277131820
OAI_RUN=50277132041
SRS_CAPTURE="f6aa29ef03b8f71a6347cd7e4f1e9dc5cb21e606cf7275797d0d8c91f2bc662b"
OAI_CAPTURE="fb566c6e3c5274c5818dec3eb98c8156d9a78ece68a4f02ecd75bec9a1ba5b2c"

def need(x,reason):
    if not x:raise ValueError(reason)
def hexdigest(x):
    return isinstance(x,str) and re.fullmatch(r"[0-9a-f]{64}",x) is not None
def audit(s,o,receipt):
    need(s["status"]=="SRSRAN_HISTORICAL_RENDER_SOURCE_DEFAULT_MATCH_PASS","srs result")
    need(s["srsran_source_sha"]==SRS_SOURCE and s["wire_capture"]==SRS_CAPTURE,"srs provenance")
    need(s["historical_repo_sha"]=="2cd8f807a5bd86bc0cc5cdcc30f3d4ee2ab8495f","srs historical source")
    need(set(s["identities"])=={"cu_up","du"},"srs roles")
    for role,component in (("cu_up","cu_up"),("du","du")):
        n=s["identities"][role]
        need(n["gnb_id"]==411 and n["bit_length"]==22,"srs gNB identity")
        need(n[component]==([1] if role=="cu_up" else [0]),"srs component")
        need(hexdigest(n["rendered_config_sha256"]),"srs config hash")
    need(s["running_config_readback"] is False and s["formal_conformance"] is False and s["production_decision"]=="NO_GO","srs honest scope")
    need(o["status"]=="OAI_APER_NODE_CONFIG_WIRE_PASS","oai result")
    need(o["source_sha"]=="82e151f58ba06e38b9044fc95a2ffcabab8be37e" and o["capture_sha256"]==OAI_CAPTURE,"oai provenance")
    need(o["numeric_config_match"] is True and o["bit_length_wire_verified"] is True,"oai numeric proof")
    need(o["configured_bit_length_explicit"] is False,"oai source bitlength caveat")
    need(set(o["identities"])==set(o["configuration"])==set(o["lifecycle"])=={"cu","du"},"oai roles")
    for role in ("cu","du"):
        ident=o["identities"][role];conf=o["configuration"][role];lc=o["lifecycle"][role]
        need(ident["plmn"]==conf["plmn"]=="02f839","oai plmn")
        need(ident["gnb_id"]==conf["gnb_id"]==3584 and ident["bit_length"]==32 and ident["encoded_hex"]=="00000e00","oai id")
        need(ident["du"]==conf["du"]==([3584] if role=="du" else []),"oai component")
        need(ident["cu_up"]==conf["cu_up"]==[] and ident["aper_roundtrip"] is True,"oai aper")
        need(hexdigest(ident["identity_ie_sha256"]) and hexdigest(conf["config_sha256"]) and conf["pod_uid"] and conf["pod_ip"],"oai configuration provenance")
        need(lc["encoded_identity_observed"] is True and lc["node"]["gnb_id"]["encoded_hex"]==ident["encoded_hex"],"oai lifecycle source")
        need(lc["advertised_functions"]==lc["accepted_functions"]==[2,3],"oai RAN functions")
        need(sum(a["indications"] for a in lc["subscriptions"])==lc["indications"],"oai indication lifecycle")
        need(len(lc["subscriptions"])==(1 if role=="cu" else 2),"oai subscriptions")
    need(o["lifecycle"]["cu"]["indications"]==30 and o["lifecycle"]["du"]["indications"]==60,"oai indication count")
    need(len(o["lifecycle"]["cu"]["control_correlations"])==4 and not o["lifecycle"]["du"]["control_correlations"],"oai bounded RC preview frames")
    for x in o["lifecycle"]["cu"]["control_correlations"]:
        need(x["request"]<x["ack"] and x["key"][2]==3,"oai RC request/ACK")
    need(o["live_rc"] is False and o["formal_conformance"] is False and o["production_decision"]=="NO_GO","oai honest scope")
    need(receipt["status"]=="OAI_RC_MULTIFLOW_READ_ONLY_CANDIDATE_PASS","baseline")
    need(receipt["source_sha"]==o["source_sha"] and receipt["capture_sha256"]==o["capture_sha256"],"baseline/capture provenance")
    need(receipt["rc_preview"]["mutation_requested"] is False and receipt["rc_preview"]["live_bearer_control"] is False and receipt["live_RC"] is False,"RC not live")
    need(receipt["rc_preview"]["mapping_before"]==receipt["rc_preview"]["mapping_after"],"preview altered map")
    need(receipt["rc_preview"]["rrc_owner_probe"]["exclusive_ownership_qualified"] is False,"owner unqualified")
    need(receipt["no_container_restarts"] and receipt["cleanup"] and receipt["NAS_registration"] and receipt["PDU_session"],"baseline runtime")
    for role in ("cu","du"):
        need(receipt["e2_wire"][role]["indication"],"missing historical traffic")
        need(len(receipt["e2_wire"][role]["indication"])==o["lifecycle"][role]["indications"],"wire frame count")
    need([x["request"] for x in o["lifecycle"]["cu"]["control_correlations"]]==receipt["rc_preview"]["wire"]["request"],"RC request frames")
    need([x["ack"] for x in o["lifecycle"]["cu"]["control_correlations"]]==receipt["rc_preview"]["wire"]["ack"],"RC ACK frames")
    return {"status":"DUAL_ORAN_NODE_IDENTITY_SCOPED_PASS","sources":{"srs":{"run":SRS_RUN,"source_sha":SRS_SOURCE,"capture_sha256":SRS_CAPTURE,"config_basis":"historical_pin_plus_helm_render_not_live_readback"},"oai":{"run":OAI_RUN,"source_sha":o["source_sha"],"capture_sha256":OAI_CAPTURE,"config_basis":"actual_pod_running_config"}},"srsran":{"gnb_id":411,"bits":22,"cu_up_id":1,"du_id":0,"qualified":"wire_and_pinned_historical_render"},"oai":{"gnb_id":3584,"bits":32,"du_id":3584,"qualified":"wire_and_actual_running_config","rc_preview_ack_pairs":4,"live_rc":False},"scope":{"formal_certification":False,"full_3gpp_conformance":False,"full_oran_conformance":False,"production_decision":"NO_GO","oai_exclusive_owner":False}}

def negative(s,o,receipt):
    tests=[
      ("srs_wrong_source",lambda a,b,c:a.update(srsran_source_sha="0"*40)),
      ("srs_wrong_id",lambda a,b,c:a["identities"]["du"].update(gnb_id=412)),
      ("srs_forged_live",lambda a,b,c:a.update(running_config_readback=True)),
      ("oai_wrong_capture",lambda a,b,c:b.update(capture_sha256="0"*64)),
      ("oai_wrong_bit_length",lambda a,b,c:b["identities"]["du"].update(bit_length=22)),
      ("oai_wrong_config",lambda a,b,c:b["configuration"]["cu"].update(gnb_id=44)),
      ("oai_wrong_du",lambda a,b,c:b["identities"]["du"].update(du=[44])),
      ("oai_missing_aper",lambda a,b,c:b["identities"]["cu"].update(aper_roundtrip=False)),
      ("oai_missing_function",lambda a,b,c:b["lifecycle"]["cu"].update(accepted_functions=[2])),
      ("oai_dropped_indication",lambda a,b,c:b["lifecycle"]["du"].update(indications=59)),
      ("oai_unsafe_rc_claim",lambda a,b,c:b.update(live_rc=True)),
      ("oai_owner_forgery",lambda a,b,c:c["rc_preview"]["rrc_owner_probe"].update(exclusive_ownership_qualified=True)),
      ("oai_mapping_mutation",lambda a,b,c:c["rc_preview"]["mapping_after"]["flows"]["1"].update(drb=3)),
    ]
    for name,mutate in tests:
        a,b,c=copy.deepcopy((s,o,receipt))
        mutate(a,b,c)
        try:audit(a,b,c)
        except ValueError:pass
        else:raise ValueError("NEGATIVE_TEST_ACCEPTED "+name)
    return [x[0] for x in tests]

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("folder",type=Path);parser.add_argument("out",type=Path)
    args=parser.parse_args();p=args.folder
    s=json.loads((p/"config-receipt.json").read_text())
    o=json.loads((p/"oai-aper-node-receipt.json").read_text())
    receipt=json.loads((p/"oran-k8s-oai-w25-multidrb-receipt.json").read_text())
    summary=audit(s,o,receipt)
    summary["negative_controls"]=negative(s,o,receipt)
    summary["negative_controls_passed"]=len(summary["negative_controls"])
    args.out.write_text(json.dumps(summary,indent=2)+"\n")
    print("DUAL_ORAN_NODE_IDENTITY_SCOPED_PASS="+json.dumps(summary),flush=True)

if __name__=="__main__":main()
