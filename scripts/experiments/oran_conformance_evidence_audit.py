#!/usr/bin/env python3
"""Audit existing successful receipts without rerunning RANs. Scope is scenario-level."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess

REPO="rathod9771/5g-kubernetes"
BRANCH="experiment/oran-conformance-20261210"
SOURCES={
 "srs_kpm":(48948810930,150550882024,"2537e9f0ef27f543542c7f91d7c9b75f23dabf71","SRSRAN_KUBERNETES_RIC_SERVICE_JOB_LIVE_UE_CUUP_DU_KPM_PASS"),
 "srs_rc":(48965675950,150604793981,"a41ae76aef404adfbb4f61c406b47815ac2b7c82","SRSRAN_K8S_RIC_SERVICE_LIVE_RC_SCHED_STATE_PASS"),
 "oai":(49498847419,152383819896,"12f91ec467a234898ec028fb45d0dad0f1941d53","OAI_RC_MULTIFLOW_READ_ONLY_CANDIDATE_PASS"),
}
def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def gh(*args):
    return subprocess.check_output(["gh",*args],text=True,timeout=120)
def get_receipt(key,out):
    run,job,sha,status=SOURCES[key]
    meta=json.loads(gh("api",f"repos/{REPO}/actions/runs/{run}"))
    require(meta["id"]==run and meta["head_sha"]==sha and meta["head_branch"]==BRANCH and meta["conclusion"]=="success",key+" run provenance")
    j=json.loads(gh("api",f"repos/{REPO}/actions/jobs/{job}"))
    require(j["id"]==job and j["run_id"]==run and j["conclusion"]=="success",key+" job provenance")
    log=gh("run","view",str(run),"--repo",REPO,"--job",str(job),"--log")
    matches=[]
    for line in log.splitlines():
        line=re.sub(r"\x1b\[[0-9;]*m","",line)
        for m in re.finditer(r'\{"status":\s*"'+re.escape(status)+r'"',line):
            try: d,_=json.JSONDecoder().raw_decode(line[m.start():])
            except json.JSONDecodeError:continue
            matches.append(d)
    require(len(matches)==1,key+" exact receipt")
    d=matches[0]
    require(d["source_sha"]==sha and d["status"]==status,key+" receipt identity")
    (out/(key+".json")).write_text(json.dumps(d,indent=2)+"\n")
    return d,{"run":run,"job":job,"sha":sha,"capture_sha256":d["capture_sha256"],"log_sha256":hashlib.sha256(log.encode()).hexdigest()}
def ordered(a,b):
    return bool(a and b and max(a)<min(b))
def setup(d,proto):
    x=d["setup"][proto]
    return ordered(x["request"],x["response"]) and not x["failure"]
def data(d):
    return (d["NAS_registration"] and d["PDU_session"] and d["UE_ipv4"]
        and d["icmp"]==[4,4] and d["active_ping"]==[48,48]
        and set(d["G_PDU_counts"])=={"f1u_ul","f1u_dl","ngu_ul","ngu_dl"}
        and all(v>0 for v in d["G_PDU_counts"].values())
        and bool(re.fullmatch("[0-9a-f]{64}",d["capture_sha256"]))
        and d["no_container_restarts"] and d["cleanup"])
def kpm(d,peers,count,subs):
    if set(d["e2_wire"])!=set(peers):return False
    if not (d["E2"] and d["KPM"] and d["kpm_subscription_callbacks"]==subs and d["kpm_indication_callbacks"]==count):return False
    for x in d["e2_wire"].values():
        if not (ordered(x["setup_request"],x["setup_response"]) and not x["setup_failure"]
                and ordered(x["setup_response"],x["subscription_response"])
                and ordered(x["subscription_response"],x["indication"])
                and ordered(x["indication"],x["deletion_response"])):return False
        if len(x["subscription_response"])!=len(x["deletion_response"]):return False
    return sum(len(x["indication"]) for x in d["e2_wire"].values())==count and sum(len(x["subscription_response"]) for x in d["e2_wire"].values())==subs
def rc(d):
    w=d["e2_wire"]
    return (d["RC_style"]==2 and d["RC_action"]==6 and d["policy_ratios"]==[100,25,100]
        and d["scheduler_state_readback"] and d["baseline_scope"]=="explicit 100 percent policy, not default config"
        and d["wire_cu_ue_f1ap_id"]==d["wire_du_ue_f1ap_id"]==d["scheduler_ue"]
        and [s[2] for s in d["applied_scheduler_states"][-3:]]==[51,12,51]
        and [s[4] for s in d["applied_scheduler_states"][-3:]]==[51,12,51]
        and len(w["control_request"])==len(w["control_ack"])==3 and not w["control_failure"]
        and all(a<b for a,b in zip(w["control_request"],w["control_ack"]))
        and all(a<b for a,b in zip(w["control_ack"][:-1],w["control_request"][1:])))
def oai_qos(d):
    m=d["multi_DRB_proof"]
    expect={"9":{"drb":1,"qfi":1},"1":{"drb":2,"qfi":2},"2":{"drb":2,"qfi":3},"3":{"drb":3,"qfi":4}}
    return (d["multi_DRB"] and d["ue_dedicated_rule_observed"] and m["mapping"]["flows"]==expect
        and all(ordered(x["request"],x["response"]) for p in ("ngap","f1ap") for x in m[p].values())
        and m["dedicated_qfi_icmp"]["UL"]>0 and m["dedicated_qfi_icmp"]["DL"]>0
        and set(d["udp_proof"])=={"2","3","9"}
        and all(x["roundtrips"]==4 and x["UL"]["all"]==x["UL"]["expected"]==8 and x["DL"]["all"]==x["DL"]["expected"]==8 for x in d["udp_proof"].values()))
def audit(d):
    s,r,o=(d[k] for k in ("srs_kpm","srs_rc","oai"))
    for k,x in d.items():
        require(data(x) and setup(x,"ngap") and setup(x,"f1ap"),k+" basic scenario")
    require(kpm(s,("cu_up","du"),43,2),"srs KPM wire")
    require(kpm(o,("cu","du"),90,3),"OAI KPM wire")
    require(rc(r),"srs RC policy and reversal")
    require(oai_qos(o),"OAI multi-flow evidence")
    p=o["rc_preview"]
    require(not o["live_RC"] and not p["live_bearer_control"] and p["mapping_before"]==p["mapping_after"]
        and p["rrc_reconfig_before"]==p["rrc_reconfig_after"] and len(p["wire"]["request"])==len(p["wire"]["ack"])==4,
        "OAI preview is not live control")
    # Regression controls: prove each independent verifier rejects corrupt evidence.
    for name,func,value,change in [
        ("missing_f1u",data,s,lambda x:x["G_PDU_counts"].update(f1u_ul=0)),
        ("setup_failure",lambda x:setup(x,"ngap"),s,lambda x:x["setup"]["ngap"]["failure"].append(99)),
        ("missing_deletion",lambda x:kpm(x,("cu_up","du"),43,2),s,lambda x:x["e2_wire"]["du"]["deletion_response"].clear()),
        ("bad_reversal",rc,r,lambda x:x["applied_scheduler_states"][-1].__setitem__(2,12)),
        ("missing_qfi_traffic",oai_qos,o,lambda x:x["udp_proof"]["2"].update(roundtrips=0))]:
        v=copy.deepcopy(value);change(v);require(not func(v),name+" negative control failed")
    return [
      ["3GPP","TS 38.413","NG Setup request/response","PASS_SCENARIO","PASS_SCENARIO","srs_kpm,oai"],
      ["3GPP","TS 38.473","F1 Setup request/response","PASS_SCENARIO","PASS_SCENARIO","srs_kpm,oai"],
      ["3GPP","TS 24.501; 38.331; 23.502","Registration/PDU and RRC integration","PASS_SCENARIO","PASS_SCENARIO","srs_kpm,oai"],
      ["3GPP","TS 29.281; 38.425","Bidirectional N3/F1-U G-PDU","PASS_SCENARIO","PASS_SCENARIO","srs_kpm,oai"],
      ["3GPP","TS 37.324; 38.413; 38.473","Same-session multi-DRB QoS","NOT_EVALUATED","PASS_SCENARIO","oai"],
      ["3GPP","TS 38.331; 38.323; 38.322; 38.321; 38.213/214","Clause-level RRC/PDCP/RLC/MAC/PHY, negative and mobility coverage","OPEN","OPEN","procedure trace audit"],
      ["3GPP","TS 38.141-1/2; 38.104","RF/base-station conformance","NOT_TESTED_RFSIM","NOT_TESTED_RFSIM","RF test equipment"],
      ["O-RAN","WG3 E2AP v3 family","E2 setup/subscription/indication/deletion","PASS_SCENARIO","PASS_SCENARIO","srs_kpm,oai"],
      ["O-RAN","WG3 E2SM-KPM v3.00 family","CU-UP/DU or integrated CU/DU reports","PASS_SCENARIO","PASS_SCENARIO","srs_kpm,oai"],
      ["O-RAN","WG3 E2SM-KPM","CU-CP KPM and timestamp validity","UNSUPPORTED_CU_CP_LATENCY_OPEN","LATENCY_OPEN","provider capability/measurement audit"],
      ["O-RAN","WG3 E2SM-RC","Style 2 Action 6 scheduler policy / Action 2 QoS mapping","PASS_SCENARIO","OPEN_LIVE_EFFECT","srs_rc,oai preview only"],
      ["O-RAN","WG3 E2AP/E2 test spec","Global E2 Node ID, RAN function IDs, request/action IDs, negative procedures","OPEN","OPEN","raw wire audit"],
      ["O-RAN","WG4/WG10","Open Fronthaul and O1 capability/applicability","OPEN_SCOPE","OPEN_SCOPE","deployment interface inventory"],
      ["Production","engineering","Load, recovery, lifecycle, security, operational integration","SEPARATE_NO_GO","SEPARATE_NO_GO","separate acceptance"],
    ]
def main():
    p=argparse.ArgumentParser();p.add_argument("--out",type=Path,required=True);a=p.parse_args()
    a.out.mkdir(parents=True,exist_ok=True)
    receipts={};sources={}
    for k in SOURCES:receipts[k],sources[k]=get_receipt(k,a.out)
    rows=audit(receipts)
    result={"status":"ORAN_EXISTING_EVIDENCE_AUDIT_PASS","scope":"pinned lab scenarios, not full clause coverage or certification","sources":sources,"rows":rows,"negative_controls":5,"3gpp_complete":False,"oran_complete":False,"production_decision":"NO_GO"}
    (a.out/"audit.json").write_text(json.dumps(result,indent=2)+"\n")
    md=["# Existing evidence audit","","| Domain | Specification family | Requirement | srsRAN | OAI | Evidence |","|---|---|---|---|---|---|"]
    md+=["| "+" | ".join(row)+" |" for row in rows]
    (a.out/"matrix.md").write_text("\n".join(md)+"\n")
    print(json.dumps(result),flush=True)
if __name__=="__main__":main()
