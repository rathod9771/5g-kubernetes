#!/usr/bin/env python3
"""Independent preview xApp Job and read-only RRC rejection evidence."""
import json
from pathlib import Path
import re
import time
import yaml
import oran_k8s_oai_signaling as k
import oran_k8s_ric_service as rp
from oran_oai_rc_multiflow_evidence import assignments, candidate

def run(ip,ric,mapping,config,labels,out):
    rp.check(ric)
    amf=k.kub("exec","deployment/qualification-core","--","cat","/tmp/stage4k-log/amf.log")
    pairs=set((int(a),int(b)) for a,b in re.findall(r"RAN_UE_NGAP_ID\[(\d+)\]\s+AMF_UE_NGAP_ID\[(\d+)\]",amf))
    if len(pairs)!=1: raise RuntimeError("Ambiguous actual NGAP UE identity")
    ue,amf_id=next(iter(pairs))
    if ue!=mapping["ue"]: raise RuntimeError("NGAP/CU UE identity mismatch")
    guami=yaml.safe_load((config/"amf.yaml").read_text())["amf"]["guami"]
    if len(guami)!=1: raise RuntimeError("Ambiguous GUAMI configuration")
    g=guami[0]; plmn=g["plmn_id"]; aid=g["amf_id"]
    d,target=candidate(mapping); default=mapping["flows"]["9"]
    before=k.kub("logs","deployment/oran-oai-cu")
    if assignments(before)!=mapping or "OAI_RC_PREVIEW_REJECT RRC" in before:
        raise RuntimeError("Unexpected initial preview state")
    values={"ORAN_RC_CU_UE_ID":ue,"ORAN_RC_AMF_UE_ID":amf_id,
            "ORAN_RC_MCC":plmn["mcc"],"ORAN_RC_MNC":plmn["mnc"],"ORAN_RC_MNC_DIGITS":len(str(plmn["mnc"])),
            "ORAN_RC_REGION":aid["region"],"ORAN_RC_SET":aid["set"],"ORAN_RC_POINTER":aid.get("pointer",0),
            "ORAN_RC_QFI":d["qfi"],"ORAN_RC_DRB":d["drb"],"ORAN_RC_DEFAULT_DRB":default["drb"],"ORAN_RC_TARGET_DRB":target}
    job="qualification-rc-preview-xapp"
    k.apply({"apiVersion":"batch/v1","kind":"Job","metadata":{"name":job},
        "spec":{"backoffLimit":0,"activeDeadlineSeconds":95,"template":{"metadata":{"labels":{"app":job}},
        "spec":{"restartPolicy":"Never","hostNetwork":False,"automountServiceAccountToken":False,
        "containers":[{"name":"xapp","image":"localhost/oran-ci/flexric:pod-runtime","imagePullPolicy":"Never",
            "env":[{"name":a,"value":str(b)} for a,b in values.items()],
            "command":["/opt/ric/run","/opt/ric/xapp_rc_prb","-a",ip],
            "securityContext":{"allowPrivilegeEscalation":False,"capabilities":{"drop":["ALL"]}}}]}}}})
    deadline=time.monotonic()+110
    while time.monotonic()<deadline:
        k.demand(labels)
        j=json.loads(k.kub("get","job",job,"-o","json"))
        if j["status"].get("succeeded") or j["status"].get("failed"): break
        time.sleep(2)
    else: raise RuntimeError("RC preview xApp Job timed out")
    pod=k.pod_for(job); c=pod["status"]["containerStatuses"][0]
    logs=k.kub("logs",pod["metadata"]["name"])
    print("RC_PREVIEW_XAPP_LOG:\n"+logs[-10000:],flush=True)
    if c["imageID"]!=ric["image_id"] or c["restartCount"] or c["state"].get("terminated",{}).get("exitCode")!=0:
        raise RuntimeError("RC preview xApp failed")
    if len(re.findall(r"RC_PREVIEW_API_RESPONSE step=\d+",logs))!=4:
        raise RuntimeError("Missing xApp responses")
    reasons=[]
    for i in range(20):
        after=k.kub("logs","deployment/oran-oai-cu")
        reasons=re.findall(r"OAI_RC_PREVIEW_REJECT RRC reason=(\w+) mutation=0",after)
        candidates=re.findall(r"OAI_RC_PREVIEW_CANDIDATE ue=(\d+) session=(\d+) qfi=(\d+) source=(\d+) target=(\d+) direction=(\d+) mutation=0",after)
        if len(reasons)>=3 and candidates: break
        time.sleep(1)
    proof={"identity":{"ran_ue":ue,"amf_ue":amf_id},"xapp":{"pod_ip":pod["status"]["podIP"],"uid":pod["metadata"]["uid"],"image_id":c["imageID"]},
        "reasons":reasons,"candidates":candidates,"identity_diagnostics":re.findall(r"OAI_RC_IDENTITY_DIAG[^\n]*",after),"mapping_before":mapping,"mapping_after":assignments(after),
        "rrc_reconfig_before":before.count("Received RRCReconfigurationComplete"),
        "rrc_reconfig_after":after.count("Received RRCReconfigurationComplete"),
        "callback_rejections":after.count("OAI_RC_PREVIEW_REJECT callback input"),
        "mutation_requested":False,"live_bearer_control":False,"e2_ack_is_application_success":False}
    (Path(out)/"oran-rc-preview-runtime.json").write_text(json.dumps(proof,indent=2)+"\n")
    print("OAI_RC_PREVIEW_RUNTIME="+json.dumps(proof),flush=True)
    expected=["unknown_qfi_or_noop","invalid_source_or_default_drb","identity_mismatch"]
    expected_candidate=[tuple(map(str,(ue,mapping["session"],d["qfi"],d["drb"],target,0)))]
    if candidates!=expected_candidate or reasons!=expected or proof["callback_rejections"] or proof["mapping_after"]!=mapping or proof["rrc_reconfig_before"]!=proof["rrc_reconfig_after"]:
        raise RuntimeError("RC task dispatch or read-only gate failed")
    ping=k.kub("exec","deployment/qualification-ue","--","ping","-I","oaitun_ue1","-c","4","-W","2","10.45.0.1")
    if not re.search(r"4 packets transmitted,\s*4 (?:packets )?received",ping) or "0% packet loss" not in ping:
        raise RuntimeError("Post-preview traffic failed")
    proof["post_preview_ping"]=[4,4]
    return proof
