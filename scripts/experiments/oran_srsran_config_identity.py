#!/usr/bin/env python3
"""Reconcile retained srsRAN wire identity with pinned source defaults and historical render."""
import hashlib,json,re,sys
from pathlib import Path
import yaml
def need(x,msg):
    if not x:raise ValueError(msg)
p=Path(sys.argv[1]);source=Path(sys.argv[2]);out=Path(sys.argv[3])
receipt=json.loads((p/"aper-receipt.json").read_text())
need(receipt["status"]=="SRSRAN_APER_NODE_WIRE_PASS" and receipt["source_sha"]=="2cd8f807a5bd86bc0cc5cdcc30f3d4ee2ab8495f","wrong APER evidence")
need(receipt["original_capture_sha256"]=="f6aa29ef03b8f71a6347cd7e4f1e9dc5cb21e606cf7275797d0d8c91f2bc662b","wrong capture")
paths={"cu_up":"apps/units/o_cu_up/cu_up/cu_up_unit_config.h","du":"apps/units/flexible_o_du/o_du_high/du_high/du_high_config.h"}
defaults={};hashes={}
for role,path in paths.items():
    raw=(source/path).read_bytes();hashes[path]=hashlib.sha256(raw).hexdigest()
    m=re.findall(r"gnb_id_t\s+gnb_id\s*=\s*\{\s*(\d+)\s*,\s*(\d+)\s*\}",raw.decode())
    need(len(m)==1,"ambiguous source default "+role)
    defaults[role]=tuple(map(int,m[0]))
dupath="include/srsran/ran/gnb_du_id.h";raw=(source/dupath).read_bytes();hashes[dupath]=hashlib.sha256(raw).hexdigest()
need(re.search(r"enum class gnb_du_id_t\s*:\s*uint64_t\s*\{\s*min\s*=\s*0",raw.decode()),"DU ID minimum changed")
need("gnb_du_id_t gnb_du_id = gnb_du_id_t::min;" in (source/paths["du"]).read_text(),"DU default changed")
evidence={}
for role,chartrole in (("cu_up","cu"),("du","du")):
    docs=list(yaml.safe_load_all((p/(chartrole+".yaml")).read_text()))
    cm=[x for x in docs if x and x["kind"]=="ConfigMap"]
    need(len(cm)==1,"config count")
    cfg=yaml.safe_load(cm[0]["data"][chartrole+".yml"])
    ident=receipt["identities"][role];default=defaults[role]
    need((ident["gnb_id"],ident["bit_length"])==(cfg.get("gnb_id",default[0]),cfg.get("gnb_id_bit_length",default[1])),"wire/default mismatch")
    if role=="du":
        need(ident["du"]==[cfg.get("gnb_du_id",0)] and cfg["cell_cfg"]["plmn"]=="20893","DU config mismatch")
    else:
        need(ident["cu_up"]==[cfg["gnb_cu_up_id"]]==[1],"CU-UP component mismatch")
        need(cfg["e2"]["enable_cu_up_e2"] is True and cfg["e2"]["enable_cu_cp_e2"] is False,"wrong role")
    need(ident["plmn"]=="02f839","wrong PLMN")
    evidence[role]={"gnb_id":ident["gnb_id"],"bit_length":ident["bit_length"],"du":ident["du"],"cu_up":ident["cu_up"],"rendered_config_sha256":hashlib.sha256(cm[0]["data"][chartrole+".yml"].encode()).hexdigest()}
result={"status":"SRSRAN_HISTORICAL_RENDER_SOURCE_DEFAULT_MATCH_PASS","wire_capture":receipt["original_capture_sha256"],"historical_repo_sha":receipt["source_sha"],"srsran_source_sha":"11c9bbabb69873752500d676f55e0034f6caa5c5","source_hashes":hashes,"identities":evidence,"running_config_readback":False,"formal_conformance":False,"production_decision":"NO_GO"}
out.write_text(json.dumps(result,indent=2)+"\n")
print(json.dumps(result),flush=True)
