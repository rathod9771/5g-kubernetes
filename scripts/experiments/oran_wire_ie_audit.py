#!/usr/bin/env python3
"""Decode selected IEs from live isolated captures; never retain PCAP/PDML or NAS bytes."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

def require(v,msg):
    if not v:raise ValueError(msg)
def fields(node,name):
    return [x for x in node.iter("field") if x.get("name","").casefold()==name.casefold()]
def nums(node,name):
    values=[]
    for f in fields(node,name):
        v=f.get("show","")
        require(v.isdecimal(),"non-decimal "+name)
        values.append(int(v))
    return sorted(set(values))
def one_num(node,name):
    v=nums(node,name)
    require(len(v)==1,"missing/ambiguous "+name)
    return v[0]
def raw(node,name):
    return sorted({f.get("value","").lower() for f in fields(node,name) if re.fullmatch(r"[0-9a-fA-F]+",f.get("value",""))})
def only_raw(node,name):
    v=raw(node,name);require(len(v)==1,"missing/ambiguous "+name);return v[0]
def proc(node,prefix,name):
    return fields(node,prefix+"."+name+"_element")
E2_MSGS=("E2setupRequest","E2setupResponse","E2setupFailure","RICsubscriptionRequest","RICsubscriptionResponse","RICsubscriptionFailure","RICindication","RICsubscriptionDeleteRequest","RICsubscriptionDeleteResponse","RICsubscriptionDeleteFailure","RICcontrolRequest","RICcontrolAcknowledge","RICcontrolFailure")
KEY=("e2ap.ricRequestorID","e2ap.ricInstanceID","e2ap.RANfunctionID")
def decode_e2(pdu,frame,direction):
    kinds=[name for name in E2_MSGS if proc(pdu,"e2ap",name)]
    if not kinds:return None
    require(len(kinds)==1,"ambiguous E2 procedure")
    kind=kinds[0];nodes=proc(pdu,"e2ap",kind)
    require(len(nodes)==1,"ambiguous E2 message")
    n=nodes[0];row={"frame":frame,"direction":direction,"kind":kind}
    if kind=="E2setupRequest":
        ident=fields(n,"e2ap.GlobalE2node_ID")
        require(len(ident)==1,"missing/ambiguous GlobalE2node-ID")
        ident=ident[0]
        row["node"]={"choice":one_num(ident,"e2ap.GlobalE2node_ID"),
                     "plmn":only_raw(ident,"e2ap.pLMN_Identity"),
                     "gnb_id":only_raw(ident,"e2ap.gnb_id"),
                     "du":nums(ident,"e2ap.gNB_DU_ID"),
                     "cu_up":nums(ident,"e2ap.gNB_CU_UP_ID")}
        row["functions"]=nums(n,KEY[2])
    elif kind=="E2setupResponse":
        row["functions"]=nums(n,KEY[2])
    elif kind not in ("E2setupFailure",):
        row["key"]=[one_num(n,x) for x in KEY]
        row["actions"]=nums(n,"e2ap.RICactionID")
    return row
def audit_e2(rows,role):
    rows=sorted(rows,key=lambda x:x["frame"])
    requests=[x for x in rows if x["kind"]=="E2setupRequest"]
    responses=[x for x in rows if x["kind"]=="E2setupResponse"]
    require(len(requests)==len(responses)==1,"setup count "+role)
    req,rsp=requests[0],responses[0]
    require(req["direction"]=="to_ric" and rsp["direction"]=="from_ric" and req["frame"]<rsp["frame"],"setup order "+role)
    n=req["node"]
    require(n["plmn"]=="02f839","unexpected synthetic PLMN "+role)
    require(len(n["gnb_id"])>=6,"missing gNB identity "+role)
    if role=="du":require(len(n["du"])==1,"DU component ID missing")
    if role=="cu_up":require(n["cu_up"]==[1],"CU-UP component ID mismatch")
    accepted=set(rsp["functions"])
    require(accepted and accepted<=set(req["functions"]),"unadvertised accepted RAN function")
    pending={};active={};deleting=set();controls={};done=[];rc_done=[];ind=0
    for x in rows:
        k=x["kind"]
        require(not k.endswith("Failure"),"wire failure "+role+" "+k)
        if k.startswith("E2setup"):continue
        require(x["frame"]>rsp["frame"],"operation before setup")
        key=tuple(x["key"])
        require(key[2] in accepted,"unaccepted RAN function")
        acts=set(x["actions"])
        to_ric=x["direction"]=="to_ric"
        if k=="RICsubscriptionRequest":
            require(not to_ric and key not in pending and key not in active and acts,"bad subscription request")
            pending[key]=(acts,x["frame"])
        elif k=="RICsubscriptionResponse":
            require(to_ric and key in pending and acts and acts<=pending[key][0],"bad admitted action")
            active[key]={"actions":acts,"request":pending.pop(key)[1],"response":x["frame"],"indications":0}
        elif k=="RICindication":
            require(to_ric and key in active and key not in deleting and len(acts)==1 and acts<=active[key]["actions"],"indication identity/action mismatch")
            active[key]["indications"]+=1;ind+=1
        elif k=="RICsubscriptionDeleteRequest":
            require(not to_ric and key in active and key not in deleting,"bad delete request")
            deleting.add(key)
        elif k=="RICsubscriptionDeleteResponse":
            require(to_ric and key in deleting and key in active,"bad delete response")
            a=active.pop(key);deleting.remove(key)
            require(a["indications"]>=3,"missing indications")
            done.append({"key":list(key),"actions":sorted(a["actions"]),"request":a["request"],"response":a["response"],"indications":a["indications"],"delete_response":x["frame"]})
        elif k=="RICcontrolRequest":
            require(not to_ric and key not in controls,"ambiguous control request")
            controls[key]=x["frame"]
        elif k=="RICcontrolAcknowledge":
            require(to_ric and key in controls,"unmatched control ACK")
            rc_done.append({"key":list(key),"request":controls.pop(key),"ack":x["frame"]})
    require(done and not pending and not active and not deleting and not controls,"incomplete E2 lifecycle")
    return {"node":n,"advertised_functions":req["functions"],"accepted_functions":sorted(accepted),"subscriptions":done,"indications":ind,"control_correlations":rc_done}
NG=("ngap.RAN_UE_NGAP_ID","ngap.AMF_UE_NGAP_ID")
F1=("f1ap.GNB_CU_UE_F1AP_ID","f1ap.GNB_DU_UE_F1AP_ID")
def decode_control(pdu,frame,prefix):
    kinds={"ngap":("InitialContextSetupRequest","InitialContextSetupResponse","InitialContextSetupFailure","PDUSessionResourceSetupRequest","PDUSessionResourceSetupResponse"),
           "f1ap":("UEContextSetupRequest","UEContextSetupResponse","UEContextSetupFailure","UEContextModificationRequest","UEContextModificationResponse","UEContextModificationFailure")}[prefix]
    matched=[k for k in kinds if proc(pdu,prefix,k)]
    if not matched:return None
    require(len(matched)==1,"ambiguous "+prefix+" procedure")
    nodes=proc(pdu,prefix,matched[0]);require(len(nodes)==1,"multiple "+prefix+" messages")
    n=nodes[0]
    return {"frame":frame,"kind":matched[0],"identity":[one_num(n,k) for k in (NG if prefix=="ngap" else F1)],
            "sessions":nums(n,"ngap.pDUSessionID") if prefix=="ngap" else []}
def audit_control(rows,prefix):
    req,rsp=("InitialContextSetupRequest","InitialContextSetupResponse") if prefix=="ngap" else ("UEContextSetupRequest","UEContextSetupResponse")
    a=[x for x in rows if x["kind"]==req];b=[x for x in rows if x["kind"]==rsp]
    require(len(a)==len(b)==1 and a[0]["frame"]<b[0]["frame"],"missing ordered "+prefix+" UE context")
    identity=a[0]["identity"]
    require(all(x["identity"]==identity and not x["kind"].endswith("Failure") for x in rows),"context identity/failure "+prefix)
    result={"identity":identity,"setup_request":a[0]["frame"],"setup_response":b[0]["frame"],"observations":rows}
    if prefix=="ngap":
        setup_req=[x for x in rows if x["kind"] in (req,"PDUSessionResourceSetupRequest")]
        setup_rsp=[x for x in rows if x["kind"] in (rsp,"PDUSessionResourceSetupResponse")]
        pairs=[(x["frame"],y["frame"],sid) for x in setup_req for y in setup_rsp
               if x["frame"]<y["frame"] and (x["kind"]==req)==(y["kind"]==rsp) for sid in set(x["sessions"])&set(y["sessions"])]
        require(pairs,"no matched PDU session identifier")
        result["session_pairs"]=pairs
    return result
def live(pcap,proof,k,roles,out):
    peers={role:k.pod_for(label)["status"]["podIP"] for role,label in roles.items()}
    ric={proof["service_ip"],proof["pod_ip"]}
    core=k.pod_for("qualification-core")["status"]["podIP"]
    cu=peers.get("cu",peers.get("cu_up"));du=peers["du"]
    # Use the same capture and decoder bindings as the previously qualified run.
    args=["tshark","-n","-r",str(pcap),"-d","sctp.port==36421,e2ap","-d","sctp.port==38412,ngap","-d","sctp.port==38472,f1ap","-Y","e2ap || ngap || f1ap","-T","pdml"]
    root=ET.fromstring(subprocess.check_output(args,timeout=90))
    e2={role:[] for role in roles};control={"ngap":[],"f1ap":[]};errors={}
    for packet in root.findall("packet"):
        frame=one_num(packet,"frame.number")
        src={f.get("show") for f in fields(packet,"ip.src")}
        dst={f.get("show") for f in fields(packet,"ip.dst")}
        for proto in packet.findall("proto"):
            kind=proto.get("name")
            if kind=="e2ap":
                for role,peer in peers.items():
                    direction="to_ric" if peer in src and dst&ric else "from_ric" if peer in dst and src&ric else None
                    if direction:
                        try:
                            row=decode_e2(proto,frame,direction)
                            if row:e2[role].append(row)
                        except ValueError as exc:errors.setdefault(role,[]).append({"frame":frame,"error":str(exc)})
            elif kind in control and ((kind=="ngap" and cu in src|dst and core in src|dst) or (kind=="f1ap" and cu in src|dst and du in src|dst)):
                try:
                    row=decode_control(proto,frame,kind)
                    if row:control[kind].append(row)
                except ValueError as exc:errors.setdefault(kind,[]).append({"frame":frame,"error":str(exc)})
    result={"status":"ORAN_WIRE_IE_AUDIT_INCOMPLETE","capture_sha256":hashlib.sha256(pcap.read_bytes()).hexdigest(),"source_sha":os.environ.get("GITHUB_SHA"),"e2":{},"3gpp":{},"errors":errors,"observations":{"e2":e2,"3gpp":control},"formal_conformance":False,"production_decision":"NO_GO"}
    for role,rows in e2.items():
        try:
            require(not errors.get(role),"decode errors")
            result["e2"][role]=audit_e2(rows,role)
        except ValueError as exc:errors.setdefault(role,[]).append({"error":str(exc)})
    if len(result["e2"])==len(roles):
        identities=[json.dumps(v["node"],sort_keys=True) for v in result["e2"].values()]
        if len(set(identities))!=len(identities):errors.setdefault("e2",[]).append({"error":"duplicate GlobalE2node identity"})
    for prefix,rows in control.items():
        try:
            require(not errors.get(prefix),"decode errors")
            result["3gpp"][prefix]=audit_control(rows,prefix)
        except ValueError as exc:errors.setdefault(prefix,[]).append({"error":str(exc)})
    if not errors:result["status"]="ORAN_WIRE_IE_AUDIT_PASS"
    out.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k!="observations"}),flush=True)
    return result
def main():
    mode=sys.argv[1]
    if mode=="oai":
        import oran_oai_rc_rrc_owner_runtime as owner
        base=owner.base;roles={"cu":"oran-oai-cu","du":"oran-oai-du"}
    elif mode=="srsran":
        import oran_k8s_srsran_cuup_du_kpm as base
        roles={"cu_up":"srsran-cu","du":"srsran-du"}
    else:raise ValueError("unsupported implementation")
    original=base.rp.wire
    out=Path(os.environ["RUNNER_TEMP"])/"oran-wire-ie-audit.json"
    def wrapped(pcap,proof):
        ret=original(pcap,proof)
        live(pcap,proof,base.k,roles,out)
        return ret
    base.rp.wire=wrapped
    base.main() # Preserve existing runtime gates and namespace cleanup.
    if json.loads(out.read_text())["status"]!="ORAN_WIRE_IE_AUDIT_PASS":
        raise RuntimeError("IE audit contains unresolved gaps; baseline result preserved")
if __name__=="__main__":main()
