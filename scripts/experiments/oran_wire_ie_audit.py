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
def exact_fields(node,name):
    return [x for x in node.iter("field") if x.get("name")==name]
def gnb_identity(node):
    choice=exact_fields(node,"e2ap.gnb_id")
    actual=exact_fields(node,"e2ap.gnb_ID")
    require(len(choice)==len(actual)==1 and choice[0].get("show")=="0","gNB choice/identity missing or ambiguous")
    f=actual[0];v=f.get("show","")
    if re.fullmatch(r"[0-9]{1,10}|0[xX][0-9a-fA-F]{1,8}",v):
        n=int(v,16) if v.lower().startswith("0x") else int(v)
        require(0<=n<2**32,"gNB ID out of range")
        return n
    # Wireshark may expose ASN.1 BIT STRING as bytes, not a numeric show.
    # Keep exact encoded bytes and avoid assuming the number of padding bits.
    raw=f.get("value","")
    require(re.fullmatch(r"(?:[0-9a-fA-F]{2}){3,4}",raw),"actual gNB ID missing from retained evidence")
    return {"encoded_hex":raw.lower(),"numeric_and_bit_length_unqualified":True}
def nums(node,name):
    values=[]
    for f in fields(node,name):
        v=f.get("show","")
        require(v.isdecimal() or re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}",v),"non-numeric "+name)
        values.append(int(v,16) if v.lower().startswith("0x") else int(v))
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
                     "plmn":only_raw(ident,"e2ap.plmn_id"),
                     "gnb_id":gnb_identity(ident),
                     "du":nums(ident,"e2ap.gNB_DU_ID"),
                     "cu_up":nums(ident,"e2ap.gNB_CU_UP_ID")}
        row["functions"]=sorted({one_num(x,KEY[2]) for x in proc(n,"e2ap","RANfunction_Item")})
    elif kind=="E2setupResponse":
        row["functions"]=sorted({one_num(x,KEY[2]) for x in proc(n,"e2ap","RANfunctionID_Item")})
    elif kind not in ("E2setupFailure",):
        row["key"]=[one_num(n,x) for x in KEY]
        if kind=="RICsubscriptionResponse":
            row["actions"]=sorted({one_num(x,"e2ap.RICactionID") for x in proc(n,"e2ap","RICaction_Admitted_Item")})
        else:
            row["actions"]=nums(n,"e2ap.RICactionID")
    return row
def audit_e2(rows,role,retained_only=False,encoded_only=False):
    rows=sorted(rows,key=lambda x:x["frame"])
    requests=[x for x in rows if x["kind"]=="E2setupRequest"]
    responses=[x for x in rows if x["kind"]=="E2setupResponse"]
    require(len(responses)==1,"setup response count "+role)
    rsp=responses[0]
    require(rsp["direction"]=="from_ric","setup response direction")
    accepted=set(rsp["functions"])
    require(accepted,"no accepted RAN functions")
    n=None;advertised=None
    if not retained_only:
        require(len(requests)==1,"setup request count "+role)
        req=requests[0]
        require(req["direction"]=="to_ric" and req["frame"]<rsp["frame"],"setup order "+role)
        n=req["node"];advertised=req["functions"]
        require(n["plmn"]=="02f839","unexpected synthetic PLMN "+role)
        g=n["gnb_id"]
        if isinstance(g,dict) and encoded_only:
            require(re.fullmatch(r"(?:[0-9a-f]{2}){3,4}",g.get("encoded_hex","")) and g.get("numeric_and_bit_length_unqualified") is True,"invalid encoded gNB identifier")
        else:
            require(isinstance(g,int) and 0<=g<2**32,"gNB numeric identity/bit length unresolved "+role)
        if role=="du":require(len(n["du"])==1,"DU component ID missing")
        if role=="cu_up":require(n["cu_up"]==[1],"CU-UP component ID mismatch")
        require(accepted<=set(advertised),"unadvertised accepted RAN function")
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
            require(to_ric and key in active and len(acts)==1 and acts<=active[key]["actions"],"indication identity/action mismatch")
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
    return {"node":n,"advertised_functions":advertised,"full_node_identity_qualified":not retained_only and not encoded_only, "encoded_identity_observed":not retained_only,"accepted_functions":sorted(accepted),"subscriptions":done,"indications":ind,"control_correlations":rc_done}
NG=("ngap.RAN_UE_NGAP_ID","ngap.AMF_UE_NGAP_ID")
F1=("f1ap.GNB_CU_UE_F1AP_ID","f1ap.GNB_DU_UE_F1AP_ID")
def decode_control(pdu,frame,prefix):
    kinds=CTRL_MSGS[prefix]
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
    amf_service=json.loads(k.kub("get","svc","amf-ngap-stable","-o","json"))["spec"]["clusterIP"]
    cu_service=json.loads(k.kub("get","svc",roles.get("cu",roles.get("cu_up")),"-o","json"))["spec"]["clusterIP"]
    endpoints={"peers":peers,"ric":sorted(ric),"cu":[cu,cu_service],"core":[core,amf_service],"du":[du]}
    if os.getenv("ORAN_OAI_APER_GATE")=="1":
        require(set(roles)=={"cu","du"},"unexpected OAI roles")
        configs={}
        for role,label in roles.items():
            pod=k.pod_for(label)
            conf=k.kub("exec",pod["metadata"]["name"],"--","cat","/tmp/conf/"+role+".conf")
            def integer(name):
                values=re.findall(r"(?m)^\s*"+re.escape(name)+r"\s*=\s*(0[xX][0-9a-fA-F]+|[0-9]+)\s*;",conf)
                require(len(values)==1,"missing/ambiguous running config "+role+" "+name)
                return int(values[0],0)
            plmn=re.findall(r"mcc\s*=\s*(\d+)\s*;\s*mnc\s*=\s*(\d+)\s*;\s*mnc_length\s*=\s*(\d+)\s*;",conf)
            require(len(plmn)==1 and tuple(map(int,plmn[0]))==(208,93,2),"unexpected running PLMN "+role)
            configs[role]={"gnb_id":integer("gNB_ID"),"du":[integer("gNB_DU_ID")] if role=="du" else [],"cu_up":[],"plmn":"02f839","pod_uid":pod["metadata"]["uid"],"pod_ip":peers[role],"config_sha256":hashlib.sha256(conf.encode()).hexdigest()}
        out.with_name("oran-oai-running-identity.json").write_text(json.dumps({"source_sha":os.environ.get("GITHUB_SHA"),"capture_sha256":hashlib.sha256(pcap.read_bytes()).hexdigest(),"configs":configs},indent=2)+"\n")
    # Use the same capture and decoder bindings as the previously qualified run.
    args=["tshark","-n","-r",str(pcap),"-d","sctp.port==36421,e2ap","-d","sctp.port==38412,ngap","-d","sctp.port==38472,f1ap","-Y","e2ap || ngap || f1ap","-T","pdml"]
    root=ET.fromstring(subprocess.check_output(args,timeout=90))
    projection=project(root)
    # Retain only setup messages: no UE, NAS, indication or control traffic.
    setup=out.with_name("oran-e2-setup-only.pcapng")
    subprocess.run(["tshark","-n","-r",str(pcap),"-d","sctp.port==36421,e2ap","-Y","e2ap.E2setupRequest_element || e2ap.E2setupResponse_element","-w",str(setup)],check=True,timeout=60)
    saved=out.with_name("oran-wire-ie-projection.json")
    saved.write_text(json.dumps({"capture_sha256":hashlib.sha256(pcap.read_bytes()).hexdigest(),"source_sha":os.environ.get("GITHUB_SHA"),"endpoints":endpoints,"xml":ET.tostring(projection,encoding="unicode")})+"\n")
    return evaluate(projection,endpoints,out,hashlib.sha256(pcap.read_bytes()).hexdigest(),os.environ.get("GITHUB_SHA"))
def evaluate(root,endpoints,out,digest,source_sha):
    peers=endpoints["peers"];ric=set(endpoints["ric"])
    cu=set(endpoints["cu"]);core=set(endpoints["core"]);du=set(endpoints["du"])
    roles=peers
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
            elif kind in control and ((kind=="ngap" and paired(src,dst,cu,core)) or (kind=="f1ap" and paired(src,dst,cu,du))):
                try:
                    row=decode_control(proto,frame,kind)
                    if row:control[kind].append(row)
                except ValueError as exc:errors.setdefault(kind,[]).append({"frame":frame,"error":str(exc)})
    result={"status":"ORAN_WIRE_IE_AUDIT_INCOMPLETE","capture_sha256":digest,"source_sha":source_sha,"e2":{},"3gpp":{},"errors":errors,"observations":{"e2":e2,"3gpp":control},"formal_conformance":False,"production_decision":"NO_GO"}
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
# No raw packet data, no NAS or embedded service-model payloads. Preserve
# only exact named fields and their structural ancestors (without attributes).
# Keep permitted primitive values only, with bounded decimal/hex formats.
CTRL_MSGS={
 "ngap":("InitialContextSetupRequest","InitialContextSetupResponse","InitialContextSetupFailure","PDUSessionResourceSetupRequest","PDUSessionResourceSetupResponse","PDUSessionResourceModifyRequest","PDUSessionResourceModifyResponse"),
 "f1ap":("UEContextSetupRequest","UEContextSetupResponse","UEContextSetupFailure","UEContextModificationRequest","UEContextModificationResponse","UEContextModificationFailure")}
ALLOWED={x.casefold() for x in ("frame.number","ip.src","ip.dst",*KEY,*NG,*F1,
    "e2ap.GlobalE2node_ID","e2ap.plmn_id","e2ap.gnb_id","e2ap.gNB_DU_ID","e2ap.gNB_CU_UP_ID",
    "e2ap.RICactionID","ngap.pDUSessionID",
    "e2ap.RANfunction_Item_element","e2ap.RANfunctionID_Item_element","e2ap.RICaction_Admitted_Item_element",
    *("e2ap."+m+"_element" for m in E2_MSGS),
    *(proto+"."+m+"_element" for proto,ms in CTRL_MSGS.items() for m in ms))}
def project(root):
    def walk(node):
        name=node.get("name","")
        # Never traverse embedded NAS or RRC payloads.
        if name.casefold().startswith(("nas-5gs","nas_eps","nr-rrc","lte-rrc")):return None
        children=[x for c in node for x in [walk(c)] if x is not None]
        allowed=node.tag=="field" and name.casefold() in ALLOWED
        structural=node.tag in ("pdml","packet") or node.tag=="proto" and name in ("frame","ip","e2ap","ngap","f1ap")
        if not (children or allowed or structural):return None
        n=ET.Element(node.tag)
        if allowed or structural:
            if name:n.set("name",name)
        if allowed and not name.endswith("_element"):
            show=node.get("show","")
            value=node.get("value","")
            if re.fullmatch(r"[0-9]{1,20}|0[xX][0-9a-fA-F]{1,16}|[0-9]{1,3}(?:\.[0-9]{1,3}){3}",show):n.set("show",show)
            if name=="e2ap.gnb_ID" and re.fullmatch(r"(?:[0-9a-fA-F]{2}){3,4}",value):n.set("value",value)
            if name.casefold()=="e2ap.plmn_id" and re.fullmatch(r"[0-9a-fA-F]{6}",value):n.set("value",value)
        n.extend(children)
        return n
    return walk(root)
def paired(src,dst,a,b):
    return bool((src&a and dst&b) or (src&b and dst&a))
def self_test():
    xml='<pdml><packet><proto name="frame"><field name="frame.number" show="21"/></proto><proto name="e2ap"><field name="e2ap.E2setupRequest_element"><field name="e2ap.GlobalE2node_ID" show="0"><field name="e2ap.plmn_id" value="02f839"/><field name="e2ap.gnb_id" show="0"><field name="e2ap.gnb_ID" show="0x00000e00" value="00000e00"/></field><field name="e2ap.gNB_DU_ID" show="100"/></field><field name="e2ap.RANfunction_Item_element"><field name="e2ap.RANfunctionID" show="2"/></field><field name="nas-5gs.secret" value="deadbeef"/></field></proto></packet></pdml>'
    root=project(ET.fromstring(xml))
    require("deadbeef" not in ET.tostring(root,encoding="unicode"),"projection leak")
    row=decode_e2(root.find(".//proto[@name='e2ap']"),21,"to_ric")
    require(row["node"]=={"choice":0,"plmn":"02f839","gnb_id":3584,"du":[100],"cu_up":[]} and row["functions"]==[2],"setup decode")
    require(paired({"10.0.0.3"},{"10.96.0.2"},{"10.0.0.1","10.96.0.2"},{"10.0.0.3"}),"service IP correlation")
    require(not paired({"10.0.0.3"},{"10.0.0.9"},{"10.0.0.1","10.96.0.2"},{"10.0.0.3"}),"unrelated endpoint")
    # Real BIT STRING display can be colon-separated; keep exact wire bytes.
    b=project(ET.fromstring(xml.replace('show="0x00000e00" value="00000e00"','show="00:00:0e:00" value="00000e00"')))
    observed=decode_e2(b.find(".//proto[@name='e2ap']"),21,"to_ric")
    require(observed["node"]["gnb_id"]=={"encoded_hex":"00000e00","numeric_and_bit_length_unqualified":True},"BIT STRING preservation")
    print("ORAN_WIRE_IE_CORRECTION_SELF_TEST_PASS",flush=True)

def main():
    mode=sys.argv[1]
    if mode=="replay":
        d=json.loads(Path(sys.argv[2]).read_text())
        result=evaluate(ET.fromstring(d["xml"]),d["endpoints"],Path(sys.argv[3]),d["capture_sha256"],d["source_sha"])
        if result["status"]!="ORAN_WIRE_IE_AUDIT_PASS":raise SystemExit(1)
        return
    if mode=="self-test":
        self_test();return
    if mode=="oai":
        import oran_oai_rc_rrc_owner_runtime as owner
        base=owner.base;roles={"cu":"oran-oai-cu","du":"oran-oai-du"}
    elif mode=="srsran":
        import oran_srsran_wire_diagnostic_runtime as base
        roles={"cu_up":"srsran-cu","du":"srsran-du"}
    else:raise ValueError("unsupported implementation")
    original=base.rp.wire
    out=Path(os.environ["RUNNER_TEMP"])/"oran-wire-ie-audit.json"
    def wrapped(pcap,proof):
        ret=original(pcap,proof)
        live(pcap,proof,base.k,roles,out)
        return ret
    base.rp.wire=wrapped
    saved_proof={}
    original_start=base.rp.start
    def start():
        addr,proof=original_start();saved_proof.update(proof);return addr,proof
    base.rp.start=start
    try:
        base.main() # Preserve existing runtime gates and namespace cleanup.
    except Exception:
        if mode=="srsran" and saved_proof and not out.exists():
            try:
                capture=out.with_name("oran-k8s-srsran-cuup-du-kpm.pcap")
                if capture.is_file() and capture.stat().st_size>24:
                    live(capture,saved_proof,base.k,roles,out)
            except Exception as error:
                print("FAILURE_CAPTURE_PROJECTION_ERROR="+type(error).__name__+":"+str(error),flush=True)
        raise
    if mode=="oai" and os.getenv("ORAN_OAI_APER_GATE")=="1":
        # Baseline has already completed and cleaned up. Require independent
        # APER receipt, never convert an incomplete original audit into PASS.
        subprocess.run([os.environ["ORAN_APER_PYTHON"],str(Path(__file__).with_name("oran_oai_aper_live_receipt.py")),str(out.parent)],check=True)
    elif json.loads(out.read_text())["status"]!="ORAN_WIRE_IE_AUDIT_PASS":
        raise RuntimeError("IE audit contains unresolved gaps; baseline result preserved")
if __name__=="__main__":main()
