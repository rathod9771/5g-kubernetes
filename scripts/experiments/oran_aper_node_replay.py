#!/usr/bin/env python3
"""Independent bounded APER decoding of actual E2 Setup IE 3; no runtime deployment."""
import hashlib,json,sys,subprocess
from pathlib import Path
import xml.etree.ElementTree as ET
import asn1tools
import oran_wire_ie_audit as audit

# Root layouts checked against Wireshark v4.2.2 E2AP ASN.1 modules.
# The open types are represented as OCTET STRING (APER length + bytes).
# Non-gNB CHOICE roots are placeholders and explicitly rejected.
SCHEMA="""E2SetupAudit DEFINITIONS AUTOMATIC TAGS ::= BEGIN
Criticality ::= ENUMERATED { reject, ignore, notify }
Envelope ::= CHOICE { initiatingMessage Message, successfulOutcome Message, unsuccessfulOutcome Message, ... }
Message ::= SEQUENCE { procedureCode INTEGER (0..255), criticality Criticality, value OCTET STRING }
SetupRequest ::= SEQUENCE { protocolIEs SEQUENCE (SIZE(0..65535)) OF IE, ... }
IE ::= SEQUENCE { id INTEGER (0..65535), criticality Criticality, value OCTET STRING }
GlobalNode ::= CHOICE { gNB NodeGNB, en-gNB NULL, ng-eNB NULL, eNB NULL, ... }
NodeGNB ::= SEQUENCE { global-gNB-ID GlobalGNB, global-en-gNB-ID GlobalEN, gNB-CU-UP-ID INTEGER (0..68719476735) OPTIONAL, gNB-DU-ID INTEGER (0..68719476735) OPTIONAL, ... }
GlobalGNB ::= SEQUENCE { plmn-id OCTET STRING (SIZE(3)), gnb-id GNBChoice, ... }
GNBChoice ::= CHOICE { gnb-ID BIT STRING (SIZE(22..32)), ... }
GlobalEN ::= SEQUENCE { pLMN-Identity OCTET STRING (SIZE(3)), gNB-ID ENChoice, ... }
ENChoice ::= CHOICE { gNB-ID BIT STRING (SIZE(22..32)), ... }
END"""
# global-en-gNB-ID is optional in the root sequence.
SCHEMA=SCHEMA.replace("global-en-gNB-ID GlobalEN,", "global-en-gNB-ID GlobalEN OPTIONAL,")
C=asn1tools.compile_string(SCHEMA,codec="per")
def need(condition,msg):
    if not condition:raise ValueError(msg)
def exact_decode(typ,data):
    v=C.decode(typ,data,check_constraints=True)
    need(C.encode(typ,v,check_constraints=True)==data,"noncanonical/trailing or unsupported extension "+typ)
    return v
def decode(payload):
    kind,msg=exact_decode("Envelope",payload)
    need(kind=="initiatingMessage" and msg["procedureCode"]==1,"not E2 Setup request")
    setup=exact_decode("SetupRequest",msg["value"])
    ids=[ie for ie in setup["protocolIEs"] if ie["id"]==3]
    need(len(ids)==1 and ids[0]["criticality"]=="reject","missing/duplicate identity IE")
    kind,n=exact_decode("GlobalNode",ids[0]["value"])
    need(kind=="gNB" and "global-en-gNB-ID" not in n,"unsupported node choice")
    g=n["global-gNB-ID"];choice,(data,bits)=g["gnb-id"]
    need(choice=="gnb-ID" and 22<=bits<=32,"invalid gNB bit length")
    need(len(data)==(bits+7)//8,"unexpected byte count")
    pad=len(data)*8-bits
    integer=int.from_bytes(data,"big")
    need(not pad or integer&((1<<pad)-1)==0,"nonzero padding")
    return {"plmn":g["plmn-id"].hex(),"encoded_hex":data.hex(),"bit_length":bits,"gnb_id":integer>>pad,
            "du":[n["gNB-DU-ID"]] if "gNB-DU-ID" in n else [],"cu_up":[n["gNB-CU-UP-ID"]] if "gNB-CU-UP-ID" in n else [],
            "identity_ie_sha256":hashlib.sha256(ids[0]["value"]).hexdigest(),"aper_roundtrip":True}
def fixture(bits,gnb=3584):
    pad=(-bits)%8
    n=("gNB",{"global-gNB-ID":{"plmn-id":bytes.fromhex("02f839"),"gnb-id":("gnb-ID",((gnb<<pad).to_bytes((bits+7)//8,"big"),bits))},"gNB-DU-ID":3584})
    ie={"id":3,"criticality":"reject","value":C.encode("GlobalNode",n,check_constraints=True)}
    msg={"procedureCode":1,"criticality":"reject","value":C.encode("SetupRequest",{"protocolIEs":[ie]},check_constraints=True)}
    return C.encode("Envelope",("initiatingMessage",msg),check_constraints=True)
def self_test():
    for bits in range(22,33):
        d=decode(fixture(bits));need(d["gnb_id"]==3584 and d["bit_length"]==bits,"fixture decode")
    for bad in (fixture(28)[:-1],fixture(28)+b"\x00"):
        try:decode(bad)
        except Exception:continue
        raise ValueError("accepted corrupt payload")
    print("E2_APER_IDENTITY_SELF_TEST_PASS",flush=True)
def tshark(pcap,*args):
    return subprocess.check_output(["tshark","-n","-r",str(pcap),"-d","sctp.port==36421,e2ap","-Y","e2ap.E2setupRequest_element",*args],text=True,timeout=60)
def main():
    self_test()
    if len(sys.argv)==1:return
    p=Path(sys.argv[1]);out=Path(sys.argv[2])
    d=json.loads((p/"oran-wire-ie-projection.json").read_text())
    baseline=json.loads((p/"oran-k8s-srsran-cuup-du-kpm-receipt.json").read_text())
    need(d["source_sha"]==baseline["source_sha"]=="2cd8f807a5bd86bc0cc5cdcc30f3d4ee2ab8495f","wrong source")
    need(d["capture_sha256"]==baseline["capture_sha256"]=="f6aa29ef03b8f71a6347cd7e4f1e9dc5cb21e606cf7275797d0d8c91f2bc662b","wrong capture")
    result=audit.evaluate(ET.fromstring(d["xml"]),d["endpoints"],p/"prior-audit.json",d["capture_sha256"],d["source_sha"])
    need(set(result["3gpp"])=={"ngap","f1ap"},"3GPP identity regression")
    cap=p/"oran-e2-setup-only.pcapng"
    # Only E2 setup packets from original isolated run. Extract protocol
    # bytes from Wireshark's reassembled protocol layer, not arbitrary offsets.
    packets=json.loads(tshark(cap,"-T","jsonraw","-J","e2ap"))
    endpoints=tshark(cap,"-T","fields","-e","frame.number","-e","ip.src","-e","ip.dst").splitlines()
    need(len(packets)==len(endpoints)==2,"expected two setup request packets")
    roles={v:k for k,v in d["endpoints"]["peers"].items()}
    identities={};bounded={}
    for pkt,line in zip(packets,endpoints):
        frame,src,dst=line.split("\t")
        need(src in roles and dst in d["endpoints"]["ric"],"unexpected peer")
        role=roles[src]
        need(role not in identities,"duplicate peer")
        layers=pkt["_source"]["layers"]
        raw=layers["e2ap_raw"]
        need(isinstance(raw,list) and isinstance(raw[0],str),"missing raw E2 APER bytes")
        identity=decode(bytes.fromhex(raw[0]))
        rows=result["observations"]["e2"][role]
        setup=[v for v in rows if v["kind"]=="E2setupRequest"]
        need(len(setup)==1,"missing original setup")
        original=setup[0]["node"]
        need(identity["encoded_hex"]==original["gnb_id"]["encoded_hex"],"different gNB bytes")
        for k in ("plmn","du","cu_up"):need(identity[k]==original[k],"mismatched "+k)
        identities[role]=identity
        bounded[role]=audit.audit_e2(rows,role,encoded_only=True)
        for kind,key in (("RICindication","indication"),("RICsubscriptionResponse","subscription_response"),("RICsubscriptionDeleteResponse","deletion_response")):
            need({x["frame"] for x in rows if x["kind"]==kind}==set(baseline["e2_wire"][role][key]),"frame mismatch "+role+" "+kind)
        print("SRSRAN_APER_NODE_IDENTITY",role,json.dumps(identity),flush=True)
    need(set(identities)=={"cu_up","du"} and identities["cu_up"]["cu_up"]==[1] and len(identities["du"]["du"])==1,"component identity")
    need((identities["cu_up"]["plmn"],identities["cu_up"]["gnb_id"],identities["cu_up"]["bit_length"])==(identities["du"]["plmn"],identities["du"]["gnb_id"],identities["du"]["bit_length"]),"inconsistent common gNB identity")
    need(identities["cu_up"]["plmn"]=="02f839","wrong PLMN")
    receipt={"status":"SRSRAN_APER_NODE_WIRE_PASS","source_sha":d["source_sha"],"original_capture_sha256":d["capture_sha256"],"setup_capture_sha256":hashlib.sha256(cap.read_bytes()).hexdigest(),"identities":identities,"lifecycle":bounded,"configuration_match_qualified":False,"formal_conformance":False,"production_decision":"NO_GO"}
    out.write_text(json.dumps(receipt,indent=2)+"\n")
    print(json.dumps(receipt),flush=True)
if __name__=="__main__":main()
