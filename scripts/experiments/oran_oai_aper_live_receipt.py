#!/usr/bin/env python3
"""Independent OAI E2 Setup APER check against the same run's actual CU/DU configuration."""
import hashlib,json,os,sys
from pathlib import Path
import xml.etree.ElementTree as ET
import oran_wire_ie_audit as audit
from oran_aper_node_replay import decode,need,self_test,tshark

def main():
    self_test()
    p=Path(sys.argv[1])
    d=json.loads((p/"oran-wire-ie-projection.json").read_text())
    base=json.loads((p/"oran-k8s-oai-w25-multidrb-receipt.json").read_text())
    conf=json.loads((p/"oran-oai-running-identity.json").read_text())
    need(d["source_sha"]==base["source_sha"]==conf["source_sha"]==os.environ["GITHUB_SHA"],"source mismatch")
    need(d["capture_sha256"]==base["capture_sha256"]==conf["capture_sha256"],"capture mismatch")
    need(base["status"]=="OAI_RC_MULTIFLOW_READ_ONLY_CANDIDATE_PASS" and base["cleanup"] and base["no_container_restarts"],"baseline not passed")
    result=audit.evaluate(ET.fromstring(d["xml"]),d["endpoints"],p/"oai-prior-audit.json",d["capture_sha256"],d["source_sha"])
    need(set(result["3gpp"])=={"ngap","f1ap"},"3GPP regression")
    cap=p/"oran-e2-setup-only.pcapng"
    packets=json.loads(tshark(cap,"-T","jsonraw","-J","e2ap"))
    endpoints=tshark(cap,"-T","fields","-e","frame.number","-e","ip.src","-e","ip.dst").splitlines()
    need(len(packets)==len(endpoints)==2,"expected two setup requests")
    roles={v:k for k,v in d["endpoints"]["peers"].items()}
    ids={};lifecycle={}
    for pkt,line in zip(packets,endpoints):
        _,src,dst=line.split("\t")
        need(src in roles and dst in d["endpoints"]["ric"],"unknown setup peer")
        role=roles[src];need(role not in ids,"duplicate setup role")
        raw=pkt["_source"]["layers"]["e2ap_raw"]
        identity=decode(bytes.fromhex(raw[0]))
        rows=result["observations"]["e2"][role]
        requests=[x for x in rows if x["kind"]=="E2setupRequest"]
        need(len(requests)==1,"missing setup request")
        orig=requests[0]["node"]
        observed=orig["gnb_id"]
        need(isinstance(observed,dict) and identity["encoded_hex"]==observed["encoded_hex"] or isinstance(observed,int) and identity["gnb_id"]==observed,"projected identity mismatch")
        cfg=conf["configs"][role]
        need(cfg["pod_ip"]==src,"config/pod mismatch")
        for key in ("plmn","du","cu_up"):
            need(identity[key]==orig[key]==cfg[key],role+" mismatch "+key)
        need(identity["gnb_id"]==cfg["gnb_id"],role+" numeric gNB mismatch")
        ids[role]=identity
        lifecycle[role]=audit.audit_e2(rows,role,encoded_only=True)
        for kind,key in (("RICindication","indication"),("RICsubscriptionResponse","subscription_response"),("RICsubscriptionDeleteResponse","deletion_response")):
            need({x["frame"] for x in rows if x["kind"]==kind}==set(base["e2_wire"][role][key]),role+" frame mismatch "+kind)
        print("OAI_APER_NODE_IDENTITY",role,json.dumps(identity),flush=True)
    need(set(ids)=={"cu","du"} and ids["cu"]["gnb_id"]==ids["du"]["gnb_id"] and ids["cu"]["bit_length"]==ids["du"]["bit_length"],"common identity mismatch")
    need(ids["cu"]["du"]==[] and len(ids["du"]["du"])==1,"component identity")
    rc=lifecycle["cu"]["control_correlations"]
    need([x["request"] for x in rc]==base["rc_preview"]["wire"]["request"] and [x["ack"] for x in rc]==base["rc_preview"]["wire"]["ack"],"RC preview frame mismatch")
    need(len(rc)==4,"expected four preview operations")
    receipt={"status":"OAI_APER_NODE_CONFIG_WIRE_PASS","source_sha":d["source_sha"],"capture_sha256":d["capture_sha256"],"setup_capture_sha256":hashlib.sha256(cap.read_bytes()).hexdigest(),"identities":ids,"configuration":conf["configs"],"lifecycle":lifecycle,"numeric_config_match":True,"bit_length_wire_verified":True,"configured_bit_length_explicit":False,"live_rc":False,"formal_conformance":False,"production_decision":"NO_GO"}
    (p/"oai-aper-node-receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
    print(json.dumps(receipt),flush=True)
if __name__=="__main__":main()
