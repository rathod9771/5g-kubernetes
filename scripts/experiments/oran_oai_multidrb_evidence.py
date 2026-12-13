#!/usr/bin/env python3
"""Same-session QoS and DRB qualification gates. No E2 RC mutation."""
import copy
import re
import unittest

ASSIGN=re.compile(r"UE (\d+): assigned DRB (\d+) to QFI (\d+) \(5QI (\d+)\) in PDU session (\d+)")
QFI="gtp.ext_hdr.pdu_ses_con.qos_flow_id"
FIELDS=("ngap.PDUSessionResourceSetupRequest_element","ngap.PDUSessionResourceSetupResponse_element",
        "ngap.PDUSessionResourceModifyRequest_element","ngap.PDUSessionResourceModifyResponse_element",
        "ngap.qosFlowIdentifier","f1ap.UEContextSetupRequest_element","f1ap.UEContextSetupResponse_element",
        "f1ap.UEContextModificationRequest_element","f1ap.UEContextModificationResponse_element",
        "f1ap.UEContextModificationFailure_element","f1ap.dRBID","f1ap.DRBs_ToBeSetupMod_Item_element",
        "f1ap.DRBs_SetupMod_Item_element",QFI)

def policy(doc):
    doc=copy.deepcopy(doc)
    sess=doc["slice"][0]["session"]
    if len(sess)!=1 or sess[0]["name"]!="internet" or sess[0]["qos"]["index"]!=9 or sess[0]["pcc_rule"]:
        raise RuntimeError("Unexpected synthetic subscriber baseline")
    # Open5GS v2.7.2 tests/common/context.c test_db_new_qos_flow_bi_directional
    # Narrow to its bidirectional ICMP classifier; no external test address.
    rate=lambda dl,ul:{"downlink":{"value":dl,"unit":1},"uplink":{"value":ul,"unit":1}}
    sess[0]["pcc_rule"]=[{"qos":{"index":1,"arp":{"priority_level":2,"pre_emption_vulnerability":2,
                          "pre_emption_capability":2},"mbr":rate(64,44),"gbr":rate(64,44)},
                         "flow":[{"direction":3,"description":"permit out icmp from any to assigned"}]}]
    return doc

def assignments(log):
    rows=sorted(set(tuple(map(int,m)) for m in ASSIGN.findall(log)))
    if len(rows)!=2 or len({(r[0],r[4]) for r in rows})!=1 or {r[3] for r in rows}!={1,9}:
        raise RuntimeError("Expected one UE/session with two QoS classes: "+str(rows))
    if len({r[1] for r in rows})!=2 or len({r[2] for r in rows})!=2 or any(not 1<=r[1]<=32 or not 1<=r[2]<=63 for r in rows):
        raise RuntimeError("Missing distinct valid QFI/DRB mappings: "+str(rows))
    return {"ue":rows[0][0],"session":rows[0][4],"flows":{str(r[3]):{"drb":r[1],"qfi":r[2]} for r in rows}}

def registry_check(registry):
    present={r[2] for r in (x.split("\t") for x in registry.splitlines() if x.startswith("F\t")) if len(r)>3}
    missing=set(FIELDS)-present
    if missing: raise RuntimeError("Missing multi-DRB decoder fields: "+str(sorted(missing)))

def ordered(req,resp,name):
    if not req or not resp or min(req)>=max(resp):
        raise RuntimeError("Missing ordered "+name+" proof")
    return {"request":req,"response":resp}

class Tests(unittest.TestCase):
    def test_policy(self):
        doc={"slice":[{"session":[{"name":"internet","qos":{"index":9},"pcc_rule":[]}]}]}
        p=policy(doc)
        self.assertFalse(doc["slice"][0]["session"][0]["pcc_rule"])
        self.assertEqual(p["slice"][0]["session"][0]["pcc_rule"][0]["qos"]["index"],1)
    def fixture(self):
        return "UE 1: assigned DRB 1 to QFI 1 (5QI 9) in PDU session 1\nUE 1: assigned DRB 2 to QFI 2 (5QI 1) in PDU session 1"
    def test_mapping(self): self.assertEqual(assignments(self.fixture())["flows"]["1"],{"drb":2,"qfi":2})
    def test_same_drb(self):
        with self.assertRaises(RuntimeError): assignments(self.fixture().replace("DRB 2","DRB 1"))
    def test_other_session(self):
        with self.assertRaises(RuntimeError): assignments(self.fixture().replace("(5QI 1) in PDU session 1","(5QI 1) in PDU session 2"))
    def test_other_ue(self):
        with self.assertRaises(RuntimeError): assignments(self.fixture().replace("UE 1: assigned DRB 2","UE 2: assigned DRB 2"))
    def test_missing(self):
        with self.assertRaises(RuntimeError): assignments(self.fixture().splitlines()[0])
    def test_registry(self): registry_check("\n".join("F\tField\t"+x+"\tFT_UINT32" for x in FIELDS))
    def test_registry_missing(self):
        with self.assertRaises(RuntimeError): registry_check("")
    def test_wire_order(self):
        self.assertEqual(ordered([1],[2],"F1")["response"],[2])
        with self.assertRaises(RuntimeError): ordered([2],[1],"F1")
if __name__=="__main__": unittest.main()
