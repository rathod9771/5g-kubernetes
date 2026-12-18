import copy,json,unittest
from scripts.assurance import l3_r41_five_acceptance as a

class AcceptanceTests(unittest.TestCase):
    def setUp(self): self.bundle=json.loads(a.DEFAULT.read_text())
    def test_real_receipts(self):
        r=a.evaluate(self.bundle);self.assertEqual(r['receipt_count'],3);self.assertEqual(r['historical_supervised_replacement_support_count'],2);self.assertEqual(r['scenario_count'],5)
    def test_no_live_promotion(self):
        r=a.evaluate(self.bundle);self.assertEqual(r['fully_qualified_current_incident_scenarios'],0);self.assertFalse(r['production_execution_eligible']);self.assertEqual(r['recovery_executor'],'DISABLED');self.assertTrue(all(not d['native_fault_cause_qualified'] and not d['planner_selected_and_executed_action_verified'] for d in r['scenarios']))
    def test_missing_receipt(self):
        del self.bundle['cu'];self.assertRaises(ValueError,a.evaluate,self.bundle)
    def test_extra_receipt(self):
        self.bundle['amf']='{}';self.assertRaises(ValueError,a.evaluate,self.bundle)
    def test_tamper(self):
        self.bundle['du']+=' ';self.assertRaisesRegex(ValueError,'RECEIPT_DIGEST_MISMATCH',a.evaluate,self.bundle)
    def test_scope(self):
        r=json.loads(self.bundle['cu']);r['source_sha']='fake';self.assertRaises(ValueError,a.check_record,'cu',r)
    def test_missing_traffic(self):
        r=json.loads(self.bundle['du']);r['restored']['G_PDU_counts']['ngu_dl']=0;self.assertRaises(ValueError,a.check_record,'du',r)
    def test_partial_ping(self):
        r=json.loads(self.bundle['cu']);r['restored_icmp']=[4,3];self.assertRaises(ValueError,a.check_record,'cu',r)
    def test_failure_signaling(self):
        r=json.loads(self.bundle['signaling']);r['wire_frames']['f1ap']['failure']=[22];self.assertRaises(ValueError,a.check_record,'signaling',r)
    def test_ambiguous_exchange(self): self.assertRaises(ValueError,a.exchange,[1,2],[3])
    def test_reverse_exchange(self): self.assertRaises(ValueError,a.exchange,[9],[3])
    def test_reused_capture(self):
        r=json.loads(self.bundle['du']);r['restored']['pcap_sha256']=r['baseline']['pcap_sha256'];self.assertRaises(ValueError,a.check_record,'du',r)
    def test_no_amf_qualification(self):
        r=a.evaluate(self.bundle);d=next(x for x in r['scenarios'] if x['scenario']=='amf_unavailable');self.assertIsNone(d['historical_support_for_requirement']);self.assertFalse(d['current_incident_verified'])

if __name__=='__main__':unittest.main()
