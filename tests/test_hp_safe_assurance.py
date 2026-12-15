"""Synthetic policy/decision/journal tests. No mutation callback or live target."""
import pathlib,sys,tempfile,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'scripts'))
from assurance.catalog import load_catalog
from assurance.simulation import SCENARIOS,EXTRA_SCENARIOS,run_extended
from assurance.store import Store
from assurance.journal import ActionJournal
from assurance.policy import ProductionExecutor,SafetyValidator
from assurance.engine import Engine

class SafetyTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.path=pathlib.Path(self.tmp.name)/'new.sqlite';self.store=Store(self.path);self.j=ActionJournal(self.store)
  self.a={'action_id':'a','service':'synthetic-ran','action':'synthetic_restart','cooldown':10,'provenance':'SIMULATED'}
 def test_verified_catalog_and_extended_fault_inventory(self):
  self.assertEqual(len(load_catalog()),44);self.assertEqual(len(SCENARIOS),16);self.assertEqual(len(EXTRA_SCENARIOS),7)
  with patch.object(ProductionExecutor,'execute',side_effect=AssertionError('Forbidden executor call')) as execute:
   rows=run_extended();self.assertEqual(len(rows),23);self.assertTrue(all(r['audit_valid'] and r['production_calls']==0 and r['provenance']=='SIMULATED' for r in rows));execute.assert_not_called()
 def test_pending_execution_blocks_new_action_after_cooldown_and_restart(self):
  self.j.claim_simulated(self.a,100)
  with self.assertRaises(PermissionError):ActionJournal(Store(self.path)).claim_simulated({**self.a,'action_id':'b','action':'other_action'},200)
  self.assertTrue(self.store.verify_audit())
 def test_ambiguous_outcome_quarantined_after_cooldown(self):
  self.j.claim_simulated(self.a,100);self.j.finish_simulated('a','TIMEOUT_AMBIGUOUS',101)
  with self.assertRaises(PermissionError):self.j.claim_simulated({**self.a,'action_id':'b'},200)
 def test_terminal_failure_still_requires_cooldown(self):
  self.j.claim_simulated(self.a,100);self.j.finish_simulated('a','FAILED',101)
  with self.assertRaises(PermissionError):self.j.claim_simulated({**self.a,'action_id':'b'},102)
  self.assertTrue(self.j.claim_simulated({**self.a,'action_id':'b'},111)[1])
 def test_duplicate_has_one_attempt_even_after_finish(self):
  self.j.claim_simulated(self.a,100);self.j.finish_simulated('a','FAILED',101);v,new=self.j.claim_simulated(self.a,200);self.assertFalse(new);self.assertEqual(v['attempts'],1)
 def test_independent_service_can_proceed(self):
  self.j.claim_simulated(self.a,100);self.assertTrue(self.j.claim_simulated({**self.a,'action_id':'b','service':'other'},101)[1])
 def test_live_claim_forbidden(self):
  with self.assertRaises(PermissionError):self.j.claim_simulated({**self.a,'provenance':'LIVE'},100)
 def test_reversed_completion_cannot_release_reservation(self):
  self.j.claim_simulated(self.a,100)
  with self.assertRaises(ValueError):self.j.finish_simulated('a','VERIFIED',99)
  with self.assertRaises(PermissionError):self.j.claim_simulated({**self.a,'action_id':'b'},200)
 def test_production_disabled_even_with_approval(self):
  with self.assertRaises(PermissionError):ProductionExecutor().execute({'status':'APPROVED'})
 def test_added_fault_persistence_ordering_clear_and_severity(self):
  for index,(_,alarm,observations) in enumerate(EXTRA_SCENARIOS):
   with self.subTest(alarm=alarm):
    now=[2000000000.];s=Store(pathlib.Path(self.tmp.name)/('fault-'+str(index)+'.sqlite'));e=Engine(s,load_catalog(),lambda:now[0],simulation=True)
    raw={'alarm_type':alarm,'cluster':'sandbox','namespace':'fixture','resource':'nf','service':'test-service','observations':observations}
    e.ingest({**raw,'timestamp':now[0]});self.assertEqual(len(s.snapshot()['incident']),0)
    now[0]+=60;e.ingest({**raw,'timestamp':now[0]});snap=s.snapshot();self.assertEqual(len(snap['incident']),1);self.assertEqual(snap['alarm'][0]['severity'],load_catalog()[alarm]['severity'])
    e.ingest({**raw,'timestamp':now[0]-1,'status':'resolved'});self.assertEqual(s.snapshot()['alarm'][0]['status'],'firing')
    now[0]+=1;e.ingest({**raw,'timestamp':now[0],'status':'resolved'});self.assertNotEqual(s.snapshot()['alarm'][0]['state'],'CLEARED')
    now[0]+=60;e.ingest({**raw,'timestamp':now[0],'status':'resolved'});self.assertEqual(s.snapshot()['incident'][0]['state'],'RESOLVED');self.assertTrue(s.verify_audit())
if __name__=='__main__':unittest.main()
