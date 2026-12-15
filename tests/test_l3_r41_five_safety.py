import copy,hashlib,tempfile,unittest
from pathlib import Path
from scripts.assurance import l3_r41_five_safety as s
from scripts.assurance.engine import Engine
from scripts.assurance.store import Store
from scripts.assurance.catalog import load_catalog
from test_l3_r41_five_recovery import alarm,ev,T

def fixture(scenario='du_failure'):
    r=alarm(scenario);a=r['alarm'][0];i=r['incident'][0];a['observations']['protected_state']=False
    action=load_catalog()[a['alarm_type']]['action']; aid=s.digest([i['incident_id'],action]);i['proposed_action']=aid
    r.update(action=[{'action_id':aid,'incident_id':i['incident_id'],'action':action,'service':a['service'],'provenance':'LIVE','class':'A' if action=='observe_notify' else 'C','status':'PROPOSED','created_at':T-50,'attempts':0,'protected':False}],maintenance=[],execution=[],cooldown={})
    return r

def evaluate(r,scenario='du_failure'):
    role=s.five.ROLE.get(scenario,'du')
    return s.review_with_safety(r,ev(role,pod_ready=False,node_ready=True,container_terminated_reason='OOMKilled'),now=T+11,cluster='cluster',service='ran',core_service='core',lifecycle={'active_instance_id':'ran','core_instance_id':'core'})

def result(r,scenario='du_failure'):return evaluate(r,scenario)['decisions'][0]['safety_review']

class SafetyTests(unittest.TestCase):
    def test_scope(self):
        for k in s.five.FAMILIES:
            r=evaluate(fixture(k),k);self.assertEqual(r['scenario_count'],5);self.assertFalse(r['execution_allowed']);self.assertFalse(r['decisions'][0]['safety_review']['execution_allowed'])
    def test_pending(self):self.assertEqual(result(fixture())['approval_status'],'NOT_APPROVED')
    def test_unbound(self):
        r=fixture();r['action'][0]['service']='other';self.assertFalse(result(r)['catalog_action_bound'])
    def test_mismatch(self):
        r=fixture();r['action'][0]['action']='core_restart';self.assertFalse(result(r)['catalog_action_bound'])
    def test_approved_not_plan(self):
        r=fixture();r['action'][0]['status']='APPROVED';r['incident'][0]['operator_decisions']=[{'at':T,'actor':'operator','decision':'APPROVED'}];d=result(r);self.assertEqual(d['approval_status'],'CATALOG_APPROVAL_RECORDED_NOT_CAUSE_PLAN_APPROVAL');self.assertIn('CAUSE_SPECIFIC_APPROVAL_NOT_AUTHENTICATED',d['safety_blockers']);self.assertFalse(d['execution_allowed'])
    def test_missing_approval(self):
        r=fixture();r['action'][0]['status']='APPROVED';self.assertEqual(result(r)['approval_status'],'APPROVAL_RECORD_MISSING')
    def test_rejected(self):
        r=fixture();r['action'][0]['status']='REJECTED';self.assertEqual(result(r)['approval_status'],'REJECTED_OR_CANCELLED')
    def test_future_approval(self):
        r=fixture();r['action'][0]['status']='APPROVED';r['incident'][0]['operator_decisions']=[{'at':T+50,'actor':'operator','decision':'APPROVED'}];self.assertEqual(result(r)['approval_status'],'APPROVAL_STALE_OR_UNBOUND')
    def test_cooldown(self):
        r=fixture();r['cooldown']['ran:propose_du_recovery']={'until':T+300};self.assertEqual(result(r)['cooldown_status'],'ACTIVE_RECORDED_COOLDOWN')
    def test_expired_not_qualified(self):
        r=fixture();r['cooldown']['ran:propose_du_recovery']={'until':T-1};self.assertIn('UNQUALIFIED',result(r)['cooldown_status'])
    def test_outstanding(self):
        r=fixture();r['execution']=[{'service':'ran','status':'TIMEOUT_AMBIGUOUS'}];self.assertEqual(result(r)['cooldown_status'],'OUTSTANDING_OR_AMBIGUOUS_OPERATION')
    def test_retry(self):
        r=fixture();r['action'][0]['attempts']=1;self.assertEqual(result(r)['cooldown_status'],'RETRY_OR_PREVIOUS_EXECUTION_BLOCKED')
    def test_maintenance(self):
        r=fixture();r['maintenance']=[{'service':'ran','start':T,'end':T+60}];self.assertEqual(result(r)['maintenance_status'],'ACTIVE')
    def test_protected_amf(self):self.assertTrue(result(fixture('amf_unavailable'),'amf_unavailable')['protected_or_unknown_service'])
    def test_unknown_protection(self):
        r=fixture();del r['alarm'][0]['observations']['protected_state'];self.assertTrue(result(r)['protected_or_unknown_service'])
    def test_emergency(self):
        r=fixture();r['governance']['emergency_stop']=True;self.assertIn('GOVERNANCE_NOT_OBSERVE_ONLY_CLEAR',result(r)['safety_blockers'])
    def test_rollback(self):self.assertIn('ROLLBACK_NOT_VALIDATED',result(fixture())['safety_blockers'])
    def test_empty(self):
        r=fixture();r['alarm']=[];self.assertEqual(evaluate(r)['safety_records_inspected'],0)
    def test_missing_tables(self):
        r=fixture();del r['execution'];self.assertRaises(ValueError,evaluate,r)
    def test_actual_engine_read(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'journal.sqlite';st=Store(p);t=[T-100];en=Engine(st,load_catalog(),lambda:t[0]);en.control('OBSERVE_ONLY',emergency_stop=False)
            for at in (T-100,T-70,T-30,T):
                t[0]=at;en.ingest({'alarm_type':'DUUnavailable','cluster':'cluster','namespace':s.NS,'resource':s.five.TARGETS['du'][0]+'abc','node':'node','service':'ran','timestamp':at,'observations':{'resource_uid':'du-private-uid','pod_ready':False,'f1_association':False,'protected_state':False}})
            aid=st.snapshot()['action'][0]['action_id'];en.decide(aid,'APPROVED','operator');before=hashlib.sha256(p.read_bytes()).hexdigest();r=s.read_snapshot(p);x=result(r);self.assertTrue(x['catalog_action_bound']);self.assertEqual(x['approval_status'],'CATALOG_APPROVAL_RECORDED_NOT_CAUSE_PLAN_APPROVAL');self.assertEqual(before,hashlib.sha256(p.read_bytes()).hexdigest())
    def test_no_missing_database_creation(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'missing.sqlite';self.assertRaises(ValueError,s.read_snapshot,p);self.assertFalse(p.exists())
if __name__=='__main__':unittest.main()
