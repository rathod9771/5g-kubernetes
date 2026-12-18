import copy
import json
import unittest
from pathlib import Path
from scripts.assurance import l3_r41_4_recovery_decisions as m

ROOT=Path(__file__).resolve().parents[1]
REPLAY=ROOT/'docs/layer3/l3-r41-4a-replay-20261214.json'

class RecoveryDecisionTests(unittest.TestCase):
    def setUp(self): self.bundle=json.loads(REPLAY.read_text())
    def rows(self,bundle=None): return {x['scenario']:x for x in m.review(self.bundle if bundle is None else bundle)['scenarios']}
    def row(self,n): return next(x for x in self.bundle['classifier']['scenarios'] if x['scenario']==n)
    def plan(self,n,**facts): return m.plan_case({'scenario':n,'facts':facts})
    def path(self,n='f1_loss',**facts):
        base={'du_healthy':True,'cu_healthy':True,'f1_association':False} if n in ('f1_loss','f1_failure') else {'cu_healthy':True,'amf_healthy':True,'ngap_association':False}
        return self.plan(n,**{**base,**facts})
    def test_inventory(self): m.inventory(); self.assertEqual(len(self.rows()),23)
    def test_all_23_have_advice(self): self.assertTrue(all(x['missing_evidence'] for x in self.rows({}).values()))
    def test_replay_nat(self):
        for n in m.PATHS:
            r=self.rows()[n]; self.assertIn('ESTABLISHED_SERVICE_DNAT_IN_RECORDED_SAMPLES',[x['observation'] for x in r['observations']]); self.assertEqual(r['protocol_status'],'UNKNOWN'); self.assertEqual(r['candidate_cause'],'UNKNOWN')
    def test_replay_no_restart(self): self.assertTrue(all(not x['investigations'] for x in self.rows().values()))
    def test_unknown_setup_not_false(self): self.assertEqual(self.path()['candidate_cause'],'UNKNOWN')
    def test_ng_unknown_setup_not_false(self): self.assertEqual(self.path('ngap_loss')['candidate_cause'],'UNKNOWN')
    def test_explicit_false_f1(self): self.assertEqual(self.path(f1_setup_failure_seen=False)['candidate_cause'],'F1_TRANSPORT_UNAVAILABLE')
    def test_explicit_false_ng(self): self.assertEqual(self.path('ngap_loss',ng_setup_failure_seen=False)['candidate_cause'],'NGAP_TRANSPORT_UNAVAILABLE')
    def test_alias(self): self.assertEqual(self.path('f1_failure',f1_setup_failure_seen=False)['scenario'],'f1_loss')
    def test_protocol_failure_and_wait_fixture(self):
        r=self.path(f1_setup_failure_seen=True,f1_cause_ie='unknown-PLMN',f1_time_to_wait_seconds=10); self.assertEqual(r['candidate_cause'],'F1_SETUP_REJECTED'); self.assertEqual(r['time_to_wait_seconds_if_present'],10); self.assertFalse(r['native_procedure_authenticated']); self.assertFalse(r['operator_review_candidate'])
    def test_ng_failure_and_wait(self): self.assertEqual(self.path('ngap_loss',ng_setup_failure_seen=True,ng_cause_ie='unknown-PLMN',ng_time_to_wait_seconds=20)['candidate_cause'],'NG_SETUP_REJECTED')
    def test_setup_failure_missing_cause(self): self.assertEqual(self.path(f1_setup_failure_seen=True)['candidate_cause'],'UNKNOWN')
    def test_contradictory_cause(self): self.assertEqual(self.path(f1_setup_failure_seen=False,f1_cause_ie='unknown-PLMN')['protocol_input'],'CONFLICTING')
    def test_unknown_with_wait(self): self.assertIsNone(self.path(f1_time_to_wait_seconds=10)['time_to_wait_seconds_if_present'])
    def test_invalid_wait(self):
        with self.assertRaises(ValueError): self.path(f1_setup_failure_seen=True,f1_cause_ie='unknown-PLMN',f1_time_to_wait_seconds=3)
    def test_wrong_bool(self):
        with self.assertRaises(ValueError): self.path(f1_setup_failure_seen=0)
    def test_du_existing_planner(self): self.assertEqual(self.plan('du_failure',pod_ready=False,node_ready=True,process_exit_observed=True,f1_association=False)['candidate_cause'],'DU_PROCESS_EXIT')
    def test_du_oom(self): self.assertEqual(self.plan('du_failure',pod_ready=False,node_ready=True,container_terminated_reason='OOMKilled')['candidate_cause'],'DU_OOMKILLED')
    def test_amf_protection(self): self.assertEqual(self.plan('amf_unavailable',process_exit_observed=True,ngap_association=False,amf_healthy=False)['proposed_action'],'ESCALATE_PROTECTED_CORE')
    def test_all_extended_cases_no_executor(self):
        for n in m.POLICIES: self.assertFalse(self.plan(n)['production_execution_eligible'])
    def test_scheduling_advice(self):
        r=self.row('du_failure'); r['status']='HYPOTHESIS_ONLY'; r['observed_conditions']=['FRESH_UID_MATCHED_FAILED_SCHEDULING']; self.assertIn('INVESTIGATE_SCHEDULING',self.rows()['du_failure']['investigations'])
    def test_monitoring_isolation(self):
        r=self.row('monitoring_loss'); r['status']='OBSERVED_CONDITION'; r['observed_conditions']=['FRESH_MONITORING_TARGET_DOWN']; rows=self.rows(); self.assertIn('INVESTIGATE_MONITORING_PIPELINE',rows['monitoring_loss']['investigations']); self.assertFalse(rows['du_failure']['investigations'])
    def test_fresh_oom_advice(self):
        r=self.bundle['container']['roles'][0]; r['observed_conditions']=['FRESH_KUBERNETES_REPORTED_OOM_TERMINATION']; self.bundle['container']['oom_status']='OBSERVED_CONDITION'; self.assertIn('INVESTIGATE_MEMORY_LIMIT_VS_NODE_PRESSURE',self.rows()['oom']['investigations'])
    def test_historical_oom_not_advice(self):
        self.bundle['container']['roles'][0]['observed_conditions']=['HISTORICAL_OOM_TERMINATION']; self.assertFalse(self.rows()['oom']['investigations'])
    def test_unqualified_nat_not_failure(self):
        self.bundle['conntrack']['paths'][0]['nat_mapping_verified_in_sampled_conntrack']=False; r=self.rows()['f1_loss']; self.assertEqual(r['candidate_cause'],'UNKNOWN'); self.assertFalse(r['investigations'])
    def test_false_root_claim(self):
        self.row('f1_loss')['root_cause_confirmed']=True
        with self.assertRaises(ValueError): self.rows()
    def test_mutation_claim(self):
        self.bundle['conntrack']['kubernetes_mutations']=1
        with self.assertRaises(ValueError): self.rows()
    def test_protocol_claim(self):
        self.bundle['conntrack']['paths'][0]['protocol_status']='VERIFIED'
        with self.assertRaises(ValueError): self.rows()
    def test_duplicate(self):
        self.bundle['classifier']['scenarios'][0]=self.bundle['classifier']['scenarios'][1]
        with self.assertRaises(ValueError): self.rows()
    def test_policy_mismatch(self):
        self.row('du_failure')['alarm_policy']='Other'
        with self.assertRaises(ValueError): self.rows()
    def test_unqualified_binding(self):
        self.bundle['classifier']['role_binding_qualified']=False; self.assertFalse(self.rows()['monitoring_loss']['observations'])
    def test_no_promotion_or_cross_snapshot(self):
        r=m.review(self.bundle); self.assertFalse(r['cross_snapshot_causality_established']); self.assertEqual(r['confirmed_root_causes'],0); self.assertFalse(r['production_execution_eligible']); self.assertEqual(r['recovery_executor'],'DISABLED')
    def test_no_private_fields_copied(self):
        self.row('du_failure')['observed_conditions'].append('secret-identifier'); self.assertNotIn('secret-identifier',json.dumps(self.rows()))
    def test_invalid_extended_facts(self):
        with self.assertRaises(ValueError): self.plan('upf_unavailable',pod_ready=False)
    def test_no_approval_input(self):
        with self.assertRaises(ValueError): m.plan_case({'scenario':'du_failure','facts':{},'safety':{'operator_approved':True}})

    def test_native_cause_not_promoted(self):
        from test_hybrid_native_recovery_adapter import fixture
        r=fixture(); r['hybrid_diagnosis']['scenarios'][3]['3gpp_standardized_context']=[{'claim_status':'UNAUTHENTICATED_CAUSE_ASSERTION','cause_label':'private-label'}]
        self.bundle['native']=r; x=self.rows()['f1_loss']; self.assertEqual(x['protocol_status'],'UNKNOWN'); self.assertEqual(x['candidate_cause'],'UNKNOWN'); self.assertIn('REVIEW_PROTOCOL_CAUSE_WITH_TRANSACTION_EVIDENCE',x['investigations']); self.assertNotIn('private-label',json.dumps(x))
    def test_native_auth_claim_rejected(self):
        from test_hybrid_native_recovery_adapter import fixture
        r=fixture(); r['hybrid_diagnosis']['scenarios'][3]['native_procedure_authenticated']=True; self.bundle['native']=r
        with self.assertRaises(ValueError): self.rows()
    def test_dependent_symptom_only(self):
        r=self.row('f1_loss'); r['status']='HYPOTHESIS_ONLY'; r['cause_candidates']=['POSSIBLE_DU_READINESS_CONTRIBUTION']; x=self.rows()['f1_loss']; self.assertIn('INVESTIGATE_ENDPOINT_BEFORE_PROTOCOL_RECOVERY',x['investigations']); self.assertEqual(x['candidate_cause'],'UNKNOWN')
