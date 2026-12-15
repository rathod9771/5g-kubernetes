"""Standard-library-only offline regression for six-fault differential diagnosis."""
import unittest
from scripts.assurance.research_faults import (
    ALARM_NAMES, FixtureOnlyAutonomy, ResearchSafetyContext,
    _fixture_bundle, evaluate, parse_observations, verify_healthy_window,
)

NOW=2_000_000_000.

class DiagnosisTests(unittest.TestCase):
    def sample(self,name):
        return next(i for i in evaluate(_fixture_bundle(name),now=NOW)['diagnoses']
                    if i['scenario']==name)

    def test_each_of_six_is_corrob_candidate(self):
        for name in ALARM_NAMES:
            with self.subTest(name=name):
                item=self.sample(name)
                self.assertEqual(item['status'],'CORROBORATED_CANDIDATE')
                self.assertTrue(item['hypothesis_only'])

    def test_root_cause_hypotheses_are_discriminated(self):
        self.assertEqual(self.sample('ue_registration_failure')['cause_code'],'AUSF_AUTHENTICATION')
        self.assertEqual(self.sample('du_failure')['cause_code'],'DU_OOM')
        self.assertEqual(self.sample('cu_failure')['cause_code'],'CU_CONFIG')
        self.assertEqual(self.sample('f1_failure')['cause_code'],'F1_TRANSPORT_PATH')
        self.assertEqual(self.sample('ngap_loss')['cause_code'],'NG_SETUP_IDENTITY')
        self.assertEqual(self.sample('amf_unavailable')['cause_code'],'AMF_OOM')

    def test_parent_amf_inhibits_ngap_and_registration(self):
        r=_fixture_bundle('ngap_loss')
        r['observations'].update(_fixture_bundle('ue_registration_failure')['observations'])
        r['observations'].update(_fixture_bundle('amf_unavailable')['observations'])
        d={i['scenario']:i for i in evaluate(r,now=NOW)['diagnoses']}
        self.assertIn('amf_unavailable',d['ngap_loss']['inhibited_by'])
        self.assertIn('ngap_loss',d['ue_registration_failure']['inhibited_by'])
        self.assertEqual(d['ngap_loss']['status'],'DEPENDENT_SYMPTOM')

    def test_du_fault_inhibits_f1(self):
        d={i['scenario']:i for i in evaluate(_fixture_bundle('du_failure'),now=NOW)['diagnoses']}
        self.assertEqual(d['f1_failure']['status'],'DEPENDENT_SYMPTOM')
        self.assertIn('du_failure',d['f1_failure']['inhibited_by'])

    def test_stale_absent_and_unknown_never_become_false(self):
        stale=_fixture_bundle('du_failure')
        for v in stale['observations'].values(): v['at']=NOW-300
        d={i['scenario']:i for i in evaluate(stale,now=NOW)['diagnoses']}
        self.assertEqual(d['du_failure']['status'],'NO_TRIGGER')
        self.assertFalse(parse_observations(stale,now=NOW))
        unknown=_fixture_bundle('du_failure')
        unknown['observations']['imsi']='001010000000001'
        self.assertNotIn('imsi',parse_observations(unknown,now=NOW))

    def test_one_source_is_not_independent(self):
        b=_fixture_bundle('du_failure')
        for value in b['observations'].values(): value['source']='kubernetes'
        d={i['scenario']:i for i in evaluate(b,now=NOW)['diagnoses']}
        self.assertEqual(d['du_failure']['status'],'INSUFFICIENT_INDEPENDENT_EVIDENCE')

    def test_empty_is_not_a_failure(self):
        d=evaluate({'schema_version':1,'observations':{}},now=NOW)
        self.assertTrue(all(x['status']=='NO_TRIGGER' for x in d['diagnoses']))
        self.assertEqual(d['live_mutations'],0)
        self.assertEqual(d['qualified_scenarios'],0)


class RecoveryTests(unittest.TestCase):
    def context(self,**kw):
        d=dict(explicit_opt_in=True,disposable_target=True,isolated_namespace=True,
               ownership_verified=True,monitoring_fresh=True,protected_service=False,
               core_healthy=True,pending_lifecycle_operation=False,emergency_stop=False)
        d.update(kw)
        return ResearchSafetyContext(**d)

    def samples(self,seconds=60):
        return [(0,True),(20,True),(40,True),(seconds,True)]

    def test_fixture_autonomy_only_for_disposable_du_cu(self):
        port=FixtureOnlyAutonomy()
        for name in ('du_failure','cu_failure'):
            result=port.run(name,self.context(),self.samples())
            self.assertEqual(result['status'],'SIMULATED_VERIFIED')
            self.assertEqual(result['live_mutations'],0)
        for name in ('amf_unavailable','f1_failure','ngap_loss','ue_registration_failure'):
            result=port.run(name,self.context(),self.samples())
            self.assertEqual(result['status'],'BLOCKED')
        self.assertEqual(len(port.actions),2)

    def test_recovery_will_not_clear_before_full_60s(self):
        p=FixtureOnlyAutonomy()
        self.assertEqual(p.run('du_failure',self.context(),self.samples(59))['status'],'SIMULATED_UNVERIFIED')
        self.assertFalse(verify_healthy_window([(0,True),(20,True),(40,True),(59,True)],seconds=60,max_gap=21))

    def test_missing_stale_or_flapping_cannot_verify(self):
        self.assertFalse(verify_healthy_window([(0,True),(20,True),(61,True)],seconds=60,max_gap=21))
        self.assertFalse(verify_healthy_window([(0,True),(20,False),(40,True),(60,True)],seconds=60,max_gap=21))
        self.assertFalse(verify_healthy_window([(0,True),(20,True),(20,True),(60,True)],seconds=60,max_gap=21))

    def test_cannot_run_without_all_safety_gates(self):
        for field,val in [('explicit_opt_in',False),('disposable_target',False),
                          ('isolated_namespace',False),('ownership_verified',False),
                          ('monitoring_fresh',False),('protected_service',True),
                          ('core_healthy',False),('pending_lifecycle_operation',True),
                          ('emergency_stop',True)]:
            with self.subTest(field=field):
                p=FixtureOnlyAutonomy()
                result=p.run('du_failure',self.context(**{field:val}),self.samples())
                self.assertEqual(result['status'],'BLOCKED')
                self.assertEqual(p.actions,[])

if __name__=='__main__':unittest.main()
