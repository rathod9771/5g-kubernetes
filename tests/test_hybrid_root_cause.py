"""Regression gates for keeping our original logic AND 3GPP traceability."""
import json
import tempfile
import unittest
from pathlib import Path
from scripts.assurance import hybrid_root_cause as h
from scripts.assurance.research_faults import _fixture_bundle, evaluate
from scripts.assurance.threegpp_traceability import sample_cases, classify_case, SCENARIOS

NOW=2000000000.

class HybridRootCauseTests(unittest.TestCase):
    def old(self, scenario='du_failure'):
        return evaluate(_fixture_bundle(scenario,now=NOW),now=NOW)
    def case(self, protocol='KUBERNETES', **kw):
        return {'schema':1,'provenance':'OFFLINE_FIXTURE','protocol':protocol, **kw}
    def get(self, result, name):
        return next(x for x in result['scenarios'] if x['scenario']==name)
    def test_all_six_and_no_recovery(self):
        result=h.combine(self.old(),[],origin='OFFLINE_FIXTURE')
        self.assertEqual(set(x['scenario'] for x in result['scenarios']), set(SCENARIOS))
        self.assertEqual(result['live_mutations'],0)
        self.assertEqual(result['live_native_faults_qualified'],0)
        self.assertEqual(result['live_recoveries_qualified'],0)
        self.assertEqual(result['autonomous_recovery'],'DISABLED')
    def test_preserves_original_unchanged(self):
        report=self.old()
        original=json.dumps(report,sort_keys=True)
        result=h.combine(report,[self.case(component='du',event='OOMKilled')],origin='OFFLINE_FIXTURE')
        self.assertEqual(json.dumps(report,sort_keys=True),original)
        self.assertEqual(self.get(result,'du_failure')['original_cause_code'],'DU_OOM')
    def test_explicit_separation_of_3gpp_and_non3gpp(self):
        result=h.combine(self.old('f1_failure'), [
            self.case('F1AP',message='F1_SETUP_FAILURE',cause_group='radioNetwork',cause='plmn-not-served-by-the-gnb-cu'),
            self.case(component='du',event='OOMKilled')],origin='OFFLINE_FIXTURE')
        f1=self.get(result,'f1_failure'); du=self.get(result,'du_failure')
        self.assertEqual(f1['3gpp_standardized_context'][0]['specification'],'TS 38.473')
        self.assertEqual(du['our_infrastructure_context'][0]['evidence_family'],'NON_3GPP_INFRASTRUCTURE_EVENT')
        self.assertEqual(du['hybrid_assessment'],'CAUSE_ASSERTION_ONLY_NOT_AN_ALARM')
    def test_standardized_nas_cause_not_amf_failure(self):
        result=h.combine(self.old('ue_registration_failure'),[
            self.case('NAS_5GMM',message='REGISTRATION_REJECT',cause=11)], origin='OFFLINE_FIXTURE')
        ue=self.get(result,'ue_registration_failure')
        self.assertEqual(ue['3gpp_standardized_context'][0]['cause_label'],'PLMN_NOT_ALLOWED')
        self.assertFalse(ue['primary_root_cause_proven'])
        self.assertEqual(self.get(result,'amf_unavailable')['hybrid_assessment'],'NO_TRIGGER')
    def test_auth_failure_message_is_distinct(self):
        result=h.combine(self.old('ue_registration_failure'),[
            self.case('NAS_5GMM',message='AUTHENTICATION_FAILURE',cause=20)],origin='OFFLINE_FIXTURE')
        self.assertEqual(self.get(result,'ue_registration_failure')['3gpp_standardized_context'][0]['cause_label'],'MAC_FAILURE')
    def test_wrong_message_nas_not_standardized(self):
        result=h.combine(self.old('ue_registration_failure'),[
            self.case('NAS_5GMM',message='REGISTRATION_REJECT',cause=20)],origin='OFFLINE_FIXTURE')
        self.assertFalse(self.get(result,'ue_registration_failure')['3gpp_standardized_context'])
        self.assertEqual(len(self.get(result,'ue_registration_failure')['unmapped_context']),1)
    def test_ngap_setup_cause_not_sctp_loss(self):
        result=h.combine(self.old('du_failure'),[
            self.case('NGAP',message='NG_SETUP_FAILURE',cause_group='misc',cause='unknown-plmn-or-snpn')],origin='OFFLINE_FIXTURE')
        ng=self.get(result,'ngap_loss')
        self.assertEqual(ng['hybrid_assessment'],'CAUSE_ASSERTION_ONLY_NOT_AN_ALARM')
        self.assertFalse(ng['primary_root_cause_proven'])
    def test_du_inhibits_f1(self):
        result=h.combine(self.old('du_failure'),[],origin='OFFLINE_FIXTURE')
        self.assertEqual(self.get(result,'f1_failure')['hybrid_assessment'],'DEPENDENT_SYMPTOM_SUPPRESSED')
        self.assertIn('du_failure',self.get(result,'f1_failure')['inhibited_by'])
    def test_amf_inhibits_ngap(self):
        evidence=_fixture_bundle('amf_unavailable',now=NOW)
        evidence['observations']['ngap_connected']={'value':False,'source':'sctp','at':NOW}
        result=h.combine(evaluate(evidence,now=NOW),[],origin='OFFLINE_FIXTURE')
        self.assertEqual(self.get(result,'ngap_loss')['hybrid_assessment'],'DEPENDENT_SYMPTOM_SUPPRESSED')
    def test_six_fixture_cases_distinct(self):
        result=h.fixture_demo()
        self.assertEqual(result['provenance'],'SIMULATED')
        self.assertEqual(result['scenario_count'],6)
        self.assertTrue(all(not x['primary_root_cause_proven'] for x in result['scenarios']))
    def test_unknown_scenario_rejected(self):
        report=self.old();report['diagnoses'][0]['scenario']='other'
        with self.assertRaises(h.HybridInputError):h.combine(report,[],origin='OFFLINE_FIXTURE')
    def test_missing_scenario_rejected(self):
        report=self.old();report['diagnoses'].pop()
        with self.assertRaises(h.HybridInputError):h.combine(report,[],origin='OFFLINE_FIXTURE')
    def test_duplicate_scenario_rejected(self):
        report=self.old();report['diagnoses'][0]['scenario']=report['diagnoses'][1]['scenario']
        with self.assertRaises(h.HybridInputError):h.combine(report,[],origin='OFFLINE_FIXTURE')
    def test_bad_origin_rejected(self):
        with self.assertRaises(h.HybridInputError):h.combine(self.old(),[],origin='LIVE_AUTHENTICATED')
    def test_live_claim_rejected(self):
        report=self.old();report['qualified_scenarios']=1
        with self.assertRaises(h.HybridInputError):h.combine(report,[],origin='OFFLINE_FIXTURE')
    def test_raw_identifiers_rejected(self):
        case=self.case('NAS_5GMM',message='REGISTRATION_REJECT',cause=11)
        case['supi']='secret'
        with self.assertRaises(h.HybridInputError):h.combine(self.old(),[case],origin='OFFLINE_FIXTURE')
    def test_no_claimed_live_provenance(self):
        case=self.case('NAS_5GMM',message='REGISTRATION_REJECT',cause=11)
        case['provenance']='LIVE_NATIVE_AUTHENTICATED'
        with self.assertRaises(h.HybridInputError):h.combine(self.old(),[case],origin='LIVE_READ_ONLY')
    def test_cases_bounded(self):
        with self.assertRaises(h.HybridInputError):h.combine(self.old(),[{}]*25,origin='OFFLINE_FIXTURE')
    def test_empty_case_list_safe(self):
        result=h.combine(self.old(),[],origin='OFFLINE_FIXTURE')
        self.assertEqual(sum(len(x['3gpp_standardized_context']) for x in result['scenarios']),0)
    def test_unknown_cause_not_as_standard(self):
        result=h.combine(self.old('ngap_loss'),[
            self.case('NGAP',message='NG_SETUP_FAILURE',cause_group='radioNetwork',cause='other')],origin='OFFLINE_FIXTURE')
        self.assertEqual(len(self.get(result,'ngap_loss')['unmapped_context']),1)
    def test_unmapped_infra_not_attached_to_scenario(self):
        result=h.combine(self.old(),[self.case(component='du',event='BadEvent')],origin='OFFLINE_FIXTURE')
        self.assertTrue(all(not x['unmapped_context'] for x in result['scenarios']))
    def test_live_once_requires_readonly(self):
        with self.assertRaises(h.HybridInputError):h.live_once(sampler=lambda:{'live_mutations':1,'evidence':{}})
    def test_live_once_preserves_no_protocol_context(self):
        value={'live_mutations':0,'evidence':_fixture_bundle('du_failure',now=NOW)}
        result=h.live_once(sampler=lambda:value,clock=lambda:NOW)
        self.assertEqual(result['input_origin'],'LIVE_READ_ONLY')
        self.assertTrue(all(not x['3gpp_standardized_context'] for x in result['scenarios']))
        self.assertEqual(result['live_native_faults_qualified'],0)
    def test_offline_file_valid_and_no_file_write(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/'input.json'
            report={'schema':1,'mode':'OFFLINE_UNTRUSTED_INPUT', 'evidence':_fixture_bundle('du_failure',now=NOW),
                    'cases':[self.case(component='du',event='OOMKilled')]}
            p.write_text(json.dumps(report));before=p.stat().st_mtime_ns
            result=h.from_offline_file(p,now=NOW)
            self.assertEqual(result['scenarios'][1]['our_infrastructure_context'][0]['cause_label'],'DU_OOM')
            self.assertEqual(before,p.stat().st_mtime_ns)
    def test_offline_file_rejects_extra_key(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/'input.json';p.write_text(json.dumps({'schema':1,'mode':'OFFLINE_UNTRUSTED_INPUT','evidence':{},'cases':[],'supi':'abc'}))
            with self.assertRaises(h.HybridInputError):h.from_offline_file(p,now=NOW)
    def test_offline_file_rejects_oversize(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/'big.json';p.write_bytes(b' '* (h.MAX_INPUT_BYTES+1))
            with self.assertRaises(h.HybridInputError):h.from_offline_file(p,now=NOW)
    def test_offline_file_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            target=Path(temp)/'x';target.write_text('{}'); link=Path(temp)/'y';link.symlink_to(target)
            with self.assertRaises(h.HybridInputError):h.from_offline_file(link,now=NOW)
    def test_error_path_no_raw_log_leak(self):
        bad=self.case('NAS_5GMM',message='REGISTRATION_REJECT',cause=11,raw_log='secret')
        with self.assertRaisesRegex(h.HybridInputError,'Cause assertion rejected'):
            h.combine(self.old(),[bad],origin='OFFLINE_FIXTURE')
    def test_no_external_side_effects_in_fixture(self):
        from unittest.mock import patch
        with patch('subprocess.run', side_effect=AssertionError('No subprocess')):
            h.fixture_demo()
    def test_live_probe_retains_existing_alarm_decisions(self):
        evidence=_fixture_bundle('cu_failure',now=NOW)
        result=h.live_once(sampler=lambda:{'live_mutations':0,'evidence':evidence},clock=lambda:NOW)
        self.assertEqual(self.get(result,'cu_failure')['original_status'],'CORROBORATED_CANDIDATE')
        self.assertEqual(self.get(result,'cu_failure')['recovery_decision'],'BLOCKED_UNQUALIFIED')
    def test_no_recovery_from_cause(self):
        for case in sample_cases():
            res=h.combine(self.old(),[case],origin='OFFLINE_FIXTURE')
            self.assertEqual(res['autonomous_recovery'],'DISABLED')
            self.assertEqual(res['live_mutations'],0)

if __name__=='__main__':unittest.main()
