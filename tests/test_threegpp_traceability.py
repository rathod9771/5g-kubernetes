import unittest
from scripts.assurance import threegpp_traceability as m
from scripts.assurance.research_faults import _fixture_bundle, evaluate

class ThreeGppTraceabilityTests(unittest.TestCase):
    def base(self, protocol='NAS_5GMM', **extra):
        return dict(schema=1, provenance='OFFLINE_FIXTURE', protocol=protocol, **extra)
    def test_registration_reject_plmn_not_allowed(self):
        d=m.classify_case(self.base(message='REGISTRATION_REJECT',cause=11))
        self.assertEqual(d['cause_label'],'PLMN_NOT_ALLOWED')
        self.assertEqual(d['specification'],'TS 24.501')
    def test_auth_failure_mac_cause_20(self):
        d=m.classify_case(self.base(message='AUTHENTICATION_FAILURE',cause=20))
        self.assertEqual(d['cause_label'],'MAC_FAILURE')
    def test_auth_failure_synch_cause_21(self):
        d=m.classify_case(self.base(message='AUTHENTICATION_FAILURE',cause=21))
        self.assertEqual(d['cause_label'],'SYNCH_FAILURE')
    def test_authentication_causes_are_not_registration_reject(self):
        d=m.classify_case(self.base(message='REGISTRATION_REJECT',cause=20))
        self.assertEqual(d['mapping'],'UNMAPPED_OR_WRONG_MESSAGE_CAUSE')
    def test_registration_reject_policy_causes(self):
        for cause in m.NAS_REJECT:
            with self.subTest(cause=cause):
                self.assertEqual(m.classify_case(self.base(message='REGISTRATION_REJECT',cause=cause))['mapping'], 'STANDARD_3GPP_CAUSE')
    def test_f1_cause_requires_exact_group(self):
        d=m.classify_case(self.base('F1AP', message='F1_SETUP_FAILURE',cause_group='radioNetwork',cause='plmn-not-served-by-the-gnb-cu'))
        self.assertEqual(d['cause_label'],'PLMN_NOT_SERVED_BY_CU')
        self.assertTrue(d['setup_failure_is_not_sctp_disconnect'])
        d=m.classify_case(self.base('F1AP', message='F1_SETUP_FAILURE',cause_group='misc',cause='plmn-not-served-by-the-gnb-cu'))
        self.assertEqual(d['mapping'],'UNMAPPED_OR_WRONG_GROUP')
    def test_ngap_cause_group_is_exact(self):
        d=m.classify_case(self.base('NGAP',message='NG_SETUP_FAILURE',cause_group='misc',cause='unknown-plmn-or-snpn'))
        self.assertEqual(d['specification'],'TS 38.413')
        self.assertEqual(d['cause_label'],'UNKNOWN_PLMN_OR_SNPN')
    def test_ngap_misc_is_not_f1ap_misc(self):
        d=m.classify_case(self.base('F1AP',message='F1_SETUP_FAILURE',cause_group='misc',cause='unknown-plmn-or-snpn'))
        self.assertEqual(d['mapping'],'UNMAPPED_OR_WRONG_GROUP')
    def test_wrong_message_rejected(self):
        with self.assertRaises(m.CauseInputError):
            m.classify_case(self.base('F1AP',message='UE_CONTEXT_RELEASE',cause_group='misc',cause='hardware-failure'))
    def test_kubernetes_oom_is_not_3gpp(self):
        for component in ('du','cu','amf'):
            with self.subTest(component=component):
                d=m.classify_case(self.base('KUBERNETES',component=component,event='OOMKilled'))
                self.assertIsNone(d['specification'])
                self.assertEqual(d['mapping'],'NON_3GPP_INFRASTRUCTURE_EVENT')
    def test_unknown_infra_unmapped(self):
        d=m.classify_case(self.base('KUBERNETES',component='amf',event='CrashedUnknown'))
        self.assertEqual(d['mapping'],'UNMAPPED_INFRA_EVENT')
    def test_reject_identifiers_and_subscriber_data(self):
        c=self.base(message='REGISTRATION_REJECT',cause=11)
        for k in ('imsi','supi','ran_ue_id','auth_vector','raw_log','subscriber'):
            with self.subTest(field=k):
                with self.assertRaises(m.CauseInputError): m.classify_case({**c,k:'secret'})
    def test_reject_claims_live_provenance(self):
        c=self.base(message='REGISTRATION_REJECT',cause=11)
        with self.assertRaises(m.CauseInputError):m.classify_case({**c,'provenance':'LIVE_NATIVE_AUTHENTICATED'})
    def test_bool_cause_rejected(self):
        with self.assertRaises(m.CauseInputError):m.classify_case(self.base(message='REGISTRATION_REJECT',cause=True))
    def test_unknown_nas_causes_fail_closed(self):
        d=m.classify_case(self.base(message='REGISTRATION_REJECT',cause=255))
        self.assertEqual(d['mapping'],'UNMAPPED_OR_WRONG_MESSAGE_CAUSE')
    def test_no_auto_recovery_from_standard_cause(self):
        for case in m.sample_cases():
            d=m.classify_case(case)
            self.assertEqual(d['root_cause_status'],'HYPOTHESIS_REQUIRES_CORROBORATION')
            self.assertFalse(d['live_fault_qualified'])
            self.assertEqual(d['autonomous_recovery'],'DISABLED')
            self.assertEqual(d['live_mutations'],0)
    def test_annotation_preserves_diagnosis(self):
        diagnosis=evaluate(_fixture_bundle('du_failure',now=2000000000.),now=2000000000.)
        before=repr(diagnosis)
        annotated=m.annotate_diagnoses(diagnosis,[m.sample_cases()[2]])
        self.assertEqual(repr(diagnosis),before)
        self.assertEqual(annotated['mode'],'OFFLINE_3GPP_TRACEABILITY_ANNOTATION')
        du=next(d for d in annotated['diagnoses'] if d['scenario']=='du_failure')
        self.assertEqual(du['standard_traceability'][0]['mapping'],'NON_3GPP_INFRASTRUCTURE_EVENT')
    def test_annotation_rejects_duplicate_diagnoses(self):
        diagnosis=evaluate(_fixture_bundle('du_failure',now=2000000000.),now=2000000000.)
        diagnosis['diagnoses'].append(diagnosis['diagnoses'][0])
        with self.assertRaises(m.CauseInputError):m.annotate_diagnoses(diagnosis,[])
    def test_annotation_rejects_invalid_evidence(self):
        with self.assertRaises(m.CauseInputError):m.annotate_diagnoses({'diagnoses':[]},[{'raw':'unsupported'}])
    def test_all_six_scenarios_have_traceability_matrix(self):
        self.assertEqual(set(m.MATRIX),set(m.SCENARIOS))
        for item in m.MATRIX.values():
            self.assertTrue(item['3gpp_refs'])
            self.assertTrue(item['non_3gpp'])
    def test_main_modes_only(self):
        self.assertEqual(m.main(['--matrix']),0)
    def test_unsupported_protocol_rejected(self):
        with self.assertRaises(m.CauseInputError):m.classify_case(self.base('SCTP',message='ABORT',cause=0))
    def test_untrusted_sanitized_allowed_but_not_authenticated(self):
        d=m.classify_case({**self.base(message='REGISTRATION_REJECT',cause=11),'provenance':'UNTRUSTED_SANITIZED_METADATA'})
        self.assertFalse(d['network_function_proven_failed'])
        self.assertFalse(d['live_fault_qualified'])

if __name__=='__main__':unittest.main()
