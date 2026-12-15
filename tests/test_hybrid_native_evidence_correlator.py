"""L3-R7a: evidence-correlation and mandatory no-execution safety checks."""
import copy
import json
import unittest

from scripts.assurance.hybrid_native_evidence_correlator import (
    correlate, fixture_demo, EVENT_FAMILY, INPUT_SCHEMA, SCENARIOS,
)
from scripts.assurance.hybrid_native_recovery_adapter import inspect

NOW = 2_000_000_100.0
SCOPE = 'f'*64


def adapter():
    report = {
        'mode':'OFFLINE_CAUSE_INGEST_FIXTURE','provenance':'SIMULATED',
        'autonomous_recovery':'DISABLED','live_mutations':0,
        'hybrid_diagnosis':{
            'autonomous_recovery':'DISABLED','live_mutations':0,
            'input_origin':'OFFLINE_FIXTURE',
            'original_alarm_decisions_preserved':True,
            'scenarios':[
                {'scenario':name,'native_procedure_authenticated':False,
                 'primary_root_cause_proven':False, 'hybrid_assessment':'NO_TRIGGER',
                 '3gpp_standardized_context':[]}
                for name in (*SCENARIOS,'ue_registration_failure')],
        },
    }
    return inspect(report)


def item(scenario, event, at=NOW-5, scope=SCOPE):
    return {'scenario':scenario,'event':event,'source_family':EVENT_FAMILY[event],
            'at':at,'scope_sha256':scope}


def manifest(*rows, now=NOW):
    return {'schema': INPUT_SCHEMA, 'observed_at':now, 'records':list(rows)}


def result(sc, *events):
    a=adapter()
    m=manifest(*(item(sc,event,at=NOW-3-i) for i,event in enumerate(events)))
    return next(x for x in correlate(a,m)['scenarios'] if x['scenario']==sc)


class EvidenceCorrelationTests(unittest.TestCase):
    def test_fixture_demo_two_candidates(self):
        d=fixture_demo()
        self.assertEqual(d['total_correlated_candidates'],2)
        self.assertEqual([x['status'] for x in d['scenarios']].count('CORRELATED_OFFLINE_CANDIDATE_NOT_AUTHENTICATED'),2)
        self.assertEqual(d['automatic_recovery'],'DISABLED')
        self.assertFalse(d['production_execution_eligible'])

    def test_du_cross_family_candidate(self):
        r=result('du_failure','DU_NOT_READY','F1_ASSOC_LOST')
        self.assertEqual(r['status'],'CORRELATED_OFFLINE_CANDIDATE_NOT_AUTHENTICATED')
        self.assertFalse(r['native_root_cause_proven'])

    def test_cu_cross_family_three_signals(self):
        self.assertEqual(result('cu_failure','CU_NOT_READY','F1_ASSOC_LOST','NGAP_ASSOC_LOST')['status'],
                         'CORRELATED_OFFLINE_CANDIDATE_NOT_AUTHENTICATED')

    def test_amf_cross_family(self):
        self.assertEqual(result('amf_unavailable','AMF_PROCESS_EXIT','NGAP_ASSOC_LOST')['status'],
                         'CORRELATED_OFFLINE_CANDIDATE_NOT_AUTHENTICATED')

    def test_f1_protocol_platform_candidate(self):
        self.assertEqual(result('f1_failure','DU_READY','CU_READY','F1_SETUP_FAILURE')['status'],
                         'CORRELATED_OFFLINE_CANDIDATE_NOT_AUTHENTICATED')

    def test_ngap_protocol_platform_candidate(self):
        self.assertEqual(result('ngap_loss','CU_READY','AMF_READY','NG_SETUP_FAILURE')['status'],
                         'CORRELATED_OFFLINE_CANDIDATE_NOT_AUTHENTICATED')

    def test_no_evidence_is_insufficient(self):
        d=correlate(adapter(),manifest())
        self.assertEqual(d['total_correlated_candidates'],0)
        self.assertTrue(all(x['status']=='INSUFFICIENT_CROSS_FAMILY_EVIDENCE' for x in d['scenarios']))

    def test_only_protocol_cause_not_enough(self):
        r=result('f1_failure','F1_SETUP_FAILURE')
        self.assertEqual(r['status'],'INSUFFICIENT_CROSS_FAMILY_EVIDENCE')
        self.assertIn('DU_READY',r['missing_evidence_groups'])

    def test_only_platform_not_enough(self):
        self.assertEqual(result('du_failure','DU_NOT_READY')['status'],
                         'INSUFFICIENT_CROSS_FAMILY_EVIDENCE')

    def test_missing_one_cu_symptom(self):
        r=result('cu_failure','CU_NOT_READY','F1_ASSOC_LOST')
        self.assertEqual(r['status'],'INSUFFICIENT_CROSS_FAMILY_EVIDENCE')
        self.assertIn('NGAP_ASSOC_LOST',r['missing_evidence_groups'])

    def test_scope_conflict_blocks(self):
        m=manifest(item('du_failure','DU_NOT_READY'), item('du_failure','F1_ASSOC_LOST',scope='e'*64))
        r=correlate(adapter(),m)['scenarios'][0]
        self.assertEqual(r['status'],'CONTRADICTORY_OR_UNBOUND_CANDIDATE')
        self.assertTrue(r['cross_scope_conflict'])

    def test_stale_observation_refused(self):
        with self.assertRaises(ValueError):correlate(adapter(),manifest(item('du_failure','DU_NOT_READY',at=NOW-121)))

    def test_future_observation_refused(self):
        with self.assertRaises(ValueError):correlate(adapter(),manifest(item('du_failure','DU_NOT_READY',at=NOW+3)))

    def test_fresh_but_too_wide_window_blocks(self):
        m=manifest(item('du_failure','DU_NOT_READY',at=NOW-60), item('du_failure','F1_ASSOC_LOST',at=NOW-2))
        self.assertEqual(correlate(adapter(),m)['scenarios'][0]['status'],'CONTRADICTORY_OR_UNBOUND_CANDIDATE')

    def test_contradictory_platform_blocks(self):
        self.assertEqual(result('du_failure','DU_NOT_READY','DU_READY','F1_ASSOC_LOST')['status'],
                         'CONTRADICTORY_OR_UNBOUND_CANDIDATE')

    def test_contradictory_protocol_blocks(self):
        self.assertEqual(result('f1_failure','DU_READY','CU_READY','F1_SETUP_FAILURE','F1_SETUP_SUCCESS')['status'],
                         'CONTRADICTORY_OR_UNBOUND_CANDIDATE')

    def test_unknown_event_refused(self):
        x=item('du_failure','DU_NOT_READY');x['event']='FAKE'
        with self.assertRaises(ValueError):correlate(adapter(),manifest(x))

    def test_incorrect_family_refused(self):
        x=item('du_failure','DU_NOT_READY');x['source_family']='F1AP'
        with self.assertRaises(ValueError):correlate(adapter(),manifest(x))

    def test_unknown_scenario_refused(self):
        x=item('du_failure','DU_NOT_READY');x['scenario']='ue_registration_failure'
        with self.assertRaises(ValueError):correlate(adapter(),manifest(x))

    def test_missing_scope_refused(self):
        x=item('du_failure','DU_NOT_READY');x['scope_sha256']='private-id'
        with self.assertRaises(ValueError):correlate(adapter(),manifest(x))

    def test_private_extra_key_refused(self):
        x=item('du_failure','DU_NOT_READY');x['subscriber_id']='private-supi'
        with self.assertRaises(ValueError):correlate(adapter(),manifest(x))

    def test_bad_schema_refused(self):
        m=manifest();m['schema']='NATIVE_VERIFIED'
        with self.assertRaises(ValueError):correlate(adapter(),m)

    def test_bad_adapter_digest_refused(self):
        a=adapter();a['record_sha256']='0'*64
        with self.assertRaises(ValueError):correlate(a,manifest())

    def test_adapter_authentication_claim_rejected(self):
        a=adapter();a['source_trust']='AUTHENTICATED'
        with self.assertRaises(ValueError):correlate(a,manifest())

    def test_adapter_production_claim_rejected(self):
        a=adapter();a['production_execution_eligible']=True
        with self.assertRaises(ValueError):correlate(a,manifest())

    def test_no_side_effects(self):
        a=adapter();m=manifest(item('du_failure','DU_NOT_READY'))
        a0=copy.deepcopy(a);m0=copy.deepcopy(m)
        correlate(a,m)
        self.assertEqual(a,a0)
        self.assertEqual(m,m0)

    def test_no_secret_output(self):
        x=correlate(adapter(),manifest(item('du_failure','DU_NOT_READY')))
        txt=json.dumps(x)
        self.assertNotIn(SCOPE,txt)
        self.assertNotIn('subscriber',txt)
        self.assertNotIn('packet',txt)

    def test_stable_digest(self):
        d1=correlate(adapter(),manifest());d2=correlate(adapter(),manifest())
        self.assertEqual(d1['record_sha256'],d2['record_sha256'])

    def test_max_records(self):
        many=[item('du_failure','DU_NOT_READY') for _ in range(49)]
        with self.assertRaises(ValueError):correlate(adapter(),manifest(*many))

    def test_invalid_timestamp_refused(self):
        for t in ('x',None,True,float('inf'),float('nan'),-1,0):
            with self.subTest(t=str(t)), self.assertRaises(ValueError):
                correlate(adapter(),manifest(item('du_failure','DU_NOT_READY',at=t)))

    def test_no_execution_functions_or_imports(self):
        import inspect as i
        import scripts.assurance.hybrid_native_evidence_correlator as m
        source=i.getsource(m)
        for fragment in ('subprocess', 'kubectl ', 'import requests', 'ProductionExecutor',
                         'store.transaction','socket.', 'os.system', 'write_text(', 'open('):
            self.assertNotIn(fragment,source)

if __name__=='__main__':unittest.main()
