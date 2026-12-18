"""L3-R6 offline-only native cause adapter regression."""
import copy
import json
import unittest

from scripts.assurance.hybrid_native_recovery_adapter import inspect, incident_review


def case(name, context=None):
    return {'scenario': name, 'native_procedure_authenticated': False,
            'primary_root_cause_proven': False,
            'hybrid_assessment': 'NO_TRIGGER',
            '3gpp_standardized_context': context or []}


def fixture():
    return {'mode': 'OFFLINE_CAUSE_INGEST_FIXTURE', 'provenance': 'SIMULATED',
            'autonomous_recovery': 'DISABLED', 'live_mutations': 0,
            'hybrid_diagnosis': {
                'autonomous_recovery': 'DISABLED', 'live_mutations': 0,
                'input_origin': 'OFFLINE_FIXTURE',
                'original_alarm_decisions_preserved': True,
                'scenarios': [case(x) for x in
                    ('ue_registration_failure', 'du_failure', 'cu_failure',
                     'f1_failure', 'ngap_loss', 'amf_unavailable')],
            }}


def snapshot(now=2_000_000_060.0):
    alarm = {'alarm_id': 'private-alarm', 'alarm_type': 'DUUnavailable',
             'state': 'RAISED', 'status': 'firing', 'provenance': 'SIMULATED',
             'stale': False, 'flapping': False, 'maintenance': False,
             'inhibited_by': None, 'last_seen': now, 'incident_id': 'private-incident',
             'correlation_id': 'private-correl',
             'cluster': 'private-cluster', 'namespace': 'private-ns',
             'resource': 'private-du', 'service': 'private-service'}
    inc = {'incident_id': 'private-incident', 'state': 'APPROVAL_PENDING',
           'source_alarms': ['private-alarm'], 'provenance': 'SIMULATED',
           'affected_services': ['private-service'], 'correlation_id': 'private-correl'}
    return {'alarm': [alarm], 'incident': [inc],
            'governance': {'mode': 'SIMULATION', 'emergency_stop': False}}


class NativeAdapterTests(unittest.TestCase):
    def test_five_only(self):
        d = inspect(fixture())
        self.assertEqual(len(d['scenarios']), 5)
        self.assertNotIn('ue_registration_failure', [x['scenario'] for x in d['scenarios']])

    def test_no_elevation(self):
        d = inspect(fixture())
        self.assertFalse(d['production_execution_eligible'])
        self.assertEqual(d['kubernetes_osm_mutations'], 0)
        for item in d['scenarios']:
            self.assertEqual(item['decision_state'], 'BLOCKED_NO_AUTHENTICATED_NATIVE_EVIDENCE')
            self.assertFalse(item['operator_review_candidate'])
            self.assertFalse(item['native_procedure_authenticated'])

    def test_cause_is_context_only(self):
        d=fixture()
        item=d['hybrid_diagnosis']['scenarios'][3]
        item['hybrid_assessment']='CAUSE_ASSERTION_ONLY_NOT_AN_ALARM'
        item['3gpp_standardized_context']=[{'claim_status':'UNAUTHENTICATED_CAUSE_ASSERTION',
                                           'cause_label':'private-secret',
                                           'category':'PLMN_OR_CU_CONFIGURATION'}]
        out=inspect(d)
        f=next(x for x in out['scenarios'] if x['scenario']=='f1_failure')
        self.assertEqual(f['candidate_cause'], 'UNKNOWN')
        self.assertEqual(f['untrusted_3gpp_cause_assertion_count'],1)
        self.assertNotIn('private-secret', json.dumps(out))

    def test_protocol_facts_rejected(self):
        for key,val in [('f1_setup_failure_seen',True),('f1_cause_ie','radioNetwork:cell-not-available'),
                        ('ng_time_to_wait_seconds',20)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                inspect(fixture(),facts_by_scenario={'f1_failure':{key:val}})

    def test_engineering_cause_can_be_explored_but_never_reviewed(self):
        f={'du_failure':{'pod_ready':False,'node_ready':True,
                         'container_terminated_reason':'OOMKilled'}}
        d=inspect(fixture(),facts_by_scenario=f)
        x=d['scenarios'][0]
        self.assertEqual(x['candidate_cause'],'DU_OOMKILLED')
        self.assertFalse(x['operator_review_candidate'])
        self.assertEqual(x['decision_state'],'BLOCKED_NO_AUTHENTICATED_NATIVE_EVIDENCE')

    def test_no_raw_user_information(self):
        d=fixture();d['hybrid_diagnosis']['scenarios'][0]['subscriber_id']='very-private-supi'
        self.assertNotIn('very-private-supi',json.dumps(inspect(d)))

    def test_missing_case_fails_closed(self):
        d=fixture();d['hybrid_diagnosis']['scenarios']=[d['hybrid_diagnosis']['scenarios'][0]]
        out=inspect(d)
        self.assertFalse(out['scenarios'][0]['hybrid_record_present'])
        self.assertFalse(out['production_execution_eligible'])

    def test_duplicate_case_rejected(self):
        d=fixture();d['hybrid_diagnosis']['scenarios'].append(copy.deepcopy(d['hybrid_diagnosis']['scenarios'][0]))
        with self.assertRaises(ValueError):inspect(d)

    def test_unexpected_report_mode_rejected(self):
        d=fixture();d['mode']='NATIVE_AUTHENTICATED'
        with self.assertRaises(ValueError):inspect(d)

    def test_autonomy_claim_rejected(self):
        d=fixture();d['hybrid_diagnosis']['autonomous_recovery']='ENABLED'
        with self.assertRaises(ValueError):inspect(d)

    def test_native_provenance_claim_rejected(self):
        d=fixture();d['hybrid_diagnosis']['scenarios'][0]['native_procedure_authenticated']=True
        with self.assertRaises(ValueError):inspect(d)

    def test_fake_authenticated_cause_rejected(self):
        d=fixture();d['hybrid_diagnosis']['scenarios'][3]['3gpp_standardized_context']=[{'claim_status':'AUTHENTICATED'}]
        with self.assertRaises(ValueError):inspect(d)

    def test_live_passive_still_untrusted(self):
        d=fixture();d['mode']='DELL_LIVE_PASSIVE_CAUSE_HYBRID'
        d.pop('provenance');d['source_authenticated']=False
        d['hybrid_diagnosis']['input_origin']='LIVE_READ_ONLY'
        out=inspect(d)
        self.assertFalse(out['production_execution_eligible'])
        self.assertFalse(out['scenarios'][0]['native_procedure_authenticated'])

    def test_live_source_claim_rejected(self):
        d=fixture();d['mode']='DELL_LIVE_PASSIVE_CAUSE_HYBRID';d['source_authenticated']=True
        d['hybrid_diagnosis']['input_origin']='LIVE_READ_ONLY'
        with self.assertRaises(ValueError):inspect(d)

    def test_missing_original_decision_preservation_rejected(self):
        d=fixture();d['hybrid_diagnosis']['original_alarm_decisions_preserved']=False
        with self.assertRaises(ValueError):inspect(d)

    def test_report_not_mutated(self):
        d=fixture();copy_d=copy.deepcopy(d)
        inspect(d)
        self.assertEqual(d,copy_d)

    def test_stable_digest(self):
        self.assertEqual(inspect(fixture())['record_sha256'],inspect(fixture())['record_sha256'])

    def test_incident_read_only(self):
        s=snapshot();d=fixture();s0=copy.deepcopy(s);d0=copy.deepcopy(d)
        out=incident_review(d,s,'private-alarm','du_failure',observed_at=2_000_000_060.0,
                            facts={'pod_ready':False,'node_ready':True,'container_terminated_reason':'OOMKilled'})
        self.assertEqual(out['candidate_cause'],'DU_OOMKILLED')
        self.assertEqual(out['overlay_state'],'BLOCKED_NO_AUTHENTICATED_NATIVE_EVIDENCE')
        self.assertFalse(out['production_execution_eligible'])
        self.assertNotIn('private-alarm',json.dumps(out))
        self.assertEqual(s,s0)
        self.assertEqual(d,d0)

    def test_incident_approval_does_not_override(self):
        s=snapshot();s['governance']['mode']='APPROVAL_REQUIRED'
        out=incident_review(fixture(),s,'private-alarm','du_failure',observed_at=2_000_000_060.0)
        self.assertFalse(out['production_execution_eligible'])

    def test_invalid_fact_key_rejected(self):
        with self.assertRaises(ValueError):inspect(fixture(),facts_by_scenario={'du_failure':{'hack':True}})

    def test_unknown_scenario_rejected(self):
        d=fixture();d['hybrid_diagnosis']['scenarios'][0]['scenario']='fake'
        with self.assertRaises(ValueError):inspect(d)

    def test_oversized_context_rejected(self):
        d=fixture();d['hybrid_diagnosis']['scenarios'][0]['3gpp_standardized_context']=[{}]*25
        with self.assertRaises(ValueError):inspect(d)

    def test_no_mutation_strings_or_subprocess(self):
        import inspect as i
        from scripts.assurance import hybrid_native_recovery_adapter as mod
        src=i.getsource(mod)
        for fragment in ('\nimport subprocess', 'kubectl ', 'subprocess.run', 'ProductionExecutor',
                         'store.transaction', 'os.system', 'socket.socket', 'requests.post'):
            self.assertNotIn(fragment,src)


if __name__ == '__main__':unittest.main()
