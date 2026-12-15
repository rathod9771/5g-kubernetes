"""L3-R14 offline CU/DU config hypothesis and recovery safety regression."""
import unittest
from scripts.assurance.hybrid_recovery_planner import plan

GOOD_EVIDENCE = {'fresh': True, 'identity_bound': True, 'independent_sources': True}
GOOD_SAFETY = {
    'ownership_verified': True, 'capacity_sufficient': True,
    'monitoring_fresh': True, 'osm_trustworthy': True, 'core_healthy': True,
    'rollback_verified': True, 'protected_state': False,
    'pending_operation': False, 'cooldown_complete': True,
    'operator_approved': True, 'runtime_isolated': True,
    'maintenance_clear': True,
}


def offline(role, facts, *, origin='OFFLINE_FIXTURE', evidence=None, safety=None):
    return plan({
        'scenario': role + '_failure', 'origin': origin, 'facts': facts,
        'evidence': {} if evidence is None else evidence,
        'safety': {} if safety is None else safety,
    })


class CuConfigCoverageTests(unittest.TestCase):
    def safe(self, result):
        self.assertIs(result['production_execution_eligible'], False)
        self.assertEqual(result['execution_status'], 'DISABLED_NO_EXECUTOR')
        self.assertEqual(result['autonomous_recovery'], 'DISABLED')
        self.assertEqual(result['live_kubernetes_mutations'], 0)

    def test_cu_unhealthy_config_failure_is_engineering_investigation(self):
        result = offline('cu', {'pod_ready': False, 'node_ready': True,
                                'application_config_error': True})
        self.assertEqual(result['candidate_cause'], 'CU_CONFIGURATION_FAILURE')
        self.assertEqual(result['candidate_count'], 1)
        self.assertEqual(result['proposed_action'], 'INVESTIGATE_CU_CONFIG')
        self.assertEqual(result['standard_class'], 'ENGINEERING_POLICY')
        self.assertEqual(result['action_class'], 'A')
        self.assertEqual(result['decision_state'], 'OBSERVE_OR_ESCALATE')
        self.assertIs(result['operator_review_candidate'], False)
        self.safe(result)

    def test_du_existing_config_behavior_unchanged(self):
        result = offline('du', {'pod_ready': False, 'node_ready': True,
                                'application_config_error': True})
        self.assertEqual(result['candidate_cause'], 'DU_CONFIGURATION_FAILURE')
        self.assertEqual(result['proposed_action'], 'INVESTIGATE_DU_CONFIG')
        self.safe(result)

    def test_cu_historical_healthy_not_reclassified(self):
        result = offline('cu', {'pod_ready': True, 'node_ready': True,
                                'application_config_error': True}, origin='OFFLINE_NATIVE_RECORD')
        self.assertEqual(result['candidate_cause'], 'UNKNOWN')
        self.assertEqual(result['candidate_count'], 0)
        self.assertEqual(result['decision_state'], 'OBSERVE_OR_ESCALATE')
        self.safe(result)

    def test_du_historical_healthy_not_reclassified(self):
        result = offline('du', {'pod_ready': True, 'node_ready': True,
                                'application_config_error': True}, origin='OFFLINE_NATIVE_RECORD')
        self.assertEqual(result['candidate_count'], 0)
        self.assertEqual(result['candidate_cause'], 'UNKNOWN')
        self.safe(result)

    def test_cu_missing_pod_state_cannot_guess(self):
        result = offline('cu', {'node_ready': True, 'application_config_error': True})
        self.assertEqual(result['candidate_count'], 0)
        self.safe(result)

    def test_cu_unknown_node_cannot_guess(self):
        result = offline('cu', {'pod_ready': False, 'application_config_error': True})
        self.assertEqual(result['candidate_count'], 0)
        self.safe(result)

    def test_cu_config_error_not_asserted_cannot_guess(self):
        result = offline('cu', {'pod_ready': False, 'node_ready': True,
                                'application_config_error': None})
        self.assertEqual(result['candidate_count'], 0)
        self.safe(result)

    def test_cu_node_down_precedence_without_config_cause(self):
        result = offline('cu', {'pod_ready': False, 'node_ready': False,
                                'application_config_error': True})
        self.assertEqual(result['candidate_cause'], 'NODE_UNAVAILABLE')
        self.assertEqual(result['candidate_count'], 1)
        self.safe(result)

    def test_cu_oom_and_config_compete_without_guessing(self):
        result = offline('cu', {'pod_ready': False, 'node_ready': True,
                                'application_config_error': True,
                                'container_terminated_reason': 'OOMKilled'})
        self.assertEqual(result['candidate_cause'], 'AMBIGUOUS')
        self.assertEqual(result['candidate_count'], 2)
        self.assertEqual(result['proposed_action'], 'OBSERVE_NOTIFY')
        self.assertIs(result['operator_review_candidate'], False)
        self.safe(result)

    def test_cu_process_exit_competes_with_config(self):
        result = offline('cu', {'pod_ready': False, 'node_ready': True,
                                'application_config_error': True,
                                'process_exit_observed': True,
                                'f1_association': False,
                                'ngap_association': False})
        self.assertEqual(result['candidate_cause'], 'AMBIGUOUS')
        self.assertEqual(result['candidate_count'], 2)
        self.safe(result)

    def test_cu_clean_process_exit_existing_behavior(self):
        result = offline('cu', {'pod_ready': False, 'node_ready': True,
                                'process_exit_observed': True,
                                'f1_association': False,
                                'ngap_association': False})
        self.assertEqual(result['candidate_cause'], 'CU_PROCESS_EXIT')
        self.safe(result)

    def test_cu_incomplete_evidence_not_reviewable(self):
        result = offline('cu', {'pod_ready': False, 'node_ready': True,
                                'application_config_error': True},
                         origin='OFFLINE_NATIVE_RECORD', evidence={}, safety=GOOD_SAFETY)
        self.assertEqual(result['candidate_cause'], 'CU_CONFIGURATION_FAILURE')
        self.assertEqual(result['cause_status'], 'UNQUALIFIED')
        self.assertFalse(result['operator_review_candidate'])
        self.safe(result)

    def test_cu_all_claimed_approval_still_nonexecutable(self):
        result = offline('cu', {'pod_ready': False, 'node_ready': True,
                                'application_config_error': True},
                         origin='OFFLINE_NATIVE_RECORD', evidence=GOOD_EVIDENCE,
                         safety=GOOD_SAFETY)
        self.assertEqual(result['candidate_cause'], 'CU_CONFIGURATION_FAILURE')
        self.assertEqual(result['cause_status'], 'OFFLINE_EVIDENCE_ONLY')
        self.assertEqual(result['standard_class'], 'ENGINEERING_POLICY')
        self.assertEqual(result['decision_state'], 'OBSERVE_OR_ESCALATE')
        self.assertFalse(result['operator_review_candidate'])
        self.safe(result)

    def test_bad_facts_rejected(self):
        with self.assertRaises(ValueError):
            offline('cu', {'pod_ready': False, 'node_ready': True,
                           'application_config_error': 'yes'})

    def test_no_new_protocol_cause_inference(self):
        result = offline('cu', {'pod_ready': False, 'node_ready': True,
                                'application_config_error': True})
        self.assertEqual(result['standard_class'], 'ENGINEERING_POLICY')
        self.assertIsNone(result['time_to_wait_seconds_if_present'])
        self.safe(result)


if __name__ == '__main__':
    unittest.main()
