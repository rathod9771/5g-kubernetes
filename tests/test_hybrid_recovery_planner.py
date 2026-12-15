"""Unit tests for an OFFLINE proposal-only research planner."""
import ast
import json
import tempfile
import unittest
from pathlib import Path

from scripts.assurance.hybrid_recovery_planner import (
    SCENARIOS, plan, audit_owned_reports, PROTOCOL_REFS,
)


GOOD_EVIDENCE = {'fresh': True, 'identity_bound': True, 'independent_sources': True}
GOOD_SAFETY = {
    'ownership_verified': True, 'capacity_sufficient': True,
    'monitoring_fresh': True, 'osm_trustworthy': True,
    'core_healthy': True, 'rollback_verified': True,
    'protected_state': False, 'pending_operation': False,
    'cooldown_complete': True, 'operator_approved': True,
    'runtime_isolated': True, 'maintenance_clear': True,
}


def case(scenario, facts, origin='OFFLINE_NATIVE_RECORD',
         evidence=None, safety=None):
    return {
        'scenario': scenario, 'origin': origin, 'facts': facts,
        'evidence': GOOD_EVIDENCE.copy() if evidence is None else evidence,
        'safety': GOOD_SAFETY.copy() if safety is None else safety,
    }


class PlanTests(unittest.TestCase):
    def assertNeverExec(self, x):
        self.assertFalse(x['production_execution_eligible'])
        self.assertEqual(x['execution_status'], 'DISABLED_NO_EXECUTOR')
        self.assertEqual(x['live_kubernetes_mutations'], 0)

    def test_inventory_is_five(self):
        self.assertEqual(len(SCENARIOS), 5)
        self.assertEqual(len(PROTOCOL_REFS), 5)

    def test_du_node_failure(self):
        result = plan(case('du_failure', {'pod_ready': False, 'node_ready': False}))
        self.assertEqual(result['candidate_cause'], 'NODE_UNAVAILABLE')
        self.assertEqual(result['proposed_action'], 'INVESTIGATE_NODE_FIRST')
        self.assertNeverExec(result)

    def test_du_oom(self):
        result = plan(case('du_failure', {'pod_ready': False, 'node_ready': True,
                                         'container_terminated_reason': 'OOMKilled'}))
        self.assertEqual(result['candidate_cause'], 'DU_OOMKILLED')
        self.assertEqual(result['decision_state'], 'OFFLINE_PROPOSAL_FOR_OPERATOR_REVIEW')
        self.assertEqual(result['standard_class'], 'ENGINEERING_POLICY')
        self.assertNeverExec(result)

    def test_du_image_pull(self):
        x = plan(case('du_failure', {'pod_ready': False, 'node_ready': True,
                                    'container_waiting_reason': 'ImagePullBackOff'}))
        self.assertEqual(x['candidate_cause'], 'DU_IMAGE_PULL_FAILURE')
        self.assertEqual(x['action_class'], 'A')
        self.assertNeverExec(x)

    def test_du_crash_loop(self):
        x = plan(case('du_failure', {'pod_ready': False, 'node_ready': True,
                                    'container_waiting_reason': 'CrashLoopBackOff'}))
        self.assertEqual(x['candidate_cause'], 'DU_CRASH_LOOP')

    def test_du_unschedulable(self):
        x = plan(case('du_failure', {'pod_ready': False, 'node_ready': True,
                                    'pod_unschedulable': True}))
        self.assertEqual(x['candidate_cause'], 'DU_UNSCHEDULABLE')

    def test_du_configuration_error(self):
        x = plan(case('du_failure', {'pod_ready': False, 'node_ready': True,
                                    'application_config_error': True}))
        self.assertEqual(x['candidate_cause'], 'DU_CONFIGURATION_FAILURE')

    def test_du_process_exit(self):
        x = plan(case('du_failure', {'pod_ready': False, 'node_ready': True,
                                    'process_exit_observed': True, 'f1_association': False}))
        self.assertEqual(x['candidate_cause'], 'DU_PROCESS_EXIT')
        self.assertTrue(x['operator_review_candidate'])
        self.assertNeverExec(x)

    def test_du_missing_f1_not_a_verified_crash(self):
        x = plan(case('du_failure', {'pod_ready': False, 'node_ready': True,
                                    'process_exit_observed': True}))
        self.assertEqual(x['candidate_cause'], 'UNKNOWN')
        self.assertEqual(x['decision_state'], 'OBSERVE_OR_ESCALATE')

    def test_du_competing_causes(self):
        x = plan(case('du_failure', {'pod_ready': False, 'node_ready': True,
                                    'container_terminated_reason': 'OOMKilled',
                                    'pod_unschedulable': True}))
        self.assertEqual(x['candidate_cause'], 'AMBIGUOUS')
        self.assertFalse(x['operator_review_candidate'])

    def test_du_healthy_does_not_misclassify(self):
        x = plan(case('du_failure', {'pod_ready': True, 'node_ready': True,
                                    'f1_association': False}))
        self.assertEqual(x['candidate_cause'], 'UNKNOWN')

    def test_cu_process_failure_requires_both_protocol_symptoms(self):
        x = plan(case('cu_failure', {'pod_ready': False, 'node_ready': True,
                                    'process_exit_observed': True, 'f1_association': False,
                                    'ngap_association': False}))
        self.assertEqual(x['candidate_cause'], 'CU_PROCESS_EXIT')
        y = plan(case('cu_failure', {'pod_ready': False, 'node_ready': True,
                                    'process_exit_observed': True, 'f1_association': False}))
        self.assertEqual(y['candidate_cause'], 'UNKNOWN')

    def test_cu_oom(self):
        x = plan(case('cu_failure', {'pod_ready': False, 'node_ready': True,
                                    'container_terminated_reason': 'OOMKilled'}))
        self.assertEqual(x['candidate_cause'], 'CU_OOMKILLED')

    def test_amf_protected_escalation_only(self):
        x = plan(case('amf_unavailable', {'process_exit_observed': True,
                                         'ngap_association': False, 'amf_healthy': False}))
        self.assertEqual(x['candidate_cause'], 'AMF_PROCESS_UNAVAILABLE')
        self.assertEqual(x['proposed_action'], 'ESCALATE_PROTECTED_CORE')
        self.assertEqual(x['action_class'], 'A')
        self.assertNeverExec(x)

    def test_f1_transport_vs_protocol(self):
        base = {'du_healthy': True, 'cu_healthy': True, 'f1_association': False}
        x = plan(case('f1_failure', base))
        self.assertEqual(x['candidate_cause'], 'F1_TRANSPORT_UNAVAILABLE')
        self.assertEqual(x['standard_class'], 'ENGINEERING_POLICY')
        y = plan(case('f1_failure', {**base, 'f1_setup_failure_seen': True,
                                     'f1_cause_ie': 'radioNetwork:cell-not-available',
                                     'f1_time_to_wait_seconds': 20}))
        self.assertEqual(y['candidate_cause'], 'F1_SETUP_REJECTED')
        self.assertEqual(y['standard_class'], '3GPP_PROTOCOL_DEFINED')
        self.assertEqual(y['time_to_wait_seconds_if_present'], 20)
        self.assertNeverExec(y)

    def test_f1_setup_without_cause_fails_closed(self):
        x = plan(case('f1_failure', {'du_healthy': True, 'cu_healthy': True,
                                    'f1_setup_failure_seen': True}))
        self.assertEqual(x['candidate_cause'], 'UNKNOWN')

    def test_ngap_transport_vs_protocol(self):
        base = {'cu_healthy': True, 'amf_healthy': True, 'ngap_association': False}
        x = plan(case('ngap_loss', base))
        self.assertEqual(x['candidate_cause'], 'NGAP_TRANSPORT_UNAVAILABLE')
        y = plan(case('ngap_loss', {**base, 'ng_setup_failure_seen': True,
                                    'ng_cause_ie': 'protocol:abstract-syntax-error',
                                    'ng_time_to_wait_seconds': 5}))
        self.assertEqual(y['candidate_cause'], 'NG_SETUP_REJECTED')
        self.assertEqual(y['time_to_wait_seconds_if_present'], 5)

    def test_protocol_error_not_inferred_from_tcp_only(self):
        x = plan(case('ngap_loss', {'cu_healthy': True, 'amf_healthy': True,
                                    'ngap_association': False}))
        self.assertNotEqual(x['standard_class'], '3GPP_PROTOCOL_DEFINED')

    def test_surrogate_never_promoted(self):
        x = plan(case('du_failure', {'pod_ready': False, 'node_ready': True,
                                    'process_exit_observed': True, 'f1_association': False},
                      origin='LOCAL_SURROGATE'))
        self.assertEqual(x['decision_state'], 'LOCAL_SURROGATE_ONLY')
        self.assertEqual(x['cause_status'], 'UNQUALIFIED')
        self.assertFalse(x['operator_review_candidate'])
        self.assertNeverExec(x)

    def test_synthetic_never_reviewable(self):
        x = plan(case('du_failure', {'pod_ready': False, 'node_ready': True,
                                    'process_exit_observed': True, 'f1_association': False},
                      origin='OFFLINE_FIXTURE'))
        self.assertFalse(x['operator_review_candidate'])
        self.assertNeverExec(x)

    def test_unknown_provenance_rejected(self):
        with self.assertRaises(ValueError):
            plan(case('du_failure', {}, origin='LIVE'))

    def test_missing_independent_evidence_blocks(self):
        x = plan(case('du_failure', {'pod_ready': False, 'node_ready': True,
                                    'container_terminated_reason': 'OOMKilled'},
                      evidence={'fresh': True, 'identity_bound': True}))
        self.assertFalse(x['operator_review_candidate'])
        self.assertEqual(x['decision_state'], 'OBSERVE_OR_ESCALATE')

    def test_protected_state_blocks(self):
        safety = {**GOOD_SAFETY, 'protected_state': True}
        x = plan(case('du_failure', {'pod_ready': False, 'node_ready': True,
                                    'container_terminated_reason': 'OOMKilled'}, safety=safety))
        self.assertEqual(x['decision_state'], 'BLOCKED')
        self.assertFalse(x['operator_review_candidate'])

    def test_approval_does_not_override_rollback(self):
        safety = {**GOOD_SAFETY, 'rollback_verified': False}
        x = plan(case('du_failure', {'pod_ready': False, 'node_ready': True,
                                    'container_terminated_reason': 'OOMKilled'}, safety=safety))
        self.assertEqual(x['decision_state'], 'BLOCKED')
        self.assertNeverExec(x)

    def test_pending_lifecycle_op_blocks(self):
        safety = {**GOOD_SAFETY, 'pending_operation': True}
        x = plan(case('cu_failure', {'pod_ready': False, 'node_ready': True,
                                    'container_terminated_reason': 'OOMKilled'}, safety=safety))
        self.assertEqual(x['decision_state'], 'BLOCKED')

    def test_cooldown_unknown_blocks(self):
        safety = {**GOOD_SAFETY, 'cooldown_complete': None}
        x = plan(case('du_failure', {'pod_ready': False, 'node_ready': True,
                                    'container_terminated_reason': 'OOMKilled'}, safety=safety))
        self.assertFalse(x['operator_review_candidate'])

    def test_missing_all_safety_blocks(self):
        x = plan(case('du_failure', {'pod_ready': False, 'node_ready': True,
                                    'container_terminated_reason': 'OOMKilled'}, safety={}))
        self.assertEqual(x['decision_state'], 'BLOCKED')
        self.assertFalse(x['operator_review_candidate'])

    def test_retry_wait_rejects_invented_out_of_range_value(self):
        with self.assertRaises(ValueError):
            plan(case('f1_failure', {'du_healthy': True, 'cu_healthy': True,
                                     'f1_setup_failure_seen': True,
                                     'f1_cause_ie': 'misc:unspecified',
                                     'f1_time_to_wait_seconds': 999999}))

    def test_reject_non_enumerated_wait(self):
        with self.assertRaises(ValueError):
            plan(case('ngap_loss', {'cu_healthy': True, 'amf_healthy': True,
                                     'ng_setup_failure_seen': True,
                                     'ng_cause_ie': 'misc:unspecified',
                                     'ng_time_to_wait_seconds': 15}))

    def test_rejects_irrelevant_unknown_evidence(self):
        with self.assertRaises(ValueError):
            plan(case('du_failure', {'pod_ready': False, 'secret': 'must-not-carry'}))

    def test_refuse_missing_state(self):
        with self.assertRaises(ValueError):
            plan({'scenario': 'du_failure'})

    def test_no_unsafe_execution_imports(self):
        src = Path(__file__).parents[1] / 'scripts' / 'assurance' / 'hybrid_recovery_planner.py'
        tree = ast.parse(src.read_text())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split('.')[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split('.')[0])
        self.assertFalse(imported & {'subprocess','socket','kubernetes','docker','os','requests','paramiko'})

    def test_existing_owned_report_recognized_but_not_native(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'owned-local-faults-20261203.json'
            p.write_text(json.dumps({
                'live_kubernetes_mutations': 0,
                'autonomous_kubernetes_recovery': 'DISABLED',
                'results': [{
                    'scenario': 'du_failure',
                    'actual_local_failure_verified': True,
                    'native_5g_fault_qualified': False,
                    'primary_root_cause_analogue': 'DU_WORKLOAD_UNREADY',
                    'recovery': {'status': 'VERIFIED_60S_LOCAL_SURROGATE',
                                 'all_healthy': True,
                                 'duration_seconds': 60.0, 'samples': 7},
                }]
            }))
            x = audit_owned_reports(d)
            self.assertEqual(x['verified_surrogate_count'], 1)
            self.assertFalse(x['scenarios'][0]['native_5g_recovery_qualified'])
            self.assertFalse(x['production_execution_eligible'])

    def test_suspicious_owned_report_not_counted(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'owned-local-faults-20261203.json'
            p.write_text(json.dumps({
                'live_kubernetes_mutations': 1,
                'autonomous_kubernetes_recovery': 'DISABLED',
                'results': [{
                    'scenario': 'du_failure',
                    'actual_local_failure_verified': True,
                    'native_5g_fault_qualified': False,
                    'recovery': {'status': 'VERIFIED_60S_LOCAL_SURROGATE',
                                 'all_healthy': True,
                                 'duration_seconds': 60.0, 'samples': 7},
                }]
            }))
            x = audit_owned_reports(d)
            self.assertEqual(x['verified_surrogate_count'], 0)


if __name__ == '__main__':
    unittest.main()
