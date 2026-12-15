"""Entirely offline L3-R39 fault-cause classification boundary tests."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts.assurance import l3_r39_fault_cause_preview as m


def fixtures():
    rows=[];ids={}
    for role in m.ROLES:
        name=role+'-fictional'
        ids[role]={'pod_name':name,'pod_uid':role+'-uid','image_id':role+'-digest'}
        rows.append({'name':name,'uid':role+'-uid','ready':True,'phase':'Running',
            'restarts':0,'crash_loop':False,'oom_killed':False,'node':'node-test',
            'labels':{'component':role}})
    collector={'observed_at':2000000000.,'kubernetes':{'provenance':'LIVE',
        'observed_at':2000000000.,'truncated':False,'value':rows},
        'nodes':{'provenance':'LIVE','observed_at':2000000000.,
                 'value':[{'name':'node-test','conditions':{'Ready':'True'}}]}}
    r37={'current_pod_identity':ids}
    bound={'status':'READ_ONLY_TELEMETRY_OVERLAY_BOUND', 'evidence_bound_to_collector':True,
           'recovery_executor':'DISABLED','scheduled_collection_changed':False,
           'alarms_emitted':0,'incidents_modified':0,'journal_writes':0,'kubernetes_mutations':0}
    return collector,r37,bound


class R39Tests(unittest.TestCase):
    def evaluate(self, tweak=None, bound_tweak=None):
        c,r,b=fixtures()
        if tweak:tweak(c,r)
        if bound_tweak:bound_tweak(b)
        with mock.patch.object(m,'_binding',return_value=b):
            return m.correlate(c,r,now=2000000010.)

    def test_healthy_no_failures_claimed(self):
        a=self.evaluate()
        self.assertTrue(a['evidence_bound_to_collector'])
        self.assertFalse(a['protocol_failure_proven'])
        self.assertFalse(a['root_cause_confirmed'])
        self.assertEqual(len(a['six_hypotheses']),6)
        self.assertTrue(all(x['state']=='WORKLOAD_READY_OBSERVED' for x in a['workload_evidence'].values()))

    def test_du_pending_is_candidate_not_root_cause(self):
        def mutate(c,r):
            du=c['kubernetes']['value'][1];du.update(ready=False,phase='Pending')
        a=self.evaluate(mutate)
        du=a['workload_evidence']['du']
        self.assertEqual(du['state'],'WORKLOAD_NOT_READY_OBSERVED')
        self.assertIn('POSSIBLE_SCHEDULING_STARTUP_OR_TERMINATION_CONDITION',du['possible_causes'])
        self.assertEqual(a['protocol_hypotheses']['f1ap']['endpoint_workload_candidates'],['POSSIBLE_DU_READINESS_CONTRIBUTION'])
        self.assertFalse(a['protocol_hypotheses']['f1ap']['failure_proven'])

    def test_cu_crash_loop(self):
        a=self.evaluate(lambda c,r:c['kubernetes']['value'][0].update(ready=False,crash_loop=True))
        self.assertIn('CONTAINER_CRASH_LOOP_BACKOFF',a['workload_evidence']['cu']['observed_conditions'])
        self.assertIn('POSSIBLE_CU_READINESS_CONTRIBUTION',a['protocol_hypotheses']['ngap']['endpoint_workload_candidates'])

    def test_amf_old_oom_not_current_proven(self):
        a=self.evaluate(lambda c,r:c['kubernetes']['value'][2].update(ready=False,oom_killed=True))
        self.assertIn('LAST_TERMINATION_OOM_KILLED',a['workload_evidence']['amf']['observed_conditions'])
        self.assertFalse(a['workload_evidence']['amf']['root_cause_confirmed'])

    def test_bound_node_not_ready_candidate(self):
        def mutate(c,r):
            c['kubernetes']['value'][0]['ready']=False
            c['nodes']['value'][0]['conditions']['Ready']='False'
        a=self.evaluate(mutate)
        self.assertIn('POSSIBLE_NODE_AVAILABILITY_CONTRIBUTION',a['workload_evidence']['cu']['possible_causes'])

    def test_stale_node_never_attributed(self):
        def mutate(c,r):
            c['kubernetes']['value'][0]['ready']=False
            c['nodes']['observed_at']=1999999000.
            c['nodes']['value'][0]['conditions']['Ready']='False'
        a=self.evaluate(mutate)
        self.assertNotIn('POSSIBLE_NODE_AVAILABILITY_CONTRIBUTION',a['workload_evidence']['cu']['possible_causes'])

    def test_node_unavailable_never_attributed(self):
        def mutate(c,r):
            c['kubernetes']['value'][0]['ready']=False
            c['nodes']['provenance']='UNAVAILABLE'
            c['nodes']['value'][0]['conditions']['Ready']='False'
        a=self.evaluate(mutate)
        self.assertNotIn('BOUND_NODE_NOT_READY',a['workload_evidence']['cu']['observed_conditions'])

    def test_nonzero_restart_is_historical_not_fault(self):
        a=self.evaluate(lambda c,r:c['kubernetes']['value'][0].update(restarts=6))
        self.assertIn('NONZERO_ACCUMULATED_CONTAINER_RESTARTS',a['workload_evidence']['cu']['observed_conditions'])
        self.assertEqual(a['workload_evidence']['cu']['state'],'WORKLOAD_READY_OBSERVED')

    def test_unverified_protocol_remains_unverified(self):
        a=self.evaluate()
        for name in ('f1ap','ngap','ue_registration'):
            self.assertEqual(a['protocol_hypotheses'][name]['state'],'PROCEDURE_NOT_AUTHENTICATED')
            self.assertFalse(a['protocol_hypotheses'][name]['failure_proven'])

    def test_identity_uid_drift_fails_closed(self):
        def mutate(c,r):c['kubernetes']['value'][0]['uid']='different'
        with self.assertRaises(m.EvidenceUnavailable):self.evaluate(mutate)

    def test_missing_bound_pod_fails_closed(self):
        def mutate(c,r):c['kubernetes']['value'].pop()
        with self.assertRaises(m.EvidenceUnavailable):self.evaluate(mutate)

    def test_duplicate_bound_pod_fails_closed(self):
        def mutate(c,r):c['kubernetes']['value'].append(copy.deepcopy(c['kubernetes']['value'][0]))
        with self.assertRaises(m.EvidenceUnavailable):self.evaluate(mutate)

    def test_invalid_pod_observation_fails_closed(self):
        def mutate(c,r):c['kubernetes']['value'][0]['ready']='false'
        with self.assertRaises(m.EvidenceUnavailable):self.evaluate(mutate)

    def test_missing_pod_observation_fails_closed(self):
        def mutate(c,r):c['kubernetes']['value'][0].pop('crash_loop')
        with self.assertRaises(m.EvidenceUnavailable):self.evaluate(mutate)

    def test_rejects_unbound_overlay(self):
        with self.assertRaises(m.EvidenceUnavailable):
            self.evaluate(bound_tweak=lambda b:b.update(status='INCONCLUSIVE'))

    def test_rejects_recovery_change(self):
        with self.assertRaises(m.EvidenceUnavailable):
            self.evaluate(bound_tweak=lambda b:b.update(recovery_executor='ENABLED'))

    def test_rejects_alarm_emission(self):
        with self.assertRaises(m.EvidenceUnavailable):
            self.evaluate(bound_tweak=lambda b:b.update(alarms_emitted=1))

    def test_rejects_journal_writes(self):
        with self.assertRaises(m.EvidenceUnavailable):
            self.evaluate(bound_tweak=lambda b:b.update(journal_writes=1))

    def test_rejects_missing_real_r38_binding(self):
        with mock.patch.object(m,'_binding',side_effect=RuntimeError('private')):
            with self.assertRaises(m.EvidenceUnavailable):
                m.correlate(*fixtures()[:2],now=2000000010.)

    def test_no_pod_ids_or_logs_in_output(self):
        a=json.dumps(self.evaluate())
        for forbidden in ('cu-fictional','amf-uid','node-test','imsi-','SUPI','token'):
            self.assertNotIn(forbidden,a)

    def test_inspect_live_invokes_only_two_existing_sources(self):
        c,r,b=fixtures()
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            for p in ('scripts/assurance/cli.py','scripts/assurance/l3_r37_protocol_reconcile.py'):
                f=root/p;f.parent.mkdir(parents=True,exist_ok=True);f.write_text('')
            class R38:
                _json_child=mock.Mock(side_effect=[c,r])
            with mock.patch.object(m.importlib,'import_module',return_value=R38):
                with mock.patch.object(m,'_binding',return_value=b):
                    report=m.inspect_live(root)
            self.assertEqual(R38._json_child.call_count,2)
            cmd1=R38._json_child.call_args_list[0].args[0]
            self.assertEqual(cmd1[-2:],['scripts.assurance.cli','--inspect-once'])
            self.assertEqual(report['journal_writes'],0)

    def test_live_source_error_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            for p in ('scripts/assurance/cli.py','scripts/assurance/l3_r37_protocol_reconcile.py'):
                f=root/p;f.parent.mkdir(parents=True,exist_ok=True);f.write_text('')
            class R38:
                _json_child=mock.Mock(side_effect=RuntimeError('private secret'))
            with mock.patch.object(m.importlib,'import_module',return_value=R38):
                with self.assertRaises(m.EvidenceUnavailable) as ctx:m.inspect_live(root)
            self.assertNotIn('private secret',str(ctx.exception))

    def test_dry_run_does_not_read_external_sources(self):
        with mock.patch.object(m,'inspect_live',side_effect=AssertionError):
            self.assertEqual(m.main(['--dry-run']),0)


if __name__ == '__main__':
    unittest.main()
