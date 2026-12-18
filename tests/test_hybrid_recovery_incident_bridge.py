"""Offline, read-only integration tests; no running cluster or external service."""
import copy
import json
import unittest

from scripts.assurance.hybrid_recovery_incident_bridge import overlay, _demo

T = 2000000060.0


def fixture(scenario='du_failure', origin='OFFLINE_FIXTURE'):
    types = {
        'du_failure':'DUUnavailable', 'cu_failure':'CUUnavailable',
        'amf_unavailable':'AMFUnavailable', 'f1_failure':'F1AssociationLost',
        'ngap_loss':'NGAPAssociationLost',
    }
    alarm = {'alarm_id':'alarm-1','alarm_type':types[scenario],
             'state':'UPDATED','status':'firing','provenance':'SIMULATED',
             'stale':False,'flapping':False,'maintenance':False,
             'inhibited_by':None,'last_seen':T,'incident_id':'incident-1',
             'correlation_id':'scope-1', 'cluster':'synthetic-cluster',
             'namespace':'synthetic-namespace','resource':'synthetic-resource',
             'service':'synthetic-service'}
    incident = {'incident_id':'incident-1','state':'APPROVAL_PENDING',
                'source_alarms':['alarm-1'],'provenance':'SIMULATED',
                'correlation_id':'scope-1',
                'affected_services':['synthetic-service']}
    facts = {
        'du_failure':{'pod_ready':False,'node_ready':True,
                      'container_terminated_reason':'OOMKilled','f1_association':False},
        'cu_failure':{'pod_ready':False,'node_ready':True,
                      'container_terminated_reason':'OOMKilled'},
        'amf_unavailable':{'amf_healthy':False,'process_exit_observed':True,
                           'ngap_association':False},
        'f1_failure':{'du_healthy':True,'cu_healthy':True,
                      'f1_setup_failure_seen':True,'f1_cause_ie':'radioNetwork_unspecified',
                      'f1_time_to_wait_seconds':10},
        'ngap_loss':{'cu_healthy':True,'amf_healthy':True,
                     'ng_setup_failure_seen':True,'ng_cause_ie':'misc_unspecified',
                     'ng_time_to_wait_seconds':10},
    }[scenario]
    snapshot = {'alarm':[alarm], 'incident':[incident],
                'governance':{'mode':'SIMULATION','emergency_stop':False}}
    case = {'scenario':scenario,'origin':origin,'facts':facts,
            'evidence':{'fresh':True,'identity_bound':True,'independent_sources':True},
            'safety':{}}
    return snapshot,case


class IncidentOverlayTests(unittest.TestCase):
    def evaluate(self,snapshot,case):
        return overlay(snapshot,case,'alarm-1',observed_at=T)

    def test_demo_is_offline(self):
        d = _demo()
        self.assertEqual(d['overlay_state'],'BLOCKED')
        self.assertFalse(d['production_execution_eligible'])
        self.assertFalse(d['journal_modified'])

    def test_du_oom_diagnosis_retained(self):
        d=self.evaluate(*fixture())
        self.assertEqual(d['cause'],'DU_OOMKILLED')
        self.assertIn('INVESTIGATE_DU_MEMORY',d['proposed_action'])

    def test_cu_oom_diagnosis_retained(self):
        d=self.evaluate(*fixture('cu_failure'))
        self.assertEqual(d['cause'],'CU_OOMKILLED')

    def test_amf_escalation_only(self):
        d=self.evaluate(*fixture('amf_unavailable'))
        self.assertEqual(d['proposed_action'],'ESCALATE_PROTECTED_CORE')
        self.assertEqual(d['overlay_state'],'BLOCKED')

    def test_f1_protocol_class(self):
        d=self.evaluate(*fixture('f1_failure'))
        self.assertEqual(d['standard_class'],'3GPP_PROTOCOL_DEFINED')
        self.assertEqual(d['proposed_action'],'INVESTIGATE_F1_CAUSE_AND_RETRY_CONSTRAINT')

    def test_ng_protocol_class(self):
        d=self.evaluate(*fixture('ngap_loss'))
        self.assertEqual(d['standard_class'],'3GPP_PROTOCOL_DEFINED')

    def test_local_surrogate_never_promoted(self):
        s,c=fixture();c['origin']='LOCAL_SURROGATE'
        d=self.evaluate(s,c)
        self.assertEqual(d['overlay_state'],'LOCAL_SURROGATE_ONLY')
        self.assertFalse(d['operator_review_candidate_offline_only'])

    def test_unknown_scenario_rejected(self):
        s,c=fixture();c['scenario']='unknown'
        with self.assertRaises(ValueError):self.evaluate(s,c)

    def test_scenario_alarm_mismatch_rejected(self):
        s,c=fixture();s['alarm'][0]['alarm_type']='CUUnavailable'
        with self.assertRaises(ValueError):self.evaluate(s,c)

    def test_alarm_missing_rejected(self):
        s,c=fixture();s['alarm']=[]
        with self.assertRaises(ValueError):self.evaluate(s,c)

    def test_alarm_duplicate_rejected(self):
        s,c=fixture();s['alarm'].append(copy.deepcopy(s['alarm'][0]))
        with self.assertRaises(ValueError):self.evaluate(s,c)

    def test_bad_alarm_id_rejected(self):
        s,c=fixture()
        with self.assertRaises(ValueError):overlay(s,c,'',observed_at=T)

    def test_stale_state_blocks(self):
        s,c=fixture();s['alarm'][0]['stale']=True
        d=self.evaluate(s,c)
        self.assertIn('alarm stale or freshness not asserted',d['blockers'])

    def test_absent_stale_state_blocks(self):
        s,c=fixture();del s['alarm'][0]['stale']
        self.assertEqual(self.evaluate(s,c)['overlay_state'],'BLOCKED')

    def test_expired_timestamp_blocks(self):
        s,c=fixture();s['alarm'][0]['last_seen']=T-130
        self.assertIn('alarm timestamp missing, future or expired',self.evaluate(s,c)['blockers'])

    def test_future_timestamp_blocks(self):
        s,c=fixture();s['alarm'][0]['last_seen']=T+4
        self.assertEqual(self.evaluate(s,c)['overlay_state'],'BLOCKED')

    def test_missing_timestamp_blocks(self):
        s,c=fixture();del s['alarm'][0]['last_seen']
        self.assertEqual(self.evaluate(s,c)['overlay_state'],'BLOCKED')

    def test_flapping_blocks(self):
        s,c=fixture();s['alarm'][0]['flapping']=True
        self.assertIn('alarm flapping state unknown or active',self.evaluate(s,c)['blockers'])

    def test_maintenance_blocks(self):
        s,c=fixture();s['alarm'][0]['maintenance']=True
        self.assertEqual(self.evaluate(s,c)['overlay_state'],'BLOCKED')

    def test_inhibited_blocks(self):
        s,c=fixture();s['alarm'][0]['inhibited_by']='root-alarm'
        self.assertIn('alarm inhibited by higher-priority incident',self.evaluate(s,c)['blockers'])

    def test_resolved_blocks(self):
        s,c=fixture();s['alarm'][0]['state']='CLEARED';s['alarm'][0]['status']='resolved'
        self.assertEqual(self.evaluate(s,c)['overlay_state'],'BLOCKED')

    def test_no_incident_blocks(self):
        s,c=fixture();s['incident']=[]
        self.assertIn('incident not found in snapshot',self.evaluate(s,c)['blockers'])

    def test_no_incident_id_blocks(self):
        s,c=fixture();del s['alarm'][0]['incident_id']
        self.assertIn('no existing correlated incident',self.evaluate(s,c)['blockers'])

    def test_duplicate_incident_rejected(self):
        s,c=fixture();s['incident'].append(copy.deepcopy(s['incident'][0]))
        with self.assertRaises(ValueError):self.evaluate(s,c)

    def test_unlinked_incident_blocks(self):
        s,c=fixture();s['incident'][0]['source_alarms']=[]
        self.assertEqual(self.evaluate(s,c)['overlay_state'],'BLOCKED')

    def test_mismatched_correlation_blocks(self):
        s,c=fixture();s['incident'][0]['correlation_id']='another-scope'
        self.assertIn('incident correlation mismatch',self.evaluate(s,c)['blockers'])

    def test_missing_cluster_identity_blocks(self):
        s,c=fixture();s['alarm'][0]['cluster']='unknown'
        self.assertIn('missing bound alarm identity: cluster',self.evaluate(s,c)['blockers'])

    def test_mismatched_incident_service_blocks(self):
        s,c=fixture();s['incident'][0]['affected_services']=['another-service']
        self.assertIn('incident service not bound to alarm',self.evaluate(s,c)['blockers'])

    def test_f1_retry_constraint_in_record(self):
        d=self.evaluate(*fixture('f1_failure'))
        self.assertEqual(d['time_to_wait_seconds_if_present'],10)
        self.assertEqual(d['action_class'],'A')

    def test_provenance_mismatch_blocks(self):
        s,c=fixture();s['incident'][0]['provenance']='LIVE'
        self.assertEqual(self.evaluate(s,c)['overlay_state'],'BLOCKED')

    def test_native_with_simulated_alarm_blocked(self):
        s,c=fixture(origin='OFFLINE_NATIVE_RECORD')
        self.assertIn('synthetic alarm cannot authenticate native record',self.evaluate(s,c)['blockers'])

    def test_unknown_provenance_blocks(self):
        s,c=fixture();s['alarm'][0]['provenance']='UNVERIFIED'
        self.assertEqual(self.evaluate(s,c)['overlay_state'],'BLOCKED')

    def test_failed_or_verifying_incident_blocks(self):
        for state in ('EXECUTING','VERIFYING','FAILED','RESOLVED'):
            with self.subTest(state=state):
                s,c=fixture();s['incident'][0]['state']=state
                self.assertEqual(self.evaluate(s,c)['overlay_state'],'BLOCKED')

    def test_governance_missing_blocks(self):
        s,c=fixture();s.pop('governance')
        self.assertEqual(self.evaluate(s,c)['overlay_state'],'BLOCKED')

    def test_emergency_stop_blocks(self):
        s,c=fixture();s['governance']['emergency_stop']=True
        self.assertIn('emergency stop on or not verified clear',self.evaluate(s,c)['blockers'])

    def test_governance_unknown_blocks(self):
        s,c=fixture();s['governance']['mode']='LIVE_AUTO'
        self.assertEqual(self.evaluate(s,c)['overlay_state'],'BLOCKED')

    def test_missing_rollback_blocks_even_with_approval(self):
        s,c=fixture(origin='OFFLINE_NATIVE_RECORD')
        s['alarm'][0]['provenance']='LIVE';s['incident'][0]['provenance']='LIVE'
        c['safety']={k:True for k in (
          'ownership_verified','capacity_sufficient','monitoring_fresh','osm_trustworthy',
          'core_healthy','cooldown_complete','operator_approved','runtime_isolated','maintenance_clear')}
        c['safety'].update(protected_state=False,pending_operation=False)
        d=self.evaluate(s,c)
        self.assertEqual(d['overlay_state'],'BLOCKED')
        self.assertFalse(d['production_execution_eligible'])

    def test_all_offline_safety_true_remains_no_executor(self):
        s,c=fixture(origin='OFFLINE_NATIVE_RECORD')
        s['alarm'][0]['provenance']='LIVE';s['incident'][0]['provenance']='LIVE'
        c['safety']={k:True for k in (
          'ownership_verified','capacity_sufficient','monitoring_fresh','osm_trustworthy',
          'core_healthy','rollback_verified','cooldown_complete','operator_approved',
          'runtime_isolated','maintenance_clear')}
        c['safety'].update(protected_state=False,pending_operation=False)
        d=self.evaluate(s,c)
        self.assertEqual(d['overlay_state'],'OFFLINE_REVIEW_ONLY')
        self.assertTrue(d['operator_review_candidate_offline_only'])
        self.assertFalse(d['production_execution_eligible'])
        self.assertEqual(d['source_trust'],'CALLER_SUPPLIED_OFFLINE_UNAUTHENTICATED')

    def test_no_raw_ids_or_evidence_leak(self):
        s,c=fixture();s['alarm'][0]['confidential']='do-not-echo'
        d=json.dumps(self.evaluate(s,c))
        for private in ('do-not-echo','alarm-1','incident-1','scope-1'):
            self.assertNotIn(private,d)

    def test_inputs_not_modified(self):
        s,c=fixture();old_s,old_c=copy.deepcopy(s),copy.deepcopy(c)
        self.evaluate(s,c)
        self.assertEqual(s,old_s);self.assertEqual(c,old_c)

    def test_stable_record_digest(self):
        s,c=fixture();self.assertEqual(self.evaluate(s,c)['record_sha256'],self.evaluate(s,c)['record_sha256'])

    def test_never_writes_or_imports_executor(self):
        import inspect
        import scripts.assurance.hybrid_recovery_incident_bridge as m
        source=inspect.getsource(m)
        for term in ('\nimport subprocess','kubectl','ProductionExecutor','requests.',
                     'store.transaction','os.system','os.exec','socket.'):
            self.assertNotIn(term,source)


    def test_real_engine_snapshot_contract_if_installed(self):
        # Runs against actual scripts.assurance Engine/Store on Dell. On the
        # isolated packaging workstation those existing repo modules are absent.
        try:
            from scripts.assurance.engine import Engine
            from scripts.assurance.store import Store
            from scripts.assurance.catalog import load_catalog
        except ModuleNotFoundError:
            self.skipTest('Existing Layer 3 Engine/Store present only in Dell repo')
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory(prefix='l3-overlay-test-') as td:
            store=Store(Path(td)/'test.sqlite')
            now=[2_000_000_000.0]
            eng=Engine(store,load_catalog(),lambda:now[0],simulation=True)
            eng.control(mode='SIMULATION')
            raw={'alarm_type':'DUUnavailable','cluster':'synthetic-cluster',
                 'namespace':'synthetic-ns','resource':'synthetic-du',
                 'service':'synthetic-service','node':'synthetic-node',
                 'observations':{'pod_ready':False,'f1_association':False}}
            eng.ingest({**raw,'timestamp':now[0]})
            now[0]+=60
            eng.ingest({**raw,'timestamp':now[0]})
            snap=store.snapshot()
            matching=[a for a in snap['alarm'] if a['alarm_type']=='DUUnavailable']
            self.assertEqual(len(matching),1)
            alarm=matching[0]
            self.assertTrue(alarm.get('incident_id'))
            case={'scenario':'du_failure','origin':'OFFLINE_FIXTURE',
                  'facts':{'pod_ready':False,'node_ready':True,
                           'container_terminated_reason':'OOMKilled'},
                  'evidence':{'fresh':True,'identity_bound':True,'independent_sources':True},
                  'safety':{}}
            before=store.snapshot()
            out=overlay(snap,case,alarm['alarm_id'],observed_at=now[0])
            self.assertEqual(out['alarm_type'],'DUUnavailable')
            self.assertFalse(out['production_execution_eligible'])
            self.assertFalse(out['journal_modified'])
            self.assertTrue(store.verify_audit())
            self.assertEqual(store.snapshot(),before)


if __name__ == '__main__':unittest.main()
