"""Offline management semantics. Private journals only; no external requests."""
import copy,json,pathlib,sys,tempfile,unittest,concurrent.futures,os
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'scripts'))
from assurance.engine import Engine
from assurance.store import Store
from assurance.catalog import load_catalog
from assurance.model import alarm_information
from assurance.journal import ActionJournal
from assurance.policy import ProductionExecutor

class ManagementTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        self.path=pathlib.Path(self.t.name)/'assurance.sqlite';self.store=Store(self.path)
        self.now=2000000000.;self.catalog=load_catalog();self.e=Engine(self.store,self.catalog,lambda:self.now,management=True)
        self.raw={'alarm_type':'DUUnavailable','cluster':'c','namespace':'n','resource':'du','service':'s','observations':{'pod_ready':False,'f1_association':False}}
    def ingest(self,dt=0,**extra):
        self.now+=dt;return self.e.ingest({**self.raw,'timestamp':self.now,**extra})
    def raised(self):self.ingest();return self.ingest(60)
    def events(self):return self.store.notifications()['notifications']
    def kinds(self):return [x['notificationType'] for x in self.events()]
    def test_default_off_preserves_original_audit_events(self):
        e=Engine(self.store,self.catalog,lambda:self.now);e.ingest({**self.raw,'timestamp':self.now})
        self.assertEqual(self.events(),[])
        with self.assertRaises(PermissionError):e.function_status()
    def test_opt_in_requires_boolean(self):
        with self.assertRaises(ValueError):Engine(self.store,self.catalog,lambda:self.now,management='true')
    def test_alarm_projection_has_no_invented_dn_or_cause(self):
        a=self.ingest();p=alarm_information(a);self.assertEqual(p['alarmId'],a['alarm_id']);self.assertIsNone(p['probableCause']);self.assertIsNone(p['objectInstance']);self.assertIsNone(p['alarmType']);self.assertEqual(p['mappingStatus'],'INCOMPLETE_LOCAL_PROJECTION')
    def test_new_alarm_and_deduplicated_delivery(self):
        a=self.ingest();self.e.ingest({**self.raw,'timestamp':self.now});self.assertEqual(self.kinds().count('notifyNewAlarm'),1)
        self.assertEqual(self.events()[0]['information']['alarmInformation']['alarmId'],a['alarm_id'])
    def test_repeats_do_not_emit_changed_alarm(self):
        self.raised();self.ingest(1);self.assertNotIn('notifyChangedAlarm',self.kinds())
    def test_severity_change_not_every_status_update(self):
        self.ingest(alarm_type='HostCPUContentionHigh');self.ingest(1,alarm_type='HostCPUContentionHigh',severity='CRITICAL')
        self.assertEqual(self.kinds().count('notifyChangedAlarm'),1)
        self.assertEqual(self.events()[-1]['information']['alarmInformation']['alarmChangedTime'],self.now)
    def test_hysteresis_clear_notification_and_timestamp(self):
        self.raised();self.ingest(1,status='resolved');self.assertNotIn('notifyClearedAlarm',self.kinds())
        a=self.ingest(60,status='resolved');self.assertEqual(self.kinds().count('notifyClearedAlarm'),1)
        p=alarm_information(a);self.assertEqual(p['perceivedSeverity'],'cleared');self.assertEqual(p['alarmClearedTime'],self.now)
    def test_clear_recurrence_resets_ack_and_raise_time(self):
        a=self.raised();self.e.acknowledge(a['key'],'operator');self.ingest(1,status='resolved');self.ingest(60,status='resolved');a=self.ingest(1)
        p=alarm_information(a);self.assertIsNone(p['ackTime']);self.assertIsNone(p['alarmClearedTime']);self.assertEqual(p['alarmRaisedTime'],self.now);self.assertEqual(self.kinds().count('notifyNewAlarm'),2)
    def test_ack_unack_and_duplicate_are_idempotent(self):
        a=self.ingest();self.e.set_acknowledgement(a['key'],True,'operator');self.e.set_acknowledgement(a['key'],True,'operator');self.e.set_acknowledgement(a['key'],False,'operator')
        self.assertEqual(self.kinds().count('notifyAckStateChanged'),2);self.assertEqual(self.e.alarm_list()['alarmInformationList'][0]['ackState'],'unacknowledged')
    def test_cleared_unacknowledged_can_be_acknowledged(self):
        a=self.raised();self.ingest(1,status='resolved');self.ingest(60,status='resolved')
        self.assertEqual(len(self.e.alarm_list(state='clearedUnacknowledged')['alarmInformationList']),1)
        self.e.set_acknowledgement(a['key'],True,'operator');self.assertFalse(self.e.alarm_list(state='unacknowledged')['alarmInformationList'])
    def test_unknown_alarm_and_bad_ack_type(self):
        with self.assertRaises(ValueError):self.e.set_acknowledgement('missing',True,'operator')
        with self.assertRaises(ValueError):self.e.set_acknowledgement('missing',1,'operator')
    def test_notification_transaction_failure_rolls_back_alarm_and_event(self):
        with patch.object(Store,'notify',side_effect=RuntimeError('storage error')):
            with self.assertRaises(RuntimeError):self.ingest()
        self.assertEqual(self.store.snapshot()['alarm'],[]);self.assertEqual(self.events(),[]);self.assertTrue(self.store.verify_audit())
    def test_restart_replay_and_cursor_pagination(self):
        self.raised();all_=self.events();cursor=0;got=[]
        for _ in range(30):
            page=Store(self.path).notifications(cursor,1);got+=page['notifications'];cursor=page['nextCursor']
            if not page['hasMore']:break
        self.assertEqual(got,all_);self.assertEqual(len({x['notificationId'] for x in got}),len(got));self.assertTrue(self.store.verify_audit())
    def test_cursor_bounds_and_ahead_of_journal_fail(self):
        for cursor,limit in [(-1,1),(0,0),(0,201),(True,1),(999,1)]:
            with self.assertRaises(ValueError):self.store.notifications(cursor,limit)
    def test_alarm_pagination_never_silently_truncates(self):
        for i in range(3):self.ingest(resource='du'+str(i))
        first=self.e.alarm_list(limit=2);self.assertTrue(first['hasMore']);second=self.e.alarm_list(after=first['nextCursor'],limit=2);self.assertFalse(second['hasMore']);self.assertEqual(len(first['alarmInformationList'])+len(second['alarmInformationList']),3)
    def test_bad_alarm_query_rejected(self):
        for kw in [{'limit':0},{'limit':201},{'state':'invented'},{'after':None}]:
            with self.assertRaises(ValueError):self.e.alarm_list(**kw)
    def test_function_list_has_44_proposal_only_states(self):
        f=self.e.function_status()['functions'];self.assertEqual(len(f),44);self.assertTrue(all(x['enabled'] and not x['executionEnabled'] for x in f))
    def test_disable_retains_detection_and_blocks_new_incident(self):
        self.e.set_function('DUUnavailable',False,'operator',0);self.raised();s=self.store.snapshot();self.assertEqual(len(s['alarm']),1);self.assertFalse(s['incident']);self.assertFalse(s['action'])
    def test_reenable_does_not_enable_executor(self):
        self.e.set_function('DUUnavailable',False,'operator',0);self.raised();self.e.set_function('DUUnavailable',True,'operator',1);self.ingest(1)
        self.assertEqual(len(self.store.snapshot()['action']),1)
        with self.assertRaises(PermissionError):ProductionExecutor().execute({})
    def test_stale_control_revision_rejected_and_persisted(self):
        self.e.set_function('DUUnavailable',False,'operator',0)
        with self.assertRaises(ValueError):self.e.set_function('DUUnavailable',True,'operator',0)
        restarted=Engine(Store(self.path),self.catalog,lambda:self.now,management=True)
        self.assertFalse(next(x for x in restarted.function_status()['functions'] if x['policy']=='DUUnavailable')['enabled'])
    def test_control_rejects_unknown_function_or_boolean_impersonation(self):
        for policy,en,revision in [('unknown',True,0),('DUUnavailable',1,0),('DUUnavailable',True,True)]:
            with self.assertRaises(ValueError):self.e.set_function(policy,en,'operator',revision)
    def test_recovery_report_never_equates_proposal_with_execution(self):
        self.raised();action=self.store.snapshot()['action'][0];r=self.e.recovery_report(action['action_id']);self.assertEqual(r['outcome'],'NO_RECOVERY_EXECUTED');self.assertEqual(r['alarmIds'],self.store.snapshot()['incident'][0]['source_alarms']);self.assertEqual(r['productionExecutor'],'DISABLED')
    def test_simulated_start_result_notifications_once_only(self):
        j=ActionJournal(self.store,management=True);action={'action_id':'a','service':'sandbox','action':'synthetic','cooldown':10,'provenance':'SIMULATED'}
        j.claim_simulated(action,self.now);j.claim_simulated(action,self.now);j.finish_simulated('a','TIMEOUT_AMBIGUOUS',self.now+1);j.finish_simulated('a','VERIFIED',self.now+2)
        self.assertEqual(self.kinds(),['localRecoveryStarted','localRecoveryResult']);self.assertEqual(self.events()[-1]['information']['outcome'],'TIMEOUT_AMBIGUOUS')
    def test_live_execution_reservations_stay_forbidden(self):
        with self.assertRaises(PermissionError):ActionJournal(self.store,management=True).claim_simulated({'provenance':'LIVE'},self.now)
    def test_journal_default_off_has_no_new_reports(self):
        j=ActionJournal(self.store);a={'action_id':'a','service':'s','action':'x','cooldown':10,'provenance':'SIMULATED'};j.claim_simulated(a,self.now);j.finish_simulated('a','VERIFIED',self.now);self.assertFalse(self.events())
    def test_operator_approval_still_cannot_run_recovery(self):
        self.raised();a=self.store.snapshot()['action'][0];self.e.decide(a['action_id'],'APPROVED','operator');self.assertIn('localRecoveryDecision',self.kinds());self.assertEqual(self.e.recovery_report(a['action_id'])['executionStatus'],'NOT_EXECUTED')
    def test_concurrent_delivery_has_one_raise_and_valid_audit(self):
        raw={**self.raw,'timestamp':self.now}
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:list(pool.map(lambda _:Engine(Store(self.path),self.catalog,lambda:self.now,management=True).ingest(raw),range(4)))
        self.assertEqual(self.kinds().count('notifyNewAlarm'),1);self.assertTrue(self.store.verify_audit())

    def test_notification_ids_are_consistent_in_event_and_list(self):
        a=self.ingest();event=self.events()[0];info=event['information']['alarmInformation'];self.assertEqual(event['notificationId'],info['notificationId']);self.assertNotIn('notificationId',info['missingMappings']);self.assertEqual(self.e.alarm_list()['alarmInformationList'][0]['notificationId'],event['notificationId'])
    def test_legacy_alarm_reports_unknown_missing_timestamps(self):
        old=Engine(self.store,self.catalog,lambda:self.now);a=old.ingest({**self.raw,'timestamp':self.now});info=self.e.alarm_list()['alarmInformationList'][0];self.assertIsNone(info['notificationId']);self.assertIn('notificationId',info['missingMappings']);self.assertIsNone(info['ackTime'])
    def test_projection_does_not_persist_raw_annotations(self):
        self.ingest(annotations={'password':'never-retain'},observations={'pod_ready':False,'imsi':'never-retain','token':'never-retain'});self.assertNotIn('never-retain',json.dumps(self.events()))
    def test_out_of_order_clear_cannot_emit_false_notification(self):
        self.raised();self.e.ingest({**self.raw,'timestamp':self.now-1,'status':'resolved'});self.assertNotIn('notifyClearedAlarm',self.kinds())
    def test_unknown_control_revision_is_atomic_under_competing_writers(self):
        def update(_):
            try:return Engine(Store(self.path),self.catalog,lambda:self.now,management=True).set_function('DUUnavailable',False,'operator',0)['revision']
            except ValueError:return 'stale'
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(update,range(2)))
        self.assertCountEqual(results,[1,'stale']);self.assertEqual(self.kinds().count('localFunctionStateChanged'),1)
    def test_disabled_policy_does_not_disable_another_policy(self):
        self.e.set_function('DUUnavailable',False,'operator',0);self.ingest(alarm_type='CUUnavailable');self.ingest(60,alarm_type='CUUnavailable');self.assertEqual(len(self.store.snapshot()['incident']),1)
    def test_incident_resolution_is_not_a_recovery_success(self):
        self.raised();a=self.store.snapshot()['action'][0];self.ingest(1,status='resolved');self.ingest(60,status='resolved');report=self.e.recovery_report(a['action_id']);self.assertEqual(report['incidentStatus'],'RESOLVED');self.assertEqual(report['outcome'],'NO_RECOVERY_EXECUTED')

    def test_acknowledgement_optional_severity_precondition(self):
        a=self.ingest();before=len(self.events())
        with self.assertRaises(ValueError):self.e.set_acknowledgement(a['key'],True,'operator','warning')
        self.assertEqual(len(self.events()),before);self.assertFalse(self.store.snapshot()['alarm'][0]['acknowledged'])
        self.assertEqual(self.e.set_acknowledgement(a['key'],True,'operator','major')['ackState'],'acknowledged')

class ManagementAPITests(unittest.TestCase):
    def setUp(self):
        from flask import Flask
        from assurance.api import register
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.cfg={'RUNTIME_DIR':self.t.name};app=Flask(__name__);register(app,lambda:self.cfg);self.c=app.test_client();self.h={'Authorization':'Bearer '+'a'*32};self.env=patch.dict(os.environ,{'L3_OPERATOR_TOKEN':'a'*32});self.env.start();self.addCleanup(self.env.stop)
    def test_default_off_with_authenticated_requests(self):
        self.assertEqual(self.c.get('/api/assurance/management/functions',headers=self.h).status_code,403)
        self.assertFalse((pathlib.Path(self.t.name)/'assurance.sqlite').exists())
    def test_read_auth_required_even_when_enabled(self):
        self.cfg['ASSURANCE_MANAGEMENT_ENABLED']=True;self.assertEqual(self.c.get('/api/assurance/management/functions').status_code,403)
    def test_optin_string_cannot_enable(self):
        self.cfg['ASSURANCE_MANAGEMENT_ENABLED']='true';self.assertEqual(self.c.get('/api/assurance/management/functions',headers=self.h).status_code,403)
    def test_api_reads_and_control_no_execution(self):
        self.cfg['ASSURANCE_MANAGEMENT_ENABLED']=True
        self.assertEqual(len(self.c.get('/api/assurance/management/functions',headers=self.h).json['functions']),44)
        r=self.c.post('/api/assurance/operator',headers=self.h,json={'command':'function_control','policy':'DUUnavailable','enabled':False,'expected_revision':0});self.assertEqual(r.status_code,200);self.assertEqual(r.json['production_execution'],'DISABLED')
        self.assertEqual(self.c.get('/api/assurance/management/notifications',headers=self.h).status_code,200)
    def test_bad_cursor_returns_400_not_500(self):
        self.cfg['ASSURANCE_MANAGEMENT_ENABLED']=True;self.assertEqual(self.c.get('/api/assurance/management/notifications?after=no',headers=self.h).status_code,400)
    def test_unsupported_and_duplicate_filters_fail(self):
        self.cfg['ASSURANCE_MANAGEMENT_ENABLED']=True
        for suffix in ['?filter=unsupported','?limit=1&limit=2']:
            self.assertEqual(self.c.get('/api/assurance/management/alarms'+suffix,headers=self.h).status_code,400)
    def test_post_needs_auth_and_flag(self):
        b={'command':'function_control','policy':'DUUnavailable','enabled':False,'expected_revision':0}
        self.assertEqual(self.c.post('/api/assurance/operator',json=b).status_code,403)
        self.assertEqual(self.c.post('/api/assurance/operator',headers=self.h,json=b).status_code,403)
if __name__=='__main__':unittest.main()
