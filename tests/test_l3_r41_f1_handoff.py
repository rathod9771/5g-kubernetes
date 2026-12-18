"""Retired research-F1 ownership transfer. All cases use private offline SQLite."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from scripts.assurance.cli import persist_collection
from scripts.assurance.engine import Engine
from scripts.assurance.catalog import load_catalog
from scripts.assurance.store import Store
from scripts.assurance.l3_r41_persistence import SOURCE,SHADOW,NS,HISTORICAL_F1_SOURCE,F1_HANDOFF_ENV,F1_HANDOFF_AUDIT

class HandoffTests(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup)
        self.store=Store(Path(td.name)/'assurance.sqlite')
        self.t=1700000000.
        self.engine=Engine(self.store,load_catalog(),lambda:self.t)
        self.engine.control('OBSERVE_ONLY',emergency_stop=False)
        # Reproduce the previous supervised incident using the actual engine.
        e=self.event('F1AssociationLost','firing',HISTORICAL_F1_SOURCE)
        self.engine.ingest(e)
        self.t+=60;self.engine.ingest({**e,'timestamp':self.t})
        self.t+=5;e=self.event('F1AssociationLost','resolved',HISTORICAL_F1_SOURCE)
        self.engine.ingest(e)
        self.t+=60;self.engine.ingest({**e,'timestamp':self.t})
        self.original=self.alarm('F1AssociationLost')
        self.assertEqual(self.original['state'],'CLEARED')
        self.oldincident=self.records('incident')[0]
        self.assertEqual(self.oldincident['state'],'RESOLVED')
        self.oldactions=self.records('action')
        self.t+=120
        self.token=self.original['alarm_id']+':'+self.original['incident_id']
    def records(self,kind):
        with self.store.read() as db:return self.store.all(db,kind)
    def alarm(self,name):
        return next(a for a in self.records('alarm') if a['alarm_type']==name)
    def event(self,policy,status='resolved',source=SHADOW):
        resolved=status=='resolved'
        if policy=='F1AssociationLost':
            resource,uid,service='du/f1c/cu','du','ran';o={'f1_association':resolved,'pod_ready':True}
        elif policy=='NGAPAssociationLost':
            resource,uid,service='cu/n2/amf','cu','ran';o={'ngap_association':resolved,'pod_ready':True}
        else:
            resource,uid,service='amf-pod','amf','core';o={'pod_ready':resolved,'metric_present':True,'service_degraded':not resolved,'protected_state':True}
        return dict(alarm_type=policy,status=status,resource=resource,service=service,node='node',cluster='cluster',
                    namespace=NS,timestamp=self.t,source=source,observations={**o,'resource_uid':uid})
    def cycle(self,*,token=None,events=None,role_ready=True,trial=False,legacy=()):
        if events is None:events=[self.event(p) for p in ('AMFUnavailable','F1AssociationLost','NGAPAssociationLost')]
        t={'cluster':'cluster','r41_collector_shadow':{'schema':'r41-normal-collector-shadow-v1','mode':'SHADOW',
           'status':'SAMPLED','execution_allowed':False,'candidate_events':events,
           'roles':{r:{'status':'BOUND','pod_ready':True,'app_ready':role_ready,'node_ready':True} for r in ('du','cu','amf')},
           'edges':{'f1_loss':{'status':'SERVICE_BACKED_RECIPROCAL_CANDIDATE'}}}}
        with patch.dict(os.environ,{F1_HANDOFF_ENV:token or ''}):
            persist_collection(self.store,t,list(legacy),clock=lambda:self.t,r41_trial=trial,r41_normal=not trial)
        return t['r41_persistence']
    def audits(self):
        with self.store.read() as db:
            return [json.loads(r[0]) for r in db.execute('SELECT data FROM audit WHERE kind=?',(F1_HANDOFF_AUDIT,))]
    def denied(self,**kwargs):
        report=self.cycle(**kwargs);self.assertGreaterEqual(report['rejected'],1)
        self.assertEqual(self.alarm('F1AssociationLost')['source'],HISTORICAL_F1_SOURCE)
        self.assertEqual(self.audits(),[])
    def test_handoff_preserves_identity_audit_and_incident(self):
        receipt=self.cycle(token=self.token)
        self.assertEqual((receipt['accepted'],receipt['rejected']),(3,0))
        row=self.alarm('F1AssociationLost')
        self.assertEqual(row['source'],SOURCE);self.assertEqual(row['alarm_id'],self.original['alarm_id'])
        self.assertEqual(row['incident_id'],self.original['incident_id']);self.assertEqual(row['samples'],1)
        self.assertEqual(row['condition_since'],self.t);self.assertTrue(row['r41_continuity_valid'])
        self.assertEqual(self.records('incident'),[self.oldincident]);self.assertEqual(self.records('action'),self.oldactions)
        archive=self.audits();self.assertEqual(len(archive),1)
        self.assertEqual(archive[0]['previous_alarm'],self.original)
        self.t+=15
        self.assertEqual(self.cycle()['accepted'],3)
        self.assertEqual(self.alarm('F1AssociationLost')['samples'],2)
        self.assertEqual(len(self.audits()),1);self.assertTrue(self.store.verify_audit())
        self.assertFalse(self.records('execution'))
    def test_missing_or_wrong_token(self):
        self.denied(token='unrelated')
    def test_trial_cannot_adopt(self):
        self.denied(token=self.token,trial=True)
    def test_firing_not_adopted(self):
        self.denied(token=self.token,events=[self.event('F1AssociationLost','firing'),self.event('AMFUnavailable'),self.event('NGAPAssociationLost')])
    def test_incomplete_batch(self):
        self.denied(token=self.token,events=[self.event('F1AssociationLost')])
    def test_unready_peer(self):
        self.denied(token=self.token,role_ready=False)
    def test_concurrent_legacy(self):
        self.denied(token=self.token,legacy=[self.event('F1AssociationLost',source=HISTORICAL_F1_SOURCE)])
    def test_active_historical_incident(self):
        with self.store.transaction() as db:
            i={**self.oldincident,'state':'ESCALATED'}
            self.store.put(db,'incident',i['incident_id'],i)
        self.denied(token=self.token)
    def test_pending_action(self):
        with self.store.transaction() as db:
            a={**self.oldactions[0],'status':'PROPOSED'}
            self.store.put(db,'action',a['action_id'],a)
        self.denied(token=self.token)
    def test_different_uid(self):
        e=self.event('F1AssociationLost');e['observations']['resource_uid']='different'
        self.denied(token=self.token,events=[e,self.event('AMFUnavailable'),self.event('NGAPAssociationLost')])
    def test_recent_prior(self):
        self.t=self.original['last_seen']+10
        self.denied(token=self.token)
    def test_legacy_cannot_take_back(self):
        self.assertEqual(self.cycle(token=self.token)['accepted'],3)
        self.t+=15
        self.engine.ingest(self.event('F1AssociationLost',source=HISTORICAL_F1_SOURCE))
        row=self.alarm('F1AssociationLost')
        self.assertEqual(row['source'],SOURCE);self.assertTrue(row['stale'])
    def test_recurring_f1_new_incident(self):
        self.assertEqual(self.cycle(token=self.token)['accepted'],3)
        self.t+=10
        events=[self.event('F1AssociationLost','firing'),self.event('AMFUnavailable'),self.event('NGAPAssociationLost')]
        self.cycle(events=events)
        self.t+=60
        self.cycle(events=[self.event('F1AssociationLost','firing'),self.event('AMFUnavailable'),self.event('NGAPAssociationLost')])
        self.assertEqual(len(self.records('incident')),2)
        self.assertNotEqual(self.alarm('F1AssociationLost')['incident_id'],self.oldincident['incident_id'])
        self.assertEqual(next(i for i in self.records('incident') if i['incident_id']==self.oldincident['incident_id']),self.oldincident)

if __name__=='__main__':unittest.main()
