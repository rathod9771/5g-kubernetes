import copy
import unittest
import tempfile
from pathlib import Path
import hashlib
from scripts.assurance import l3_r41_five_protocol as p
from scripts.assurance import l3_r41_five_recovery as f
from scripts.assurance.engine import Engine
from scripts.assurance.store import Store
from scripts.assurance.catalog import load_catalog
from test_l3_r41_five_recovery import alarm, ev, T


def case(scenario='f1_loss'):
    s=alarm(scenario); a=s['alarm'][0]
    protocol,c,d,stem=p.PATHS[scenario]
    e={**ev(c,pod_ready=True,node_ready=True),**ev(d,pod_ready=True,node_ready=True)}
    ids={r:e[r]['uid'] for r in (c,d)}
    a['resource']=ids[c]+'/edge/'+ids[d]
    a['observations']={('f1_association' if protocol=='F1AP' else 'ngap_association'):False}
    r={'scenario':scenario,'cluster':'cluster','namespace':f.NS,'ran_service':'ran','core_service':'core','alarm_id':'a','incident_id':'i','peer_uids':ids,'association_ref':'test-association','events':[]}
    for k,at,sender in [('request',T-1,c),('failure',T,d)]:
        r['events'].append(dict(kind=k,at=at,sender=sender,association_ref=r['association_ref'],transaction_id=7 if protocol=='F1AP' else None,cause_group='protocol' if k=='failure' else None,cause_value=4 if k=='failure' else None,wait_seconds=10 if k=='failure' else None))
    return s,e,r

class ProtocolTests(unittest.TestCase):
    def run_case(self,s,e,r):
        return p.review_fixture(s,e,[r],now=T+1,cluster='cluster',service='ran',core_service='core')
    def decision(self,s,e,r):return self.run_case(s,e,r)['decisions'][0]
    def test_f1_ng_failure(self):
        for sc,expected in [('f1_loss','F1_SETUP_REJECTED'),('ngap_loss','NG_SETUP_REJECTED')]:
            with self.subTest(sc=sc):
                s,e,r=case(sc); d=self.decision(s,e,r);c=d['offline_protocol_context']
                self.assertEqual(c['candidate_cause'],expected);self.assertEqual(c['retry_not_before_fixture_epoch'],T+10)
                self.assertEqual(d['candidate_cause'],'UNKNOWN');self.assertFalse(d['production_execution_eligible']);self.assertEqual(d['protocol_status'],'UNKNOWN')
    def test_success_not_transport_proof(self):
        s,e,r=case();r['events'][1].update(kind='success',cause_group=None,cause_value=None,wait_seconds=None)
        d=self.decision(s,e,r);self.assertEqual(d['offline_protocol_context']['protocol_context'],'OFFLINE_SETUP_SUCCESS_ONLY');self.assertEqual(d['candidate_cause'],'UNKNOWN')
    def test_silence(self):
        s,e,r=case();r['events']=[];self.assertEqual(self.decision(s,e,r)['offline_protocol_context']['protocol_context'],'UNKNOWN')
    def test_missing_response(self):
        s,e,r=case();r['events'].pop();self.assertEqual(self.decision(s,e,r)['offline_protocol_context']['protocol_context'],'UNKNOWN')
    def test_retries_ambiguous(self):
        s,e,r=case();r['events'].append(copy.deepcopy(r['events'][0]));self.assertEqual(self.decision(s,e,r)['offline_protocol_context']['protocol_context'],'UNKNOWN')
    def test_mismatched_f1_transaction(self):
        s,e,r=case();r['events'][1]['transaction_id']=8;self.assertEqual(self.decision(s,e,r)['offline_protocol_context']['protocol_context'],'UNKNOWN')
    def test_ng_transaction_id_not_invented(self):
        s,e,r=case('ngap_loss');r['events'][0]['transaction_id']=1;self.assertIn('OFFLINE_PROTOCOL_TRANSACTION_ID',self.decision(s,e,r)['blockers'])
    def test_wrong_peer(self):
        s,e,r=case();r['peer_uids']['du']='wrong';self.assertIn('OFFLINE_PROTOCOL_PEER_UID',self.decision(s,e,r)['blockers'])
    def test_wrong_association(self):
        s,e,r=case();r['events'][1]['association_ref']='wrong';self.assertIn('OFFLINE_PROTOCOL_EVENT_ASSOCIATION',self.decision(s,e,r)['blockers'])
    def test_wrong_direction(self):
        s,e,r=case();r['events'][1]['sender']='du';self.assertIn('OFFLINE_PROTOCOL_DIRECTION',self.decision(s,e,r)['blockers'])
    def test_wrong_service(self):
        s,e,r=case();s['alarm'][0]['service']='unknown';self.assertNotIn('offline_protocol_context',self.decision(s,e,r))
    def test_wrong_edge(self):
        s,e,r=case();s['alarm'][0]['resource']='other';self.assertIn('OFFLINE_PROTOCOL_ALARM_EDGE',self.decision(s,e,r)['blockers'])
    def test_stale(self):
        s,e,r=case();r['events'][0]['at']=T-200;self.assertIn('OFFLINE_PROTOCOL_EVENT_TIME',self.decision(s,e,r)['blockers'])
    def test_future(self):
        s,e,r=case();r['events'][1]['at']=T+5;self.assertIn('OFFLINE_PROTOCOL_EVENT_TIME',self.decision(s,e,r)['blockers'])
    def test_unknown_cause(self):
        s,e,r=case();r['events'][1]['cause_value']=255;self.assertEqual(self.decision(s,e,r)['offline_protocol_context']['protocol_context'],'OFFLINE_SETUP_FAILURE_CAUSE_UNMAPPED')
    def test_bad_wait(self):
        s,e,r=case();r['events'][1]['wait_seconds']=3;self.assertIn('OFFLINE_INVALID_WAIT',self.decision(s,e,r)['blockers'])
    def test_emergency(self):
        s,e,r=case();s['governance']['emergency_stop']=True;self.assertNotIn('offline_protocol_context',self.decision(s,e,r))
    def test_missing_incident(self):
        s,e,r=case();s['incident']=[];self.assertNotIn('offline_protocol_context',self.decision(s,e,r))
    def test_unhealthy_endpoint(self):
        s,e,r=case();e['du']['facts']['pod_ready']=False;self.assertEqual(self.decision(s,e,r)['offline_protocol_context']['protocol_context'],'OFFLINE_SETUP_FAILURE_ENDPOINT_HEALTH_UNQUALIFIED')
    def test_no_live_auth_claim(self):
        s,e,r=case();r['authenticated']=True;d=self.decision(s,e,r);self.assertIn('OFFLINE_PROTOCOL_RECORD_FIELDS',d['blockers']);self.assertFalse(d['root_cause_confirmed'])
    def test_alarm_condition_unbound(self):
        s,e,r=case();s['alarm'][0]['observations']={};self.assertIn('OFFLINE_PROTOCOL_ALARM_CONDITION_UNBOUND',self.decision(s,e,r)['blockers'])
    def test_engine_generated_f1_incident(self):
        self.engine_case('f1_loss','F1_SETUP_REJECTED')
    def test_engine_generated_ng_incident(self):
        self.engine_case('ngap_loss','NG_SETUP_REJECTED')
    def engine_case(self,scenario,expected):
        s,e,r=case(scenario);a=s['alarm'][0]
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/'fixture.sqlite';clock=[T-100]; en=Engine(Store(db),load_catalog(),lambda:clock[0]);en.control('OBSERVE_ONLY',emergency_stop=False)
            for t in (T-100,T-70,T-30,T):
                clock[0]=t;en.ingest({k:a[k] for k in ('alarm_type','cluster','namespace','resource','service','observations')}|{'timestamp':t})
            before=hashlib.sha256(db.read_bytes()).hexdigest();snap=f.read_snapshot(db);x=snap['alarm'][0];r.update(alarm_id=x['alarm_id'],incident_id=x['incident_id'])
            result=self.run_case(snap,e,r);self.assertEqual(result['decisions'][0]['offline_protocol_context']['candidate_cause'],expected);self.assertEqual(result['authenticated_protocol_failures'],0);self.assertEqual(hashlib.sha256(db.read_bytes()).hexdigest(),before)

if __name__=='__main__':unittest.main()
