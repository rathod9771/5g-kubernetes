import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from scripts.assurance import l3_r41_five_recovery as m
from scripts.assurance.engine import Engine
from scripts.assurance.store import Store
from scripts.assurance.catalog import load_catalog
from test_l3_r41_3a_container_evidence import fixture, c, term, iso, T


def pods():
    p=fixture()
    for pod in p['items']:
        pod['metadata']['labels']={'osm.etsi.org/ns-id':'core' if pod['metadata']['name'].startswith('open5gs') else 'ran'}
        pod['spec']['nodeName']='node'
        pod['status']['conditions']=[{'type':'Ready','status':'True'}]
    return p

def nodes(ready='True'):
    return {'items':[{'metadata':{'name':'node','uid':'nodeuid'},'status':{'conditions':[{'type':'Ready','status':ready}]}}]}

def alarm(scenario='du_failure'):
    r=m.ROLE.get(scenario,'du'); prefix=m.TARGETS[r][0]
    service='core' if r=='amf' else 'ran'
    a={'alarm_id':'a','incident_id':'i','alarm_type':m.FAMILIES[scenario],'state':'RAISED','status':'firing','provenance':'LIVE','cluster':'cluster','namespace':m.NS,'resource':prefix+'abc','service':service,'correlation_id':'corr','condition_since':T-100,'last_seen':T,'samples':4,'stale':False,'maintenance':False,'flapping':False,'inhibited_by':None,'observations':{'resource_uid':r+'-private-uid','pod_ready':False}}
    i={'incident_id':'i','state':'TRIAGED','provenance':'LIVE','correlation_id':'corr','source_alarms':['a'],'affected_services':[service],'resource_ids':[r+'-private-uid'],'detected_at':T-50}
    return {'alarm':[a],'incident':[i],'governance':{'mode':'OBSERVE_ONLY','emergency_stop':False}}

def ev(role='du',**facts):
    return {role:{'name':m.TARGETS[role][0]+'abc','uid':role+'-private-uid','service':'core' if role=='amf' else 'ran','facts':facts}}

class FiveRecoveryTests(unittest.TestCase):
    def run_review(self,s,e): return m.review(s,e,now=T+11,cluster='cluster',service='ran',core_service='core')
    def decision(self,s,e): return self.run_review(s,e)['decisions'][0]
    def test_scope(self):
        self.assertEqual(len(m.FAMILIES),5)
        with self.assertRaises(ValueError):m.fixture_case('oom',{})
    def test_all_five_cases(self):
        cases=[('du_failure',{'pod_ready':False,'node_ready':True,'container_terminated_reason':'OOMKilled'},'DU_OOMKILLED'),('cu_failure',{'pod_ready':False,'node_ready':True,'container_terminated_reason':'OOMKilled'},'CU_OOMKILLED'),('amf_unavailable',{'amf_healthy':False,'process_exit_observed':True,'ngap_association':False},'AMF_PROCESS_UNAVAILABLE'),('f1_loss',{'du_healthy':True,'cu_healthy':True,'f1_setup_failure_seen':True,'f1_cause_ie':'misc_unspecified','f1_time_to_wait_seconds':10},'F1_SETUP_REJECTED'),('ngap_loss',{'cu_healthy':True,'amf_healthy':True,'ng_setup_failure_seen':True,'ng_cause_ie':'misc_unspecified','ng_time_to_wait_seconds':20},'NG_SETUP_REJECTED')]
        for scenario,facts,cause in cases:
            with self.subTest(scenario=scenario):
                d=m.fixture_case(scenario,facts);self.assertEqual(d['candidate_cause'],cause);self.assertFalse(d['execution_allowed']);self.assertTrue(d['verification_requirements'])
    def test_unknown_setup(self):
        for scenario, facts in [('f1_loss',{'du_healthy':True,'cu_healthy':True,'f1_association':False}),('ngap_loss',{'cu_healthy':True,'amf_healthy':True,'ngap_association':False})]:
            self.assertEqual(m.fixture_case(scenario,facts)['candidate_cause'],'UNKNOWN')
    def test_wait(self):
        f={'du_healthy':True,'cu_healthy':True,'f1_setup_failure_seen':True,'f1_cause_ie':'misc_unspecified','f1_time_to_wait_seconds':10}
        self.assertEqual(m.fixture_case('f1_loss',f)['time_to_wait_seconds_if_present'],10)
        f['f1_time_to_wait_seconds']=3
        with self.assertRaises(ValueError):m.fixture_case('f1_loss',f)
    def test_bound_oom(self):
        d=self.decision(alarm(),ev(pod_ready=False,node_ready=True,container_terminated_reason='OOMKilled'))
        self.assertEqual(d['candidate_cause'],'DU_OOMKILLED');self.assertTrue(d['current_pod_bound']);self.assertFalse(d['production_execution_eligible'])
    def test_uid_drift(self):
        e=ev(pod_ready=False,node_ready=True,container_terminated_reason='OOMKilled');e['du']['uid']='wrong'
        d=self.decision(alarm(),e);self.assertEqual(d['candidate_cause'],'UNKNOWN');self.assertIn('CURRENT_POD_UID_UNBOUND',d['blockers'])
    def test_service_drift(self):
        e=ev(pod_ready=False,node_ready=True,container_terminated_reason='OOMKilled');e['du']['service']='other'
        self.assertEqual(self.decision(alarm(),e)['candidate_cause'],'UNKNOWN')
    def test_incident_binding(self):
        s=alarm();s['incident']=[]
        self.assertEqual(self.decision(s,ev(pod_ready=False,node_ready=True,container_terminated_reason='OOMKilled'))['proposed_action'],'OBSERVE_NOTIFY')
    def test_ready_conflict(self):
        d=self.decision(alarm(),ev(pod_ready=True,node_ready=True,container_terminated_reason='OOMKilled'))
        self.assertIn('CURRENT_UNAVAILABILITY_NOT_CORROBORATED',d['blockers'])
    def test_stale(self):
        s=alarm();s['alarm'][0]['last_seen']=T-300
        self.assertIn('STALE_OR_INVALID_TIME',self.decision(s,ev(pod_ready=False))['blockers'])
    def test_emergency(self):
        s=alarm();s['governance']['emergency_stop']=True
        self.assertEqual(self.decision(s,ev(pod_ready=False,node_ready=True,container_terminated_reason='OOMKilled'))['proposed_action'],'OBSERVE_NOTIFY')
    def test_protocol_alarm_does_not_authenticate(self):
        s=alarm('f1_loss');s['alarm'][0]['observations'].update(f1_setup=False,f1_association=False)
        d=self.decision(s,{});self.assertEqual(d['protocol_status'],'UNKNOWN');self.assertEqual(d['candidate_cause'],'UNKNOWN')
    def test_amf_protected(self):
        d=self.decision(alarm('amf_unavailable'),ev('amf',pod_ready=False,node_ready=True,process_exit_observed=True))
        self.assertEqual(d['proposed_action'],'ESCALATE_PROTECTED_CORE_NO_RESTORE')
    def test_pending_scheduling(self):
        p=pods()
        for pod in p['items']:
            if pod['metadata']['name'].startswith(m.TARGETS['du'][0]):
                pod['spec'].pop('nodeName');pod['status']={'phase':'Pending','conditions':[{'type':'Ready','status':'False'},{'type':'PodScheduled','status':'False','reason':'Unschedulable'}]}
        e=m.current_evidence(p,copy.deepcopy(p),nodes(),nodes(),T,T+10,T+11)
        self.assertTrue(e['du']['facts']['pod_unschedulable']);self.assertFalse(e['du']['termination_qualified'])
        self.assertEqual(self.decision(alarm(),e)['proposed_action'],'INVESTIGATE_SCHEDULING_NO_RESTORE')
    def test_fresh_oom_from_raw_status(self):
        p=pods(); idx=next(i for i,x in enumerate(p['items']) if x['metadata']['name'].startswith(m.TARGETS['du'][0]));c(p,idx).update(ready=False,state={'waiting':{'reason':'CrashLoopBackOff'}},lastState={'terminated':term(T-10)})
        p['items'][idx]['status']['conditions']=[{'type':'Ready','status':'False'}]
        e=m.current_evidence(p,copy.deepcopy(p),nodes(),nodes(),T,T+10,T+11)
        self.assertEqual(e['du']['facts']['container_terminated_reason'],'OOMKilled')
    def test_historical_oom_not_promoted(self):
        p=pods(); idx=next(i for i,x in enumerate(p['items']) if x['metadata']['name'].startswith(m.TARGETS['du'][0]));c(p,idx).update(ready=False,state={'waiting':{'reason':'CrashLoopBackOff'}},lastState={'terminated':term(T-300)})
        p['items'][idx]['status']['conditions']=[{'type':'Ready','status':'False'}]
        e=m.current_evidence(p,copy.deepcopy(p),nodes(),nodes(),T,T+10,T+11)
        self.assertNotIn('container_terminated_reason',e['du']['facts'])
    def test_node_identity_drift(self):
        n=nodes();n2=nodes();n2['items'][0]['metadata']['uid']='replacement'
        e=m.current_evidence(pods(),pods(),n,n2,T,T+10,T+11)
        self.assertNotIn('node_ready',e['du']['facts'])
    def test_stale_sample(self):
        with self.assertRaises(ValueError):m.current_evidence(pods(),pods(),nodes(),nodes(),T,T+10,T+100)
    def test_no_alarms(self):
        s=alarm();s['alarm']=[];r=self.run_review(s,{})
        self.assertEqual(r['active_five_alarms'],0);self.assertTrue(r['no_active_alarm_is_not_health_proof'])
    def test_journal_engine_read(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'journal.sqlite'; st=Store(p); t=[T-100]; en=Engine(st,load_catalog(),lambda:t[0]);en.control('OBSERVE_ONLY',emergency_stop=False)
            for at in (T-100,T-70,T-30,T):
                t[0]=at;en.ingest({'alarm_type':'DUUnavailable','cluster':'cluster','namespace':m.NS,'resource':m.TARGETS['du'][0]+'abc','node':'node','service':'ran','timestamp':at,'observations':{'resource_uid':'du-private-uid','pod_ready':False}})
            before=hashlib.sha256(p.read_bytes()).hexdigest();s=m.read_snapshot(p)
            r=self.decision(s,ev(pod_ready=False,node_ready=True,container_terminated_reason='OOMKilled'))
            self.assertEqual(r['candidate_cause'],'DU_OOMKILLED');self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(),before)
    def test_missing_journal(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'missing.sqlite'
            with self.assertRaises(ValueError):m.read_snapshot(p)
            self.assertFalse(p.exists())
    def test_no_private_ids(self):
        r=self.run_review(alarm(),ev(pod_ready=False,node_ready=True,container_terminated_reason='OOMKilled'));self.assertNotIn('private-uid',json.dumps(r));self.assertNotIn(m.NS,json.dumps(r))

if __name__=='__main__':unittest.main()
