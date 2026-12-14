"""Offline contract tests for native runner (never launches Kubernetes)."""
import copy
from datetime import datetime,timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import r41_five_native_cu as r
r.verify_source()
from scripts.assurance import l3_r41_five_recovery as five,l3_r41_3a_container_evidence as containers,l3_r41_five_safety as safety
from scripts.assurance.engine import Engine
from scripts.assurance.store import Store
from scripts.assurance.catalog import load_catalog
T=1800000000

def iso(t):return datetime.fromtimestamp(t,timezone.utc).isoformat()
def pods():
    rows=[]
    for role,(prefix,cname) in r.ROLES.items():
        bad=role=='cu';service=r.CORE_SERVICE if role=='amf' else r.RAN
        c={'name':cname,'ready':not bad,'restartCount':3 if bad else 0,'containerID':'containerd://'+role+'-cid','imageID':'image-'+role,'state':{'waiting':{'reason':'CrashLoopBackOff'}} if bad else {'running':{'startedAt':iso(T-500)}},'lastState':{'terminated':{'containerID':'containerd://old-cu','reason':'Error','exitCode':1,'startedAt':iso(T-40),'finishedAt':iso(T-30)}} if bad else {}}
        rows.append({'metadata':{'name':prefix+'abc','uid':role+'-uid','namespace':r.NS,'creationTimestamp':iso(T-1000),'labels':{'app':'qualification-amf' if role=='amf' else 'srsran-'+role,'osm.etsi.org/ns-id':service}},'spec':{'nodeName':'node','containers':[{'name':cname}]},'status':{'phase':'Running','conditions':[{'type':'Ready','status':'False' if bad else 'True'}],'containerStatuses':[c]}})
    return {'items':rows}
def nodes():return {'items':[{'metadata':{'name':'node','uid':'node-uid'},'status':{'conditions':[{'type':'Ready','status':'True'}]}}]}

class Contract(unittest.TestCase):
    def test_runner_guard(self):
        e={'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','GITHUB_REF':'refs/heads/'+r.BRANCH,'KUBECONFIG':'/tmp/oran-ci-kubeconfig','GITHUB_REPOSITORY':'rathod9771/5g-kubernetes'}
        r.require_runner(e)
        for k in e:
            with self.subTest(k=k),self.assertRaises(RuntimeError):r.require_runner({**e,k:'wrong'})
    def test_actual_fault_event_shape(self):
        a=r.fault_event(r.one(pods(),'srsran-cu'),'cluster',T,[],[]);self.assertEqual(a['observations'],{'resource_uid':'cu-uid','pod_ready':False,'f1_association':False,'ngap_association':False})
    def test_ready_rejected(self):
        p=r.one(pods(),'srsran-cu');p['status']['conditions'][0]['status']='True'
        with self.assertRaises(RuntimeError):r.fault_event(p,'cluster',T,[],[])
    def test_existing_f1_rejected(self):
        with self.assertRaises(RuntimeError):r.fault_event(r.one(pods(),'srsran-cu'),'cluster',T,[({'remote_port':38472},3)],[])
    def test_missing_table_rejected(self):
        with self.assertRaises(RuntimeError):r.fault_event(r.one(pods(),'srsran-cu'),'cluster',T,None,[])
    def test_wrong_service_rejected(self):
        p=r.one(pods(),'srsran-cu');p['metadata']['labels']['osm.etsi.org/ns-id']='wrong'
        with self.assertRaises(RuntimeError):r.fault_event(p,'cluster',T,[],[])
    def test_pending_status(self):
        p=r.one(pods(),'srsran-cu');p['status']['containerStatuses']=[];self.assertFalse(r.native_exit(p))
    def test_transition_is_not_qualified(self):
        p=r.one(pods(),'srsran-cu');q=copy.deepcopy(p)
        q['status']['containerStatuses'][0]['state']={'running':{}}
        self.assertEqual(r.sample_gate(p,q,[],[]),'SECOND_CU_STATUS_NOT_CRASH_LOOP')
        q=copy.deepcopy(p);q['status']['conditions']=[]
        self.assertFalse(r.native_exit(q))
        self.assertEqual(r.sample_gate(p,p,[],[({'local_port':38412},3)]),'ESTABLISHED_PEER_ROW_PRESENT')
    def test_window_reset_requires_new_sixty_seconds(self):
        with tempfile.TemporaryDirectory() as d:
            now=[T];w=r.FaultWindow(d,load_catalog(),lambda:now[0]);p=pods();n=nodes()
            def sample(t):
                now[0]=t;return w.ingest(r.fault_event(r.one(p,'srsran-cu'),'cluster',t,[],[]),p,n,t)[1]
            self.assertFalse(sample(T));self.assertFalse(sample(T+30));first=w.journal
            w.reset('SECOND_CU_STATUS_NOT_CRASH_LOOP')
            self.assertFalse(sample(T+40));self.assertNotEqual(first,w.journal)
            self.assertFalse(sample(T+70));self.assertTrue(sample(T+100));self.assertEqual(w.windows,2)
            self.assertEqual(safety.read_snapshot(w.journal)['alarm'][0]['condition_since'],T+40)
    def test_window_gap_starts_new_journal(self):
        with tempfile.TemporaryDirectory() as d:
            now=[T];w=r.FaultWindow(d,load_catalog(),lambda:now[0]);p=pods();n=nodes()
            for t in (T,T+46):
                now[0]=t;self.assertFalse(w.ingest(r.fault_event(r.one(p,'srsran-cu'),'cluster',t,[],[]),p,n,t)[1])
            self.assertEqual(w.first,T+46);self.assertEqual(w.windows,2)
    def test_ngap_established_blocks(self):
        with self.assertRaises(RuntimeError):r.fault_event(r.one(pods(),'srsran-cu'),'cluster',T,[],[({'local_port':38412},3)])
        self.assertTrue(r.peer_loss([({'remote_port':38472},2)],[]))
    def test_sandbox_identity(self):
        p=r.one(pods(),'srsran-cu');p['status']['podIP']='10.244.0.8'
        info={'status':{'id':'a'*64,'metadata':{k:p['metadata'][k] for k in ('uid','name','namespace')},'state':'SANDBOX_READY','network':{'ip':'10.244.0.8'}},'info':{'pid':222}}
        self.assertEqual(r.sandbox_identity(info,p),('a'*64,222,'10.244.0.8'))
        info['status']['metadata']['uid']='other'
        with self.assertRaises(RuntimeError):r.sandbox_identity(info,p)
    def test_cu_rule_distinguishes_oom_and_process_exit(self):
        base={'pod_ready':False,'node_ready':True,'process_exit_observed':True,'f1_association':False,'ngap_association':False}
        self.assertEqual(five.fixture_case('cu_failure',base)['candidate_cause'],'CU_PROCESS_EXIT')
        self.assertEqual(five.fixture_case('cu_failure',{**base,'container_waiting_reason':'CrashLoopBackOff'})['candidate_cause'],'CU_CRASH_LOOP')
        self.assertEqual(five.fixture_case('cu_failure',{**base,'container_waiting_reason':'CrashLoopBackOff','container_terminated_reason':'OOMKilled'})['candidate_cause'],'CU_OOMKILLED')
        self.assertEqual(five.fixture_case('cu_failure',{**base,'container_waiting_reason':'CrashLoopBackOff','node_ready':False})['candidate_cause'],'NODE_UNAVAILABLE')
    def test_engine_and_safety_path(self):
        with tempfile.TemporaryDirectory() as d,patch.object(five,'NS',r.NS),patch.object(five,'TARGETS',r.ROLES),patch.object(containers,'NS',r.NS),patch.object(containers,'TARGETS',r.ROLES):
            p=Path(d)/'journal.sqlite';now=[T-60];e=Engine(Store(p),load_catalog(),lambda:now[0]);e.control('OBSERVE_ONLY',emergency_stop=False)
            for t in (T-60,T-50,T-40,T-30,T-20,T-10,T):
                now[0]=t;e.ingest(r.fault_event(r.one(pods(),'srsran-cu'),'cluster',t,[],[]))
            ev=five.current_evidence(pods(),pods(),nodes(),nodes(),T-10,T,T+1)
            report=safety.review_with_safety(safety.read_snapshot(p),ev,now=T+1,cluster='cluster',service=r.RAN,core_service=r.CORE_SERVICE)
            a=report['decisions'][0];self.assertEqual(a['candidate_cause'],'CU_CRASH_LOOP');self.assertEqual(a['proposed_action'],'INVESTIGATE_CU_CRASH_LOOP');self.assertFalse(a['safety_review']['execution_allowed']);self.assertTrue(a['current_pod_bound'])

if __name__=='__main__':unittest.main()
