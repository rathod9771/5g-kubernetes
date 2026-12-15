"""Offline contract tests for native runner (never launches Kubernetes)."""
import copy
from datetime import datetime,timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import r41_five_native_amf as r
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
        bad=role=='amf';service=r.CORE_SERVICE if role=='amf' else r.RAN
        c={'name':cname,'ready':not bad,'restartCount':3 if bad else 0,'containerID':'containerd://'+role+'-cid','imageID':'image-'+role,'state':{'waiting':{'reason':'CrashLoopBackOff'}} if bad else {'running':{'startedAt':iso(T-500)}},'lastState':{'terminated':{'containerID':'containerd://old-amf','reason':'Error','exitCode':1,'startedAt':iso(T-40),'finishedAt':iso(T-30)}} if bad else {}}
        rows.append({'metadata':{'name':prefix+'abc','uid':role+'-uid','namespace':r.NS,'creationTimestamp':iso(T-1000),'labels':{'app':'qualification-amf' if role=='amf' else 'srsran-'+role,'osm.etsi.org/ns-id':service}},'spec':{'nodeName':'node','containers':[{'name':cname}]},'status':{'phase':'Running','conditions':[{'type':'Ready','status':'False' if bad else 'True'}],'containerStatuses':[c]}})
    return {'items':rows}
def nodes():return {'items':[{'metadata':{'name':'node','uid':'node-uid'},'status':{'conditions':[{'type':'Ready','status':'True'}]}}]}

import r41_amf_evidence_review as review

class Contract(unittest.TestCase):
    def test_runner_guard(self):
        e={'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','GITHUB_REF':'refs/heads/'+r.BRANCH,'KUBECONFIG':'/tmp/oran-ci-kubeconfig','GITHUB_REPOSITORY':'rathod9771/5g-kubernetes'}
        r.require_runner(e)
        for k in e:
            with self.subTest(k=k),self.assertRaises(RuntimeError):r.require_runner({**e,k:'wrong'})
    def test_fault_event(self):
        a=r.fault_event(r.one(pods(),'qualification-amf'),'cluster',T,[],[])
        self.assertEqual(a['alarm_type'],'AMFUnavailable');self.assertEqual(a['service'],r.CORE_SERVICE)
        self.assertEqual(a['observations'],{'resource_uid':'amf-uid','pod_ready':False,'ngap_association':False,'protected_state':True})
    def test_bad_peer_evidence(self):
        p=r.one(pods(),'qualification-amf')
        for left,right in [(None,[]),([],None),([({'remote_port':38412},3)],[]),([],[({'local_port':38412},3)])]:
            with self.subTest(left=left,right=right),self.assertRaises(RuntimeError):r.fault_event(p,'cluster',T,left,right)
    def test_unready_must_be_explicit(self):
        p=r.one(pods(),'qualification-amf');p['status']['conditions']=[]
        self.assertFalse(r.native_exit(p))
    def test_wrong_core_scope(self):
        p=r.one(pods(),'qualification-amf');p['metadata']['labels']['osm.etsi.org/ns-id']=r.RAN
        with self.assertRaises(RuntimeError):r.fault_event(p,'cluster',T,[],[])
    def test_interrupted_window_resets(self):
        with tempfile.TemporaryDirectory() as d:
            now=[T];w=r.FaultWindow(d,load_catalog(),lambda:now[0]);p=pods();n=nodes()
            def sample(t):
                now[0]=t;return w.ingest(r.fault_event(r.one(p,'qualification-amf'),'cluster',t,[],[]),p,n,t)[1]
            self.assertFalse(sample(T));self.assertFalse(sample(T+30));w.reset('AMBIGUOUS')
            self.assertFalse(sample(T+40));self.assertFalse(sample(T+70));self.assertTrue(sample(T+100))
    def test_engine_safety_and_evidence_rejections(self):
        with tempfile.TemporaryDirectory() as d,patch.object(five,'NS',r.NS),patch.object(five,'TARGETS',r.ROLES),patch.object(containers,'NS',r.NS),patch.object(containers,'TARGETS',r.ROLES):
            p=Path(d)/'journal.sqlite';now=[T-60];e=Engine(Store(p),load_catalog(),lambda:now[0]);e.control('OBSERVE_ONLY',emergency_stop=False)
            for t in range(T-60,T+1,10):
                now[0]=t;e.ingest(r.fault_event(r.one(pods(),'qualification-amf'),'cluster',t,[],[]))
            ev=five.current_evidence(pods(),pods(),nodes(),nodes(),T-10,T,T+1);snap=safety.read_snapshot(p)
            record={'amf_uid':'amf-uid','cu_uid':'cu-uid','first_at':T-60,'last_at':T,'samples':7,'ngap_absent':True,'amf_unready':True}
            def check(rec=record,source=ev,journal=snap):return review.review(journal,source,rec,now=T+1,cluster='cluster',service=r.RAN,core_service=r.CORE_SERVICE)
            report=check();self.assertEqual(report['amf_native_hypotheses'],1);a=report['decisions'][0]
            self.assertEqual(a['candidate_cause'],'AMF_PROCESS_UNAVAILABLE');self.assertEqual(a['proposed_action'],'ESCALATE_PROTECTED_CORE_NO_RESTORE')
            self.assertFalse(a['safety_review']['execution_allowed']);self.assertTrue(a['safety_review']['protected_or_unknown_service'])
            for k,v in [('amf_uid','wrong'),('cu_uid','wrong'),('first_at',T-59),('last_at',T-1),('samples',6),('ngap_absent',False),('amf_unready',False)]:
                with self.subTest(k=k):self.assertEqual(check({**record,k:v})['amf_native_hypotheses'],0)
            bad=copy.deepcopy(ev);bad['amf']['facts'].pop('process_exit_observed')
            self.assertEqual(check(source=bad)['amf_native_hypotheses'],0)
            bad=copy.deepcopy(snap);bad['governance']['emergency_stop']=True
            self.assertEqual(check(journal=bad)['amf_native_hypotheses'],0)

if __name__=='__main__':unittest.main()
