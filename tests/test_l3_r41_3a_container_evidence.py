import copy
from datetime import datetime, timezone
import json
import unittest
from scripts.assurance import l3_r41_3a_container_evidence as m

T=1800000000

def iso(t):
    return datetime.fromtimestamp(t,timezone.utc).isoformat()

def fixture():
    return {'metadata':{},'items':[{'metadata':{'name':prefix+'abc','uid':role+'-private-uid',
            'namespace':m.NS,'creationTimestamp':iso(T-1000)},'spec':{'containers':[{'name':cname}]},
        'status':{'phase':'Running','containerStatuses':[{'name':cname,'ready':True,'restartCount':4,
                    'containerID':'containerd://'+role+'-private-current','imageID':'image-private-'+role,
                    'state':{'running':{'startedAt':iso(T-200)}},'lastState':{}}]}}
             for role,(prefix,cname) in m.TARGETS.items()]}

def c(p,i=0): return p['items'][i]['status']['containerStatuses'][0]
def term(t,reason='OOMKilled',code=137):
    return {'startedAt':iso(t-10),'finishedAt':iso(t),'reason':reason,'exitCode':code,
            'containerID':'containerd://private-old'}

class ContainerEvidenceTests(unittest.TestCase):
    def setUp(self): self.a=fixture(); self.b=copy.deepcopy(self.a)
    def run_report(self): return m.analyze(self.a,self.b,T,T+10,now=T+11)
    def role(self): return self.run_report()['roles'][0]
    def test_no_restart(self):
        r=self.run_report(); self.assertEqual(r['oom_status'],'NO_FRESH_OOM_IN_SAMPLED_STATUS');self.assertEqual(self.role()['restart_delta'],0)
    def test_historical_oom(self):
        for p in (self.a,self.b): c(p)['lastState']={'terminated':term(T-300)}
        self.assertEqual(self.role()['status'],'HISTORICAL_ONLY');self.assertEqual(self.run_report()['oom_status'],'NO_FRESH_OOM_IN_SAMPLED_STATUS')
    def new_exit(self,reason='OOMKilled',code=137,ready=True):
        old=term(T+3,reason,code);old['containerID']=c(self.a)['containerID']
        v=c(self.b); v.update(restartCount=5,containerID='containerd://private-new',ready=ready,
             lastState={'terminated':old},state={'running':{'startedAt':iso(T+4)}} if ready else {'waiting':{'reason':'CrashLoopBackOff'}})
    def test_fresh_oom(self):
        self.new_exit();r=self.run_report();self.assertEqual(r['oom_status'],'OBSERVED_CONDITION');self.assertIn('OOM_TERMINATION_WITHIN_SAMPLE_INTERVAL',self.role()['observed_conditions']);self.assertFalse(self.role()['root_cause_confirmed'])
    def test_recovered_not_cause(self):
        self.new_exit();self.assertEqual(self.role()['cause_candidates'],[])
    def test_unready_oom(self):
        self.new_exit(ready=False);self.assertIn('POSSIBLE_OOM_CONTRIBUTION_TO_UNREADINESS',self.role()['cause_candidates'])
    def test_exit_137_not_oom(self):
        self.new_exit('Error',137,False);self.assertEqual(self.run_report()['oom_status'],'NO_FRESH_OOM_IN_SAMPLED_STATUS');self.assertIn('POSSIBLE_PROCESS_EXIT_CONTRIBUTION_TO_UNREADINESS',self.role()['cause_candidates'])
    def test_crashloop(self):
        c(self.b).update(ready=False,state={'waiting':{'reason':'CrashLoopBackOff'}});self.assertIn('CURRENT_CRASH_LOOP_BACKOFF',self.role()['observed_conditions'])
    def test_current_termination_without_restart(self):
        t=term(T+3);t['containerID']=c(self.b)['containerID'];c(self.b).update(ready=False,state={'terminated':t});self.assertEqual(self.run_report()['oom_status'],'OBSERVED_CONDITION');self.assertEqual(self.role()['restart_delta'],0)
    def test_fresh_preexisting_termination(self):
        for p in (self.a,self.b): c(p).update(lastState={'terminated':term(T-10)},state={'running':{'startedAt':iso(T-5)}})
        self.assertIn('FRESH_KUBERNETES_REPORTED_OOM_TERMINATION',self.role()['observed_conditions']);self.assertNotIn('OOM_TERMINATION_WITHIN_SAMPLE_INTERVAL',self.role()['observed_conditions'])
    def test_future(self):
        self.new_exit();c(self.b)['lastState']['terminated']['finishedAt']=iso(T+11);self.assertRaises(ValueError,self.run_report)
    def test_naive_timestamp(self):
        self.new_exit();c(self.b)['lastState']['terminated']['finishedAt']='2026-12-13T10:00:00';self.assertRaises(ValueError,self.run_report)
    def test_uid_replacement(self):
        self.b['items'][0]['metadata']['uid']='replacement';self.assertRaises(ValueError,self.run_report)
    def test_image_drift(self):
        c(self.b)['imageID']='changed';self.assertRaises(ValueError,self.run_report)
    def test_counter_reset(self):
        c(self.b)['restartCount']=0;self.assertRaises(ValueError,self.run_report)
    def test_counter_boolean(self):
        c(self.b)['restartCount']=True;self.assertRaises(ValueError,self.run_report)
    def test_unexplained_id_change(self):
        c(self.b)['containerID']='new';self.assertRaises(ValueError,self.run_report)
    def test_duplicate_role(self):
        p=copy.deepcopy(self.b['items'][0]);p['metadata']['name']+='2';p['metadata']['uid']+='2';self.b['items'].append(p);self.assertRaises(ValueError,self.run_report)
    def test_missing_role(self):
        self.b['items'].pop();self.assertRaises(ValueError,self.run_report)
    def test_partial_list(self):
        self.b['metadata']['continue']='token';self.assertRaises(ValueError,self.run_report)
    def test_wrong_namespace(self):
        self.b['items'][0]['metadata']['namespace']='wrong';self.assertRaises(ValueError,self.run_report)
    def test_stale_window(self):
        self.assertRaises(ValueError,lambda:m.analyze(self.a,self.b,T,T+10,now=T+60))
    def test_privacy(self):
        raw=json.dumps(self.run_report()); self.assertNotIn('private',raw);self.assertNotIn(m.NS,raw)
    def test_sidecar_not_application(self):
        x=copy.deepcopy(c(self.b));x.update(name='istio-proxy',restartCount=100);self.b['items'][0]['status']['containerStatuses'].append(x);self.assertEqual(self.role()['restart_delta'],0)
    def test_offline_origin(self):
        self.assertEqual(self.run_report()['input_origin'],'OFFLINE_UNTRUSTED')
    def test_wrong_terminated_container_identity(self):
        self.new_exit();c(self.b)['lastState']['terminated']['containerID']='wrong';self.assertRaises(ValueError,self.run_report)
    def test_restart_without_retained_detail(self):
        c(self.b)['restartCount']+=1;self.assertIn('RESTART_WITHOUT_RETAINED_TERMINATION_DETAILS',self.role()['observed_conditions'])
