import copy
import json
import unittest
from scripts.assurance import l3_r41_1_cause_classification as m
from scripts.assurance.simulation import SCENARIOS, EXTRA_SCENARIOS
from test_l3_r38_protocol_telemetry_overlay import collector, reconciliation, NOW

def fixture():
    c=collector(); r=reconciliation()
    for p in c['kubernetes']['value']:
        p.update(phase='Running',restarts=0,crash_loop=False,oom_killed=False,node='node-private')
    c['nodes']={'provenance':'LIVE','observed_at':NOW-10,'value':[
        {'name':'node-private','uid':'node-uid-private','conditions':{'Ready':'True','MemoryPressure':'False','DiskPressure':'False'}}]}
    c['kubernetes_warnings']={'provenance':'LIVE','observed_at':NOW-10,'truncated':False,'value':[]}
    c['prometheus_targets']={'provenance':'LIVE','observed_at':NOW-10,'value':[
        {'health':'up','fresh':True,'last_scrape':NOW-11}]}
    return c,r

def warning(p, **kwargs):
    return {'resource':{'kind':'Pod','name':p['name'],'uid':p['uid']},
            'reason':'FailedScheduling','at':NOW-20,'provenance':'LIVE',**kwargs}

class TestR411(unittest.TestCase):
    def report(self, c=None,r=None):
        if c is None: c,r=fixture()
        out=m.classify(c,r,now=NOW)
        self.assertEqual(out['recovery_executor'],'DISABLED')
        self.assertEqual(out['confirmed_root_causes'],0)
        self.assertEqual(out['authenticated_protocol_failures'],0)
        self.assertEqual(out['journal_writes'],0)
        self.assertEqual(out['alarms_emitted'],0)
        self.assertEqual(out['kubernetes_mutations'],0)
        return out,{x['scenario']:x for x in out['scenarios']}
    def test_inventory(self):
        out,a=self.report()
        self.assertEqual(m.SCENARIOS,tuple((n,p) for n,p,_ in SCENARIOS+EXTRA_SCENARIOS))
        self.assertEqual((out['scenario_count'],out['policy_count']),(23,44))
        self.assertTrue(out['role_binding_qualified'])
        self.assertFalse(out['source_authenticated_by_classifier'])
        self.assertEqual(out['input_origin'],'OFFLINE_UNTRUSTED')
    def test_unobservable_protocol(self):
        _,a=self.report()
        for name in ('f1_loss','ngap_loss','registration_failures','nas_auth_failure','pdu_failure','pfcp_failure','gtpu_interruption','sbi_timeout'):
            self.assertEqual(a[name]['status'],'NOT_OBSERVABLE')
    def test_scheduling(self):
        c,r=fixture(); p=c['kubernetes']['value'][1]; p.update(ready=False,phase='Pending',node=None)
        c['kubernetes_warnings']['value']=[warning(p)]
        _,a=self.report(c,r)
        self.assertIn('SCHEDULING_FAILURE_CONTRIBUTION',a['du_failure']['cause_candidates'])
        self.assertEqual(a['du_failure']['status'],'HYPOTHESIS_ONLY')
    def test_warning_rejections(self):
        for kind in ('stale','future','uid','name','truncated','unavailable','other_kind','assigned'):
            with self.subTest(kind=kind):
                c,r=fixture();p=c['kubernetes']['value'][1];p.update(ready=False,phase='Pending',node=None)
                w=warning(p); c['kubernetes_warnings']['value']=[w]
                if kind=='stale':w['at']=NOW-121
                if kind=='future':w['at']=NOW+1
                if kind=='uid':w['resource']['uid']='old-uid'
                if kind=='name':w['resource']['name']='other'
                if kind=='truncated':c['kubernetes_warnings']['truncated']=True
                if kind=='unavailable':c['kubernetes_warnings']['provenance']='UNAVAILABLE'
                if kind=='other_kind':w['resource']['kind']='Node'
                if kind=='assigned':p['node']='node-private'
                _,a=self.report(c,r)
                self.assertNotIn('SCHEDULING_FAILURE_CONTRIBUTION',a['du_failure']['cause_candidates'])
    def test_historical_oom(self):
        c,r=fixture(); c['kubernetes']['value'][1].update(oom_killed=True,restarts=20)
        _,a=self.report(c,r)
        self.assertEqual(a['oom']['status'],'HYPOTHESIS_ONLY')
        self.assertEqual(a['du_failure']['status'],'NOT_TRIGGERED_IN_BOUND_SNAPSHOT')
    def test_restart_alone(self):
        c,r=fixture(); c['kubernetes']['value'][1]['restarts']=20
        _,a=self.report(c,r)
        self.assertEqual(a['oom']['status'],'NOT_OBSERVABLE')
        self.assertEqual(a['crash_loops']['status'],'NOT_TRIGGERED_IN_BOUND_SNAPSHOT')
    def test_current_crash_loop(self):
        c,r=fixture(); c['kubernetes']['value'][0].update(ready=False,crash_loop=True)
        _,a=self.report(c,r)
        self.assertEqual(a['crash_loops']['status'],'OBSERVED_CONDITION')
        self.assertEqual(a['f1_loss']['status'],'HYPOTHESIS_ONLY')
    def test_node_conditions(self):
        c,r=fixture(); c['nodes']['value'][0]['conditions'].update(Ready='False',MemoryPressure='True',DiskPressure='True')
        c['kubernetes']['value'][0]['ready']=False
        _,a=self.report(c,r)
        for n in ('node_failure','memory_pressure','disk_pressure'):
            self.assertEqual(a[n]['status'],'OBSERVED_CONDITION')
        self.assertIn('POSSIBLE_NODE_AVAILABILITY_CONTRIBUTION',a['cu_failure']['cause_candidates'])
    def test_node_rejections(self):
        for kind in ('stale','duplicate','missing_uid','unknown','cap'):
            with self.subTest(kind=kind):
                c,r=fixture(); n=c['nodes']['value'][0]; n['conditions']['Ready']='False'
                c['kubernetes']['value'][0]['ready']=False
                if kind=='stale':c['nodes']['observed_at']=NOW-121
                if kind=='duplicate':c['nodes']['value'].append(copy.deepcopy(n))
                if kind=='missing_uid':n.pop('uid')
                if kind=='unknown':n['conditions']['Ready']='Unknown'
                if kind=='cap':c['nodes']['value']*=32
                _,a=self.report(c,r)
                self.assertEqual(a['node_failure']['status'],'NOT_OBSERVABLE')
                self.assertNotIn('POSSIBLE_NODE_AVAILABILITY_CONTRIBUTION',a['cu_failure']['cause_candidates'])
    def test_monitoring_isolation(self):
        c,r=fixture(); c['prometheus_targets']['value'][0].update(health='down',failure_class='connection_refused')
        _,a=self.report(c,r)
        self.assertEqual(a['monitoring_loss']['status'],'OBSERVED_CONDITION')
        self.assertEqual(a['cu_failure']['status'],'NOT_TRIGGERED_IN_BOUND_SNAPSHOT')
        self.assertEqual(a['f1_loss']['status'],'NOT_OBSERVABLE')
    def test_monitoring_stale(self):
        c,r=fixture(); c['prometheus_targets']['value'][0].update(health='down',last_scrape=NOW-121)
        _,a=self.report(c,r)
        self.assertEqual(a['monitoring_loss']['status'],'NOT_OBSERVABLE')
    def test_gate_rejections(self):
        for kind in ('uid','stale','truncated','executor','marker','duplicate','bad_bool'):
            with self.subTest(kind=kind):
                c,r=fixture(); p=c['kubernetes']['value'][0]
                if kind=='uid':p['uid']='other'
                if kind=='stale':c['observed_at']=NOW-121
                if kind=='truncated':c['kubernetes']['truncated']=True
                if kind=='executor':r['executor']='ENABLED'
                if kind=='marker':r['marker_assessment']['native_protocol_setup_verified']=True
                if kind=='duplicate':c['kubernetes']['value'].append(copy.deepcopy(p))
                if kind=='bad_bool':p['ready']='False'
                out,a=self.report(c,r)
                self.assertFalse(out['role_binding_qualified'])
                self.assertTrue(all(x['status']=='NOT_OBSERVABLE' for x in a.values()))
    def test_conflicting_readiness_crash(self):
        c,r=fixture(); c['kubernetes']['value'][0]['crash_loop']=True
        _,a=self.report(c,r)
        self.assertEqual(a['crash_loops']['status'],'HYPOTHESIS_ONLY')
        self.assertEqual(a['cu_failure']['status'],'NOT_TRIGGERED_IN_BOUND_SNAPSHOT')
    def test_privacy(self):
        out,_=self.report()
        for value in ('node-private','node-uid-private','cu-uid','cu-pod'):
            self.assertNotIn(value,json.dumps(out))
