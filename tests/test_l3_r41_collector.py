import copy
import unittest
from unittest.mock import patch
from scripts.assurance import l3_r41_collector as m
from test_l3_r41_3b_transport_evidence import H, IP, T, pods as transport_pods, tables, row
from test_l3_r41_five_recovery import nodes

STATE={'context':{'namespace':m.five.NS,'cluster_uid':'cluster'},'osm':{'active_instance_id':'ran','core_instance_id':'core'}}

def fixture():
    p=transport_pods(); services=[]; endpoints=[]
    for role,port,vip in [('cu',38472,'10.96.0.10'),('amf',38412,'10.96.0.12')]:
        b=next(x for x in p['items'] if x['metadata']['name'].startswith(m.five.TARGETS[role][0]))
        name=role+'-service'; b['metadata']['labels']={'app':role}
        meta={'namespace':m.five.NS,'name':name,'uid':name+'-uid'}
        services.append({'metadata':meta,'spec':{'clusterIP':vip,'selector':{'app':role},'ports':[{'port':port,'targetPort':port,'protocol':'SCTP','name':'sctp'}]}})
        endpoints.append({'metadata':dict(meta,uid=name+'-endpoint'),'subsets':[{'addresses':[{'ip':IP[role],'targetRef':{'kind':'Pod','namespace':m.five.NS,'name':b['metadata']['name'],'uid':b['metadata']['uid']}}],'ports':[{'port':port,'name':'sctp','protocol':'SCTP'}]}]})
    for b in p['items']:
        b['metadata'].setdefault('labels',{})['osm.etsi.org/ns-id']='core' if b['metadata']['name'].startswith('open5gs') else 'ran'
        b['spec']['nodeName']='node';b['status']['conditions']=[{'type':'Ready','status':'True'}]
    return p,{'kind':'ServiceList','items':services},{'kind':'EndpointsList','items':endpoints},nodes()

class Tests(unittest.TestCase):
    def setUp(self):self.a=fixture();self.b=copy.deepcopy(self.a);self.t=tables();self.state=copy.deepcopy(STATE)
    def run_report(self):return m.assess(self.state,self.a,self.b,self.t,T,T+2,now=T+3)
    def events(self):return {x['alarm_type']:x for x in self.run_report()['candidate_events']}
    def test_healthy(self):
        e=self.events();self.assertEqual(set(e),{'AMFUnavailable','F1AssociationLost','NGAPAssociationLost'});self.assertTrue(all(x['status']=='resolved' for x in e.values()))
        self.assertNotIn('core_healthy',e['NGAPAssociationLost']['observations']);self.assertEqual(self.run_report()['alarms_emitted'],0)
    def test_service_alias(self):
        self.t['du']=H+row(40000,38472,IP['du'],'10.96.0.10')
        self.assertEqual(self.events()['F1AssociationLost']['status'],'resolved')
        self.assertEqual(self.run_report()['edges']['f1_loss']['status'],'SERVICE_BACKED_RECIPROCAL_CANDIDATE')
    def test_absence(self):
        self.t={k:H for k in self.t};e=self.events();self.assertEqual(e['F1AssociationLost']['status'],'firing');self.assertEqual(e['NGAPAssociationLost']['status'],'firing');self.assertEqual(e['AMFUnavailable']['status'],'resolved')
    def test_missing_table_not_absence(self):
        self.t['du']=None;self.assertNotIn('F1AssociationLost',self.events())
    def test_one_sided_not_absence(self):
        self.t['du']=H;self.assertNotIn('F1AssociationLost',self.events())
    def test_malformed_table(self):
        self.t['du']=H+'bad\n';self.assertNotIn('F1AssociationLost',self.events())
    def test_unqualified_expected_path(self):
        self.t={k:H for k in self.t};self.a[1]['items'].clear();self.b[1]['items'].clear();self.assertNotIn('F1AssociationLost',self.events());self.assertNotIn('NGAPAssociationLost',self.events())
    def test_uid_drift(self):
        self.b[0]['items'][0]['metadata']['uid']='new';e=self.events();self.assertNotIn('F1AssociationLost',e);self.assertNotIn('NGAPAssociationLost',e)
    def test_wrong_service(self):
        for p in (self.a[0],self.b[0]):p['items'][0]['metadata']['labels']['osm.etsi.org/ns-id']='other'
        self.assertNotIn('F1AssociationLost',self.events());self.assertNotIn('NGAPAssociationLost',self.events())
    def test_amf_down(self):
        for p in (self.a[0],self.b[0]):
            b=p['items'][2];b['status']['conditions']=[{'type':'Ready','status':'False'}];b['status']['containerStatuses'][0].update(ready=False,state={'waiting':{'reason':'CrashLoopBackOff'}})
        self.t['amf']=None;e=self.events();self.assertEqual(e['AMFUnavailable']['status'],'firing');self.assertTrue(e['AMFUnavailable']['observations']['protected_state']);self.assertNotIn('NGAPAssociationLost',e)
    def test_node_unready(self):
        self.a[3]['items'][0]['status']['conditions'][0]['status']='False';self.b[3]['items'][0]['status']['conditions'][0]['status']='False';self.assertEqual(self.events(),{})
    def test_bad_scope_no_io(self):
        self.state['context']['namespace']='other'
        with patch.object(m,'KubernetesReader') as r:
            self.assertEqual(m.collect_shadow({},self.state)['status'],'OUT_OF_SCOPE');r.assert_not_called()
    def test_stale(self):self.assertEqual(m.assess(self.state,self.a,self.b,self.t,T,T+2,now=T+60)['candidate_events'],[])
    def test_no_execution(self):self.assertFalse(self.run_report()['execution_allowed']);self.assertEqual(self.run_report()['recovery_executor'],'DISABLED')
    def test_inventory_drift(self):
        self.b[1]['items'][0]['metadata']['uid']='other';self.assertNotIn('F1AssociationLost',self.events())

if __name__=='__main__':unittest.main()
