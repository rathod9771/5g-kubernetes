import copy
import json
import unittest
from scripts.assurance import l3_r41_3b1_path_diagnostics as m
from test_l3_r41_3b_transport_evidence import pods, tables, H, row, IP, T

VIP='10.96.0.10'
def docs(p):
    cu=p['items'][0]; cu['metadata']['labels']={'app':'cu'}
    meta={'name':'cu-svc','namespace':m.NS,'uid':'svc-private'}
    s={'kind':'ServiceList','items':[{'metadata':meta,'spec':{'clusterIP':VIP,'selector':{'app':'cu'},'ports':[{'port':38472,'protocol':'SCTP','targetPort':38472,'name':'f1'}]}}]}
    e={'kind':'EndpointsList','items':[{'metadata':dict(meta,uid='ep-private'),'subsets':[{'addresses':[{'ip':IP['cu'],'targetRef':{'kind':'Pod','name':cu['metadata']['name'],'namespace':m.NS,'uid':cu['metadata']['uid']}}],'ports':[{'port':38472,'name':'f1','protocol':'SCTP'}]}]}]}
    return s,e

class PathTests(unittest.TestCase):
    def setUp(self):
        self.p=pods();self.s,self.e=docs(self.p);self.t=tables();self.t['du']=H+row(40000,38472,IP['du'],VIP)
    def report(self):
        a=(self.p,self.s,self.e,self.t,self.p,self.s,self.e)
        return m.evaluate([(*a,T,T+2),(*a,T+12,T+14)],now=T+15)
    def f1(self):return self.report()['paths'][0]
    def test_alias(self):self.assertEqual(self.f1()['transport_status'],'SERVICE_PATH_HYPOTHESIS_ONLY');self.assertFalse(self.f1()['nat_mapping_verified'])
    def test_direct(self):self.t=tables();self.assertEqual(self.f1()['transport_status'],'DIRECT_TRANSPORT_ROWS_OBSERVED_TWICE')
    def test_wrong_uid(self):self.e['items'][0]['subsets'][0]['addresses'][0]['targetRef']['uid']='other';self.assertEqual(self.f1()['transport_status'],'INCONCLUSIVE_TRANSPORT_EVIDENCE')
    def test_wrong_port(self):self.e['items'][0]['subsets'][0]['ports'][0]['port']=38473;self.assertEqual(self.f1()['first']['qualified_service_alias_count'],0)
    def test_multi_backend(self):self.e['items'][0]['subsets'][0]['addresses'].append({'ip':IP['du']});self.assertEqual(self.f1()['first']['qualified_service_alias_count'],0)
    def test_unready(self):self.e['items'][0]['subsets'][0]['notReadyAddresses']=[{'ip':IP['du']}];self.assertEqual(self.f1()['first']['qualified_service_alias_count'],0)
    def test_wrong_selector(self):self.s['items'][0]['spec']['selector']={'app':'bad'};self.assertEqual(self.f1()['first']['qualified_service_alias_count'],0)
    def test_wrong_protocol(self):self.s['items'][0]['spec']['ports'][0]['protocol']='TCP';self.assertEqual(self.f1()['first']['qualified_service_alias_count'],0)
    def test_extra_row(self):self.t['du']+=row(40001,38472,IP['du'],VIP);self.assertEqual(self.f1()['transport_status'],'INCONCLUSIVE_TRANSPORT_EVIDENCE')
    def test_wrong_reciprocal_port(self):self.t['du']=H+row(40002,38472,IP['du'],VIP);self.assertEqual(self.f1()['transport_status'],'INCONCLUSIVE_TRANSPORT_EVIDENCE')
    def test_unknown(self):self.t['du']=H+row(40000,38472,IP['du'],'192.0.2.7');self.assertIn('UNBOUND_ADDRESS',self.f1()['first']['endpoints']['du']['address_patterns'][0]['remote'])
    def test_loopback(self):self.t['du']=H+row(40000,38472,'127.0.0.1',VIP);self.assertIn('LOOPBACK',self.f1()['first']['endpoints']['du']['address_patterns'][0]['local'])
    def test_secondary(self):self.p['items'][0]['status']['podIPs']=[{'ip':IP['cu']},{'ip':'2001:db8::1'}];self.t['du']=H+row(40000,38472,IP['du'],'2001:db8::1');self.assertIn('EXPECTED_SECONDARY_POD_IP',self.f1()['first']['endpoints']['du']['address_patterns'][0]['remote'])
    def test_partial(self):self.s['metadata']={'continue':'token'};self.assertRaises(ValueError,self.report)
    def test_drift(self):s=copy.deepcopy(self.s);s['items'][0]['metadata']['uid']='replacement';a=(self.p,self.s,self.e,self.t,self.p,s,self.e);self.assertRaises(ValueError,m.evaluate,[(*a,T,T+2),(*a,T+12,T+14)],now=T+15)
    def test_privacy(self):r=json.dumps(self.report());self.assertNotIn(VIP,r);self.assertNotIn('private',r);self.assertNotIn(m.NS,r)
    def test_missing_table(self):self.t['du']=None;self.assertFalse(self.report()['table_collection_complete'])
    def test_safety(self):r=self.report();self.assertEqual(r['recovery_executor'],'DISABLED');self.assertEqual(r['authenticated_protocol_failures'],0);self.assertEqual(r['journal_writes'],0)
    def test_cross_namespace(self):self.e['items'][0]['metadata']['namespace']='other';self.assertRaises(ValueError,self.report)
    def test_state(self):self.t['du']=H+row(40000,38472,IP['du'],VIP,2);self.assertEqual(self.f1()['transport_status'],'INCONCLUSIVE_TRANSPORT_EVIDENCE')
