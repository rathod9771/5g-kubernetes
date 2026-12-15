import copy
import json
import unittest
from scripts.assurance import l3_r41_3b1b_conntrack as m
from test_l3_r41_3b1a_path_diagnostics import docs, VIP
from test_l3_r41_3b_transport_evidence import pods,tables,H,row,IP,T

GOOD=f'ipv4 2 sctp 132 123 ESTABLISHED src={IP["du"]} dst={VIP} sport=40000 dport=38472 src={IP["cu"]} dst={IP["du"]} sport=38472 dport=40000 [ASSURED] mark=0 use=1\n'
class ConntrackTests(unittest.TestCase):
    def setUp(self):
        self.p=pods()
        for p in self.p['items']:p['spec']['nodeName']='dell'
        self.s,self.e=docs(self.p);self.t=tables();self.t['du']=H+row(40000,38472,IP['du'],VIP)
    def result(self,first=GOOD,second=GOOD,hostname='dell',origin='OFFLINE_UNTRUSTED'):
        a=(self.p,self.s,self.e,self.t,self.p,self.s,self.e)
        return m.evaluate([(*a,T,T+2),(*a,T+12,T+14)],[(first,'CONNTRACK_READ_COMPLETE'),(second,'CONNTRACK_READ_COMPLETE')],now=T+15,hostname=hostname,origin=origin)
    def f1(self,*a,**k):return self.result(*a,**k)['paths'][0]
    def test_match(self):self.assertEqual(self.f1()['nat_status'],'CONNTRACK_DNAT_TUPLE_MATCH_OBSERVED_TWICE')
    def test_offline_not_verified(self):self.assertFalse(self.f1()['nat_mapping_verified_in_sampled_conntrack'])
    def test_live_label(self):self.assertTrue(self.f1(origin='LOCAL_READ_ONLY_COLLECTION')['nat_mapping_verified_in_sampled_conntrack'])
    def test_no_row(self):self.assertEqual(self.f1('', '')['conntrack_samples'],['ORIGINAL_TUPLE_NOT_OBSERVED']*2)
    def test_missing(self):self.assertEqual(self.f1(None,None)['conntrack_samples'],['CONNTRACK_NOT_OBSERVABLE']*2)
    def test_wrong_backend(self):self.assertEqual(self.f1(GOOD.replace('src='+IP['cu'],'src=10.1.0.99'))['conntrack_samples'][0],'REPLY_TUPLE_MISMATCH')
    def test_wrong_port(self):self.assertEqual(self.f1(GOOD.replace('sport=38472','sport=38473'))['conntrack_samples'][0],'REPLY_TUPLE_MISMATCH')
    def test_non_established(self):self.assertEqual(self.f1(GOOD.replace('ESTABLISHED','COOKIE_WAIT'))['conntrack_samples'][0],'STATE_OR_REPLY_NOT_QUALIFIED')
    def test_unassured(self):self.assertEqual(self.f1(GOOD.replace('[ASSURED]','[UNREPLIED]'))['conntrack_samples'][0],'STATE_OR_REPLY_NOT_QUALIFIED')
    def test_duplicate(self):self.assertEqual(self.f1(GOOD+GOOD)['conntrack_samples'][0],'AMBIGUOUS_ORIGINAL_TUPLE')
    def test_one_snapshot(self):self.assertEqual(self.f1(GOOD,'')['nat_status'],'NAT_MAPPING_NOT_QUALIFIED')
    def test_wrong_node(self):self.assertEqual(self.f1(hostname='other')['conntrack_samples'],['LOCAL_NODE_BINDING_UNQUALIFIED']*2)
    def test_direct(self):self.t=tables();self.assertEqual(self.f1()['conntrack_samples'],['NO_UNIQUE_SERVICE_TUPLE']*2)
    def test_unknown_service(self):self.t['du']=H+row(40000,38472,IP['du'],'10.96.0.99');self.assertEqual(self.f1()['nat_status'],'NAT_MAPPING_NOT_QUALIFIED')
    def test_privacy(self):r=json.dumps(self.result());self.assertNotIn(VIP,r);self.assertNotIn(IP['du'],r);self.assertNotIn('40000',r)
    def test_safety(self):r=self.result();self.assertEqual(r['recovery_executor'],'DISABLED');self.assertEqual(r['kubernetes_mutations'],0);self.assertEqual(r['authenticated_protocol_failures'],0)
    def test_malformed(self):self.assertIsNone(m.parse_conntrack(GOOD.replace('sport=40000','sport=0')))
    def test_no_extended_header(self):self.assertEqual(m.parse_conntrack(GOOD.removeprefix('ipv4 2 ')),m.parse_conntrack(GOOD))
    def test_limit(self):self.assertIsNone(m.parse_conntrack('x'*(m.LIMIT+1)))
    def test_fixed_command(self):self.assertEqual(m.COMMAND,['/usr/bin/sudo','-n','/usr/sbin/conntrack','-L','-f','ipv4','-p','sctp','-o','extended'])
    def test_protocol_still_unknown(self):self.assertEqual(self.f1()['protocol_status'],'NOT_OBSERVABLE')
