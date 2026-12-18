import copy
import json
import subprocess
import unittest
from unittest.mock import patch
from scripts.assurance import l3_r41_3b_transport_evidence as m
from test_l3_r41_3a_container_evidence import fixture, T, c

H='ASSOC SOCK STY SST ST HBKT ASSOC-ID TX_QUEUE RX_QUEUE UID INODE LPORT RPORT LADDRS <-> RADDRS HBINT\n'
IP={'cu':'10.1.0.10','du':'10.1.0.11','amf':'10.1.0.12'}
def row(lp,rp,src,dst,state=3):return f'0 0 1 1 {state} 0 10 0 0 100 200 {lp} {rp} {src} <-> {dst} 300\n'
def tables(state=3):
    return {'cu':H+row(38472,40000,IP['cu'],IP['du'],state)+row(40001,38412,IP['cu'],IP['amf'],state),
            'du':H+row(40000,38472,IP['du'],IP['cu'],state),
            'amf':H+row(38412,40001,IP['amf'],IP['cu'],state)}
def pods():
    p=fixture()
    for role,x in zip(m.ROLES,p['items']):x['status']['podIP']=IP[role]
    return p
class TransportTests(unittest.TestCase):
    def setUp(self):self.a=pods();self.b=pods();self.x=tables();self.y=tables()
    def report(self,now=T+15):return m.evaluate([(self.a,self.x,self.a,T,T+2),(self.b,self.y,self.b,T+12,T+14)],now=now)
    def f1(self):return self.report()['paths'][0]
    def test_both_paths(self):self.assertTrue(all(x['transport_status']=='TRANSPORT_ESTABLISHED_IN_BOTH_SNAPSHOTS' for x in self.report()['paths']))
    def test_protocol_not_authenticated(self):
        for x in self.report()['paths']:self.assertFalse(x['protocol_failure_confirmed']);self.assertFalse(x['root_cause_confirmed']);self.assertTrue(x['protocol_status'].startswith('NOT_OBSERVABLE'))
    def test_transition(self):self.y={k:H for k in m.ROLES};self.assertEqual(self.f1()['transport_status'],'TRANSPORT_CHANGE_OBSERVED')
    def test_absence_not_failure(self):self.x=self.y={k:H for k in m.ROLES};self.assertEqual(self.f1()['transport_status'],'DIRECT_PATH_NOT_OBSERVED');self.assertEqual(self.f1()['cause_candidates'],[])
    def test_non_established(self):self.x=self.y=tables(2);self.assertEqual(self.f1()['transport_status'],'NON_ESTABLISHED_TRANSPORT_OBSERVED')
    def test_state_conflict(self):self.y['du']=tables(2)['du'];self.assertEqual(self.f1()['second_snapshot'],'CONFLICTING_ASSOCIATION_STATES')
    def test_one_side(self):self.y['du']=H;self.assertEqual(self.f1()['second_snapshot'],'AMBIGUOUS_OR_ONE_SIDED_PEER_ROWS')
    def test_wrong_peer(self):self.y['du']=H+row(40000,38472,IP['du'],'10.1.0.99');self.assertEqual(self.f1()['second_snapshot'],'ALTERNATE_OR_UNBOUND_PATH_PRESENT')
    def test_service_address(self):self.y['du']=H+row(40000,38472,IP['du'],'10.96.0.12');self.assertEqual(self.f1()['cause_candidates'],[])
    def test_wrong_port_tuple(self):self.y['du']=H+row(40002,38472,IP['du'],IP['cu']);self.assertEqual(self.f1()['second_snapshot'],'AMBIGUOUS_OR_ONE_SIDED_PEER_ROWS')
    def test_duplicate_row(self):self.y['du']+=row(40000,38472,IP['du'],IP['cu']);self.assertEqual(self.f1()['second_snapshot'],'AMBIGUOUS_OR_ONE_SIDED_PEER_ROWS')
    def test_unavailable(self):self.y['du']=None;self.assertFalse(self.report()['table_collection_complete']);self.assertEqual(self.f1()['cause_candidates'],[])
    def test_malformed(self):self.y['du']=H+'invalid\n';self.assertFalse(self.report()['table_collection_complete'])
    def test_trailing_bad_address(self):self.y['du']=H+row(40000,38472,IP['du'],IP['cu']+' garbage');self.assertFalse(self.report()['table_collection_complete'])
    def test_markers(self):self.y['du']=H+row(40000,38472,'*'+IP['du'],'*'+IP['cu']);self.assertEqual(self.f1()['transport_status'],'TRANSPORT_ESTABLISHED_IN_BOTH_SNAPSHOTS')
    def test_uid_drift(self):self.b['items'][0]['metadata']['uid']='changed';self.assertRaises(ValueError,self.report)
    def test_restart_drift(self):c(self.b)['restartCount']+=1;self.assertRaises(ValueError,self.report)
    def test_ip_drift(self):self.b['items'][0]['status']['podIP']='10.1.0.99';self.assertRaises(ValueError,self.report)
    def test_image_drift(self):c(self.b)['imageID']='other';self.assertRaises(ValueError,self.report)
    def test_host_network(self):self.b['items'][0]['spec']['hostNetwork']=True;self.assertRaises(ValueError,self.report)
    def test_duplicate_ip(self):self.b['items'][0]['status']['podIP']=IP['du'];self.assertRaises(ValueError,self.report)
    def test_stale(self):self.assertRaises(ValueError,self.report,T+60)
    def test_identity_bracket(self):self.b['items'][0]['metadata']['uid']='new';self.assertRaises(ValueError,m.evaluate,[(self.a,self.x,self.b,T,T+2),(self.b,self.y,self.b,T+12,T+14)],now=T+15)
    def test_privacy(self):raw=json.dumps(self.report());self.assertNotIn('private',raw);self.assertNotIn(m.NS,raw);self.assertNotIn('10.1.0.',raw)
    def test_safety(self):r=self.report();self.assertEqual(r['input_origin'],'OFFLINE_UNTRUSTED');self.assertEqual(r['recovery_executor'],'DISABLED');self.assertEqual(r['journal_writes'],0);self.assertEqual(r['kubernetes_mutations'],0)
    def test_fixed_command(self):
        with patch.object(m.subprocess,'run',return_value=subprocess.CompletedProcess([],0,H.encode())) as run:
            self.assertEqual(m.read_table({'OSM_KUBECONFIG_PATH':'/test/config'},'cu',m.TARGETS['cu'][0]+'abc'),H)
            cmd=run.call_args.args[0];self.assertEqual(cmd[-3:],['--','cat','/proc/net/sctp/assocs']);self.assertIn(m.EXPECTED_CONTEXT,cmd);self.assertIn('/test/config',cmd)
    def test_invalid_name(self):
        with patch.object(m.subprocess,'run') as run:self.assertRaises(ValueError,m.read_table,{},'cu','bad;command');run.assert_not_called()
    def test_timeout(self):
        with patch.object(m.subprocess,'run',side_effect=subprocess.TimeoutExpired([],8)):self.assertIsNone(m.read_table({'OSM_KUBECONFIG_PATH':'/test/config'},'cu',m.TARGETS['cu'][0]+'abc'))
