"""Synthetic admission regressions; these are not runtime protocol results."""
import sys
from pathlib import Path
import unittest,copy
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts/layer3'))
from runtime_protocol_evidence import assess,verify_interfaces

class Admission(unittest.TestCase):
    def setUp(self):
        self.r={'decoded_protocol_metadata':[
            {'ngap.procedureCode':'21','ngap.successfulOutcome_element':'1'},
            {'f1ap.procedureCode':'1','f1ap.successfulOutcome_element':'1'},
            {'nr-rrc.rrcSetup_element':'1,1'},{'nr-rrc.rrcSetupComplete_element':'1'},
            {'nas-5gs.mm.message_type':'0x41','ngap.procedureCode':'15'},
            {'nas-5gs.mm.message_type':'0x56','ngap.procedureCode':'4'},
            {'nas-5gs.mm.message_type':'0x57','ngap.procedureCode':'46'},
            {'nas-5gs.mm.message_type':'0x5d'},
            {'pfcp.msg_type':'50'},{'pfcp.msg_type':'51','pfcp.cause':'1'}],
            'logs':{'amf':['PROTOCOL_EVENT: Registration complete'],
                    'ue':['PROTOCOL_EVENT: Registration accept','PROTOCOL_EVENT: PDU session establishment accept']},
            'process_exits':{'ping_up':0,'ping_down':0,'ue':0}}
        for a,b in [('10.77.0.1','10.77.0.2'),('10.77.0.2','10.77.0.1')]:
            for i in ['0','8']:
                self.r['decoded_protocol_metadata'] += [{'ip.src':a+',10.45.0.2','ip.dst':b+',10.45.0.1','gtp.message':'0xff','icmp.type':i}]*3
    def check(self):return assess(self.r,user_plane_interface_verified=True)
    def test_complete_composite_admitted(self):self.assertTrue(self.check()['all_required_protocol_evidence'])
    def test_registration_alone_not_authentication_evidence(self):
        self.r['decoded_protocol_metadata']=[r for r in self.r['decoded_protocol_metadata'] if r.get('nas-5gs.mm.message_type')!='0x57']
        self.assertNotEqual(self.check()['stages']['NAS authentication'],'PASS')
    def test_pfcp_association_is_not_a_session(self):
        for r in self.r['decoded_protocol_metadata']:
            if r.get('pfcp.msg_type') in ['50','51']:r['pfcp.msg_type']=str(int(r['pfcp.msg_type'])-45)
        self.assertNotEqual(self.check()['stages']['PFCP session'],'PASS')
    def test_rejected_pfcp_not_admitted(self):
        for r in self.r['decoded_protocol_metadata']:
            if r.get('pfcp.cause'):r['pfcp.cause']='64'
        self.assertFalse(self.check()['all_required_protocol_evidence'])
    def test_ping_exit_without_gtpu_is_insufficient(self):
        self.r['decoded_protocol_metadata']=[r for r in self.r['decoded_protocol_metadata'] if not r.get('gtp.message')]
        self.assertNotEqual(self.check()['stages']['Bidirectional GTP-U'],'PASS')
    def test_only_one_direction_rejected(self):
        self.r['decoded_protocol_metadata']=[r for r in self.r['decoded_protocol_metadata'] if not r.get('ip.src','').startswith('10.77.0.2')]
        self.assertNotEqual(self.check()['stages']['Bidirectional GTP-U'],'PASS')
    def test_no_shortcut_admission_without_namespace_interface_check(self):
        self.assertFalse(assess(self.r)['all_required_protocol_evidence'])
    def test_unexecuted_ping_not_pass(self):
        del self.r['process_exits']['ping_down'];self.assertFalse(self.check()['all_required_protocol_evidence'])
    def test_invalid_state_text_not_positive_marker(self):
        self.r['logs']['amf']=['PROTOCOL_EVENT: Registration complete in INVALID-STATE'];self.assertFalse(self.check()['all_required_protocol_evidence'])
    def test_encrypted_payload_not_invented(self):
        self.assertIn('not decoded',self.check()['security_evidence'])
    def test_forced_cleanup_visible(self):
        self.r['process_exits']['ue']=-9;self.assertEqual(self.check()['cleanup'],'FORCED_TERMINATION_RECORDED')
    def test_interface_validation_rejects_ip_shortcut(self):
        e={'parent':[{'ifname':'lo','addr_info':[{'local':'127.0.0.1'}]},
             {'ifname':'l3-core','addr_info':[{'local':'10.77.0.1'}]},
             {'ifname':'oaitun_ue1','addr_info':[{'local':'10.45.0.2'}]}],
             'upf_namespace':'net:[12345]'}
        self.assertTrue(verify_interfaces(e))
        e['parent'][0]['addr_info'].append({'local':'10.45.0.1'})
        self.assertFalse(verify_interfaces(e))
    def test_unexpected_host_interface_rejected(self):
        self.assertFalse(verify_interfaces({'parent':[{'ifname':'eth0'}],'upf_namespace':'net:[12345]'}))
    def test_does_not_mutate_input(self):
        before=copy.deepcopy(self.r);self.check();self.assertEqual(self.r,before)
    def test_new_address_requires_pfcp_binding(self):
        e={'expected_ue_address':'10.45.0.3','pfcp_allocations':['10.45.0.3'],
           'parent':[{'ifname':'lo','addr_info':[]},{'ifname':'l3-core','addr_info':[{'local':'10.77.0.1'}]},
                     {'ifname':'oaitun_ue1','addr_info':[{'local':'10.45.0.3'}]}],
           'upf_namespace':'net:[12345]'}
        self.assertTrue(verify_interfaces(e))
        e['pfcp_allocations']=['10.45.0.2'];self.assertFalse(verify_interfaces(e))
    def test_unreviewed_new_address_rejected(self):
        self.assertFalse(verify_interfaces({'parent':[{'ifname':'lo'},{'ifname':'l3-core'},{'ifname':'oaitun_ue1'}],
                                          'expected_ue_address':'192.0.2.2','pfcp_allocations':['192.0.2.2']}))
    def test_running_process_is_not_normal_cleanup(self):
        self.r['process_exits']['ue']=None;self.assertEqual(self.check()['cleanup'],'INCOMPLETE')
    def test_missing_exits_are_incomplete(self):
        self.r['process_exits']={};self.assertEqual(self.check()['cleanup'],'INCOMPLETE')
if __name__=='__main__':unittest.main()
