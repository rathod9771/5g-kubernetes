import copy,unittest,tempfile
from pathlib import Path
import r41_final_wire as w
import r41_final_approval as auth
T=1800000000
C='10.244.0.4';S='10.244.0.5'
def wire_rows(proto):
    port,ppid,prefix=(38472,62,'F1') if proto=='f1ap' else (38412,60,'NG')
    def row(n,src,dst,sp,dp,tag,chunk,**extras):
        d={k:'' for k in w.FIELDS};d.update({'frame.number':n,'frame.time_epoch':T+n,'ip.src':src,'ip.dst':dst,'sctp.srcport':sp,'sctp.dstport':dp,'sctp.verification_tag':tag,'sctp.chunk_type':chunk});d.update(extras);return '\t'.join(str(d[k]) for k in w.FIELDS)
    common={'sctp.data_payload_proto_id':ppid};tid={'f1ap.TransactionID':2} if proto=='f1ap' else {}
    return [row(1,C,S,49152,port,0,1,**{'sctp.init_initiate_tag':111}),row(2,S,C,port,49152,111,2,**{'sctp.initack_initiate_tag':222}),row(3,C,S,49152,port,222,0,**common,**tid,**{'sctp.data_tsn_raw':9,proto+'.'+prefix+'SetupRequest_element':1}),row(4,S,C,port,49152,111,0,**common,**tid,**{'sctp.data_tsn_raw':19,proto+'.'+prefix+'SetupFailure_element':1,proto+'.'+('radioNetwork' if proto=='f1ap' else 'misc'):17 if proto=='f1ap' else 4,proto+'.Cause':0 if proto=='f1ap' else 4,proto+'.TimeToWait':2})]
def change(rows,i,key,val):
    r=list(rows);a=r[i].split('\t');a[w.FIELDS.index(key)]=str(val);r[i]='\t'.join(a);return r
class Wire(unittest.TestCase):
    def decode(self,rows,proto='f1ap'):return w.decode(rows,proto,C,S,start=T,end=T+30)
    def test_f1_rejection(self):
        r=self.decode(wire_rows('f1ap'));self.assertEqual(r['status'],'WIRE_CORRELATED_SETUP_REJECTION');self.assertEqual(r['qualified_rejections'][0]['cause_value'],17);self.assertEqual(r['qualified_rejections'][0]['time_to_wait_seconds'],5)
    def test_native_receiver_state_rejection(self):
        rows=change(wire_rows('f1ap'),3,'f1ap.radioNetwork','')
        rows=change(rows,3,'f1ap.protocol',3)
        rows=change(rows,3,'f1ap.Cause',2)
        r=self.decode(rows);self.assertTrue(w.expected_rejection('f1ap',r))
        self.assertEqual(r['qualified_rejections'][0]['cause_label'],'message-not-compatible-with-receiver-state')
        self.assertFalse(w.expected_rejection('ngap',r))
        self.assertFalse(w.expected_rejection('f1ap',self.decode(change(rows,3,'sctp.verification_tag',999))))
        self.assertFalse(w.expected_rejection('f1ap',self.decode(change(rows,3,'f1ap.protocol',4))))
    def test_ng_rejection(self):self.assertEqual(self.decode(wire_rows('ngap'),'ngap')['qualified_rejections'][0]['cause_label'],'unknown-plmn-or-snpn')
    def test_wrong_tag_tid_ppid_or_cause(self):
        for k,v in [('sctp.verification_tag',333),('f1ap.TransactionID',3),('sctp.data_payload_proto_id',60),('f1ap.radioNetwork',255),('f1ap.misc',4)]:
            with self.subTest(k=k):self.assertFalse(self.decode(change(wire_rows('f1ap'),3,k,v))['qualified_rejections'])
    def test_distinct_initack_field_required(self):
        rows=wire_rows('f1ap')
        wrong=change(change(rows,1,'sctp.initack_initiate_tag',''),1,'sctp.init_initiate_tag',222)
        self.assertFalse(self.decode(wrong)['qualified_rejections'])
        self.assertFalse(self.decode(change(rows,1,'sctp.init_initiate_tag',222))['qualified_rejections'])
    def test_cause_choice_mismatch(self):
        self.assertFalse(self.decode(change(wire_rows('f1ap'),3,'f1ap.Cause',2))['qualified_rejections'])
    def test_missing_decoded_request(self):
        self.assertFalse(self.decode(change(wire_rows('f1ap'),2,'f1ap.F1SetupRequest_element',''))['qualified_rejections'])
    def test_missing_handshake(self):self.assertFalse(self.decode(wire_rows('f1ap')[2:])['qualified_rejections'])
    def test_success_conflict(self):
        a=wire_rows('f1ap');b=change(a,3,'f1ap.F1SetupFailure_element','');b=change(b,3,'f1ap.F1SetupResponse_element',1);self.assertFalse(self.decode(a+[b[-1]])['qualified_rejections'])
    def test_duplicate_dedup(self):
        a=wire_rows('f1ap');self.assertEqual(len(self.decode(a+a)['qualified_rejections']),1)
    def test_wrong_peer(self):self.assertFalse(self.decode(change(wire_rows('f1ap'),3,'ip.src','10.244.0.9'))['qualified_rejections'])
    def test_out_of_order(self):self.assertFalse(self.decode(change(wire_rows('f1ap'),3,'frame.time_epoch',T+2.5))['qualified_rejections'])
    def test_wait_unknown(self):self.assertFalse(self.decode(change(wire_rows('f1ap'),3,'f1ap.TimeToWait',9))['qualified_rejections'])
class Approval(unittest.TestCase):
    def test_one_shot_binding_cooldown_and_ambiguity(self):
        p={k:k+'-value' for k in auth.FIELDS-{'before','after'}};p.update(service='r41-isolated-ran',scenario='du_failure',cause='DU_CRASH_LOOP',recommendation='INVESTIGATE_DU_CRASH_LOOP',operation='RESTORE_ISOLATED_DU_COMMAND',before=['srsdu','-c','/r41-deliberate-missing-config.yaml'],after=['bash','/mnt/srsran/du-init.sh'],source_sha='a'*40)
        key=b'x'*32
        with tempfile.TemporaryDirectory() as t:
            l=auth.Ledger(Path(t)/'claims.sqlite',key);a=auth.sign(p,key,now=T,nonce='n1')
            for approval,current,now,iso,stop in [({**a,'mac':'x'},p,T+1,True,False),(a,{**p,'target_uid':'wrong'},T+1,True,False),(a,p,T+121,True,False),(a,p,T+1,False,False),(a,p,T+1,True,True)]:
                with self.assertRaises(PermissionError):l.claim(p,approval,current,now=now,isolated=iso,emergency_stop=stop)
            self.assertEqual(l.status(a),'NOT_CLAIMED');self.assertEqual(l.claim(p,a,p,now=T+1,isolated=True,emergency_stop=False),auth.digest(p))
            with self.assertRaises(PermissionError):l.claim(p,a,p,now=T+2,isolated=True,emergency_stop=False)
            l.transition(a,p,'EXECUTING','APPLIED');l.transition(a,p,'APPLIED','VERIFIED');self.assertEqual(l.status(a),'VERIFIED')
            q={**p,'incident_id':'other'};b=auth.sign(q,key,now=T+3,nonce='n2')
            with self.assertRaises(PermissionError):l.claim(q,b,q,now=T+3,isolated=True,emergency_stop=False)
            q={**q,'scenario':'amf_unavailable'}
            with self.assertRaises(PermissionError):auth.sign(q,key,now=T,nonce='n3')

class AmfRestart(unittest.TestCase):
    def test_fault_script_restart_safe(self):
        import subprocess
        from r41_final_acceptance import amf_fault_script
        original='set -euo pipefail\nip tuntap add dev ogstun mode tun\nip addr add 10.45.0.1/16 dev ogstun\nfor nf in nrf amf; do\n  /opt/open5gs/bin/open5gs-${nf}d -c /tmp/core-config/$nf.yaml > /tmp/stage4k-log/$nf.log 2>&1 &\ndone\nwait -n\n'
        fixed=amf_fault_script(original)
        subprocess.run(['bash','-n'],input=fixed,text=True,check=True)
        self.assertIn('ip addr replace 10.45.0.1/16 dev ogstun',fixed)
        self.assertIn('if ip link show dev ogstun',fixed)
        self.assertIn('tee /dev/termination-log',fixed)
        with self.assertRaises(RuntimeError):amf_fault_script(original.replace('ip addr add','ip addr replace'))
    def test_termination_binding(self):
        from r41_final_acceptance import amf_exit_marker
        p={'metadata':{},'status':{'conditions':[{'type':'Ready','status':'False'}],'containerStatuses':[{'name':'qualification-core','ready':False,'state':{'waiting':{'reason':'CrashLoopBackOff'}},'lastState':{'terminated':{'reason':'Error','exitCode':1,'message':'R41_AMF_NATIVE_EXIT=1\n'}}}]}}
        self.assertEqual(amf_exit_marker(p),1)
        for key,value in [('message',''),('message','R41_AMF_NATIVE_EXIT=2'),('reason','OOMKilled'),('exitCode',0)]:
            q=copy.deepcopy(p);q['status']['containerStatuses'][0]['lastState']['terminated'][key]=value
            self.assertIsNone(amf_exit_marker(q))
        q=copy.deepcopy(p);q['status']['containerStatuses'][0]['state']={'running':{}}
        self.assertIsNone(amf_exit_marker(q))
if __name__=='__main__':unittest.main()
