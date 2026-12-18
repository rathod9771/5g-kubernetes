import copy,json,tempfile,unittest
from pathlib import Path
from scripts.assurance import l3_r41_five_native_review as m,l3_r41_five_native_acceptance as a,l3_r41_five_recovery as five
from scripts.assurance.engine import Engine
from scripts.assurance.store import Store
from scripts.assurance.catalog import load_catalog
from test_l3_r41_five_recovery import ev,T
from test_l3_r41_five_safety import fixture
SCOPE=dict(now=T+1,cluster='cluster',service='ran',core_service='core')

class Integration(unittest.TestCase):
    def test_receipts(self):self.assertEqual(a.verify(json.loads(a.FILE.read_text()))['native_scenario_count'],5)
    def test_receipt_tamper(self):
        b=json.loads(a.FILE.read_text());b['du']['raw_json']+=' '
        with self.assertRaises(ValueError):a.verify(b)
    def test_receipt_missing(self):
        b=json.loads(a.FILE.read_text());del b['amf']
        with self.assertRaises(ValueError):a.verify(b)
    def test_cu_crash_rule(self):
        facts={'pod_ready':False,'node_ready':True,'process_exit_observed':True,'container_waiting_reason':'CrashLoopBackOff'}
        self.assertEqual(m.review(fixture('cu_failure'),ev('cu',**facts),**SCOPE)['decisions'][0]['candidate_cause'],'CU_CRASH_LOOP')
        self.assertEqual(five.fixture_case('cu_failure',{**facts,'container_terminated_reason':'OOMKilled'})['candidate_cause'],'CU_OOMKILLED')
    def test_no_records(self):
        for scenario in ('f1_loss','ngap_loss','amf_unavailable'):
            x=m.review(fixture(scenario),{},**SCOPE)
            self.assertEqual(x['decisions'][0]['candidate_cause'],'UNKNOWN');self.assertFalse(x['execution_allowed'])
    def test_unknown_record_scope(self):
        with self.assertRaises(ValueError):m.review(fixture(),{}, {'other':{}},**SCOPE)
    def check_native(self,scenario):
        client,server,interface,assoc={'f1_loss':('du','cu','f1c','f1_association'),'ngap_loss':('cu','amf','n2','ngap_association'),'amf_unavailable':('amf','cu',None,'ngap_association')}[scenario]
        e={**ev(client,pod_ready=False,node_ready=True,process_exit_observed=True,container_waiting_reason='CrashLoopBackOff'),**ev(server,pod_ready=True,node_ready=True)}
        e[client]['termination_qualified']=True;uid=e[client]['uid'];peer=e[server]['uid']
        resource=uid+'/'+interface+'/'+peer if interface else e[client]['name']
        with tempfile.TemporaryDirectory() as d:
            j=Path(d)/'j.sqlite';now=[T-60];en=Engine(Store(j),load_catalog(),lambda:now[0]);en.control('OBSERVE_ONLY',emergency_stop=False)
            for at in range(T-60,T+1,10):
                now[0]=at;en.ingest({'alarm_type':five.FAMILIES[scenario],'cluster':'cluster','namespace':five.NS,'service':e[client]['service'],'node':'node','resource':resource,'timestamp':at,'source':'isolated-test','observations':{'resource_uid':uid,'pod_ready':False,assoc:False,'protected_state':scenario=='amf_unavailable'}})
            snap=m.safety.read_snapshot(j)
            r={client+'_uid':uid,server+'_uid':peer,'first_at':T-60,'last_at':T,'samples':7}
            if interface:
                port=38472 if scenario=='f1_loss' else 38412;r.update(target=port+1,backend=port+1,listeners=[port],attempt_frames=4,association_absent=True)
            else:r.update(ngap_absent=True,amf_unready=True)
            result=m.review(snap,e,{scenario:r},**SCOPE);self.assertEqual(result['native_record_hypotheses'][scenario],1)
            decision=result['decisions'][0];self.assertEqual(decision['candidate_cause'],{'f1_loss':'F1_SERVICE_TARGET_MISMATCH','ngap_loss':'NGAP_SERVICE_TARGET_MISMATCH','amf_unavailable':'AMF_PROCESS_UNAVAILABLE'}[scenario]);self.assertFalse(decision['safety_review']['execution_allowed']);self.assertFalse(result['current_dell_incident_qualified'])
            for key,value in [(client+'_uid','wrong'),(server+'_uid','wrong'),('last_at',T-1),('samples',6)]:
                self.assertEqual(m.review(snap,e,{scenario:{**r,key:value}},**SCOPE)['native_record_hypotheses'][scenario],0)
            bad=copy.deepcopy(snap);bad['governance']['emergency_stop']=True
            self.assertEqual(m.review(bad,e,{scenario:r},**SCOPE)['native_record_hypotheses'][scenario],0)
    def test_f1(self):self.check_native('f1_loss')
    def test_ngap(self):self.check_native('ngap_loss')
    def test_amf(self):self.check_native('amf_unavailable')
if __name__=='__main__':unittest.main()
