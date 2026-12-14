"""Offline contracts; never launches a cluster."""
import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import r41_five_native_f1 as r
import test_native_du_contract as du
from scripts.assurance import l3_r41_five_f1_path as rule
from scripts.assurance import l3_r41_five_recovery as five, l3_r41_3a_container_evidence as containers, l3_r41_five_safety as safety
from scripts.assurance.engine import Engine
from scripts.assurance.store import Store
from scripts.assurance.catalog import load_catalog

class Contract(unittest.TestCase):
    def test_socket_ports(self):
        self.assertEqual(r.socket_ports('ENDPT SOCK LPORT UID\nx y 38472 0\n'),[38472])
        with self.assertRaises(RuntimeError):r.socket_ports('invalid')
    def test_positive_mismatch(self):
        self.assertTrue(rule.target_mismatch(38473,38473,[38472]))
        for x in ((38472,38472,[38472]),(38473,38472,[38472]),(38473,38473,[38472,38473]),(38473,38473,[])):
            self.assertFalse(rule.target_mismatch(*x))
    def test_no_f1(self):
        self.assertTrue(r.no_f1([],[]))
        self.assertFalse(r.no_f1(None,[]))
        self.assertFalse(r.no_f1([({'remote_port':38473},3)],[]))
        self.assertFalse(r.no_f1([],[({'local_port':38472},3)]))
    def test_mapping_binding(self):
        c={'metadata':{'name':'cu','namespace':r.NS,'uid':'cu-uid'},'status':{'podIP':'10.1.0.2'}}
        s={'metadata':{'name':'srsran-cu','namespace':r.NS,'uid':'service-uid'},'spec':{'selector':{'app':'srsran-cu'},'clusterIP':'10.2.0.1','ports':[{'name':'f1c','port':38472,'targetPort':38473,'protocol':'SCTP'}]}}
        e={'items':[{'metadata':{'labels':{'kubernetes.io/service-name':'srsran-cu'},'ownerReferences':[{'kind':'Service','uid':'service-uid'}]},'ports':[{'name':'f1c','protocol':'SCTP','port':38473}],'endpoints':[{'conditions':{'ready':True},'targetRef':{'kind':'Pod',**c['metadata']},'addresses':['10.1.0.2']}]}]}
        self.assertEqual(r.mapping(s,e,c)['backend'],38473)
        e['items'][0]['endpoints'][0]['targetRef']['uid']='wrong'
        with self.assertRaises(RuntimeError):r.mapping(s,e,c)
    def test_actual_engine_path_and_rejections(self):
        T=du.T;p=du.pods();n=du.nodes()
        with tempfile.TemporaryDirectory() as d,patch.object(five,'NS',r.NS),patch.object(five,'TARGETS',r.common.ROLES),patch.object(containers,'NS',r.NS),patch.object(containers,'TARGETS',r.common.ROLES):
            j=Path(d)/'journal.sqlite';now=[T-60];eng=Engine(Store(j),load_catalog(),lambda:now[0]);eng.control('OBSERVE_ONLY',emergency_stop=False)
            for t in range(T-60,T+1,10):
                now[0]=t;eng.ingest({'alarm_type':'F1AssociationLost','cluster':'cluster','namespace':r.NS,'service':r.RAN,
                    'resource':'du-uid/f1c/cu-uid','node':'node','timestamp':t,'source':'isolated-f1-service-path',
                    'observations':{'resource_uid':'du-uid','f1_association':False,'pod_ready':False}})
            ev=five.current_evidence(p,p,n,n,T-10,T,T+1);snap=safety.read_snapshot(j)
            record={'du_uid':'du-uid','cu_uid':'cu-uid','target':38473,'backend':38473,'listeners':[38472],'attempt_frames':2,'first_at':T-60,'last_at':T,'samples':7,'association_absent':True}
            def review(x):return rule.review_path(snap,ev,x,now=T+1,cluster='cluster',service=r.RAN,core_service=r.CORE)
            a=review(record);self.assertEqual(a['f1_path_hypotheses'],1)
            self.assertEqual(a['decisions'][0]['candidate_cause'],'F1_SERVICE_TARGET_MISMATCH')
            self.assertEqual(a['decisions'][0]['protocol_status'],'UNKNOWN')
            self.assertFalse(a['decisions'][0]['safety_review']['execution_allowed'])
            for k,v in [('du_uid','wrong'),('cu_uid','wrong'),('target',38472),('backend',38472),('listeners',[38472,38473]),('attempt_frames',0),('first_at',T-59),('samples',6),('association_absent',False),('last_at',T-1)]:
                with self.subTest(k=k):self.assertEqual(review({**record,k:v})['f1_path_hypotheses'],0)
if __name__=='__main__':unittest.main()
