"""Offline contracts; never launches a cluster."""
import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import r41_five_native_ngap as r
import test_native_cu_contract as cu
from scripts.assurance import l3_r41_five_ngap_path as rule
from scripts.assurance import l3_r41_five_recovery as five, l3_r41_3a_container_evidence as containers, l3_r41_five_safety as safety
from scripts.assurance.engine import Engine
from scripts.assurance.store import Store
from scripts.assurance.catalog import load_catalog

class Contract(unittest.TestCase):
    def test_socket_ports(self):
        self.assertEqual(r.socket_ports('ENDPT SOCK LPORT UID\nx y 38412 0\n'),[38412])
        with self.assertRaises(RuntimeError):r.socket_ports('invalid')
    def test_positive_mismatch(self):
        self.assertTrue(rule.target_mismatch(38413,38413,[38412]))
        for x in ((38412,38412,[38412]),(38413,38412,[38412]),(38413,38413,[38412,38413]),(38413,38413,[])):
            self.assertFalse(rule.target_mismatch(*x))
    def test_no_ngap(self):
        self.assertTrue(r.no_ngap([],[]))
        self.assertFalse(r.no_ngap(None,[]))
        self.assertFalse(r.no_ngap([({'remote_port':38413},3)],[]))
        self.assertFalse(r.no_ngap([],[({'local_port':38412},3)]))
    def test_mapping_binding(self):
        c={'metadata':{'name':'amf','namespace':r.NS,'uid':'amf-uid'},'status':{'podIP':'10.1.0.2'}}
        s={'metadata':{'name':'amf-ngap-stable','namespace':r.NS,'uid':'service-uid'},'spec':{'selector':{'app':'qualification-amf'},'clusterIP':'10.2.0.1','ports':[{'name':'transport','port':38412,'targetPort':38413,'protocol':'SCTP'}]}}
        e={'items':[{'metadata':{'labels':{'kubernetes.io/service-name':'amf-ngap-stable'},'ownerReferences':[{'kind':'Service','uid':'service-uid'}]},'ports':[{'name':'transport','protocol':'SCTP','port':38413}],'endpoints':[{'conditions':{'ready':True},'targetRef':{'kind':'Pod',**c['metadata']},'addresses':['10.1.0.2']}]}]}
        self.assertEqual(r.mapping(s,e,c)['backend'],38413)
        e['items'][0]['endpoints'][0]['targetRef']['uid']='wrong'
        with self.assertRaises(RuntimeError):r.mapping(s,e,c)
    def test_actual_engine_path_and_rejections(self):
        T=cu.T;p=cu.pods();n=cu.nodes()
        p['items']=[x for x in p['items'] if x['metadata']['labels']['app']!='srsran-du']
        with tempfile.TemporaryDirectory() as d,patch.object(five,'NS',r.NS),patch.object(five,'TARGETS',r.common.ROLES),patch.object(containers,'NS',r.NS),patch.object(containers,'TARGETS',r.common.ROLES):
            j=Path(d)/'journal.sqlite';now=[T-60];eng=Engine(Store(j),load_catalog(),lambda:now[0]);eng.control('OBSERVE_ONLY',emergency_stop=False)
            for t in range(T-60,T+1,10):
                now[0]=t;eng.ingest({'alarm_type':'NGAPAssociationLost','cluster':'cluster','namespace':r.NS,'service':r.RAN,
                    'resource':'cu-uid/n2/amf-uid','node':'node','timestamp':t,'source':'isolated-ngap-service-path',
                    'observations':{'resource_uid':'cu-uid','ngap_association':False,'pod_ready':False}})
            ev=five.current_evidence(p,p,n,n,T-10,T,T+1);snap=safety.read_snapshot(j)
            record={'cu_uid':'cu-uid','amf_uid':'amf-uid','target':38413,'backend':38413,'listeners':[38412],'attempt_frames':2,'first_at':T-60,'last_at':T,'samples':7,'association_absent':True}
            def review(x):return rule.review_path(snap,ev,x,now=T+1,cluster='cluster',service=r.RAN,core_service=r.CORE)
            a=review(record);self.assertEqual(a['ngap_path_hypotheses'],1)
            self.assertEqual(a['decisions'][0]['candidate_cause'],'NGAP_SERVICE_TARGET_MISMATCH')
            self.assertEqual(a['decisions'][0]['protocol_status'],'UNKNOWN')
            self.assertFalse(a['decisions'][0]['safety_review']['execution_allowed'])
            self.assertEqual(review({**record,'amf_uid':'cu-uid'})['ngap_path_hypotheses'],0)
            for k,v in [('cu_uid','wrong'),('amf_uid','wrong'),('target',38412),('backend',38412),('listeners',[38412,38413]),('attempt_frames',0),('first_at',T-59),('samples',6),('association_absent',False),('last_at',T-1)]:
                with self.subTest(k=k):self.assertEqual(review({**record,k:v})['ngap_path_hypotheses'],0)
if __name__=='__main__':unittest.main()
