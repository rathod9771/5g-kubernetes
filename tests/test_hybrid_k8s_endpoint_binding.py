"""Offline unit tests; never call a live cluster."""
import copy
import json
import unittest
from unittest.mock import patch
from scripts.assurance import hybrid_k8s_endpoint_binding as m

NS='lab'
P={'kind':'PodList','items':[{'metadata':{'namespace':NS,'name':'ran-du-0','uid':'uuid-1','labels':{'app':'du','tier':'ran'}},'status':{'phase':'Running','podIP':'10.4.0.3'}}]}
S={'kind':'ServiceList','items':[{'metadata':{'namespace':NS,'name':'du-service'},'spec':{'selector':{'app':'du'},'ports':[{'port':38472,'protocol':'SCTP'}]}}]}
E={'kind':'EndpointsList','items':[{'metadata':{'namespace':NS,'name':'du-service'},'subsets':[{'addresses':[{'ip':'10.4.0.3','targetRef':{'uid':'uuid-1','kind':'Pod','namespace':NS}}]}]}]}

class BindingTests(unittest.TestCase):
    def summarize(self,p=None,s=None,e=None):
        return m.summarize(copy.deepcopy(P if p is None else p),copy.deepcopy(S if s is None else s),copy.deepcopy(E if e is None else e),'test-context',NS,2000000000.)
    def row(self,**kw): return self.summarize(**kw)['candidates'][0]
    def test_fixture(self):
        x=m.fixture_demo();self.assertEqual(x['candidate_count_total'],1);self.assertFalse(x['f1ap_ngap_packet_binding_verified'])
    def test_five_g_not_proven(self):
        x=self.summarize();self.assertFalse(x['source_authenticated_independently']);self.assertFalse(x['native_root_cause_qualified']);self.assertFalse(x['production_execution_eligible'])
    def test_exact_pod_endpoint_uid_and_ip(self):
        x=self.row();self.assertEqual(x['service_links'][0]['binding'],'K8S_ENDPOINT_TARGETREF_AND_POD_IP_MATCH')
        self.assertTrue(x['service_links'][0]['api_endpoint_targetref_match'])
    def test_no_raw_pod_ip_uid(self):
        x=json.dumps(self.summarize());self.assertNotIn('uuid-1',x);self.assertNotIn('10.4.0.3',x)
    def test_port_keeps_protocol(self):
        self.assertEqual(self.row()['service_links'][0]['service_ports'],[{'number':38472,'protocol':'SCTP'}])
    def test_wrong_uid_no_verified_endpoint(self):
        e=copy.deepcopy(E);e['items'][0]['subsets'][0]['addresses'][0]['targetRef']['uid']='else'
        self.assertEqual(self.row(e=e)['service_links'][0]['binding'],'SERVICE_SELECTOR_MATCH_ONLY')
    def test_wrong_ip_conflicts(self):
        e=copy.deepcopy(E);e['items'][0]['subsets'][0]['addresses'][0]['ip']='10.4.0.99'
        self.assertEqual(self.row(e=e)['service_links'][0]['binding'],'CONFLICTING_ENDPOINT_REFERENCE')
    def test_cross_namespace_ref_conflicts(self):
        e=copy.deepcopy(E);e['items'][0]['subsets'][0]['addresses'][0]['targetRef']['namespace']='other'
        self.assertEqual(self.row(e=e)['service_links'][0]['binding'],'CONFLICTING_ENDPOINT_REFERENCE')
    def test_kind_mismatch_conflicts(self):
        e=copy.deepcopy(E);e['items'][0]['subsets'][0]['addresses'][0]['targetRef']['kind']='Secret'
        self.assertEqual(self.row(e=e)['service_links'][0]['binding'],'CONFLICTING_ENDPOINT_REFERENCE')
    def test_selector_only(self):
        e={'kind':'EndpointsList','items':[]}
        self.assertEqual(self.row(e=e)['service_links'][0]['binding'],'SERVICE_SELECTOR_MATCH_ONLY')
    def test_selectorless_valid_targetref(self):
        s=copy.deepcopy(S);s['items'][0]['spec']['selector']={}
        self.assertEqual(self.row(s=s)['service_links'][0]['binding'],'K8S_ENDPOINT_TARGETREF_AND_POD_IP_MATCH')
    def test_selectorless_no_endpoints(self):
        s=copy.deepcopy(S);s['items'][0]['spec']['selector']={}
        self.assertEqual(self.row(s=s,e={'kind':'EndpointsList','items':[]})['service_links'],[])
    def test_notready_endpoints(self):
        e=copy.deepcopy(E);sub=e['items'][0]['subsets'][0];sub['notReadyAddresses']=sub.pop('addresses')
        r=self.row(e=e)['service_links'][0];self.assertTrue(r['api_endpoint_targetref_match']);self.assertFalse(r['endpoint_ready'])
    def test_no_ip_selector_only(self):
        p=copy.deepcopy(P);p['items'][0]['status'].pop('podIP')
        self.assertEqual(self.row(p=p)['service_links'][0]['binding'],'CONFLICTING_ENDPOINT_REFERENCE')
    def test_non_candidate_ignored(self):
        p=copy.deepcopy(P);p['items'][0]['metadata']['name']='nonran'
        self.assertEqual(self.summarize(p=p)['candidate_count_total'],0)
    def test_pod_kind_rejected(self):
        p=copy.deepcopy(P);p['kind']='List'
        with self.assertRaisesRegex(ValueError,'kind'):self.summarize(p=p)
    def test_service_status_rejected(self):
        s={'kind':'Status','items':[]}
        with self.assertRaisesRegex(ValueError,'kind'):self.summarize(s=s)
    def test_endpoints_kind_rejected(self):
        e={'kind':'EndpointSliceList','items':[]}
        with self.assertRaisesRegex(ValueError,'kind'):self.summarize(e=e)
    def test_mismatched_scope_rejected(self):
        p=copy.deepcopy(P);p['items'][0]['metadata']['namespace']='foreign'
        with self.assertRaisesRegex(ValueError,'scope'):self.summarize(p=p)
    def test_invalid_namespace_rejected(self):
        with self.assertRaises(ValueError):m.summarize(P,S,E,'test-context','../../etc',2000000000.)
    def test_too_large_rejected(self):
        p=copy.deepcopy(P);p['items']=p['items']*601
        with self.assertRaises(ValueError):self.summarize(p=p)
    def test_invalid_selector_rejected(self):
        s=copy.deepcopy(S);s['items'][0]['spec']['selector']=['bad']
        with self.assertRaises(ValueError):self.summarize(s=s)
    def test_empty_uid_rejected(self):
        p=copy.deepcopy(P);p['items'][0]['metadata']['uid']=''
        with self.assertRaises(ValueError):self.summarize(p=p)
    def test_duplicates_rejected(self):
        p=copy.deepcopy(P);p['items']+=copy.deepcopy(p['items'])
        with self.assertRaises(ValueError):self.summarize(p=p)
    def test_stable_hash(self):self.assertEqual(self.summarize()['record_sha256'],self.summarize()['record_sha256'])
    def test_no_mutation(self):
        p,s,e=copy.deepcopy(P),copy.deepcopy(S),copy.deepcopy(E)
        m.summarize(p,s,e,'test-context',NS,2000000000.)
        self.assertEqual((p,s,e),(P,S,E))
    def test_context_mismatch_rejects_before_api(self):
        with patch.object(m,'_run',return_value=b'wrong-context\n') as run,self.assertRaises(ValueError):m.collect('expected-context',NS)
        self.assertEqual(run.call_count,1)
    def test_only_four_read_queries(self):
        def fake(argv):
            if argv==['config','current-context']:return b'expected-context\n'
            for kind,doc in [('pods',P),('services',S),('endpoints',E)]:
                if argv==['--context=expected-context','--request-timeout=10s','get',f'--raw=/api/v1/namespaces/{NS}/{kind}']:
                    return json.dumps(doc).encode()
            raise AssertionError(argv)
        with patch.object(m,'_run',side_effect=fake) as run,patch.object(m.time,'time',return_value=2000000000.):
            r=m.collect('expected-context',NS)
        self.assertEqual(run.call_count,4);self.assertEqual(r['candidate_count_total'],1)
    def test_unrelated_service_not_included(self):
        s=copy.deepcopy(S);s['items'].append({'metadata':{'namespace':NS,'name':'other'},'spec':{'selector':{'app':'not-me'},'ports':[{'port':1234}]}})
        self.assertEqual(len(self.row(s=s)['service_links']),1)
    def test_no_service_is_not_fault(self):
        s={'kind':'ServiceList','items':[]};e={'kind':'EndpointsList','items':[]}
        x=self.row(s=s,e=e)
        self.assertEqual(x['service_links'],[]);self.assertFalse(x['network_protocol_association_verified'])
    def test_no_executor(self):
        x=self.summarize();self.assertEqual(x['recovery_executor'],'DISABLED');self.assertFalse(x['snapshot_atomic']);self.assertEqual(x['kubernetes_osm_mutations'],0)

if __name__=='__main__':unittest.main()
