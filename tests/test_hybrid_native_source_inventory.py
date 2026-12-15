"""L3-R8 bounded read-only inventory tests; no real Kubernetes calls."""
import copy
import json
import unittest
from unittest.mock import patch
from scripts.assurance import hybrid_native_source_inventory as m

N={'kind':'NodeList','items':[{'metadata':{'name':'node1'},'status':{'conditions':[{'type':'Ready','status':'True'}]}}]}
P={'kind':'PodList','items':[{'metadata':{'namespace':'test','name':'cran-oai-du','uid':'uid0'},
    'spec':{'nodeName':'node1','containers':[{'name':'du'}]},
    'status':{'phase':'Running','containerStatuses':[{'ready':True}],
              'conditions':[{'type':'Ready','status':'True'}]}}]}
class InventoryTests(unittest.TestCase):
    def s(self,n=None,p=None): return m.summarize(copy.deepcopy(N if n is None else n),copy.deepcopy(P if p is None else p),'my-lab-context',2000000000.0)
    def test_fixture_not_authentication(self):
        r=m.fixture_demo();self.assertFalse(r['source_authenticated']);self.assertFalse(r['production_execution_eligible']);self.assertEqual(r['kubernetes_osm_mutations'],0)
    def test_pod_candidate(self):
        r=self.s();self.assertEqual(r['candidate_count_total'],1);self.assertEqual(r['workload_candidates'][0]['role_hint_only'],'DU')
    def test_no_raw_uid(self):self.assertNotIn('uid0',json.dumps(self.s()))
    def test_no_secrets(self):self.assertNotIn('kubeconfig',json.dumps(self.s()))
    def test_not_5g_proof(self):self.assertFalse(self.s()['native_5g_fault_observed']);self.assertFalse(self.s()['protocol_packet_provenance_verified'])
    def test_context_digest_only(self):self.assertNotIn('my-lab-context',json.dumps(self.s()))
    def test_static_digest(self):self.assertEqual(self.s()['record_sha256'],self.s()['record_sha256'])
    def test_nodes_readiness(self):self.assertEqual(self.s()['nodes'][0]['Ready'],'True')
    def test_missing_pod_status(self):
        p=copy.deepcopy(P);p['items'][0]['status']={};self.assertEqual(self.s(p=p)['workload_candidates'][0]['pod_ready'],'UNKNOWN')
    def test_wrong_kind(self):
        n=copy.deepcopy(N);n['kind']='SecretList'
        with self.assertRaises(ValueError):self.s(n=n)
    def test_unbounded_nodes(self):
        n=copy.deepcopy(N);n['items']=[N['items'][0]]*2001
        with self.assertRaises(ValueError):self.s(n=n)
    def test_unbounded_pods(self):
        p=copy.deepcopy(P);p['items']=[P['items'][0]]*2001
        with self.assertRaises(ValueError):self.s(p=p)
    def test_invalid_uid(self):
        p=copy.deepcopy(P);p['items'][0]['metadata']['uid']=''
        with self.assertRaises(ValueError):self.s(p=p)
    def test_irrelevant_pod_not_selected(self):
        p=copy.deepcopy(P);p['items'][0]['metadata']['name']='metrics-server'
        self.assertEqual(self.s(p=p)['candidate_count_total'],0)
    def test_context_change_blocks_before_get(self):
        with patch.object(m,'_run',return_value=b'other-context\n') as run, self.assertRaises(ValueError):m.collect('my-context')
        self.assertEqual(run.call_count,1)
    def test_only_three_read_only_calls(self):
        def fake(command):
            if command==['config','current-context']:return b'context-A\n'
            if command==['--context=context-A','--request-timeout=10s','get','--raw=/api/v1/nodes']:
                return json.dumps(N).encode()
            if command==['--context=context-A','--request-timeout=10s','get','--raw=/api/v1/pods']:
                return json.dumps(P).encode()
            raise AssertionError(command)
        with patch.object(m,'_run',side_effect=fake) as fn,patch.object(m.time,'time',return_value=2000000000.0):r=m.collect('context-A')
        args=[c.args[0] for c in fn.call_args_list]
        self.assertEqual(args, [
            ['config','current-context'],
            ['--context=context-A','--request-timeout=10s','get','--raw=/api/v1/nodes'],
            ['--context=context-A','--request-timeout=10s','get','--raw=/api/v1/pods'],
        ])
        self.assertFalse(r['production_execution_eligible'])
    def test_kubectl_generic_list_is_rejected_not_silently_accepted(self):
        n=copy.deepcopy(N);n['kind']='List'
        with self.assertRaisesRegex(ValueError,'Unexpected Kubernetes response kind'):
            self.s(n=n)
    def test_kubernetes_status_response_rejected(self):
        p={'kind':'Status','apiVersion':'v1','status':'Failure','message':'forbidden'}
        with self.assertRaisesRegex(ValueError,'Unexpected Kubernetes response kind'):
            self.s(p=p)
    def test_kubectl_wrong_resource_not_accepted(self):
        n=copy.deepcopy(N);n['kind']='PodList'
        with self.assertRaisesRegex(ValueError,'Unexpected Kubernetes response kind'):
            self.s(n=n)
    def test_context_option_dash_refused(self):
        with self.assertRaises(ValueError):m.collect('--kubeconfig=evil')
    def test_immutable_inputs(self):
        n,p=copy.deepcopy(N),copy.deepcopy(P);self.s(n=n,p=p);self.assertEqual(n,N);self.assertEqual(p,P)
    def test_truncated_candidate_count(self):
        p=copy.deepcopy(P)
        p['items']=[copy.deepcopy(P['items'][0]) for _ in range(55)]
        for i,x in enumerate(p['items']):x['metadata']['name']=f'du-{i}'
        r=self.s(p=p);self.assertEqual(r['candidate_count_total'],55);self.assertEqual(len(r['workload_candidates']),50);self.assertTrue(r['candidate_rows_truncated'])
    def test_invalid_status_conditions(self):
        p=copy.deepcopy(P);p['items'][0]['status']['conditions']='not-list'
        self.assertEqual(self.s(p=p)['workload_candidates'][0]['pod_ready'],'UNKNOWN')

if __name__=='__main__':unittest.main()
