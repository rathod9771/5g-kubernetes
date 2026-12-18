"""SCTP read-only candidate collector tests. No cluster operations."""
import copy
import json
import unittest
from unittest.mock import patch
from scripts.assurance import hybrid_sctp_path_inventory as m

H='ASSOC SOCK STY SST ST HBKT ASSOC-ID TX_QUEUE RX_QUEUE UID INODE LPORT RPORT LADDRS <-> RADDRS HBINT\n'
def row(a,b,c,d):return f'0 0 1 1 3 0 10 0 0 100 200 {a} {b} {c} <-> {d} 300\n'
I={'cu':{'ip':'10.1.0.10','uid':'a'},'du':{'ip':'10.1.0.11','uid':'b'},'amf':{'ip':'10.1.0.12','uid':'c'}}
T={'cu':H+row(38472,40000,'10.1.0.10','10.1.0.11'),
   'du':H+row(40000,38472,'10.1.0.11','10.1.0.10'),
   'amf':H}
class Paths(unittest.TestCase):
    def ev(self,inds=None,tables=None):return m.evaluate(copy.deepcopy(inds or I),copy.deepcopy(tables or T),2000000000.,'ctx','lab')
    def test_fixture(self):self.assertEqual(m.fixture_demo()['schema'],m.SCHEMA)
    def test_bidirectional_f1(self):self.assertEqual(self.ev()['paths']['F1']['status'],'BOTH_POD_TABLES_SHOW_PEER_CANDIDATES')
    def test_no_ngap(self):self.assertEqual(self.ev()['paths']['NGAP']['status'],'NO_PEER_CANDIDATE_IN_SNAPSHOT')
    def test_one_side(self):
        d=dict(T);d['du']=H;self.assertEqual(self.ev(tables=d)['paths']['F1']['status'],'ONE_POD_TABLE_SHOWS_PEER_CANDIDATE')
    def test_wrong_peer_ip(self):
        d=dict(T);d['du']=H;d['cu']=H+row(38472,40000,'10.1.0.10','10.1.0.99')
        self.assertEqual(self.ev(tables=d)['paths']['F1']['status'],'NO_PEER_CANDIDATE_IN_SNAPSHOT')
    def test_no_raw_ip_or_uid(self):
        o=json.dumps(self.ev())
        for x in ('10.1.0.10','10.1.0.11','10.1.0.12','"uid": "a"'):self.assertNotIn(x,o)
    def test_3gpp_unqualified(self):
        x=self.ev();self.assertFalse(x['protocol_provenance_authenticated']);self.assertFalse(x['production_execution_eligible']);self.assertFalse(x['paths']['F1']['f1_ng_setup_verified'])
    def test_no_writes(self):
        x=self.ev();self.assertEqual(x['kubernetes_osm_mutations'],0);self.assertEqual(x['recovery_executor'],'DISABLED')
    def test_missing_header(self):
        with self.assertRaises(ValueError):m.parse_assocs('')
    def test_wrong_header(self):
        with self.assertRaises(ValueError):m.parse_assocs('SOMETHING\n')
    def test_no_rows(self):self.assertEqual(m.parse_assocs(H),[])
    def test_malformed_row(self):
        with self.assertRaises(ValueError):m.parse_assocs(H+'bad row\n')
    def test_valid_ipv6(self):
        d=m.parse_assocs(H+row(38472,49152,'::ffff:10.1.0.10','::ffff:10.1.0.11'))
        self.assertEqual(d[0]['remote_ips'],['10.1.0.11'])
    def test_kernel_primary_remote_marker_ipv4(self):
        rec=m.parse_assocs(H+row(38472,44000,'10.1.0.10','*10.1.0.11'))
        self.assertEqual(rec[0]['remote_ips'],['10.1.0.11'])

    def test_kernel_primary_local_marker_ipv4(self):
        rec=m.parse_assocs(H+row(44000,38472,'*10.1.0.11','10.1.0.10'))
        self.assertEqual(rec[0]['local_ips'],['10.1.0.11'])

    def test_kernel_primary_remote_marker_ipv6_mapped(self):
        rec=m.parse_assocs(H+row(38472,44000,'::ffff:10.1.0.10','*::ffff:10.1.0.11'))
        self.assertEqual(rec[0]['remote_ips'],['10.1.0.11'])

    def test_kernel_multihomed_primary_and_secondary(self):
        rec=m.parse_assocs(H+row(38472,44000,'10.1.0.10 *10.1.0.13','*10.1.0.11 10.1.0.14'))
        self.assertEqual(rec[0]['local_ips'],['10.1.0.10','10.1.0.13'])
        self.assertEqual(rec[0]['remote_ips'],['10.1.0.11','10.1.0.14'])

    def test_reject_empty_or_duplicated_primary_marker(self):
        for token in ('*','**10.1.0.11','10.1.0.*11'):
            with self.subTest(token=token):
                with self.assertRaises(ValueError):
                    m.parse_assocs(H+row(38472,44000,'10.1.0.10',token))

    def test_kernel_primary_markers_match_f1_candidate(self):
        tables={'cu':H+row(38472,44000,'10.1.0.10','*10.1.0.11'),
                'du':H+row(44000,38472,'*10.1.0.11','*10.1.0.10'),
                'amf':H}
        result=self.ev(tables=tables)
        self.assertEqual(result['paths']['F1']['status'],'BOTH_POD_TABLES_SHOW_PEER_CANDIDATES')
        self.assertFalse(result['paths']['F1']['f1_ng_setup_verified'])
        self.assertFalse(result['production_execution_eligible'])

    def test_pod_ip_cannot_use_kernel_marker(self):
        # Markers are accepted only in procfs association rows, never Pod identities.
        with patch.object(m,'_run',return_value=json.dumps({'kind':'Pod',
            'metadata':{'name':'cu1','namespace':'lab','uid':'abc'},
            'spec':{'containers':[{'name':'cu'}]},
            'status':{'phase':'Running','podIP':'*10.1.0.10'}})):
            with self.assertRaisesRegex(ValueError,'Pod IP unavailable'):
                m._pod('ctx','lab','cu1','cu')

    def test_unbounded_rows(self):
        with self.assertRaises(ValueError):m.parse_assocs(H+row(38472,40000,'10.1.0.10','10.1.0.11')*257)
    def test_invalid_role_set(self):
        with self.assertRaises(ValueError):m.evaluate({'du':I['du']},{'du':T['du']},2000000000.,'ctx','lab')
    def test_stable_digest(self):self.assertEqual(self.ev()['record_sha256'],self.ev()['record_sha256'])
    def test_input_not_mutated(self):
        x,y=copy.deepcopy(I),copy.deepcopy(T);self.ev();self.assertEqual(I,x);self.assertEqual(T,y)
    def test_collect_invalid_pod_before_calls(self):
        with patch.object(m,'_run') as c,self.assertRaises(ValueError):m.collect('ctx','lab','../../bad','valid-du','valid-amf')
        c.assert_not_called()
    def test_collect_context_mismatch(self):
        with patch.object(m,'_run',return_value='wrong\n') as c,self.assertRaises(ValueError):m.collect('ctx','lab','valid-cu','valid-du','valid-amf')
        self.assertEqual(c.call_count,1)
    def test_no_network_or_mutation_imports(self):
        from pathlib import Path
        s=Path(m.__file__).read_text()
        for word in ('kubectl delete','kubectl apply','kubectl patch','tcpdump','tshark','sudo','os.system','shell=True'):
            self.assertNotIn(word,s)
    def test_scoped_cmd_exact(self):
        def pod(n,uid,ip):return json.dumps({'kind':'Pod','metadata':{'name':n,'namespace':'lab','uid':uid},'spec':{'containers':[{'name':'main'}]},'status':{'phase':'Running','podIP':ip}})
        mapping={}
        for name,uid,ip in [('cu1','a','10.1.0.10'),('du1','b','10.1.0.11'),('amf1','c','10.1.0.12')]:
            mapping[('--context=ctx','--request-timeout=10s','get',f'--raw=/api/v1/namespaces/lab/pods/{name}')]=pod(name,uid,ip)
            mapping[('--context=ctx','--request-timeout=10s','exec','--namespace=lab',name,'--container=main','--','cat','/proc/net/sctp/assocs')]=H
        def fake(args):
            if args==['config','current-context']:return 'ctx\n'
            return mapping[tuple(args)]
        with patch.object(m,'_run',side_effect=fake) as run,patch.object(m.time,'time',return_value=2000000000.):
            result=m.collect('ctx','lab','cu1','du1','amf1')
        self.assertEqual(run.call_count,10)
        self.assertEqual(result['paths']['NGAP']['status'],'NO_PEER_CANDIDATE_IN_SNAPSHOT')

    def test_explicit_selection_resolves_multi_container(self):
        data={'kind':'Pod','metadata':{'name':'x','namespace':'lab','uid':'abc'},
              'spec':{'containers':[{'name':'primary'},{'name':'metrics'}]},
              'status':{'phase':'Running','podIP':'10.1.0.5'}}
        with patch.object(m,'_run',return_value=json.dumps(data)):
            self.assertEqual(m._pod('ctx','lab','x','primary')['container'],'primary')
            self.assertEqual(m._pod('ctx','lab','x','metrics')['container'],'metrics')

    def test_explicit_selection_rejects_unknown_container(self):
        data={'kind':'Pod','metadata':{'name':'x','namespace':'lab','uid':'abc'},
              'spec':{'containers':[{'name':'main'},{'name':'metrics'}]},
              'status':{'phase':'Running','podIP':'10.1.0.5'}}
        with patch.object(m,'_run',return_value=json.dumps(data)), self.assertRaises(ValueError):
            m._pod('ctx','lab','x','ghost')

    def test_explicit_selection_rejects_init_container(self):
        data={'kind':'Pod','metadata':{'name':'x','namespace':'lab','uid':'abc'},
              'spec':{'containers':[{'name':'main'}],'initContainers':[{'name':'setup'}]},
              'status':{'phase':'Running','podIP':'10.1.0.5'}}
        with patch.object(m,'_run',return_value=json.dumps(data)), self.assertRaises(ValueError):
            m._pod('ctx','lab','x','setup')

    def test_explicit_selection_rejects_duplicate_names(self):
        data={'kind':'Pod','metadata':{'name':'x','namespace':'lab','uid':'abc'},
              'spec':{'containers':[{'name':'x'},{'name':'x'}]},
              'status':{'phase':'Running','podIP':'10.1.0.5'}}
        with patch.object(m,'_run',return_value=json.dumps(data)), self.assertRaises(ValueError):
            m._pod('ctx','lab','x','x')

    def test_shell_like_explicit_selection_rejected_before_kubectl(self):
        with patch.object(m,'_run') as c, self.assertRaises(ValueError):
            m.collect('ctx','lab','cu1','du1','amf1',cu_container='main;whoami')
        c.assert_not_called()

    def test_regular_container_name_rejects_non_dns_label(self):
        data={'kind':'Pod','metadata':{'name':'x','namespace':'lab','uid':'abc'},
              'spec':{'containers':[{'name':'_bad'}]},
              'status':{'phase':'Running','podIP':'10.1.0.5'}}
        with patch.object(m,'_run',return_value=json.dumps(data)), self.assertRaises(ValueError):
            m._pod('ctx','lab','x')

    def test_collect_multi_container_with_explicit_names(self):
        def pod(n,uid,ip):
            return json.dumps({'kind':'Pod','metadata':{'name':n,'namespace':'lab','uid':uid},
                'spec':{'containers':[{'name':'main'},{'name':'sidecar'}]},
                'status':{'phase':'Running','podIP':ip}})
        mapping={}
        for name,uid,ip,selected in [('cu1','a','10.1.0.10','main'),
                                      ('du1','b','10.1.0.11','main'),
                                      ('amf1','c','10.1.0.12','sidecar')]:
            mapping[('--context=ctx','--request-timeout=10s','get',f'--raw=/api/v1/namespaces/lab/pods/{name}')]=pod(name,uid,ip)
            mapping[('--context=ctx','--request-timeout=10s','exec','--namespace=lab',name,
                     '--container='+selected,'--','cat','/proc/net/sctp/assocs')]=H
        def fake(args):
            if args==['config','current-context']:return 'ctx\n'
            return mapping[tuple(args)]
        with patch.object(m,'_run',side_effect=fake) as run,patch.object(m.time,'time',return_value=2000000000.):
            result=m.collect('ctx','lab','cu1','du1','amf1',
                             cu_container='main',du_container='main',amf_container='sidecar')
        self.assertEqual(run.call_count,10)
        self.assertEqual(result['paths']['F1']['status'],'NO_PEER_CANDIDATE_IN_SNAPSHOT')
        self.assertFalse(result['production_execution_eligible'])

    def test_collect_rejects_multi_without_explicit(self):
        def pod(n):
            return json.dumps({'kind':'Pod','metadata':{'name':n,'namespace':'lab','uid':'abc'},
                'spec':{'containers':[{'name':'main'},{'name':'sidecar'}]},
                'status':{'phase':'Running','podIP':'10.1.0.10'}})
        def fake(args):
            if args==['config','current-context']:return 'ctx\n'
            return pod('cu1')
        with patch.object(m,'_run',side_effect=fake) as run,self.assertRaisesRegex(ValueError,'explicit'):
            m.collect('ctx','lab','cu1','du1','amf1')
        self.assertEqual(run.call_count,2) # read current context and CU only

    def test_single_container_still_supported(self):
        data={'kind':'Pod','metadata':{'name':'x','namespace':'lab','uid':'abc'},
              'spec':{'containers':[{'name':'main'}]},
              'status':{'phase':'Running','podIP':'10.1.0.5'}}
        with patch.object(m,'_run',return_value=json.dumps(data)):
            self.assertEqual(m._pod('ctx','lab','x')['container'],'main')
            self.assertEqual(m._pod('ctx','lab','x','main')['container'],'main')

    def test_pod_multi_container_refused(self):
        with patch.object(m,'_run',return_value=json.dumps({'kind':'Pod','metadata':{'name':'x','namespace':'lab','uid':'abc'},'spec':{'containers':[{'name':'1'},{'name':'2'}]},'status':{'podIP':'10.1.0.5'}})):
            with self.assertRaises(ValueError):m._pod('ctx','lab','x')

if __name__=='__main__':unittest.main()
