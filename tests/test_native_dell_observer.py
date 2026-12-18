"""Offline tests for bounded Dell read-only native SCTP/Kubernetes collector."""
import unittest
from scripts.assurance.native_dell_observer import (
    NS, TARGETS, POD_JSONPATH, NODE_JSONPATH, EvidenceUnavailable, ReadOnlyKubectl, collect, node_readiness,
    paired_link, parse_assocs, pod_readiness, scan, stable_two_pass,
    parse_pod_projection, parse_node_projection,
)

HEAD = ' ASSOC SOCK STY SST ST HBKT LPORT RPORT TX_QUEUE RX_QUEUE'

def tab(*rows):
    return HEAD+'\n'+'\n'.join('1 2 3 4 '+str(row[2])+' 0 '+str(row[0])+' '+str(row[1])+' 0 0' for row in rows)+'\n'

def pod(name, container, ready=True):
    return {'metadata':{'name':name}, 'status':{'phase':'Running',
        'containerStatuses':[{'name':container,'ready':ready}]}}

class FakeReader:
    def __init__(self, *, context='kubernetes-admin@kubernetes', healthy=True, unavailable=False):
        self.context=context
        self.calls=[]
        self.unavailable=unavailable
        self.names={name:prefix+'example' for name,(prefix,_) in TARGETS.items()}
        self.pods=[pod(self.names[name],cont) for name,(_,cont) in TARGETS.items()]
        self.healthy=healthy
    def run(self,*args):
        self.calls.append(args)
        if args==('config','current-context'):return self.context+'\n'
        if args==('get','pods','-n',NS,'-o',POD_JSONPATH):
            return ''.join(p['metadata']['name']+'\t'+p['status']['phase']+'\t'+
                ','.join(c['name']+'='+str(c['ready']).lower() for c in p['status']['containerStatuses'])+
                ',\n' for p in self.pods)
        if args==('get','nodes','-o',NODE_JSONPATH):
            return 'precision-3680\tTrue\n'
        if args[0]=='exec':
            if self.unavailable:raise EvidenceUnavailable('unavailable')
            name=args[3]
            if name==self.names['cu']:
                return tab((38472,46779,3),(50031,38412,3)) if self.healthy else tab()
            if name==self.names['du']:
                return tab((46779,38472,3)) if self.healthy else tab()
            if name==self.names['amf']:
                return tab((38412,50031,3)) if self.healthy else tab()
        raise AssertionError('Unexpected command: '+str(args))

class ParserTests(unittest.TestCase):
    def test_established_symmetric_f1(self):
        cu=parse_assocs(tab((38472,46779,3)))
        du=parse_assocs(tab((46779,38472,3)))
        self.assertIs(paired_link(du,cu,0,38472),True)
    def test_established_symmetric_ngap(self):
        cu=parse_assocs(tab((50031,38412,3)))
        amf=parse_assocs(tab((38412,50031,3)))
        self.assertIs(paired_link(cu,amf,0,38412),True)
    def test_missing_on_both_sides_is_false(self):
        self.assertIs(paired_link(parse_assocs(tab()),parse_assocs(tab()),0,38472),False)
    def test_unilateral_association_is_unknown(self):
        self.assertIsNone(paired_link(parse_assocs(tab((46779,38472,3))),parse_assocs(tab()),0,38472))
    def test_malformed_table_fails_closed(self):
        for bad in ('', 'ST LPORT RPORT\n3', 'ASSOC ST LPORT\n1 3 2',
                    'ST LPORT RPORT\n3 XX 38472'):
            self.assertIsNone(parse_assocs(bad))
    def test_non_established_does_not_qualify(self):
        self.assertIs(paired_link(parse_assocs(tab((46779,38472,2))),parse_assocs(tab()),0,38472),False)
    def test_pod_unknown_is_not_failed(self):
        self.assertIsNone(pod_readiness({},'cu'))
        self.assertIsNone(pod_readiness({'status':{'phase':'Running'}},'cu'))
        self.assertIs(pod_readiness(pod('foo','cu',False),'cu'),False)
    def test_node_unknown_not_failed(self):
        self.assertIsNone(node_readiness({'items':[]}))
        self.assertIs(node_readiness({'items':[{'metadata':{'name':'precision-3680'},
                   'status':{'conditions':[{'type':'Ready','status':'False'}]}}]}),False)

class CollectorTests(unittest.TestCase):
    def test_healthy_current_baseline(self):
        fake=FakeReader()
        got=collect(fake,sleep=lambda _:None,clock=lambda:2_000_000_000.)
        obs=got['evidence']['observations']
        self.assertTrue(obs['f1_connected']['value'])
        self.assertTrue(obs['ngap_connected']['value'])
        self.assertTrue(obs['cu_ready']['value'])
        self.assertTrue(obs['du_ready']['value'])
        self.assertTrue(obs['amf_ready']['value'])
        self.assertNotIn('ue_registration_complete',obs)
        self.assertEqual(got['live_mutations'],0)
        self.assertEqual(got['recovery'],'DISABLED')
        self.assertTrue(all(x[0] in ('config','get','exec') for x in fake.calls))
        self.assertIn(('get','pods','-n',NS,'-o',POD_JSONPATH), fake.calls)
        self.assertNotIn(('get','pods','-n',NS,'-o','json'), fake.calls)
    def test_integrates_with_six_scenario_analyzer_as_no_trigger(self):
        from scripts.assurance.research_faults import evaluate
        fake=FakeReader()
        at=2_000_000_000.
        got=collect(fake,sleep=lambda _:None,clock=lambda:at)
        diagnoses=evaluate(got['evidence'],now=at)['diagnoses']
        self.assertEqual(len(diagnoses),6)
        self.assertTrue(all(d['status']=='NO_TRIGGER' for d in diagnoses))

    def test_single_sctp_fault_is_not_du_cu_failure(self):
        from scripts.assurance.research_faults import evaluate
        fake=FakeReader(healthy=False)
        at=2_000_000_000.
        got=collect(fake,sleep=lambda _:None,clock=lambda:at)
        diagnoses={d['scenario']:d for d in evaluate(got['evidence'],now=at)['diagnoses']}
        self.assertEqual(diagnoses['du_failure']['status'],'NO_TRIGGER')
        self.assertEqual(diagnoses['cu_failure']['status'],'NO_TRIGGER')
        self.assertEqual(diagnoses['f1_failure']['status'],'CORROBORATED_CANDIDATE')
        self.assertEqual(diagnoses['ngap_loss']['status'],'CORROBORATED_CANDIDATE')
        self.assertEqual(diagnoses['amf_unavailable']['status'],'NO_TRIGGER')

    def test_double_pass_missing_connection(self):
        fake=FakeReader(healthy=False)
        got=collect(fake,sleep=lambda _:None,clock=lambda:2_000_000_000.)
        self.assertFalse(got['evidence']['observations']['ngap_connected']['value'])
        self.assertFalse(got['evidence']['observations']['f1_connected']['value'])
    def test_bad_context_blocked_before_any_cluster_reads(self):
        fake=FakeReader(context='wrong-cluster')
        with self.assertRaises(EvidenceUnavailable):
            collect(fake,sleep=lambda _:None)
        self.assertEqual(fake.calls,[('config','current-context')])
    def test_failed_transport_unknown_not_false(self):
        fake=FakeReader(unavailable=True)
        got=collect(fake,sleep=lambda _:None,clock=lambda:2_000_000_000.)
        self.assertNotIn('f1_connected',got['evidence']['observations'])
        self.assertIn('f1_connected',got['unknown_signals'])
    def test_missing_pod_unknown_not_false(self):
        fake=FakeReader()
        fake.pods.pop(0)
        got=collect(fake,sleep=lambda _:None,clock=lambda:2_000_000_000.)
        self.assertNotIn('cu_ready',got['evidence']['observations'])
        self.assertNotIn('ngap_connected',got['evidence']['observations'])
    def test_switching_state_requires_consistency(self):
        self.assertEqual(stable_two_pass({'f1_connected':True,'du_ready':True},
                                         {'f1_connected':False,'du_ready':True}),
                         {'f1_connected':None,'du_ready':True})
    def test_compact_pod_projection_excludes_full_payload(self):
        sample = ('cran-srsran-cu-demo\tRunning\tcu=true,\n'
                  'open5gs-0089280954-amf-demo\tRunning\t''istio-proxy=true,open5gs-0089280954-amf=true,\n')
        out=parse_pod_projection(sample)
        self.assertEqual(len(out),2)
        self.assertTrue(pod_readiness(out[0], 'cu'))
        self.assertTrue(pod_readiness(out[1], 'open5gs-0089280954-amf'))
        self.assertNotIn('annotations',str(out))

    def test_invalid_projection_never_assumed_unready(self):
        for malformed in ('garbage','p\tRunning', 'p\tRunning\tcu=maybe,',
                          'p\tRunning\tcu=false,\tunexpected'):
            with self.assertRaises(EvidenceUnavailable):
                parse_pod_projection(malformed)

    def test_missing_or_duplicate_node_never_assumed_failed(self):
        self.assertIsNone(parse_node_projection(''))
        self.assertIsNone(parse_node_projection('precision-3680\tTrue\nprecision-3680\tFalse\n'))
        self.assertIs(parse_node_projection('precision-3680\tFalse\n'),False)

    def test_full_pod_json_read_prohibited(self):
        reader=ReadOnlyKubectl()
        with self.assertRaises(EvidenceUnavailable):
            reader.run('get','pods','-n',NS,'-o','json')

    def test_allowlist_blocks_live_changes(self):
        reader=ReadOnlyKubectl()
        with self.assertRaises(EvidenceUnavailable):
            reader.run('delete','pod','x')
        with self.assertRaises(EvidenceUnavailable):
            reader.run('exec','-n',NS,'cran-srsran-du-example','-c','du','--','rm','-rf','/')

if __name__=='__main__':unittest.main()
