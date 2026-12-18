import copy,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from scripts.assurance import l3_r41_five_seven_acceptance as archive,l3_r41_five_final_live_v2 as live,l3_r41_five_wire_v2 as wire,l3_r41_five_recovery as five,l3_r41_five_safety as safety
from scripts.assurance.engine import Engine
from scripts.assurance.store import Store
from scripts.assurance.catalog import load_catalog

class Acceptance(unittest.TestCase):
    def test_seven_real_archived_phases(self):
        r=archive.verify();self.assertEqual(r['native_phase_count'],7);self.assertTrue(r['isolated_du_approval_execution']);self.assertFalse(r['current_dell_incident_qualified'])
    def test_metadata_tamper_rejected(self):
        r=json.loads(archive.EVIDENCE.read_text());r['captures']['f1ap']['metadata']+='\n'
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'evidence.json';p.write_text(json.dumps(r))
            with self.assertRaises(ValueError):archive.verify(p)
    def fixture(self,name):
        proto='f1ap' if name=='f1_loss' else 'ngap';c,s=five.PEERS[name]
        record=json.loads(archive.EVIDENCE.read_text())['captures'][proto];x=record['context'];rows=record['metadata'].splitlines()[1:]
        decoded=wire.decode(rows,proto,x['client'],x['server'],start=x['start'],end=x['end']);self.assertEqual(decoded,x['decoder'])
        first=min(q['request_at'] for q in decoded['qualified_rejections']);last=max(q['failure_at'] for q in decoded['qualified_rejections']);now=last+1
        ev={r:{'uid':r+'-uid','name':r,'service':'core' if r=='amf' else 'ran','facts':{'pod_ready':True,'node_ready':True}} for r in ('du','cu','amf')}
        observed={name:dict(decoded,client_uid=ev[c]['uid'],server_uid=ev[s]['uid'],capture_scope='BOUND_LOCAL_SERVER_ETH0')}
        # Only archived packet decoding is real. These are explicitly synthetic
        # incident and runtime identity fixtures, not a current Dell incident.
        network={'table_collection_complete':True,'input_origin':'LOCAL_READ_ONLY_COLLECTION','local_node_binding_qualified':True,'bound_peer_uids':{k:v['uid'] for k,v in ev.items()},'paths':[{'scenario':name,'api_transport_status':'SERVICE_PATH_HYPOTHESIS_ONLY','nat_status':'CONNTRACK_DNAT_TUPLE_MATCH_OBSERVED_TWICE','nat_mapping_verified_in_sampled_conntrack':True}]}
        with tempfile.TemporaryDirectory() as td:
            j=Path(td)/'journal.sqlite';clock=[first-70];engine=Engine(Store(j),load_catalog(),lambda:clock[0]);engine.control('OBSERVE_ONLY',emergency_stop=False)
            for at in [first-70+10*i for i in range(8)]+[last]:
                clock[0]=at;engine.ingest({'alarm_type':five.FAMILIES[name],'cluster':'fixture-cluster','namespace':five.NS,'service':'ran','node':'fixture-node','resource':ev[c]['uid']+'/'+live.EDGE[name]+'/'+ev[s]['uid'],'timestamp':at,'source':'archive-replay-fixture','observations':{'resource_uid':ev[c]['uid'],'pod_ready':True,'f1_association' if name=='f1_loss' else 'ngap_association':False}})
            snap=safety.read_snapshot(j)
        scope=dict(now=now,cluster='fixture-cluster',service='ran',core_service='core')
        return snap,ev,network,observed,scope
    def review(self,snap,ev,network,observed,scope):
        r=safety.review_with_safety(snap,ev,**scope)
        r=live.qualify_context(r,snap,ev,network,**scope)
        return live.bind_rejections(r,snap,ev,observed,network,**scope)
    def test_archive_replay_into_f1_incident_fixture(self):
        r=self.review(*self.fixture('f1_loss'));self.assertEqual(r['wire_correlated_setup_rejections'],2);d=r['decisions'][0];self.assertEqual(d['live_setup_context']['protocol_cause_hypothesis'],'F1_SETUP_REJECTED');self.assertFalse(r['execution_allowed']);self.assertEqual(r['authenticated_protocol_failures'],0);self.assertFalse(d['root_cause_confirmed']);self.assertIn('CURRENT_TRANSPORT_ESTABLISHED_RECHECK_INCIDENT',d['blockers'])
    def test_archive_replay_into_ngap_incident_fixture(self):
        r=self.review(*self.fixture('ngap_loss'));self.assertEqual(r['wire_correlated_setup_rejections'],3);d=r['decisions'][0];self.assertEqual(d['live_setup_context']['time_to_wait_seconds'],10);self.assertFalse(d['production_execution_eligible'])
    def test_network_binding_drift_and_no_live_source(self):
        for k,v in [('bound_peer_uids',{}),('input_origin','OFFLINE_UNTRUSTED'),('local_node_binding_qualified',False),('table_collection_complete',False)]:
            snap,ev,n,o,s=self.fixture('f1_loss');n[k]=v;r=self.review(snap,ev,n,o,s);self.assertEqual(r['wire_correlated_setup_rejections'],0);self.assertEqual(r['incident_transport_context_count'],0)
    def test_wrong_capture_peer_and_stale_record(self):
        for k,v in [('client_uid','other'),('server_uid','other'),('capture_scope','UNBOUND')]:
            snap,ev,n,o,s=self.fixture('ngap_loss');o['ngap_loss'][k]=v;self.assertEqual(self.review(snap,ev,n,o,s)['wire_correlated_setup_rejections'],0)
        snap,ev,n,o,s=self.fixture('f1_loss');s['now']+=121;self.assertEqual(self.review(snap,ev,n,o,s)['wire_correlated_setup_rejections'],0)
    def test_conflicting_retries_fail_closed(self):
        snap,ev,n,o,s=self.fixture('f1_loss');x=o['f1_loss']['qualified_rejections'][0];x.update(cause_group='radioNetwork',cause_value=17,cause_label='plmn-not-served-by-the-gnb-cu');self.assertEqual(self.review(snap,ev,n,o,s)['wire_correlated_setup_rejections'],0)
    def test_no_alarm_no_context(self):
        r=live.bind_rejections({'decisions':[]},{'alarm':[]},{},{},None,now=1800000000,cluster='c',service='s',core_service='core');self.assertEqual(r['wire_correlated_setup_rejections'],0);self.assertFalse(r['production_execution_eligible'])
    def test_server_sandbox_identity(self):
        role={'uid':'cu-uid','name':'cu','ip':'10.0.0.1'};info={'status':{'id':'a'*64,'metadata':{'uid':'cu-uid','name':'cu','namespace':live.NS},'state':'SANDBOX_READY','network':{'ip':'10.0.0.1'}},'info':{'pid':321}}
        self.assertEqual(live.sandbox_identity(info,role),('a'*64,321,'10.0.0.1'));info['status']['metadata']['uid']='other'
        with self.assertRaises(ValueError):live.sandbox_identity(info,role)
    def test_passive_capture_scope_drift(self):
        bound={'du':{'ip':'10.0.0.2','uid':'du'},'cu':{'ip':'10.0.0.1','uid':'cu'}}
        with patch.object(live,'server_scope',side_effect=[('id','/proc/1/ns/net','1'),('id','/proc/2/ns/net','2')]),patch.object(live,'root_read',return_value=''):
            self.assertEqual(live.passive_one(bound,'f1_loss')['qualified_rejections'],[])

if __name__=='__main__':unittest.main()
