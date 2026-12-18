import contextlib, copy, hashlib, io, json, os, sys, tempfile, types, unittest
from pathlib import Path
from unittest.mock import Mock, patch
from scripts.assurance import l3_r41_five_safety_fix as fix
from scripts.assurance import l3_r41_five_safety as old
from scripts.assurance.engine import Engine
from scripts.assurance.store import Store
from scripts.assurance.catalog import load_catalog
from test_l3_r41_five_recovery import pods, nodes, T, term, c

class LiveEntryTests(unittest.TestCase):
    @contextlib.contextmanager
    def environment(self, module=fix, *, active=False, drift=False, context_bad=False, missing_journal=False):
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as stack:
            root=Path(d); (root/'.git').mkdir(); (root/'scripts').mkdir()
            journal=root/'.runtime/assurance.sqlite'
            state={'context':{'namespace':fix.NS,'cluster_uid':'cluster'},'osm':{'active_instance_id':'ran','core_instance_id':'core'}}
            st=root/'state.json'; st.write_text(json.dumps(state))
            cfg={'ACTIVE_STATE_PATH':str(st),'RUNTIME_DIR':str(root/'.runtime'),'OSM_KUBECONFIG_PATH':'not-a-real-kubeconfig'}
            p=pods(); n=nodes()
            if not missing_journal:
                store=Store(journal); clock=[T-100]; en=Engine(store,load_catalog(),lambda:clock[0]);en.control('OBSERVE_ONLY',emergency_stop=False)
                if active:
                    for at in (T-100,T-70,T-30,T):
                        clock[0]=at;en.ingest({'alarm_type':'DUUnavailable','cluster':'cluster','namespace':fix.NS,'resource':fix.five.TARGETS['du'][0]+'abc','node':'node','service':'ran','timestamp':at,'observations':{'resource_uid':'du-private-uid','pod_ready':False,'f1_association':False,'protected_state':False}})
                    idx=next(i for i,row in enumerate(p['items']) if row['metadata']['name'].startswith(fix.five.TARGETS['du'][0]))
                    c(p,idx).update(ready=False,state={'waiting':{'reason':'CrashLoopBackOff'}},lastState={'terminated':term(T-10)})
                    p['items'][idx]['status']['conditions']=[{'type':'Ready','status':'False'}]
            before=hashlib.sha256(journal.read_bytes()).hexdigest() if journal.exists() else None
            reader=Mock(side_effect=[copy.deepcopy(p),copy.deepcopy(n),copy.deepcopy(n),copy.deepcopy(p)])
            reader.run_json.return_value={'current-context':'bad' if context_bad else fix.EXPECTED_CONTEXT}
            factory=stack.enter_context(patch('scripts.assurance.kubernetes.KubernetesReader',return_value=reader))
            safe={'mode':'OBSERVE_ONLY','emergency_stop':False,'executor':'DISABLED'}
            stack.enter_context(patch('scripts.assurance.l3_r36_research_protocol_bridge.governance',side_effect=[safe,dict(safe,emergency_stop=drift)]))
            stack.enter_context(patch.dict(sys.modules,{'runtime_config':types.SimpleNamespace(load_config=lambda **kw:cfg),'state_schema':types.SimpleNamespace(validate_state=lambda s,r:s),'scenario_registry':types.SimpleNamespace(load_registry=lambda:{})}))
            stack.enter_context(patch.object(module,'ROOT',root)); stack.enter_context(patch.object(sys,'path',list(sys.path)))
            stack.enter_context(patch.object(module.time,'time',side_effect=[T,T+10,T+11])); stack.enter_context(patch.object(module.time,'sleep'))
            cwd=Path.cwd(); os.chdir(root);stack.callback(os.chdir,cwd)
            yield reader,factory
            self.assertEqual(before,hashlib.sha256(journal.read_bytes()).hexdigest() if journal.exists() else None)
    def test_original_nameerror_reproduced(self):
        with self.environment(old):
            with self.assertRaisesRegex(NameError,'current_evidence'):old.inspect_live()
    def test_corrected_full_entry(self):
        with self.environment() as (reader,factory):
            r=fix.inspect_live();self.assertEqual(r['schema'],'l3-r41-five-safety-preview-v1');self.assertEqual(r['active_five_alarms'],0);self.assertFalse(r['execution_allowed']);self.assertEqual(r['scenario_count'],5);self.assertEqual(r['journal_writes'],0);self.assertEqual(r['kubernetes_mutations'],0)
            self.assertEqual(reader.call_count,4);self.assertEqual(reader.run_json.call_count,2);self.assertEqual(factory.call_args.kwargs['budget'],4)
            self.assertTrue(all(x['scope_bound'] for x in r['role_observations']))
    def test_active_incident_safety(self):
        with self.environment(active=True):
            r=fix.inspect_live(); self.assertEqual(len(r['decisions']),1);d=r['decisions'][0];self.assertEqual(d['candidate_cause'],'DU_OOMKILLED');self.assertIn('ROLLBACK_NOT_VALIDATED',d['safety_review']['safety_blockers']);self.assertFalse(d['safety_review']['execution_allowed'])
    def test_governance_drift(self):
        with self.environment(drift=True):
            with self.assertRaisesRegex(ValueError,'STATE_OR_GOVERNANCE_DRIFT'):fix.inspect_live()
    def test_context_mismatch(self):
        with self.environment(context_bad=True) as (reader,_):
            with self.assertRaisesRegex(ValueError,'CONTEXT_MISMATCH'):fix.inspect_live()
            self.assertEqual(reader.call_count,0)
    def test_missing_journal(self):
        with self.environment(missing_journal=True):
            with self.assertRaisesRegex(ValueError,'JOURNAL_MISSING_OR_LINKED'):fix.inspect_live()
    def test_cli_success(self):
        with self.environment(),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(fix.main(['--inspect-live-readonly']),0);self.assertEqual(json.loads(out.getvalue())['recovery_executor'],'DISABLED')
    def test_cli_blocked_redacted(self):
        with self.environment(),patch.object(fix,'inspect_live',side_effect=RuntimeError('secret-path')),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(fix.main(['--inspect-live-readonly']),2);r=json.loads(out.getvalue());self.assertNotIn('secret-path',out.getvalue());self.assertEqual(r['recovery_executor'],'DISABLED');self.assertTrue(r['source_frames'])
