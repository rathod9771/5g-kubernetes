"""Dell-native marker audit is read-only, bounded, and never claims protocol proof."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from scripts.assurance import native_protocol_bridge as b
from scripts.assurance.native_dell_observer import TARGETS
from scripts.assurance.dell_fault_workbench import HEALTH_SIGNALS


def healthy_payload(now=2000000000.):
    return {'evidence':{'schema_version':1,'observations':{
        name:{'value':True,
              'source':'sctp' if name.endswith('_connected') else 'kubernetes',
              'at':now} for name in HEALTH_SIGNALS}},'live_mutations':0}


def pods():
    return {name:{'metadata':{'name':prefix+'abc123-xyz'}}
            for name,(prefix,_) in TARGETS.items()}


class ProtocolBridgeTests(unittest.TestCase):
    def test_reuses_existing_observer_marker_definitions(self):
        from scripts.layer3.local_protocol_observer import PATTERNS
        raw=b'2026-12-02T10:00:00Z Tx F1SetupRequest, Rx NGSetupResponse'
        report=b.marker_counts(raw)
        self.assertEqual(set(report['marker_counts']),set(PATTERNS))
        self.assertEqual(report['marker_counts']['f1ap_f1_setup_request'],1)
        self.assertEqual(report['marker_counts']['ngap_ng_setup_response'],1)

    def test_no_raw_subscriber_material_leaks(self):
        raw=b'RegistrationRequest SUPI imsi-001010000000123 auth-token=TOPSECRET'
        report=b.marker_counts(raw)
        self.assertEqual(report['marker_counts']['registration_request'],1)
        s=json.dumps(report)
        self.assertNotIn('001010000000123',s)
        self.assertNotIn('TOPSECRET',s)
        self.assertNotIn('SUPI',s)

    def test_absence_remains_unknown(self):
        s={'cu':b.marker_counts(b''),'du':b.marker_counts(b''),
           'amf':b.marker_counts(b'')}
        report=b.summarize_protocol(s)
        self.assertIn('UNKNOWN',report['f1_setup'])
        self.assertIn('UNKNOWN',report['nas_registration'])
        self.assertFalse(report['native_protocol_setup_verified'])

    def test_marker_presence_still_not_proven(self):
        s={'cu':b.marker_counts(b'F1SetupResponse NGSetupResponse RegistrationAccept')}
        report=b.summarize_protocol(s)
        self.assertIn('HEURISTIC_MARKER_ONLY',report['f1_setup'])
        self.assertFalse(report['nas_registration_verified'])
        self.assertFalse(report['fresh_failure_evidence_qualified'])

    def test_failure_marker_never_qualifies_diagnosis(self):
        s={'du':b.marker_counts(b'F1SetupFailure NGSetupFailure')}
        report=b.summarize_protocol(s)
        self.assertIn('HEURISTIC_MARKER_ONLY',report['f1_setup'])
        self.assertFalse(report['fresh_failure_evidence_qualified'])

    def test_unavailable_log_not_recorded_as_empty_valid_log(self):
        report=b.marker_counts(None)
        self.assertEqual(report['availability'],'UNAVAILABLE')
        self.assertEqual(report['bytes_read'],0)

    def test_oversized_log_blocked(self):
        with self.assertRaises(b.BridgeUnavailable):
            b.marker_counts(b'x'*(b.MAX_LOG_BYTES+1))

    def test_command_exact_read_only_allowlist(self):
        for component,(prefix,_) in TARGETS.items():
            cmd=b._command(component, prefix+'abc123-xyz')
            self.assertEqual(cmd[:2],['kubectl','--request-timeout=5s'])
            self.assertNotIn('delete',cmd)
            self.assertNotIn('apply',cmd)
            self.assertNotIn('scale',cmd)
            self.assertNotIn('bash',cmd)
            self.assertIn('-n',cmd)
            self.assertIn(b.NS,cmd)
            if component=='amf':
                self.assertIn('--since=120s',cmd)
            else:
                self.assertEqual(cmd[-4:],['tail','-c',str(b.MAX_LOG_BYTES),b.LOG_CONFIG[component][1]])

    def test_wrong_target_or_component_rejected(self):
        for args in (('cu','evil-pod'),('amf','cran-srsran-cu-x'),('x','x'),
                     ('cu','cran-srsran-cu-a;rm -rf /')):
            with self.assertRaises(b.BridgeUnavailable):
                b._command(*args)

    def test_failed_fetch_returns_none_without_leak(self):
        def failed(*_,**__):
            return SimpleNamespace(returncode=1,stdout=b'secret')
        self.assertIsNone(b._bounded_run(['kubectl'],runner=failed))

    def test_oversized_fetch_returns_none(self):
        def too_big(*_,**__):
            return SimpleNamespace(returncode=0,stdout=b'A'*(b.MAX_LOG_BYTES+1))
        self.assertIsNone(b._bounded_run(['kubectl'],runner=too_big))

    def test_timeout_returns_none(self):
        def timeout(*_,**__):raise subprocess.TimeoutExpired('kubectl',2)
        self.assertIsNone(b._bounded_run(['kubectl'],runner=timeout))

    def test_wrong_context_rejected_before_cluster_queries(self):
        class Reader:
            def run(self,*args):
                self_calls.append(args)
                return 'other-cluster'
        self_calls=[]
        with mock.patch.object(b,'collect') as collect:
            with self.assertRaises(b.BridgeUnavailable):
                b.inspect_live(reader=Reader())
            collect.assert_not_called()
        self.assertEqual(self_calls,[('config','current-context')])

    def test_live_healthy_but_no_native_protocol_proof(self):
        class Reader:
            def run(self,*args):return b.EXPECTED_CONTEXT
        with mock.patch.object(b,'collect',return_value=healthy_payload()):
            with mock.patch.object(b,'_read_inventory',return_value=pods()):
                result=b.inspect_live(reader=Reader(),clock=lambda:2000000000.,
                                      capture=lambda cmd:b'F1SetupResponse NGSetupResponse')
        self.assertEqual(result['transport_readiness'],'TRANSPORT_AND_READINESS_OK')
        self.assertEqual(len(result['six_scenarios']),6)
        self.assertTrue(all(x['status']=='NO_TRIGGER' for x in result['six_scenarios']))
        self.assertFalse(result['protocol_assessment']['native_protocol_setup_verified'])
        self.assertEqual(result['recovery_executor'],'DISABLED')
        self.assertEqual(result['live_mutations'],0)

    def test_missing_pod_is_log_gap_not_fault(self):
        class Reader:
            def run(self,*args):return b.EXPECTED_CONTEXT
        incomplete=pods();incomplete['du']=None
        with mock.patch.object(b,'collect',return_value=healthy_payload()):
            with mock.patch.object(b,'_read_inventory',return_value=incomplete):
                result=b.inspect_live(reader=Reader(),clock=lambda:2000000000.,
                                      capture=lambda cmd:b'')
        self.assertEqual(result['status'],'COMPLETE_WITH_LOG_GAPS')
        self.assertEqual(result['protocol_sources']['du']['availability'],'UNAVAILABLE')
        self.assertEqual(result['live_mutations'],0)

    def test_patch_audit_includes_no_raw_patch_content(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)/'scripts/layer3/native_hooks';d.mkdir(parents=True)
            (d/'srsran-test.patch').write_text('+++ b/lib/f1ap/test.cpp\n+ secret_token=DEMOSECRET\n')
            out=b.patch_audit(Path(td))
            self.assertEqual(out['count'],1)
            self.assertEqual(out['instrumentation_patches'][0]['source_file_count'],1)
            self.assertNotIn('DEMOSECRET',json.dumps(out))
            self.assertEqual(out['instrumentation_patches'][0]['applied_to_runtime_binary'],'UNKNOWN_NOT_VERIFIED')

    def test_patch_audit_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)/'scripts/layer3/native_hooks';root.mkdir(parents=True)
            source=Path(td)/'sensitive';source.write_text('x')
            (root/'fake.patch').symlink_to(source)
            with self.assertRaises(b.BridgeUnavailable):b.patch_audit(Path(td))


if __name__=='__main__':unittest.main()
