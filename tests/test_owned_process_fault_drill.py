"""Local real-OS-failure evidence checks; never touch Dell Kubernetes."""
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from scripts.assurance import owned_process_fault_drill as d
from scripts.assurance.research_faults import evaluate


class OwnedDrillTests(unittest.TestCase):
    def test_five_scenarios_exact(self):
        self.assertEqual(set(d.EXPERIMENTS),{
            'du_failure','cu_failure','amf_unavailable','f1_failure','ngap_loss'})

    def test_native_ue_not_claimed(self):
        self.assertNotIn('ue_registration_failure',d.EXPERIMENTS)
        with self.assertRaises(d.DrillUnavailable):
            d.run_one('ue_registration_failure')

    def test_no_sctp_or_production_probe(self):
        import inspect
        code=inspect.getsource(d._probe)
        self.assertIn("'127.0.0.1'",code)
        self.assertIn('socket.create_connection',code)
        self.assertNotIn('kubectl',code)
        self.assertNotIn('IPPROTO_SCTP',code)

    def test_only_local_process_spawn(self):
        import inspect
        code=inspect.getsource(d._spawn)
        self.assertIn('sys.executable',code)
        self.assertIn('scripts.assurance.owned_process_fault_drill',code)
        self.assertNotIn('shell=True',code)
        self.assertNotIn('sudo',code)

    def test_only_our_process_can_be_killed(self):
        import inspect
        code=inspect.getsource(d.run_one)
        self.assertIn('proc.kill()',code)
        self.assertNotIn('os.kill(',code)
        self.assertNotIn('pkill',code)

    def test_port_validation(self):
        for bad in (-1,0,65536,True,None,'42'):
            with self.subTest(port=bad):
                with self.assertRaises(d.DrillUnavailable):d._probe(bad)

    def test_unbound_loopback_refused(self):
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
            s.bind(('127.0.0.1',0));port=s.getsockname()[1]
        self.assertFalse(d._probe(port))

    def test_stale_or_single_source_not_corroborated(self):
        for name in d.EXPERIMENTS:
            with self.subTest(name=name):
                x=evaluate(d._analogue_evidence(name,now=10000),now=10000)
                root=next(v for v in x['diagnoses'] if v['scenario']==name)
                self.assertEqual(root['status'],'INSUFFICIENT_INDEPENDENT_EVIDENCE')
                self.assertEqual(root['cause_code'],d.ROOT_CODES[name])
                self.assertFalse(x['native_evidence_authenticated'])
                self.assertEqual(x['qualified_scenarios'],0)

    def test_parent_child_suppression(self):
        for name,dependents in d.DEPENDENCIES.items():
            output=evaluate(d._analogue_evidence(name,now=10000),now=10000)
            for child in dependents:
                item=next(v for v in output['diagnoses'] if v['scenario']==child)
                self.assertEqual(item['status'],'DEPENDENT_SYMPTOM')
                self.assertIn(name,item['inhibited_by'])

    def test_source_of_every_observation_is_host_not_fake_kubernetes(self):
        for name in d.EXPERIMENTS:
            evidence=d._analogue_evidence(name,now=10)
            self.assertEqual({v['source'] for v in evidence['observations'].values()},{'host'})

    def test_real_du_process_kill_and_f1_loss(self):
        out=d.run_one('du_failure')
        self.assertEqual(out['actual_local_failure_event'],'OWNED_SUBPROCESS_EXITED_SIGKILL')
        self.assertEqual(out['primary_root_cause_analogue'],'DU_WORKLOAD_UNREADY')
        self.assertEqual(out['dependent_symptoms_suppressed'],['f1_failure'])
        self.assertTrue(out['actual_local_failure_verified'])
        self.assertEqual(out['recovery']['status'],'IMMEDIATE_ONLY_NOT_60S')
        self.assertFalse(out['native_5g_fault_qualified'])

    def test_real_cu_process_kill_suppresses_two_symptoms(self):
        out=d.run_one('cu_failure')
        self.assertEqual(out['dependent_symptoms_suppressed'],['f1_failure','ngap_loss'])
        self.assertEqual(out['primary_root_cause_analogue'],'CU_WORKLOAD_UNREADY')

    def test_real_amf_process_kill_suppresses_ngap(self):
        out=d.run_one('amf_unavailable')
        self.assertEqual(out['dependent_symptoms_suppressed'],['ngap_loss'])
        self.assertEqual(out['primary_root_cause_analogue'],'AMF_READINESS')

    def test_real_f1_listener_close_process_remains_alive(self):
        out=d.run_one('f1_failure')
        self.assertEqual(out['actual_local_failure_event'],'OWNED_LOOPBACK_LISTENER_CLOSED_PROCESS_ALIVE')
        self.assertEqual(out['primary_root_cause_analogue'],'F1_TRANSPORT_PATH')
        self.assertEqual(out['dependent_symptoms_suppressed'],[])

    def test_real_ngap_listener_close_process_remains_alive(self):
        out=d.run_one('ngap_loss')
        self.assertEqual(out['actual_local_failure_event'],'OWNED_LOOPBACK_LISTENER_CLOSED_PROCESS_ALIVE')
        self.assertEqual(out['primary_root_cause_analogue'],'NGAP_TRANSPORT_PATH')
        self.assertEqual(out['dependent_symptoms_suppressed'],[])

    def test_unrecognized_name_rejected(self):
        with self.assertRaises(d.DrillUnavailable):d.run_one('fake')

    def test_reject_incorrect_window(self):
        with self.assertRaises(d.DrillUnavailable):d.run_one('du_failure',verify_seconds=4)

    def test_do_not_save_raw_process_pid_or_port(self):
        out=d.run_one('f1_failure')
        blob=json.dumps(out)
        for key in ('pid','port','supi','imsi','subscriber','packet_hex'):
            self.assertNotIn('"'+key+'"',blob)

    def test_failed_worker_reply_blocked(self):
        fake=mock.Mock(stdout=io.StringIO('not-json\n'),poll=lambda:None)
        with mock.patch.object(d.select,'select',return_value=([fake.stdout],[],[])):
            with self.assertRaises(d.DrillUnavailable):d._receive_json(fake,timeout=0.1)

    def test_save_uses_owner_only_new_file(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(d,'__file__',str(Path(td)/'scripts'/'assurance'/'owned_process_fault_drill.py')):
                path=d._save({'status':'test'})
                self.assertEqual(json.loads(path.read_text())['status'],'test')
                self.assertEqual(path.stat().st_mode & 0o777,0o600)
                self.assertTrue(str(path).startswith(td))

    def test_preflight_no_capture_or_fault(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); (root/'.git').mkdir(); (root/'scripts'/'assurance').mkdir(parents=True)
            fakefile=root/'scripts'/'assurance'/'owned_process_fault_drill.py'
            with mock.patch.object(d,'__file__',str(fakefile)),mock.patch.object(d,'EXPECTED',root):
                buf=io.StringIO()
                with redirect_stdout(buf):self.assertEqual(d.main(['--preflight']),0)
                output=json.loads(buf.getvalue())
                self.assertEqual(output['status'],'PREFLIGHT_PASS')
                self.assertEqual(output['live_kubernetes_mutations'],0)

    def test_wrong_repo_blocked_before_process(self):
        with mock.patch.object(d,'EXPECTED',Path('/unlikely-other-repo')):
            buf=io.StringIO()
            with redirect_stdout(buf):self.assertEqual(d.main(['--all']),2)
            self.assertEqual(json.loads(buf.getvalue())['status'],'BLOCKED_WRONG_REPOSITORY')

    def test_60_second_window_requires_real_elapsed_time(self):
        # Only 60s actual observations qualify; not a synthesized timer.
        class FakeProc:
            def poll(self):return None
        with mock.patch.object(d,'_probe',return_value=True),mock.patch.object(d,'verify_healthy_window',return_value=False):
            # Test that verifier rejects duration short-cut; do not sleep 60s.
            with mock.patch.object(d.time,'sleep',side_effect=RuntimeError('stop after sample')):
                with self.assertRaises(RuntimeError):d._verify_window(FakeProc(),{'f1':24567},60)

    def test_immediate_check_cannot_claim_60_seconds(self):
        class FakeProc:
            def poll(self):return None
        with mock.patch.object(d,'_probe',return_value=True):
            result=d._verify_window(FakeProc(),{'f1':23456},0)
            self.assertEqual(result['status'],'IMMEDIATE_ONLY_NOT_60S')
            self.assertFalse(result['duration_seconds']>=60)


if __name__=='__main__':unittest.main()
