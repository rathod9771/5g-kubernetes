"""Native historical CU/DU config log classification: no live alarms or changes."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts.assurance import native_startup_history as mod


class NativeStartupHistoryTests(unittest.TestCase):
    def setUp(self):
        self.boot = '2026-12-03T07:54:27+00:00'
        self.roles = mod.demo_real_evidence()['scenarios']
        self.data = {
            'cu': {'pod_role':'cu','currently_ready':True,'restart_count':2,
                   'last_termination_reason':'Error','last_exit_code':110,
                   'last_terminated_utc':'2026-12-03T07:55:04Z'},
            'du': {'pod_role':'du','currently_ready':True,'restart_count':2,
                   'last_termination_reason':'Error','last_exit_code':110,
                   'last_terminated_utc':'2026-12-03T07:55:07Z'},
        }
        self.log = {
            'cu': ('2026-12-03T13:25:04.744368365+05:30 C-RAN CU starting: POD_IP=10.244.0.136 AMF_IP=\n'
                   '2026-12-03T13:25:04.765916396+05:30 INI was not able to parse cu_cp.amf.addr.++\n'),
            'du': ('2026-12-03T13:25:07.559880163+05:30 C-RAN DU starting: POD_IP=10.244.0.150 CU_IP=\n'
                   '2026-12-03T13:25:07.638716793+05:30 INI was not able to parse f1ap.cu_cp_addr.++\n'),
        }

    def check(self, role='cu', log=None, rec=None, boot=None):
        return mod.classify(role, self.log[role] if log is None else log,
                            self.data[role] if rec is None else rec,
                            self.boot if boot is None else boot,
                            origin='USER_SUPPLIED_TRANSCRIPT_REPLAY')

    def test_dec03_replay_exactly_two(self):
        out = mod.demo_real_evidence()
        self.assertEqual(out['confirmed_application_failure_mechanisms'], 2)
        self.assertEqual(out['scenarios']['cu']['original_layer3_code'], 'CU_CONFIG')
        self.assertEqual(out['scenarios']['du']['original_layer3_code'], 'DU_CONFIG')

    def test_historical_not_current(self):
        out = mod.demo_real_evidence()
        self.assertTrue(out['historical_findings_do_not_trigger_live_alarms'])
        self.assertEqual(out['native_six_scenario_root_causes_qualified'], 0)
        self.assertEqual(out['autonomous_recovery'], 'DISABLED')

    def test_cu_empty_peer(self):
        r = self.check('cu')
        self.assertEqual(r['empty_peer_variable'], 'AMF_IP')
        self.assertTrue(r['native_failure_mechanism_observed'])
        self.assertFalse(r['native_root_cause_proven'])

    def test_du_empty_peer(self):
        r = self.check('du')
        self.assertEqual(r['empty_peer_variable'], 'CU_IP')
        self.assertEqual(r['original_layer3_code'], 'DU_CONFIG')

    def test_stale_log_does_not_qualify(self):
        log=self.log['cu'].replace('2026-12-03T13:25:04.', '2026-11-30T13:25:04.')
        self.assertEqual(self.check(log=log)['classification'], 'EVENT_TIME_MISMATCH_NOT_CORROBORATED')

    def test_only_error_not_enough(self):
        log=self.log['cu'].splitlines()[1]+'\n'
        self.assertEqual(self.check(log=log)['classification'], 'AMBIGUOUS_OR_MISSING_NATIVE_MARKERS')

    def test_only_start_not_enough(self):
        log=self.log['cu'].splitlines()[0]+'\n'
        self.assertEqual(self.check(log=log)['classification'], 'AMBIGUOUS_OR_MISSING_NATIVE_MARKERS')

    def test_clean_logs_no_fault(self):
        self.assertEqual(self.check(log='')['classification'], 'NO_NATIVE_CONFIG_ERROR_SIGNATURE')

    def test_nonempty_peer_rejects_empty_label(self):
        log=self.log['cu'].replace('AMF_IP=\n','AMF_IP=10.99.85.102\n')
        self.assertEqual(self.check(log=log)['classification'],
                         'NONEMPTY_PEER_PARSER_FAILURE_DIFFERENT_CAUSE')

    def test_mismatched_parser_field(self):
        log=self.log['cu'].replace('cu_cp.amf.addr','f1ap.cu_cp_addr')
        self.assertEqual(self.check(log=log)['classification'],'AMBIGUOUS_OR_MISSING_NATIVE_MARKERS')

    def test_multiple_start_events_ambiguous(self):
        log=self.log['cu'].splitlines()[0]+'\n'+self.log['cu']
        self.assertEqual(self.check(log=log)['classification'],'AMBIGUOUS_OR_MISSING_NATIVE_MARKERS')

    def test_multiple_parser_events_ambiguous(self):
        log=self.log['cu']+self.log['cu'].splitlines()[1]+'\n'
        self.assertEqual(self.check(log=log)['classification'],'AMBIGUOUS_OR_MISSING_NATIVE_MARKERS')

    def test_too_many_log_lines(self):
        with self.assertRaises(ValueError): self.check(log='line\n'*181)

    def test_log_size_limit(self):
        with self.assertRaises(ValueError): self.check(log='x'*32769)

    def test_no_previous_log_not_a_fault(self):
        out=mod.classify('cu', None,self.data['cu'],self.boot, origin='LIVE_READ_ONLY')
        self.assertEqual(out['classification'],'PREVIOUS_LOG_UNAVAILABLE')

    def test_no_restart_not_a_fault(self):
        rec=deepcopy(self.data['cu']);rec['restart_count']=0
        self.assertEqual(self.check(rec=rec)['classification'],'NO_RETAINED_POST_BOOT_TERMINATION')

    def test_no_previous_termination_not_a_fault(self):
        rec=deepcopy(self.data['cu']);rec['last_terminated_utc']=None
        self.assertEqual(self.check(rec=rec)['classification'],'NO_RETAINED_POST_BOOT_TERMINATION')

    def test_old_boot_no_fault(self):
        self.assertEqual(self.check(boot='2026-12-01T07:54:27+00:00')['classification'],
                         'NO_RETAINED_POST_BOOT_TERMINATION')

    def test_parser_before_start_blocked(self):
        lines=self.log['cu'].splitlines()
        self.assertEqual(self.check(log='\n'.join(reversed(lines)))['classification'],
                         'NATIVE_STARTUP_EMPTY_PEER_PARSE_FAILURE_CORROBORATED')
        # Ordering in log file isn't trusted; timestamp ordering is authoritative.

    def test_parser_time_before_start_blocked(self):
        s=self.log['cu'].replace('13:25:04.765916396','13:25:03.765916396')
        self.assertEqual(self.check(log=s)['classification'],'EVENT_TIME_MISMATCH_NOT_CORROBORATED')

    def test_parser_late_blocked(self):
        s=self.log['cu'].replace('13:25:04.765916396','13:25:25.765916396')
        self.assertEqual(self.check(log=s)['classification'],'EVENT_TIME_MISMATCH_NOT_CORROBORATED')

    def test_future_parser_after_exit_blocked(self):
        s=self.log['cu'].replace('13:25:04.765916396','13:25:11.765916396')
        self.assertEqual(self.check(log=s)['classification'],'EVENT_TIME_MISMATCH_NOT_CORROBORATED')

    def test_reject_invalid_boot(self):
        with self.assertRaises(ValueError): self.check(boot='nonsense')

    def test_reject_invalid_roles(self):
        rec=deepcopy(self.data['cu']);rec['pod_role']='du'
        with self.assertRaises(ValueError): self.check(rec=rec)

    def test_reject_wrong_role(self):
        with self.assertRaises(ValueError):
            mod.classify('amf','',{},self.boot,origin='LIVE_READ_ONLY')

    def test_reject_invalid_origin(self):
        with self.assertRaises(ValueError):
            mod.classify('cu',self.log['cu'],self.data['cu'],self.boot,origin='LIVE_FAULT_PROVEN')

    def test_invalid_restart_type(self):
        rec=deepcopy(self.data['cu']);rec['restart_count']=True
        with self.assertRaises(ValueError): self.check(rec=rec)

    def test_invalid_exit_code(self):
        rec=deepcopy(self.data['cu']);rec['last_exit_code']=999
        with self.assertRaises(ValueError): self.check(rec=rec)

    def test_no_raw_ip_in_report(self):
        raw=json.dumps(mod.demo_real_evidence())
        self.assertNotIn('10.244.0.136',raw)
        self.assertNotIn('10.244.0.150',raw)
        self.assertNotIn('10.99.85.102',raw)
        self.assertNotIn('INI was not able',raw)

    def test_no_3gpp_cause_invented(self):
        r=self.check()
        self.assertFalse(r['native_3gpp_cause_ie_observed'])
        self.assertIsNone(r['standardized_3gpp_cause'])

    def test_does_not_create_current_alarm(self):
        r=self.check()
        self.assertTrue(r['historical_not_current_alarm'])
        self.assertEqual(r['recovery_action'],'DISABLED')

    def test_live_refuses_root(self):
        with mock.patch.object(mod.os, 'geteuid',return_value=0):
            with self.assertRaises(RuntimeError): mod.live_once()

    def test_live_reads_previous_only(self):
        snapshot={'schema':1,'node':mod.history.NODE,'namespace':mod.history.NAMESPACE,
                  'boot_at_utc':self.boot,'roles':self.data}
        with mock.patch.object(mod.os,'geteuid',return_value=1000),\
             mock.patch.object(mod.history,'live_snapshot',return_value=snapshot),\
             mock.patch.object(mod,'_pod_names',return_value={
                 'cu':'cran-srsran-cu-6ff9d8c869-v4j6h','du':'cran-srsran-du-75d7ccb78b-6flrs'}),\
             mock.patch.object(mod.history,'_run',side_effect=lambda args, **kw:
                 self.log[args[7] if False else 'cu'] if 'cu' in args else self.log['du']) as runner:
            out=mod.live_once()
        self.assertEqual(out['confirmed_application_failure_mechanisms'],2)
        commands=[c.args[0] for c in runner.call_args_list]
        self.assertEqual(len(commands),2)
        self.assertTrue(all(c[:2]==['kubectl','logs'] and '--previous' in c and
                            '--limit-bytes=32768' in c for c in commands))

    def test_live_missing_log_fails_closed(self):
        snapshot={'schema':1,'node':mod.history.NODE,'namespace':mod.history.NAMESPACE,
                  'boot_at_utc':self.boot,'roles':self.data}
        with mock.patch.object(mod.os,'geteuid',return_value=1000),\
             mock.patch.object(mod.history,'live_snapshot',return_value=snapshot),\
             mock.patch.object(mod,'_pod_names',return_value={'cu':'cran-srsran-cu-1','du':'cran-srsran-du-1'}),\
             mock.patch.object(mod.history,'_run',side_effect=RuntimeError('missing')):
            out=mod.live_once()
        self.assertEqual(out['confirmed_application_failure_mechanisms'],0)
        self.assertEqual(out['scenarios']['cu']['classification'],'PREVIOUS_LOG_UNAVAILABLE')

    def test_pod_lookup_requires_exactly_one(self):
        with mock.patch.object(mod.history,'_run',return_value='cran-srsran-cu-a\ncran-srsran-cu-b\ncran-srsran-du-a\n'):
            with self.assertRaises(RuntimeError): mod._pod_names()

    def test_invalid_report_fails_closed(self):
        with self.assertRaises(ValueError):mod.report(self.boot,[],{},origin='LIVE_READ_ONLY')

    def test_cli_replay_no_mutation(self):
        with mock.patch('sys.stdout',new_callable=io.StringIO) as stdout:
            self.assertEqual(mod.main(['--replay-dec03']),0)
        result=json.loads(stdout.getvalue())
        self.assertEqual(result['confirmed_application_failure_mechanisms'],2)
        self.assertEqual(result['live_kubernetes_mutations'],0)


if __name__=='__main__':
    unittest.main()
