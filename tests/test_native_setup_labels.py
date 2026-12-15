"""Offline contract tests for bounded setup marker collector; no tshark invocations."""
import json
import unittest
from unittest import mock

from scripts.assurance import native_setup_labels as mod

IPS = {'cu':'10.244.0.139','du':'10.244.0.140','amf':'10.244.0.42'}


def row(family='F1_SETUP', role='request', *, at=1796269001.0, tsn=12,
        direction=True, ppid=None, labels=None, src=None, dst=None):
    ix = next(i for i, (k, r, *_rest) in enumerate(mod.MARKERS) if k == family and r == role)
    _, _, origin, dest, expected = mod.MARKERS[ix]
    values = [str(at), src or IPS[origin], dst or IPS[dest],
              '38472' if family=='F1_SETUP' else '38412', '44444',
              str(expected if ppid is None else ppid), str(tsn)] + [''] * 6
    values[7+ix] = '1'
    if labels:
        for marker in labels:
            values[7+marker] = '1'
    if not direction:
        values[1], values[2] = values[2], values[1]
    return '\t'.join(values)


class TestSetupLabels(unittest.TestCase):
    def test_command_reuses_exact_original_filter(self):
        with mock.patch.object(mod.shutil, 'which', return_value='/usr/bin/tshark'):
            original=mod.probe.capture_command(IPS,duration=25,max_packets=150,sudo=True)
            actual=mod.capture_command(IPS,duration=25,packets=150,sudo=True)
        self.assertEqual(original[:original.index('-T')],actual[:actual.index('-T')])
        self.assertEqual(actual[:2],['sudo','-n'])
        self.assertIn('f1ap.F1SetupRequest_element', actual)
        self.assertIn('ngap.NGSetupFailure_element',actual)
        self.assertNotIn('nas_5gs.mm.supi',actual)
        self.assertNotIn('-w',actual)

    def test_invalid_duration_rejected(self):
        for duration in (0,61,100,False,'25'):
            with self.assertRaises(ValueError):
                mod.capture_command(IPS,duration=duration)

    def test_empty_capture_not_a_fault(self):
        result=mod.summarize([], IPS)
        self.assertEqual(result['status'],'NO_SETUP_MARKERS_NOT_A_FAULT')
        self.assertEqual(result['confirmed_faults'],0)

    def test_heartbeats_without_ppid_not_a_fault(self):
        result=mod.summarize([row(ppid=0)],IPS)
        self.assertEqual(result['status'],'NO_SETUP_MARKERS_NOT_A_FAULT')
        self.assertEqual(result['counters']['frames_without_cleartext_app_ppid'],1)

    def test_f1_success_is_temporal_candidate_not_proof(self):
        result=mod.summarize([row(tsn=1),row('F1_SETUP','success',tsn=2,at=1796269002)],IPS)
        self.assertEqual(result['procedure_candidate_counts']['F1_SETUP']['temporal_success_candidates_unverified'],1)
        self.assertFalse(result['native_setup_authenticated'])
        self.assertFalse(result['nas_registration_verified'])

    def test_ng_success_is_temporal_candidate(self):
        result=mod.summarize([row('NG_SETUP','request',tsn=1),row('NG_SETUP','success',tsn=2,at=1796269002)],IPS)
        self.assertEqual(result['procedure_candidate_counts']['NG_SETUP']['temporal_success_candidates_unverified'],1)

    def test_fail_outcome_is_not_root_cause(self):
        result=mod.summarize([row(tsn=1),row('F1_SETUP','failure',tsn=2,at=1796269002)],IPS)
        self.assertEqual(result['procedure_candidate_counts']['F1_SETUP']['temporal_failure_candidates_unverified'],1)
        self.assertEqual(result['confirmed_faults'],0)

    def test_duplicate_linux_any_frame_dedup(self):
        source=row(tsn=17)
        result=mod.summarize([source,source,row('F1_SETUP','success',tsn=18,at=1796269002)],IPS)
        self.assertEqual(result['counters']['duplicate_tsn_records_ignored'],1)
        self.assertEqual(result['procedure_candidate_counts']['F1_SETUP']['requests_seen'],1)

    def test_two_requests_ambiguous(self):
        result=mod.summarize([row(tsn=11),row(tsn=12,at=1796269001.5),
                              row('F1_SETUP','success',tsn=13,at=1796269002)],IPS)
        self.assertNotIn('temporal_success_candidates_unverified',result['procedure_candidate_counts']['F1_SETUP'])
        self.assertEqual(result['procedure_candidate_counts']['F1_SETUP']['ambiguous_multiple_pending_requests'],1)

    def test_orphan_response_never_proves_setup(self):
        result=mod.summarize([row('F1_SETUP','success')],IPS)
        self.assertEqual(result['procedure_candidate_counts']['F1_SETUP']['orphan_outcomes_no_request'],1)

    def test_unresolved_request_is_not_a_failure(self):
        result=mod.summarize([row()],IPS)
        self.assertEqual(result['procedure_candidate_counts']['F1_SETUP']['pending_unresolved_requests_not_a_fault'],1)
        self.assertEqual(result['confirmed_faults'],0)

    def test_out_of_window_not_matched(self):
        result=mod.summarize([row(tsn=1),row('F1_SETUP','success',tsn=2,at=1796269099)],IPS)
        self.assertEqual(result['procedure_candidate_counts']['F1_SETUP']['orphan_outcomes_no_request'],1)
        self.assertEqual(result['confirmed_faults'],0)

    def test_out_of_order_not_matched(self):
        result=mod.summarize([row(tsn=1,at=1796269002),row('F1_SETUP','success',tsn=2,at=1796269001)],IPS)
        self.assertEqual(result['procedure_candidate_counts']['F1_SETUP']['orphan_outcomes_no_request'],1)

    def test_wrong_direction_rejected(self):
        result=mod.summarize([row(direction=False)],IPS)
        self.assertEqual(result['counters']['direction_or_family_mismatch'],1)
        self.assertEqual(result['confirmed_faults'],0)

    def test_unrelated_endpoint_rejected(self):
        result=mod.summarize([row(src='10.244.0.99')],IPS)
        self.assertEqual(result['counters']['rejected_rows'],1)

    def test_wrong_link_family_marker_rejected(self):
        # Valid F1 tuple but NGAP marker field + NGAP PPID.
        values=row().split('\t')
        values[5]='60'
        values[7]=''
        values[10]='1'
        result=mod.summarize(['\t'.join(values)],IPS)
        self.assertEqual(result['status'],'NO_SETUP_MARKERS_NOT_A_FAULT')

    def test_ambiguous_multiple_fields_rejected(self):
        result=mod.summarize([row(labels=[1])],IPS)
        self.assertEqual(result['counters']['ambiguous_or_unrecognized_app_frames'],1)

    def test_missing_tsn_rejected(self):
        values=row().split('\t')
        values[6]=''
        result=mod.summarize(['\t'.join(values)],IPS)
        self.assertEqual(result['counters']['missing_or_ambiguous_tsn'],1)

    def test_oversized_row_rejected(self):
        result=mod.summarize(['A'*4096],IPS)
        self.assertEqual(result['counters']['rejected_rows'],1)

    def test_raw_subscriber_data_not_saved(self):
        malicious=row() + '\tSUPI-1234567890'
        result=mod.summarize([malicious],IPS)
        self.assertNotIn('SUPI',json.dumps(result))
        self.assertTrue(result['raw_packets_or_field_rows_saved'] is False)

    def test_non_unique_ips_rejected(self):
        with self.assertRaises(ValueError):
            mod.summarize([],{'cu':IPS['cu'],'du':IPS['cu'],'amf':IPS['amf']})

    def test_bad_window_rejected(self):
        with self.assertRaises(ValueError):
            mod.summarize([],IPS,window_seconds=121)

    def test_offline_demo_provenance_not_live(self):
        result=mod._offline_demo()
        self.assertEqual(result['provenance'],'SIMULATED')
        self.assertFalse(result['native_setup_authenticated'])
        self.assertEqual(result['confirmed_faults'],0)

    def test_preflight_cannot_invoke_capture(self):
        with mock.patch.object(mod.probe,'endpoints',return_value=IPS), \
             mock.patch.object(mod.os,'geteuid',return_value=1000), \
             mock.patch.object(mod.shutil,'which',return_value='/usr/bin/tshark'), \
             mock.patch.object(mod.subprocess,'run',side_effect=AssertionError('capture attempted')):
            import io
            from contextlib import redirect_stdout
            stdout=io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(mod.main(['--preflight']),0)
            self.assertEqual(json.loads(stdout.getvalue())['capture_attempted'],False)

    def test_capture_failure_fails_closed(self):
        with mock.patch.object(mod.probe,'endpoints',return_value=IPS), \
             mock.patch.object(mod.os,'geteuid',return_value=1000), \
             mock.patch.object(mod.shutil,'which',return_value='/usr/bin/tshark'), \
             mock.patch.object(mod.subprocess,'run',return_value=mock.Mock(returncode=1,stdout=b'',stderr=b'fail')):
            self.assertEqual(mod.main(['--capture']),2)

    def test_capture_does_not_create_report_for_failed_run(self):
        with mock.patch.object(mod.probe,'endpoints',return_value=IPS), \
             mock.patch.object(mod.os,'geteuid',return_value=1000), \
             mock.patch.object(mod.shutil,'which',return_value='/usr/bin/tshark'), \
             mock.patch.object(mod.subprocess,'run',return_value=mock.Mock(returncode=1,stdout=b'',stderr=b'')), \
             mock.patch.object(mod,'_new_report',side_effect=AssertionError('report attempted')):
            self.assertEqual(mod.main(['--capture']),2)


if __name__=='__main__':
    unittest.main()
