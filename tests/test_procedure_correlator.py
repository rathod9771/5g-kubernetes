"""Offline tests: untrusted metadata never becomes live fault evidence."""
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from scripts.assurance import procedure_correlator as p


class CorrelatorTests(unittest.TestCase):
    def sctp(self, **updates):
        base = {'schema': 1, 'mode': 'DELL_PASSIVE_SCTP_METADATA_ONLY',
                'provenance': 'PASSIVE_LIVE_CAPTURE', 'live_mutations': 0,
                'counts': {'f1_sctp_frames': 5, 'ngap_sctp_frames': 10,
                           'f1_heartbeat_frames': 5, 'ngap_heartbeat_frames': 10}}
        base.update(updates)
        return base

    def test_dell_15_heartbeats_are_not_procedure_evidence(self):
        r = p.assess_sctp(self.sctp())
        self.assertEqual(r['observation'], 'SCTP_HEARTBEATS_ONLY_NO_PROCEDURE_EVIDENCE')
        self.assertFalse(r['native_fault_confirmed'])
        self.assertEqual(r['scenario_qualification']['ngap_loss'], 'NOT_QUALIFIED')

    def test_aggregated_ppid_not_setup(self):
        s = self.sctp(counts={'f1_sctp_frames': 5, 'ngap_sctp_frames': 10,
                              'f1_heartbeat_frames': 4, 'ngap_heartbeat_frames': 10,
                              'f1_cleartext_application_ppid_frames': 1})
        r = p.assess_sctp(s)
        self.assertEqual(r['observation'], 'APPLICATION_PPID_OBSERVED_NOT_TRANSACTION_PROOF')
        self.assertEqual(r['f1_setup'], 'NOT_VERIFIED')

    def test_empty_capture_not_fault(self):
        self.assertEqual(p.assess_sctp(self.sctp(counts={}))['observation'], 'NO_FRAMES_NOT_A_FAULT')

    def test_invalid_positive_claim_rejected(self):
        with self.assertRaises(p.CorrelatorError):
            p.assess_sctp(self.sctp(live_mutations=3))

    def test_malformed_frame_counts_rejected(self):
        for bad in [True, -1, 1.25, '5']:
            with self.subTest(bad=bad), self.assertRaises(p.CorrelatorError):
                p.assess_sctp(self.sctp(counts={'f1_sctp_frames': bad}))

    def test_heartbeat_greater_than_frames_rejected(self):
        with self.assertRaises(p.CorrelatorError):
            p.assess_sctp(self.sctp(counts={'f1_sctp_frames': 1, 'f1_heartbeat_frames': 2}))

    def test_bad_sctp_mode_rejected(self):
        with self.assertRaises(p.CorrelatorError):
            p.assess_sctp(self.sctp(mode='UNSUPPORTED'))

    def trace(self, *items):
        return {'schema': 1, 'mode': 'OFFLINE_STRUCTURED_EVENT_METADATA', 'events': list(items)}

    def e(self, name, fid='e'*32, t=100., prov='OFFLINE_FIXTURE'):
        origin = p.EVENT_MAP[name][2]
        return {'event': name, 'origin': origin, 'flow_id': fid,
                'timestamp': t, 'provenance': prov}

    def test_fixture_demo_succeeds_all_three(self):
        r = p.correlate_events(p._fixture())
        self.assertEqual(r['total_events'], 6)
        for group in p.PROCEDURES:
            self.assertEqual(r['by_procedure'][group]['CORRELATED_SUCCESS_UNVERIFIED'], 1)
        self.assertFalse(r['native_procedures_authenticated'])

    def test_setup_failure_is_not_root_cause(self):
        r = p.correlate_events(self.trace(self.e('NG_SETUP_REQUEST'), self.e('NG_SETUP_FAILURE', t=103)))
        self.assertEqual(r['by_procedure']['NG_SETUP']['CORRELATED_FAILURE_UNVERIFIED'], 1)
        self.assertEqual(r['fault_root_causes_proven'], 0)

    def test_registration_reject_still_unverified(self):
        r = p.correlate_events(self.trace(self.e('NAS_REGISTRATION_REQUEST'), self.e('NAS_REGISTRATION_REJECT', t=101)))
        self.assertEqual(r['by_procedure']['NAS_REGISTRATION']['CORRELATED_FAILURE_UNVERIFIED'], 1)
        self.assertFalse(r['nas_registration_verified'])

    def test_missing_response_not_failure(self):
        r = p.correlate_events(self.trace(self.e('F1_SETUP_REQUEST')))
        self.assertEqual(r['by_procedure']['F1_SETUP']['INCOMPLETE_OR_AMBIGUOUS'], 1)

    def test_duplicate_terminal_event_is_ambiguous(self):
        r = p.correlate_events(self.trace(self.e('NG_SETUP_REQUEST'), self.e('NG_SETUP_RESPONSE', t=102), self.e('NG_SETUP_FAILURE', t=103)))
        self.assertEqual(r['by_procedure']['NG_SETUP']['INCOMPLETE_OR_AMBIGUOUS'], 1)

    def test_out_of_order_invalid(self):
        r = p.correlate_events(self.trace(self.e('NG_SETUP_REQUEST', t=110), self.e('NG_SETUP_RESPONSE', t=100)))
        self.assertEqual(r['by_procedure']['NG_SETUP']['OUT_OF_ORDER_OR_WINDOW'], 1)

    def test_expired_window_invalid(self):
        r = p.correlate_events(self.trace(self.e('NG_SETUP_REQUEST', t=100), self.e('NG_SETUP_RESPONSE', t=131)))
        self.assertEqual(r['by_procedure']['NG_SETUP']['OUT_OF_ORDER_OR_WINDOW'], 1)

    def test_no_subscriber_id_field_permitted(self):
        event = self.e('NAS_REGISTRATION_REQUEST')
        event['imsi'] = '001010123456789'
        with self.assertRaises(p.CorrelatorError):
            p.correlate_events(self.trace(event))

    def test_raw_imsi_flow_id_forbidden(self):
        with self.assertRaises(p.CorrelatorError):
            p.correlate_events(self.trace(self.e('NAS_REGISTRATION_REQUEST', fid='001010123456789')))

    def test_wrong_event_origin_forbidden(self):
        event = self.e('NG_SETUP_REQUEST')
        event['origin'] = 'ue'
        with self.assertRaises(p.CorrelatorError):
            p.correlate_events(self.trace(event))

    def test_future_invalid_provenance_rejected(self):
        with self.assertRaises(p.CorrelatorError):
            p.correlate_events(self.trace(self.e('F1_SETUP_REQUEST', prov='LIVE_VERIFIED')))

    def test_nonfinite_timestamps_rejected(self):
        with self.assertRaises(p.CorrelatorError):
            p.correlate_events(self.trace(self.e('NG_SETUP_REQUEST', t=float('nan'))))

    def test_offline_input_never_claims_native_even_if_named_native(self):
        r = p.correlate_events(self.trace(self.e('F1_SETUP_REQUEST', prov='PASSIVE_DECODE_UNVERIFIED'),
                                         self.e('F1_SETUP_RESPONSE', t=101, prov='PASSIVE_DECODE_UNVERIFIED')))
        self.assertFalse(r['native_procedures_authenticated'])
        self.assertEqual(r['autonomous_recovery'], 'DISABLED')

    def test_reject_unexpected_file_outside_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            (repo/p.EVIDENCE_REL).mkdir(parents=True)
            file = repo/'other.json'
            file.write_text(json.dumps(self.sctp()))
            with self.assertRaises(p.CorrelatorError):
                p._safe_read(file, repo=repo)

    def test_safe_read_sctp_file_from_repo_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            ev = repo/p.EVIDENCE_REL
            ev.mkdir(parents=True)
            file = ev/'safe.json'
            file.write_text(json.dumps(self.sctp()))
            self.assertEqual(p.assess_sctp(p._safe_read(file, repo=repo))['status'], 'EVIDENCE_ASSESSED')

    def test_safe_read_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            ev = repo/p.EVIDENCE_REL
            ev.mkdir(parents=True)
            other = repo/'outside.json'
            other.write_text('{}')
            (ev/'link.json').symlink_to(other)
            with self.assertRaises(p.CorrelatorError):
                p._safe_read(ev/'link.json', repo=repo)

    def test_evidence_directory_symlink_outside_repo_refused(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)/'repo'
            repo.mkdir()
            outside = Path(d)/'outside'
            outside.mkdir()
            (repo/'evidence').mkdir()
            (repo/p.EVIDENCE_REL).symlink_to(outside)
            file = outside/'data.json'
            file.write_text('{}')
            with self.assertRaises(p.CorrelatorError):
                p._safe_read(file, repo=repo)

    def test_cli_demo_does_not_touch_cluster(self):
        output=io.StringIO()
        with mock.patch('sys.stdout', output):
            self.assertEqual(p.main(['--fixture-demo']), 0)
        data=json.loads(output.getvalue())
        self.assertEqual(data['live_mutations'], 0)
        self.assertEqual(data['distinct_procedure_flows'], 3)


if __name__ == '__main__':
    unittest.main()
