"""Regression contract: Dell fault workbench is read-only and fail-closed."""
import unittest
from scripts.assurance.dell_fault_workbench import (
    characterize, rollup, collect_once, run_window, rehearse_six, HEALTH_SIGNALS,
)


def bundle(**overrides):
    obs = {key: {'value': True, 'source': ('sctp' if key.endswith('connected') else 'kubernetes'),
                 'at': 2000000000.}
           for key in HEALTH_SIGNALS}
    for k, v in overrides.items():
        if v is None:
            obs.pop(k, None)
        else:
            obs[k]['value'] = v
    return {'evidence': {'schema_version':1,'observations':obs},'live_mutations':0}


def current(p, at=2000000000.):
    return characterize(p, at=at)


class DellWorkbenchTests(unittest.TestCase):
    def test_healthy_transport_is_not_proof_of_nas(self):
        report=current(bundle())
        self.assertEqual(report['transport_readiness'],'TRANSPORT_AND_READINESS_OK')
        self.assertEqual(report['native_protocol_setup'],'UNKNOWN')
        self.assertEqual(report['nas_registration_outcome'],'UNKNOWN')
        self.assertTrue(all(i['status']=='NO_TRIGGER' for i in report['scenarios']))

    def test_missing_connection_not_assumed_healthy(self):
        p=current(bundle(f1_connected=None))
        self.assertEqual(p['transport_readiness'],'UNKNOWN')

    def test_real_disconnection_candidate_not_autorestart(self):
        p=current(bundle(f1_connected=False))
        s={x['scenario']:x['status'] for x in p['scenarios']}
        self.assertEqual(s['f1_failure'],'CORROBORATED_CANDIDATE')
        self.assertEqual(p['live_mutations'],0)

    def test_du_failure_becomes_parent_of_f1(self):
        p=current(bundle(du_ready=False,f1_connected=False))
        s={x['scenario']:x for x in p['scenarios']}
        self.assertEqual(s['du_failure']['status'],'CORROBORATED_CANDIDATE')
        self.assertEqual(s['f1_failure']['status'],'DEPENDENT_SYMPTOM')

    def test_untrusted_payload_cannot_claim_live_mutations(self):
        with self.assertRaises(ValueError):
            current({'evidence':bundle()['evidence'],'live_mutations':1})

    def test_60sec_is_sustained_hypothesis_not_proven_fault(self):
        xs=[current(bundle(du_ready=False,f1_connected=False),at=2000000000.+10*i)
            for i in range(7)]
        r=rollup(xs)
        self.assertEqual(r['status'],'COMPLETE')
        self.assertEqual(r['scenarios']['du_failure'],'SUSTAINED_HYPOTHESIS_FOR_REVIEW')
        self.assertEqual(r['scenarios']['f1_failure'],'DEPENDENT_SYMPTOM')
        self.assertEqual(r['recovery_executor'],'DISABLED')

    def test_short_window_cannot_qualify(self):
        xs=[current(bundle(du_ready=False,f1_connected=False),at=2000000000.+10*i)
            for i in range(6)]
        r=rollup(xs)
        self.assertEqual(r['status'],'SHORT_WINDOW')
        self.assertNotEqual(r['scenarios']['du_failure'],'SUSTAINED_HYPOTHESIS_FOR_REVIEW')

    def test_gap_fails_closed(self):
        xs=[current(bundle(),at=2000000000.),current(bundle(),at=2000000030.)]
        self.assertEqual(rollup(xs)['status'],'GAP_OR_CLOCK_DISCONTINUITY')

    def test_unknown_interval_breaks_fault_persistence(self):
        xs=[current(bundle(du_ready=False,f1_connected=False),at=2000000000.+10*i)
            for i in range(7)]
        xs[3]=current(bundle(du_ready=None,f1_connected=None),at=2000000030.)
        r=rollup(xs)
        self.assertNotEqual(r['scenarios']['du_failure'],'SUSTAINED_HYPOTHESIS_FOR_REVIEW')

    def test_too_few_samples_rejected(self):
        self.assertEqual(rollup([])['status'],'INSUFFICIENT_SAMPLES')

    def test_runner_collects_without_live_action(self):
        data=collect_once(reader=object(),clock=lambda:2000000000.,
                          sampler=lambda _:bundle())
        self.assertEqual(data['live_mutations'],0)

    def test_window_mock_does_not_create_resources(self):
        times=iter([2000000000.,2000000010.,2000000020.,2000000030.,
                    2000000040.,2000000050.,2000000060.])
        report=run_window(reader=object(), count=7, interval=10,
                          sampler=lambda _:bundle(),clock=lambda:next(times),
                          sleeper=lambda _:None)
        self.assertEqual(report['assessment']['transport_readiness_baseline'],'PASS')
        self.assertEqual(report['live_mutations'],0)

    def test_window_collection_error_fails_closed(self):
        from scripts.assurance.native_dell_observer import EvidenceUnavailable
        times=iter([2000000000.,2000000010.])
        def unavailable(_):
            raise EvidenceUnavailable('no data')
        report=run_window(reader=object(),count=2,interval=10,
                          sampler=unavailable,clock=lambda:next(times),sleeper=lambda _:None)
        self.assertEqual(report['assessment']['transport_readiness_baseline'],'NOT_ESTABLISHED')

    def test_offline_rehearsal_all_six_with_only_two_fixtures(self):
        report=rehearse_six()
        self.assertEqual(report['detected'],6)
        self.assertEqual(report['fixture_recoveries'],2)
        self.assertEqual(report['live_recoveries'],0)
        self.assertEqual(report['live_mutations'],0)
        self.assertEqual(sum(e['recovery']=='BLOCKED' for e in report['events']),4)

    def test_rehearsal_is_explicitly_synthetic(self):
        report=rehearse_six()
        self.assertEqual(report['provenance'],'SIMULATED')
        self.assertTrue(all(e['recovery_provenance']=='SIMULATED' for e in report['events']))


if __name__=='__main__':
    unittest.main()
