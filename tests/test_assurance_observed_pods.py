"""Observed pod alarm integration: current runtime evidence, not synthetic faults."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from assurance.observe import observed_pod_events
from assurance.engine import Engine
from assurance.catalog import load_catalog
from assurance.store import Store


class PodObservationWiringTests(unittest.TestCase):
    def setUp(self):
        self.now = 2000000000.0
        self.state = {"osm": {"active_instance_id": "owned-ran"}}
        self.common = {"timestamp": self.now, "cluster": "lab", "namespace": "lab-ns"}

    @staticmethod
    def pod(*, name="cu-a", uid="uid-1", role="cu", owner="owned-ran",
            ready=True, crash=False, containers=True):
        return {
            "name": name, "uid": uid, "node": "worker",
            "labels": {"component": role, "osm.etsi.org/ns-id": owner},
            "ready": ready, "crash_loop": crash,
            "container_restarts": {"cu": 0} if containers else {},
        }

    def observed(self, pods, *, provenance="LIVE", truncated=False, state=None):
        snapshot = {"kubernetes": {"provenance": provenance,
                                   "truncated": truncated, "value": pods}}
        return observed_pod_events(snapshot, state or self.state, self.common)

    def test_unavailable_ran_pod_and_crashloop_produce_distinct_real_evidence(self):
        events = self.observed([self.pod(ready=False, crash=True)])
        self.assertEqual({e["alarm_type"] for e in events},
                         {"RANPodUnavailable", "PodCrashLoop"})
        self.assertTrue(all(e["status"] == "firing" for e in events))
        self.assertTrue(all(e["source"] == "kubernetes" for e in events))
        self.assertTrue(all(e["observations"] == {
            "metric_present": True, "service_degraded": True,
            "resource_uid": "uid-1"} for e in events))
        self.assertTrue(all(e["resource"] == "cu-a/uid-1" for e in events))

    def test_verified_healthy_pod_resolves_both_conditions(self):
        events = self.observed([self.pod()])
        self.assertEqual(len(events), 2)
        self.assertTrue(all(e["status"] == "resolved" for e in events))
        self.assertTrue(all(e["observations"]["service_degraded"] is False for e in events))

    def test_fog_not_misclassified_as_ran(self):
        events = self.observed([self.pod(role="fog", crash=True)])
        self.assertEqual([e["alarm_type"] for e in events], ["PodCrashLoop"])

    def test_stale_and_partial_inventories_emit_nothing(self):
        for provenance in ("UNAVAILABLE", "STALE", "SIMULATED"):
            self.assertEqual(self.observed([self.pod(crash=True)], provenance=provenance), [])
        self.assertEqual(self.observed([self.pod(crash=True)], truncated=True), [])
        self.assertEqual(self.observed(None), [])
        self.assertEqual(self.observed([self.pod(crash=True)],
                                       state={"osm": {}}), [])

    def test_wrong_osm_instance_and_unlabeled_pods_cannot_alarm(self):
        pods = [self.pod(owner="other"), self.pod(role="ue"),
                {**self.pod(), "labels": {}}]
        self.assertEqual(self.observed(pods), [])

    def test_missing_container_state_is_unknown_for_crashloop(self):
        events = self.observed([self.pod(ready=False, containers=False)])
        self.assertEqual([e["alarm_type"] for e in events], ["RANPodUnavailable"])

    def test_new_pod_uid_cannot_inherit_old_persistence(self):
        old = self.observed([self.pod(ready=False)])[0]
        new = self.observed([self.pod(uid="uid-2", ready=False)])[0]
        self.assertNotEqual(old["resource"], new["resource"])

    def test_real_evidence_observes_full_alarm_and_clearance_windows(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "journal.sqlite")
            clock = [self.now]
            engine = Engine(store, load_catalog(), lambda: clock[0])
            def ingest(*, seconds, crash):
                clock[0] += seconds
                self.common["timestamp"] = clock[0]
                candidate = next(e for e in self.observed(
                    [self.pod(ready=not crash, crash=crash)])
                    if e["alarm_type"] == "PodCrashLoop")
                return engine.ingest(candidate)
            ingest(seconds=0, crash=True)
            self.assertFalse(store.snapshot()["incident"])
            ingest(seconds=59, crash=True)
            self.assertFalse(store.snapshot()["incident"])
            ingest(seconds=1, crash=True)
            snapshot = store.snapshot()
            self.assertEqual(len(snapshot["incident"]), 1)
            self.assertEqual(snapshot["action"][0]["execution_status"], "DISABLED")
            ingest(seconds=1, crash=False)
            self.assertNotEqual(store.snapshot()["alarm"][0]["state"], "CLEARED")
            ingest(seconds=60, crash=False)
            self.assertEqual(store.snapshot()["incident"][0]["state"], "RESOLVED")
            self.assertTrue(store.verify_audit())


if __name__ == "__main__":
    unittest.main()
