"""Offline regression for the UPF alarm and correlated incident hysteresis."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from scripts.assurance.catalog import load_catalog
from scripts.assurance.engine import Engine
from scripts.assurance.store import Store


class UpfRecoveryPersistenceTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = Store(Path(directory.name) / "assurance.sqlite")
        self.start = 2_000_000_000
        self.now = self.start
        self.engine = Engine(self.store, load_catalog(), lambda: self.now)

    def observe(self, offset, *, recovered=False, age=0):
        self.now = self.start + offset + age
        return self.engine.ingest({
            "alarm_type": "UPFUserPlaneDegraded",
            "cluster": "offline", "namespace": "isolated",
            "resource": "pdu-10", "service": "private-upf",
            "timestamp": self.start + offset,
            "status": "resolved" if recovered else "firing",
            "observations": {"metric_present": True, "service_degraded": not recovered},
        })

    def fired_incident(self):
        self.observe(0)
        self.observe(59)
        self.assertFalse(self.store.snapshot()["incident"])
        self.observe(60)
        state = self.store.snapshot()
        self.assertEqual(state["action"][0]["action"], "observe_notify")
        self.assertEqual(state["action"][0]["execution_status"], "DISABLED")
        return state["incident"][0]["incident_id"]

    def assert_open(self):
        state = self.store.snapshot()
        self.assertNotEqual(state["alarm"][0]["state"], "CLEARED")
        self.assertNotEqual(state["incident"][0]["state"], "RESOLVED")

    def test_clearance_and_resolution_require_full_healthy_window(self):
        incident_id = self.fired_incident()
        self.observe(61, recovered=True)
        for offset in (81, 101, 120):
            self.observe(offset, recovered=True)
            self.assert_open()
        self.observe(121, recovered=True)
        state = self.store.snapshot()
        self.assertEqual(state["alarm"][0]["state"], "CLEARED")
        self.assertEqual(state["incident"][0]["state"], "RESOLVED")
        self.assertEqual(state["incident"][0]["incident_id"], incident_id)
        self.assertEqual(state["action"][0]["execution_status"], "DISABLED")

    def test_missing_and_stale_observation_do_not_clear(self):
        self.fired_incident()
        self.observe(61, recovered=True)
        self.now = self.start + 121
        self.engine.refresh()
        self.assert_open()
        self.observe(121, recovered=True, age=121)
        self.assert_open()
