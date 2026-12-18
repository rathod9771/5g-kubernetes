"""L3-R25: temporary-journal governance safety regressions (no live APIs)."""
import tempfile
import unittest
from pathlib import Path

from scripts.assurance.engine import Engine
from scripts.assurance.store import Store
from scripts.assurance.catalog import load_catalog
from scripts.assurance.cli import persist_collection
from scripts.assurance.periodic import Trial


class GovernanceSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='l3-r25-offline-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.store = Store(self.base / 'assurance.sqlite')
        self.now = 2_000_000_000.0

    def counts(self):
        with self.store.read() as db:
            return (db.execute('SELECT COUNT(*) FROM audit').fetchone()[0],
                    db.execute("SELECT COUNT(*) FROM objects WHERE kind='telemetry'").fetchone()[0])

    def governance(self):
        with self.store.read() as db:
            return self.store.get(db,'control','governance',None)

    def test_missing_governance_is_not_inferred_from_snapshot(self):
        self.assertIsNone(self.governance())
        self.assertIsNone(self.store.snapshot()['governance'])

    def test_first_collection_initializes_governance_and_no_repeated_reset(self):
        persist_collection(self.store, {'source':'test'}, [], clock=lambda:self.now)
        self.assertEqual(self.governance(), {'mode':'OBSERVE_ONLY','emergency_stop':False})
        self.assertTrue(self.store.verify_audit())
        with self.store.read() as db:
            before = db.execute("SELECT COUNT(*) FROM audit WHERE kind='governance_changed'").fetchone()[0]
        self.now += 1
        persist_collection(self.store, {'source':'test2'}, [], clock=lambda:self.now)
        with self.store.read() as db:
            after = db.execute("SELECT COUNT(*) FROM audit WHERE kind='governance_changed'").fetchone()[0]
        self.assertEqual(before, 1)
        self.assertEqual(after, 1)
        self.assertTrue(self.store.verify_audit())

    def test_collection_rejects_approval_mode_atomically(self):
        Engine(self.store,load_catalog(),lambda:self.now).control('APPROVAL_REQUIRED',False)
        before = (self.counts(), self.store.snapshot())
        with self.assertRaises(PermissionError):
            persist_collection(self.store, {'source':'test'}, [], clock=lambda:self.now)
        self.assertEqual(before, (self.counts(), self.store.snapshot()))
        self.assertTrue(self.store.verify_audit())

    def test_collection_rejects_emergency_stop_atomically(self):
        Engine(self.store,load_catalog(),lambda:self.now).control('OBSERVE_ONLY',True)
        before = (self.counts(), self.store.snapshot())
        with self.assertRaises(PermissionError):
            persist_collection(self.store, {'source':'test'}, [], clock=lambda:self.now)
        self.assertEqual(before, (self.counts(), self.store.snapshot()))
        self.assertTrue(self.store.verify_audit())

    def trial(self):
        trial = Trial.__new__(Trial)
        trial.runtime = self.base
        trial.evidence = self.base/'should-not-be-created'
        return trial

    def test_periodic_missing_governance_does_not_create_audit_or_trial(self):
        before = self.counts()
        with self.assertRaises(RuntimeError):
            self.trial().run()
        self.assertEqual(before,self.counts())
        self.assertFalse((self.base/'should-not-be-created').exists())
        self.assertTrue(self.store.verify_audit())

    def test_periodic_approval_mode_does_not_create_audit_or_trial(self):
        Engine(self.store,load_catalog(),lambda:self.now).control('APPROVAL_REQUIRED',False)
        before = self.counts()
        with self.assertRaises(RuntimeError):
            self.trial().run()
        self.assertEqual(before,self.counts())
        self.assertFalse((self.base/'should-not-be-created').exists())
        self.assertTrue(self.store.verify_audit())

    def test_periodic_emergency_stop_does_not_create_audit_or_trial(self):
        Engine(self.store,load_catalog(),lambda:self.now).control('OBSERVE_ONLY',True)
        before = self.counts()
        with self.assertRaises(RuntimeError):
            self.trial().run()
        self.assertEqual(before,self.counts())
        self.assertFalse((self.base/'should-not-be-created').exists())
        self.assertTrue(self.store.verify_audit())


if __name__ == '__main__':
    unittest.main()
