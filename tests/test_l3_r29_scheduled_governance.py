"""L3-R29 isolated tests; never open a production journal or Kubernetes connection."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from assurance import scheduled
from assurance.store import Store

class GuardedScheduledTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='l3-r29-offline-')
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        (self.root/'.runtime').mkdir()
        self.db=self.root/'.runtime/assurance.sqlite'
        self.store=Store(self.db)
        self.cfg={'REPO_ROOT':str(self.root),'RUNTIME_DIR':str(self.root/'.runtime')}
        self.root_patch=patch.object(scheduled,'ROOT',self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)
    def set_control(self,value):
        with self.store.transaction() as db:
            self.store.put(db,'control','governance',value)
    def activate(self,reason=None):
        class MustNotStart:
            def __init__(self,*a,**kw):
                raise AssertionError('Trial invoked despite denied governance')
        return scheduled.activate(self.cfg,'http://offline',check=lambda:(reason,{'cpu_some':0,'memory_some':0,'io_some':0,'io_full':0}),trial=MustNotStart)
    def test_missing_emergency_stop_rejected(self):
        self.set_control({'mode':'OBSERVE_ONLY'})
        with self.assertRaisesRegex(ValueError,'Observe-only governance required'):self.activate()
    def test_unknown_emergency_stop_rejected(self):
        self.set_control({'mode':'OBSERVE_ONLY','emergency_stop':None})
        with self.assertRaisesRegex(ValueError,'Observe-only governance required'):self.activate()
    def test_true_emergency_stop_rejected(self):
        self.set_control({'mode':'OBSERVE_ONLY','emergency_stop':True})
        with self.assertRaisesRegex(ValueError,'Observe-only governance required'):self.activate()
    def test_wrong_mode_rejected(self):
        self.set_control({'mode':'APPROVAL_REQUIRED','emergency_stop':False})
        with self.assertRaisesRegex(ValueError,'Observe-only governance required'):self.activate()
    def test_missing_governance_rejected(self):
        with self.assertRaisesRegex(ValueError,'Observe-only governance required'):self.activate()
    def test_symlink_journal_rejected(self):
        self.db.unlink()
        other=self.root/'outside.sqlite';other.write_bytes(b'not-db')
        self.db.symlink_to(other)
        with self.assertRaisesRegex(ValueError,'nonsymlink journal required'):self.activate()
    def test_pressure_skip_does_not_run_trial(self):
        self.set_control({'mode':'OBSERVE_ONLY','emergency_stop':False})
        result=self.activate(reason='MEMORY_HEADROOM')
        self.assertEqual(result['status'],'SKIPPED_PRESSURE')
        self.assertEqual(result['reason'],'MEMORY_HEADROOM')
    def test_valid_governance_allows_offline_fake_trial(self):
        self.set_control({'mode':'OBSERVE_ONLY','emergency_stop':False})
        class FakeTrial:
            def __init__(self,runtime,evidence,endpoint,**kw):self.evidence=evidence
            def run(self):
                self.evidence.mkdir(mode=0o700)
                (self.evidence/'result.json').write_text('{}')
                return {'reason':'max_cycles','cycles':[{'status':'LIVE'}]}
        result=scheduled.activate(self.cfg,'http://offline',check=lambda:(None,{'cpu_some':0,'memory_some':0,'io_some':0,'io_full':0}),trial=FakeTrial)
        self.assertEqual(result['status'],'SUCCESS')
        self.assertTrue(self.store.verify_audit())

if __name__=='__main__': unittest.main()
