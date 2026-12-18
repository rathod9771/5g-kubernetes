"""Offline scheduling admission and existing-engine reuse checks."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
from assurance import scheduled as s
from assurance.store import Store
from assurance.locking import exclusive
from assurance.policy import ProductionExecutor


class ScheduledTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name); self.runtime = self.root/'.runtime'; self.runtime.mkdir()
        self.cfg = {'REPO_ROOT': str(self.root), 'RUNTIME_DIR': str(self.runtime)}
        self.store = Store(self.runtime/'assurance.sqlite')
        with self.store.transaction() as db:
            self.store.put(db, 'control', 'governance', {'mode': 'OBSERVE_ONLY', 'emergency_stop': False})
            self.store.record(db, 1, 'original', 'test', {})
        self.patcher = patch.object(s, 'ROOT', self.root); self.patcher.start(); self.addCleanup(self.patcher.stop)

    def test_pressure_skips_without_collector(self):
        def forbidden(*a, **k): self.fail('collector launched under pressure')
        out = s.activate(self.cfg, 'http://offline', check=lambda: ('IO_FULL', {}), trial=forbidden)
        self.assertEqual(out['status'], 'SKIPPED_PRESSURE')
        self.assertEqual((self.runtime/'scheduled-observe/latest.json').stat().st_mode & 0o777, 0o600)

    def test_one_cycle_reuses_trial_preserves_audit(self):
        seen = []
        class FakeTrial:
            def __init__(_, runtime, evidence, endpoint, **kw):
                seen.append(kw); evidence.mkdir(); (evidence/'result.json').write_text('{}')
            def run(_): return {'cycles': [{'status': 'LIVE'}], 'reason': 'max_cycles'}
        out = s.activate(self.cfg, 'http://offline', check=lambda: (None, {}), trial=FakeTrial)
        self.assertEqual(out['status'], 'SUCCESS'); self.assertEqual(seen[0]['max_cycles'], 1)
        self.assertEqual(seen[0]['duration'], 75); self.assertTrue(self.store.verify_audit())
        with self.store.read() as db: self.assertEqual(db.execute('select count(*) from audit').fetchone()[0], 1)

    def test_overlap_blocks(self):
        with exclusive(self.runtime/'.l3-scheduled.lock'), self.assertRaises(RuntimeError):
            s.activate(self.cfg, 'http://offline')

    def test_wrong_source_blocks(self):
        self.cfg['REPO_ROOT'] = '/tmp/wrong'
        with self.assertRaises(ValueError): s.activate(self.cfg, 'http://offline')

    def test_non_observe_mode_blocks(self):
        with self.store.transaction() as db: self.store.put(db, 'control', 'governance', {'mode': 'LIVE_AUTO'})
        with self.assertRaises(ValueError): s.activate(self.cfg, 'http://offline', check=lambda: (None, {}))
        self.assertEqual(json.loads((self.runtime/'scheduled-observe/latest.json').read_text())['status'], 'FAILED')

    def test_invalid_audit_blocks(self):
        with self.store.transaction() as db:
            db.execute("insert into audit(at,kind,object_id,data,previous,hash) values(2,'synthetic','test','{}','wrong','invalid')")
        with self.assertRaises(ValueError): s.activate(self.cfg, 'http://offline', check=lambda: (None, {}))

    def test_pressure_source_missing_blocks(self):
        with self.assertRaises(FileNotFoundError): s.pressure_reason(self.root)

    def test_pressure_thresholds(self):
        (self.root/'pressure').mkdir()
        for kind in ('cpu', 'memory', 'io'):
            (self.root/'pressure'/kind).write_text('some avg60=0\nfull avg60=0\n')
        (self.root/'meminfo').write_text('MemAvailable: 4194304 kB\n')
        (self.root/'loadavg').write_text('3.0 2.0 1.0 1/100 1\n')
        self.assertIsNone(s.pressure_reason(self.root)[0])
        (self.root/'pressure/io').write_text('some avg60=21\nfull avg60=11\n')
        reason, values = s.pressure_reason(self.root)
        self.assertIsNone(reason)
        self.assertEqual(values['warnings'], ['ELEVATED_IO_PRESSURE'])
        self.assertEqual(values['load_average'], [3, 2, 1])

    def test_insufficient_disk_blocks(self):
        from collections import namedtuple
        usage = namedtuple('usage', 'total used free')(100, 99, 1)
        with patch.object(s.shutil, 'disk_usage', return_value=usage), self.assertRaisesRegex(ValueError, 'disk headroom'):
            s.activate(self.cfg, 'http://offline', check=lambda: (None, {}))

    def test_executor_disabled(self):
        with self.assertRaises(PermissionError): ProductionExecutor().execute()


if __name__ == '__main__': unittest.main()
