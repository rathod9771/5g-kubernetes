"""Actual HP entry points, with synthetic journals and no live operations."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from assurance import cli
from assurance.catalog import load_catalog
from assurance.engine import Engine
from assurance.simulation import (ALL_SCENARIOS, SCENARIOS, EXTRA_SCENARIOS,
                                  run_all, run_extended, scenario_inventory)
from assurance.store import Store


class ScenarioEntryPoints(unittest.TestCase):
    def test_added_fault_persistence_deduplication_and_clear(self):
        with tempfile.TemporaryDirectory() as tmp:
            for index, (_, alarm, observations) in enumerate(EXTRA_SCENARIOS):
                with self.subTest(alarm=alarm):
                    now = [2000000000.0]
                    store = Store(Path(tmp) / ('fault-' + str(index) + '.sqlite'))
                    engine = Engine(store, load_catalog(), lambda: now[0], simulation=True)
                    raw = {'alarm_type': alarm, 'cluster': 'sandbox', 'namespace': 'fixture',
                           'resource': 'nf', 'service': 'test-service', 'observations': observations}
                    engine.ingest({**raw, 'timestamp': now[0]})
                    self.assertEqual(len(store.snapshot()['incident']), 0)
                    now[0] += 60
                    engine.ingest({**raw, 'timestamp': now[0]})
                    engine.ingest({**raw, 'timestamp': now[0]})
                    snapshot = store.snapshot()
                    self.assertEqual(len(snapshot['incident']), 1)
                    self.assertEqual(snapshot['alarm'][0]['severity'], load_catalog()[alarm]['severity'])
                    engine.ingest({**raw, 'timestamp': now[0] - 1, 'status': 'resolved'})
                    self.assertEqual(store.snapshot()['alarm'][0]['status'], 'firing')
                    now[0] += 1
                    engine.ingest({**raw, 'timestamp': now[0], 'status': 'resolved'})
                    self.assertNotEqual(store.snapshot()['alarm'][0]['state'], 'CLEARED')
                    now[0] += 60
                    engine.ingest({**raw, 'timestamp': now[0], 'status': 'resolved'})
                    self.assertEqual(store.snapshot()['incident'][0]['state'], 'RESOLVED')
                    self.assertTrue(store.verify_audit())

    def test_exact_inventory_and_legacy_compatibility(self):
        self.assertEqual(len(SCENARIOS), 16)
        self.assertEqual([s[0] for s in EXTRA_SCENARIOS], [
            'nas_auth_failure', 'pdu_failure', 'pfcp_failure', 'gtpu_interruption',
            'sbi_timeout', 'disk_pressure', 'oom'])
        self.assertEqual(len(ALL_SCENARIOS), 23)
        self.assertEqual(len({s[0] for s in ALL_SCENARIOS}), 23)
        self.assertEqual([r['name'] for r in scenario_inventory()],
                         [s[0] for s in ALL_SCENARIOS])
        self.assertTrue(all(s[1] in load_catalog() for s in ALL_SCENARIOS))
        self.assertEqual(len(load_catalog()), 44)
        with patch('assurance.policy.ProductionExecutor.execute', side_effect=AssertionError('live executor')), \
                patch('subprocess.run', side_effect=AssertionError('subprocess')), \
                patch('urllib.request.urlopen', side_effect=AssertionError('network')):
            self.assertEqual(len(run_all()), 16)  # Existing library contract.
            results = run_extended()
        self.assertEqual(len(results), 23)
        self.assertTrue(all(r['audit_valid'] and r['verification']['passed'] and
                            r['production_calls'] == 0 and r['provenance'] == 'SIMULATED'
                            for r in results))

    def test_real_cli_discovery_and_all(self):
        for args, field in [(['--list-scenarios'], 'name'),
                            (['--simulate', 'all'], 'scenario')]:
            completed = subprocess.run([sys.executable, '-B', '-m', 'assurance.cli', *args],
                cwd=ROOT, env={**os.environ, 'PYTHONPATH': str(ROOT / 'scripts')},
                capture_output=True, text=True, timeout=20)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            rows = json.loads(completed.stdout)
            self.assertEqual([r[field] for r in rows], [s[0] for s in ALL_SCENARIOS])
            self.assertTrue(all(r['provenance'] == 'SIMULATED' for r in rows))

    def test_cli_offline_paths_cannot_enter_observation(self):
        for args in [('--list-scenarios',), ('--simulate', 'all')]:
            with patch.object(sys, 'argv', ['assurance.cli', *args]), \
                    patch.object(cli, 'observe', side_effect=AssertionError('live collection')), \
                    patch('assurance.policy.ProductionExecutor.execute', side_effect=AssertionError('executor')), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                cli.main()
            self.assertEqual(len(json.loads(output.getvalue())), 23)

    def test_api_discovers_and_executes_all_without_live_journal_events(self):
        from flask import Flask
        from assurance.api import register
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {'L3_OPERATOR_TOKEN': 't' * 32}):
            app = Flask(__name__)
            register(app, lambda: {'RUNTIME_DIR': tmp})
            client = app.test_client()
            snapshot = client.get('/api/assurance').get_json()
            self.assertEqual(snapshot['simulations'], [s[0] for s in ALL_SCENARIOS])
            self.assertEqual(snapshot['simulation_count'], 23)
            self.assertEqual(snapshot['alarm_policy_count'], 44)
            self.assertFalse(snapshot['live_auto_enabled'])
            self.assertEqual(snapshot['production_executor'], 'DISABLED')
            store = Store(Path(tmp) / 'assurance.sqlite')
            before = store.snapshot()
            self.assertEqual(client.post('/api/assurance/simulate',
                json={'scenario': 'oom'}).status_code, 403)
            headers = {'Authorization': 'Bearer ' + 't' * 32}
            with patch('assurance.policy.ProductionExecutor.execute', side_effect=AssertionError('executor')), \
                    patch('subprocess.run', side_effect=AssertionError('subprocess')), \
                    patch('urllib.request.urlopen', side_effect=AssertionError('network')):
                for name, _, _ in ALL_SCENARIOS:
                    response = client.post('/api/assurance/simulate',
                        json={'scenario': name}, headers=headers)
                    self.assertEqual(response.status_code, 200)
                    row = response.get_json()
                    self.assertEqual(row['scenario'], name)
                    self.assertTrue(row['audit_valid'])
                    self.assertEqual(row['production_calls'], 0)
                self.assertEqual(client.post('/api/assurance/operator',
                    json={'command': 'control', 'mode': 'LIVE_AUTO'}, headers=headers).status_code, 400)
            self.assertEqual(store.snapshot(), before)
            self.assertTrue(store.verify_audit())

    def test_dashboard_count_is_derived_from_api_inventory(self):
        text = (ROOT / 'ran-selector/assurance.js').read_text()
        self.assertIn("d.simulations.length+' sandbox scenarios.", text)
        self.assertNotIn('16 sandbox scenarios', text)


if __name__ == '__main__':
    unittest.main()
