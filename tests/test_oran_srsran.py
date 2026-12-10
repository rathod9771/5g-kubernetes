"""Offline qualification of srsRAN O-RAN charts; no live cluster access."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from runtime_images import chart_values, verify_rendered

class OranSrsranChartTests(unittest.TestCase):
    def render(self, role, e2=False, address='10.107.153.48', rc=False, approved=True):
        source = ROOT / 'helm' / 'srsran-oran' / role
        chart = {'image_bindings': {'image': 'srsran'}}
        with tempfile.TemporaryDirectory() as tmp:
            vals = Path(tmp) / 'approved.yaml'
            vals.write_text(yaml.safe_dump(chart_values(ROOT, chart) if approved else {}))
            cmd = [os.environ.get('HELM_BIN', 'helm'), 'template', 'srsran-' + role,
                   str(source), '-f', str(vals)]
            if e2:
                cmd += ['-f', str(source / 'values-e2.yaml'), '--set-string',
                        'e2.ricAddress=' + address, '--set', 'e2.rcEnabled=' + str(rc).lower()]
            result = subprocess.run(cmd, capture_output=True, text=True,
                                    env=dict(os.environ, KUBECONFIG='/dev/null'), timeout=20)
        return result, chart

    def test_baseline_and_e2_profiles(self):
        for role in ('cu', 'du'):
            for enabled in (False, True):
                with self.subTest(role=role, enabled=enabled):
                    result, chart = self.render(role, enabled)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    docs = [d for d in yaml.safe_load_all(result.stdout) if d]
                    verify_rendered(ROOT, chart, docs)
                    data = next(d['data'] for d in docs if d['kind'] == 'ConfigMap')
                    config = yaml.safe_load(data[role + '.yml'])
                    self.assertEqual('e2' in config, enabled)
                    self.assertEqual('pcap' in config, enabled)
                    if enabled:
                        e2 = config['e2']
                        self.assertTrue(e2['enable_cu_cp_e2' if role == 'cu' else 'enable_du_e2'])
                        self.assertEqual(e2['addr'], '10.107.153.48')
                        self.assertEqual(e2['port'], 36421)
                        self.assertEqual(e2['bind_addr'], 'POD_IP')
                        self.assertTrue(e2['e2sm_kpm_enabled'])
                        self.assertFalse(e2['e2sm_rc_enabled'])
                        self.assertTrue(config['pcap']['e2ap_enable'])
                    f1u = config['cu_up']['f1u'] if role == 'cu' else config['f1u']
                    self.assertEqual(f1u['socket'][0]['bind_addr'], 'POD_IP')
                    service = next(d for d in docs if d['kind'] == 'Service')
                    self.assertIn(('UDP', 2152), [(p['protocol'], p['port']) for p in service['spec']['ports']])
                    pod = next(d for d in docs if d['kind'] == 'Deployment')['spec']['template']
                    self.assertEqual(pod['metadata']['annotations']['sidecar.istio.io/inject'], 'false')
                    env = pod['spec']['containers'][0]['env']
                    self.assertIn({'name': 'POD_IP', 'valueFrom': {'fieldRef': {'fieldPath': 'status.podIP'}}}, env)
                    init = data[role + '-init.sh']
                    self.assertIn('Dependency discovery timeout', init)
                    self.assertIn('amf-ngap-stable' if role == 'cu' else 'srsran-cu', init)
                    syntax = subprocess.run(['bash', '-n'], input=init, capture_output=True, text=True)
                    self.assertEqual(syntax.returncode, 0, syntax.stderr)

    def test_invalid_ric_endpoint_rejected(self):
        for role in ('cu', 'du'):
            for address in ('', 'flexric.default.svc', '10.01.2.3', '10.2.3.256', '::1'):
                with self.subTest(role=role, address=address):
                    result, _ = self.render(role, True, address)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('IPv4', result.stderr)

    def test_missing_approved_image_rejected(self):
        for role in ('cu', 'du'):
            result, _ = self.render(role, approved=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('approved srsRAN image', result.stderr)

    def test_rc_requires_explicit_opt_in(self):
        for role in ('cu', 'du'):
            result, _ = self.render(role, True, rc=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            docs = [d for d in yaml.safe_load_all(result.stdout) if d]
            data = next(d['data'] for d in docs if d['kind'] == 'ConfigMap')
            self.assertTrue(yaml.safe_load(data[role + '.yml'])['e2']['e2sm_rc_enabled'])
