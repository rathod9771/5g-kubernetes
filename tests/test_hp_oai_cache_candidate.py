"""Render candidate HP OAI digest pins without modifying the shared image lock."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from runtime_images import LOCK_PATH, chart_values, policy, verify_rendered
from osm_packages import render
from scenario_registry import load_registry, select_scenarios


class HPOAICacheCandidate(unittest.TestCase):
    def test_candidate_pins_all_four_oai_profiles(self):
        candidate = json.loads((ROOT/'config/hp-oai-cache-candidate.json').read_text())
        lock = json.loads((ROOT/LOCK_PATH).read_text())
        self.assertEqual(set(candidate['components']), {'oai-cu', 'oai-du'})
        self.assertNotEqual(candidate['components']['oai-cu']['digest'],
                            candidate['components']['oai-du']['digest'])
        for role, observed in candidate['components'].items():
            original = lock['ran_images']['components'][role]
            for field in ('repository', 'tag', 'platform'):
                self.assertEqual(original[field], observed[field])
            original.update(digest=observed['digest'], pull_policy='Never')
            original.pop('digest_status', None)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/LOCK_PATH).parent.mkdir()
            (root/LOCK_PATH).write_text(json.dumps(lock))
            policy(root)
            count = 0
            for scenario in select_scenarios(load_registry(), [
                    'vcran-oai', 'cloudran-oai', 'hcran-oai', 'fran-oai']):
                for chart in scenario['charts']:
                    with self.subTest(profile=scenario['key'], role=chart['kdu']):
                        overlay = root/'images.json'
                        values = chart_values(root, chart)
                        overlay.write_text(json.dumps(values))
                        docs = render(ROOT/chart['source'], chart['release_name'],
                                      [ROOT/p for p in chart['values_files']]+[overlay])
                        verify_rendered(root, chart, docs)
                        if chart['kdu'] == 'fog':
                            continue
                        role = 'oai-cu' if chart['kdu'] == 'cu' else 'oai-du'
                        expected = candidate['components'][role]
                        self.assertEqual(values['image']['reference'],
                                         expected['repository']+'@'+expected['digest'])
                        self.assertEqual(values['image']['pullPolicy'], 'Never')
                        count += 1
            self.assertEqual(count, 9)


if __name__ == '__main__':
    unittest.main()
