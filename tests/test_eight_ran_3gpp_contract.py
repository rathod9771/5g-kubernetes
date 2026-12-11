"""Eight profile source-level 3GPP-oriented checks; never deploy or contact 5GC.

A passing result qualifies chart wiring only, not protocol or RF conformance.
The existing approved image policy is used; no image is pulled.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from scenario_registry import load_registry, select_scenarios
from runtime_images import chart_values
from osm_packages import render

KEYS = [f"{kind}-{stack}" for kind in ("vcran", "cloudran", "hcran", "fran")
        for stack in ("oai", "srsran")]


class EightRANContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenarios = select_scenarios(load_registry(), KEYS)
        cls.rendered = {}
        with tempfile.TemporaryDirectory() as tmp:
            for scenario in cls.scenarios:
                for chart in scenario["charts"]:
                    overlay = Path(tmp) / "images.json"
                    overlay.write_text(json.dumps(chart_values(ROOT, chart)))
                    cls.rendered[scenario["key"], chart["kdu"]] = render(
                        ROOT / chart["source"], chart["release_name"],
                        [ROOT / path for path in chart["values_files"]] + [overlay])

    def test_exact_eight_profiles(self):
        self.assertEqual({s["key"] for s in self.scenarios}, set(KEYS))

    def test_f1_ng_transport_and_service_binding(self):
        for s in self.scenarios:
            key = s["key"]
            roles = {c["kdu"] for c in s["charts"]}
            expected = ({"cu", "macro", "small"} if key.startswith("hcran-")
                        else {"cu", "du", "fog"} if key.startswith("fran-")
                        else {"cu", "du"})
            with self.subTest(profile=key):
                self.assertEqual(roles, expected)
                cu = next(c for c in s["charts"] if c["kdu"] == "cu")
                for chart in s["charts"]:
                    role = chart["kdu"]
                    if role == "fog":
                        continue
                    docs = self.rendered[key, role]
                    deployment = next(d for d in docs if d["kind"] == "Deployment")
                    service = next(d for d in docs if d["kind"] == "Service")
                    config = next(d for d in docs if d["kind"] == "ConfigMap")
                    labels = deployment["spec"]["template"]["metadata"]["labels"]
                    self.assertEqual(service["metadata"]["name"], chart["release_name"])
                    for k, v in service["spec"]["selector"].items():
                        self.assertEqual(labels[k], v)
                    self.assertEqual(deployment["spec"]["replicas"], 1)
                    ports = {(p["protocol"], p["port"]) for p in service["spec"]["ports"]}
                    self.assertIn(("SCTP", 38472), ports)
                    if role == "cu":
                        self.assertIn(("SCTP", 38412), ports)
                    else:
                        profile = yaml.safe_load((ROOT / chart["values_files"][0]).read_text())
                        self.assertEqual(profile["cuFullname"], cu["release_name"])
                        self.assertIn(cu["release_name"], config["data"]["du-init.sh"])
                    if key.startswith(("hcran-", "fran-")):
                        self.assertIn(("UDP", 38472 if key.endswith("-oai") else 2152), ports)
                    if key.startswith("hcran-"):
                        self.assertNotRegex(str(config["data"]), r"(?i)\b(?:e2_agent|near_ric_ip_addr|flexric|E2SM[-_]KPM)\b")

    def test_fog_is_application_not_core_breakout(self):
        for key in ("fran-oai", "fran-srsran"):
            with self.subTest(profile=key):
                docs = self.rendered[key, "fog"]
                deployment = next(d for d in docs if d["kind"] == "Deployment")
                self.assertEqual(deployment["spec"]["replicas"], 1)
                config = next(d for d in docs if d["kind"] == "ConfigMap")
                self.assertIn("server.py", config["data"])
                self.assertIn("/process", config["data"]["server.py"])


if __name__ == "__main__":
    unittest.main()
