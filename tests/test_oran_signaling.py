"""Offline checks for runtime harness configuration format selection."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "experiments"))
from oran_signaling import config_target


class OranSignalingTests(unittest.TestCase):
    def test_config_parser_selected_by_extension(self):
        for role in ("cu", "du"):
            self.assertEqual(config_target("oai", role), "/tmp/ran-config.conf")
            self.assertEqual(config_target("srsran", role), "/tmp/ran-config.yaml")
        for role in ("nrf", "amf"):
            for implementation in ("oai", "srsran"):
                self.assertEqual(config_target(implementation, role), "/tmp/ran-config.yaml")
