"""Offline checks for runtime harness configuration format selection."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "experiments"))
from oran_signaling import config_target, udp2152_bind_addresses


class OranSignalingTests(unittest.TestCase):
    def test_config_parser_selected_by_extension(self):
        for role in ("cu", "du"):
            self.assertEqual(config_target("oai", role), "/tmp/ran-config.conf")
            self.assertEqual(config_target("srsran", role), "/tmp/ran-config.yaml")
        for role in ("nrf", "amf"):
            for implementation in ("oai", "srsran"):
                self.assertEqual(config_target(implementation, role), "/tmp/ran-config.yaml")

    def test_distinct_udp2152_addresses(self):
        table = ("sl local_address rem_address st\n"
                 "0: 144E1DAC:0868 00000000:0000 07\n"
                 "1: 144F1DAC:0868 00000000:0000 07\n"
                 "2: 144F1DAC:1234 00000000:0000 07\n")
        self.assertEqual(udp2152_bind_addresses(table), {"172.29.78.20", "172.29.79.20"})
