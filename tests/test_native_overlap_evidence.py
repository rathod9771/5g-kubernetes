"""Pure tests for the live native overlap accounting gate."""
import copy
import unittest
from decimal import Decimal

from scripts.layer3.native_overlap_evidence import PROCESSES, verify_overlap


def packet(src, dst, t, *, tap, seq, ue="10.45.0.2", endpoint="192.0.2.2"):
    # PDML projection as returned by native_packet_export.decode_capture.
    fields = []
    def add(name, value):
        fields.append({"field": name, "value": str(value), "children": []})
    if tap == "n3":
        if src == ue:
            add("ip.src", "10.77.0.1"); add("ip.dst", "10.77.0.2")
            add("gtp.teid", "0x000002d4")
        else:
            add("ip.src", "10.77.0.2"); add("ip.dst", "10.77.0.1")
            add("gtp.teid", "0x00000001")
    add("ip.src", src); add("ip.dst", dst)
    add("icmp.type", 8 if src == ue else 0)
    add("icmp.ident", "1234"); add("icmp.seq", seq)
    add("frame.time_epoch", t)
    return fields


def example():
    records = {}
    for phase, start, end in (("a", 100, 105), ("b", 104, 110)):
        for tap in ("n3", "n6-upf", "n6-dn"):
            rows = []
            for seq, t in ((1, 101), (2, 104.5), (3, 107)):
                if not start < t < end:
                    continue
                for src, dst in (("10.45.0.2", "192.0.2.2"),
                                 ("192.0.2.2", "10.45.0.2")):
                    # Keep the timestamps of overlapping observations identical.
                    # Ordering within a packet remains directionally consistent.
                    offset = ((0, .01, .02) if src == "10.45.0.2" else
                              (.02, .01, 0))[("n3", "n6-upf", "n6-dn").index(tap)]
                    rows.append(packet(src, dst, t+offset, tap=tap, seq=seq))
            records[f"native-{tap}-window-{phase}"] = {
                "start": start, "end": end, "health": {
                    "packets": len(rows), "interface_drops": 0, "os_drops": None},
                "rows": rows,
            }
    return records


class NativeOverlapTests(unittest.TestCase):
    def check(self, records):
        return verify_overlap(records, owner=("private-session", "private-generation"),
                              ue_ip="10.45.0.2", endpoint_ip="192.0.2.2",
                              ran_n3="10.77.0.1", upf_n3="10.77.0.2",
                              teids={"uplink":"0x000002d4", "downlink":"0x00000001"})

    def test_healthy_overlapping_windows(self):
        report = self.check(example())
        self.assertEqual(report["decision"], "HEALTHY")
        self.assertEqual(report["directions"]["uplink"]["delivered"], 3)
        self.assertEqual(report["directions"]["downlink"]["delivered"], 3)

    def test_no_common_overlap(self):
        captures = example()
        captures["native-n6-dn-window-b"]["start"] = 105
        with self.assertRaises(ValueError):
            self.check(captures)

    def test_missing_receiver_packet_unknown_not_loss(self):
        captures = example()
        captures["native-n6-dn-window-b"]["rows"] = [
            p for p in captures["native-n6-dn-window-b"]["rows"]
            if not (any(f.get("field") == "icmp.seq" and f.get("value") == "3" for f in p)
                    and any(f.get("field") == "ip.src" and f.get("value") == "10.45.0.2" for f in p))]
        captures["native-n6-dn-window-b"]["health"]["packets"] -= 1
        with self.assertRaisesRegex(ValueError, "Inconclusive"):
            self.check(captures)

    def test_missing_explicit_drop_count_fails(self):
        captures = example()
        captures["native-n3-window-a"]["health"]["interface_drops"] = None
        with self.assertRaisesRegex(ValueError, "accounting"):
            self.check(captures)

    def test_nonzero_capture_drop_rejected(self):
        captures = example()
        captures["native-n3-window-a"]["health"]["interface_drops"] = 1
        with self.assertRaisesRegex(ValueError, "accounting"):
            self.check(captures)

    def test_stale_expected_teid_rejected(self):
        captures = example()
        for row in captures["native-n3-window-b"]["rows"]:
            for field in row:
                if field.get("field") == "gtp.teid":
                    field["value"] = "0x12345678"
                    break
        with self.assertRaisesRegex(ValueError, "tunnel"):
            self.check(captures)

    def test_missing_capture_fails(self):
        captures = example()
        del captures[PROCESSES[0]]
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            self.check(captures)

    def test_wrong_n3_tunnel_rejected(self):
        captures = example()
        for row in captures["native-n3-window-a"]["rows"]:
            for field in row:
                if field.get("field") == "gtp.teid":
                    field["value"] = "0x0"
                    break
        with self.assertRaisesRegex(ValueError, "tunnel"):
            self.check(captures)


if __name__ == "__main__":
    unittest.main()
