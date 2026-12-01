import copy
import unittest

from scripts.layer3.native_packet_export import correlate_echoes


class NativePacketCorrelationTests(unittest.TestCase):
    def test_directional_tunnels_and_incomplete_capture(self):
        def packet(source, target, epoch, kind, outer=None):
            fields = [
                ("ip.src", source), ("ip.dst", target), ("frame.time_epoch", epoch),
                ("icmp.type", kind), ("icmp.ident", "100"), ("icmp.seq", "1"),
            ]
            if outer:
                fields[:0] = [("ip.src", outer[0]), ("ip.dst", outer[1]), ("gtp.teid", outer[2])]
            return [{"field": field, "value": value, "children": []} for field, value in fields]

        ue, endpoint, ran, upf = "10.45.0.2", "192.0.2.2", "10.77.0.1", "10.77.0.2"
        captures = {
            "n3-capture": [
                packet(ue, endpoint, "1", "8", (ran, upf, "0x000002d4")),
                packet(endpoint, ue, "4", "0", (upf, ran, "0x00000001")),
            ],
            "n6-upf-capture": [packet(ue, endpoint, "2", "8"), packet(endpoint, ue, "3", "0")],
        }
        captures["n6-dn-capture"] = copy.deepcopy(captures["n6-upf-capture"])
        identity = dict(ue_ip=ue, endpoint_ip=endpoint, ran_n3=ran, upf_n3=upf)
        result = correlate_echoes(captures, **identity)
        self.assertEqual([row["teid"] for row in result], ["0x000002d4", "0x00000001"])
        captures["n6-dn-capture"].pop()
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            correlate_echoes(captures, **identity)
