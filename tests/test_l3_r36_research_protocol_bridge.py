"""Offline-only L3-R36 native protocol bridge contracts. No network or journal."""
from datetime import datetime, timezone
import importlib.util
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

SOURCE = Path(__file__).with_name("l3_r36_module.py")
# The installer also injects this source as a neighboring named file in staging.
if not SOURCE.exists():
    SOURCE = Path(__file__).resolve().parents[1]/"scripts/assurance/l3_r36_research_protocol_bridge.py"
spec = importlib.util.spec_from_file_location("l3_r36_tested_module", SOURCE)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

NOW = time.time()
CREATED = datetime.fromtimestamp(NOW - 100, timezone.utc).isoformat()

def pod(name,role,namespace="trial",ready=True,ip=None):
    ip = ip or {"cu":"10.0.0.20","du":"10.0.0.30","amf":"10.0.0.10"}[role]
    image = {"cu":"srsran:25.04.0","du":"srsran:25.04.0","amf":"open5gs:2.7.2"}[role]
    container = role if role!="amf" else "open5gs-0089280954-amf"
    return {
        "metadata":{"name":name,"namespace":namespace,
                    "uid":(role+"a"*40)[:36],"creationTimestamp":CREATED},
        "spec":{"containers":[{"name":container,"image":image}]},
        "status":{"phase":"Running","podIP":ip,
                  "containerStatuses":[{"name":container,"ready":ready,
                      "imageID":"sha256:"+("b"*64 if role!="amf" else "c"*64),
                      "state":{"running":{"startedAt":CREATED}}}]}
    }

def items():
    return [pod("cran-srsran-cu-6ff9d8c869-v4j6h","cu"),
            pod("cran-srsran-du-75d7ccb78b-6flrs","du"),
            pod("open5gs-0089280954-amf-f8594f554-78wfs","amf")]

def synthetic_rows(roles,base=NOW-20):
    frames={"NGSetupRequest":[(10,base+1)], "NGSetupResponse":[(12,base+2)],
            "F1SetupRequest":[(20,base+3)], "F1SetupResponse":[(22,base+4)]}
    def runner(cmd):
        expr=cmd[cmd.index("-Y")+1]
        for k in frames:
            if k+"_element" in expr:
                return "".join(f"{n}\t{t}\n" for n,t in frames[k])
        return ""
    return runner

class BridgeOfflineTests(unittest.TestCase):
    def test_exact_pins(self):
        self.assertEqual(len(bridge.PINS),3)
        self.assertTrue(all(len(p)==40 for p in bridge.PINS.values()))
    def test_unique_current_cluster_roles(self):
        roles=bridge.select_roles(items())
        self.assertEqual(set(roles),{"cu","du","amf"})
        self.assertEqual(roles["cu"]["ip"],"10.0.0.20")
    def test_ambiguous_same_role_fails_closed(self):
        data=items()+[pod("cran-srsran-du-additional-123","du",ip="10.0.0.31")]
        with self.assertRaises(bridge.NotQualified):
            bridge.select_roles(data)
    def test_multiple_namespaces_fails_closed(self):
        data=items()+[pod(x["metadata"]["name"],y,"other")
                      for x,y in zip(items(),("cu","du","amf"))]
        with self.assertRaises(bridge.NotQualified):
            bridge.select_roles(data)
    def test_unready_fails_closed(self):
        data=items();data[1]["status"]["containerStatuses"][0]["ready"]=False
        with self.assertRaises(bridge.NotQualified):
            bridge.select_roles(data)
    def test_image_drift_fails_closed(self):
        data=items();data[1]["status"]["containerStatuses"][0]["imageID"]="sha256:"+"d"*64
        with self.assertRaises(bridge.NotQualified):
            bridge.select_roles(data)
    def test_exact_directional_decode_filters(self):
        roles=bridge.select_roles(items())
        f=bridge.display_filter("F1SetupRequest",roles)
        self.assertIn("ip.src == 10.0.0.30",f)
        self.assertIn("ip.dst == 10.0.0.20",f)
        self.assertIn("38472",f)
    def test_mocked_decoder_rows_only(self):
        out=bridge.decoded_frames(Path("/tmp/not-opened.pcap"),"ngap.NGSetupRequest_element",
            runner=lambda _:"8\t1600000001.5\n")
        self.assertEqual(out,[(8,1600000001.5)])
    def test_malformed_decoder_output_rejected(self):
        with self.assertRaises(bridge.NotQualified):
            bridge.decoded_frames(Path("/tmp/not-opened.pcap"),"x",runner=lambda _:"secret text")
    def test_missing_capture_rejected(self):
        with self.assertRaises(bridge.NotQualified):
            bridge.validate_existing(Path("/not-a-real-pcap"),bridge.select_roles(items()),{"validate":lambda a,b:None})
    def test_synthetic_pair_is_not_real_proof(self):
        # Mocked timestamps/decoded rows exclusively test the policy contract.
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"synthetic.bin"
            p.write_bytes(b"x"*256)
            roles=bridge.select_roles(items())
            output=bridge.validate_existing(p,roles,{"validate":lambda a,b:None},
                   runner=synthetic_rows(roles),clock=lambda:NOW)
            self.assertIn("NOT_FULL_3GPP",output["classification"])
    def test_old_packet_timestamps_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"synthetic.bin";p.write_bytes(b"x"*256)
            roles=bridge.select_roles(items())
            with self.assertRaises(bridge.NotQualified):
                bridge.validate_existing(p,roles,{"validate":lambda a,b:None},
                     runner=synthetic_rows(roles,base=NOW-1000),clock=lambda:NOW)
    def test_decoded_setup_failure_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"synthetic.bin";p.write_bytes(b"x"*256)
            roles=bridge.select_roles(items())
            original=synthetic_rows(roles)
            def runner(cmd):
                expr=cmd[cmd.index("-Y")+1]
                if "Failure" in expr:
                    return f"15\t{NOW-18}\n"
                return original(cmd)
            with self.assertRaises(bridge.NotQualified):
                bridge.validate_existing(p,roles,{"validate":lambda a,b:None},runner=runner,clock=lambda:NOW)
    def test_no_runtime_action_calls_in_public_api(self):
        # Validate only source-level guarantees (no executor or mutation code).
        source=SOURCE.read_text()
        for dangerous in ("kubectl apply","kubectl exec","kubectl delete", "helm upgrade", "docker run", "os.system(", "subprocess.Popen"):
            self.assertNotIn(dangerous, source)

if __name__=="__main__":
    unittest.main()
