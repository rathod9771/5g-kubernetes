"""Regression for test-only Open5GS SMF/UPF session alignment."""
import pathlib
import sys
import tempfile
import unittest
import yaml
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts" / "experiments"))
from oran_oai_one_ue import align_core_session

class SessionAlignmentTests(unittest.TestCase):
    def test_align_only_session_and_smf_info(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for nf in ("smf", "upf"):
                (root / (nf + ".yaml")).write_text(yaml.safe_dump({nf: {"session": [{"subnet": "10.99.0.1/16"}], "pfcp": {"server": [{"address": "127.0.0.7"}]}}}))
            (root / "nssf.yaml").write_text(yaml.safe_dump({"nssf": {"sbi": {"server": [{"address": "127.0.0.16", "port": 7777}], "client": {"scp": [{"uri": "http://127.0.0.11:7777"}], "nsi": [{"uri": "http://127.0.0.10:7777", "s_nssai": {"sst": 1}}]}}}}))
            align_core_session(root)
            nssf = yaml.safe_load((root / "nssf.yaml").read_text())["nssf"]["sbi"]
            self.assertEqual(nssf["client"]["nsi"], [{"uri": "http://127.0.0.10:7777", "s_nssai": {"sst": 1, "sd": "010203"}}])
            self.assertEqual(nssf["client"]["scp"], [{"uri": "http://127.0.0.11:7777"}])
            self.assertEqual(nssf["server"], [{"address": "127.0.0.16", "port": 7777}])
            smf = yaml.safe_load((root / "smf.yaml").read_text())["smf"]
            upf = yaml.safe_load((root / "upf.yaml").read_text())["upf"]
            self.assertEqual(smf["session"], [{"subnet": "10.45.0.1/16", "dnn": "internet"}])
            self.assertEqual(upf["session"], [{"subnet": "10.45.0.1/16", "dnn": "internet", "dev": "ogstun"}])
            self.assertEqual(smf["info"][0]["s_nssai"], [{"sst": 1, "sd": "010203", "dnn": ["internet"]}])
            self.assertEqual(smf["pfcp"], upf["pfcp"])
