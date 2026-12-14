#!/usr/bin/env python3
"""Configure Open5GS v2.7.2 direct NRF interaction in disposable experiment only."""
import argparse
from pathlib import Path
import tempfile
import unittest
import yaml

SBI_NFS=("ausf","udm","udr","nssf","pcf","bsf","smf","amf")
NRF_URI="http://127.0.0.10:7777"

def configure_direct_nrf(directory):
    directory=Path(directory)
    proof={}
    pending={}
    for nf in SBI_NFS:
        path=directory/(nf+".yaml")
        obj=yaml.safe_load(path.read_text())
        section=obj[nf]
        sbi=section["sbi"]
        servers=sbi["server"]
        if not servers or any(int(item.get("port",7777))!=7777 for item in servers):
            raise ValueError("Unexpected SBI listener: "+nf)
        client=sbi.setdefault("client",{})
        client.pop("scp",None)
        client["nrf"]=[{"uri":NRF_URI}]
        section.setdefault("discovery",{})["delegated"]="auto"
        if nf=="nssf" and not client.get("nsi"):
            raise ValueError("NSSF NSI mapping missing")
        pending[path]=yaml.safe_dump(obj,sort_keys=False)
        proof[nf]={"nrf_uri":NRF_URI,"scp_client":False,"discovery":"auto",
                   "nsi_mapping_preserved":bool(client.get("nsi")) if nf=="nssf" else None}
    for path,raw in pending.items():
        path.write_text(raw)
    return {"mode":"direct_nrf","scp_process_retained":True,"scp_data_path_qualified":False,
            "protocol_timers_changed":False,"nfs":proof}

class Tests(unittest.TestCase):
    def test_configure(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for nf in SBI_NFS:
                client={"scp":[{"uri":"http://127.0.0.11:7777"}]}
                if nf=="nssf":
                    client["nsi"]=[{"uri":NRF_URI,"s_nssai":{"sst":1,"sd":"010203"}}]
                obj={nf:{"sbi":{"server":[{"address":"127.0.0.2","port":7777}],"client":client},
                         "discovery":{"delegated":"yes"},"time":{"t3512":{"value":540}}}}
                (root/(nf+".yaml")).write_text(yaml.safe_dump(obj))
            proof=configure_direct_nrf(root)
            self.assertEqual(proof["mode"],"direct_nrf")
            for nf in SBI_NFS:
                obj=yaml.safe_load((root/(nf+".yaml")).read_text())[nf]
                self.assertNotIn("scp",obj["sbi"]["client"])
                self.assertEqual(obj["sbi"]["client"]["nrf"],[{"uri":NRF_URI}])
                self.assertEqual(obj["time"]["t3512"]["value"],540)
            self.assertTrue(proof["nfs"]["nssf"]["nsi_mapping_preserved"])

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--self-test",action="store_true")
    args=parser.parse_args()
    if not args.self_test:
        parser.error("use --self-test; runtime calls configure_direct_nrf")
    unittest.main(argv=["self-test"])
