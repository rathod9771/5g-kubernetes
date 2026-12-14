#!/usr/bin/env python3
"""Exact pinned OAI w25 NGAP modification fix; no KPM filter bypass."""
import argparse
from pathlib import Path
import subprocess
import unittest

PIN = "31eb466a7d598a7f0a8850b0a7405dca16290b9a"
TARGET = "openair2/RRC/NR/rrc_gNB_NGAP.c"
DECODER = "openair3/NGAP/ngap_gNB_handlers.c"
ANCHOR = "  dst->nas_pdu = sessMod->nas_pdu;\n  dst->nssai = sessMod->nssai;\n  DevAssert(dst->qos.data);"
REPLACEMENT = """  dst->nas_pdu = sessMod->nas_pdu;
  /* NGAP PDU Session Resource Modify carries no replacement S-NSSAI
   * in this pinned decoder. Keep the slice from session establishment. */
  LOG_I(NR_RRC, "OAI_NSSAI_PRESERVED session=%d sst=%u sd=%06x incoming_sst=%u incoming_sd=%06x\\n",
        dst->pdusession_id, (unsigned)dst->nssai.sst, (unsigned)dst->nssai.sd,
        (unsigned)sessMod->nssai.sst, (unsigned)sessMod->nssai.sd);
  DevAssert(dst->qos.data);"""

def corrected(source):
    if source.count(ANCHOR) != 1:
        raise ValueError("Unexpected exact RRC modification anchor")
    return source.replace(ANCHOR, REPLACEMENT, 1)

def apply(root):
    revision = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    if revision != PIN:
        raise ValueError("Unexpected source revision: " + revision)
    decoder = (root / DECODER).read_text()
    start = decoder.index("static int ngap_gNB_handle_pdusession_modify_request(")
    end = decoder.index("// handle pdu session release command", start)
    handler = decoder[start:end]
    if "memset(msg, 0, sizeof(*msg));" not in handler or ".nssai" in handler or "->nssai" in handler:
        raise ValueError("Unexpected NGAP modification decoder; review source")
    target = root / TARGET
    target.write_text(corrected(target.read_text()))

class Tests(unittest.TestCase):
    def test_preserve(self):
        out = corrected("prefix\n" + ANCHOR + "\nsuffix")
        self.assertNotIn("dst->nssai = sessMod->nssai;", out)
        self.assertIn("OAI_NSSAI_PRESERVED", out)
        self.assertIn("DevAssert(dst->qos.data);", out)
    def test_reject_missing(self):
        with self.assertRaises(ValueError):
            corrected("unrelated")
    def test_reject_duplicate(self):
        with self.assertRaises(ValueError):
            corrected(ANCHOR + ANCHOR)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", nargs="?", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        unittest.main(argv=["self-test"])
    elif args.root is not None:
        apply(args.root)
    else:
        parser.error("supply source root or --self-test")
