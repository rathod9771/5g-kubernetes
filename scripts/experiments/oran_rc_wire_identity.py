#!/usr/bin/env python3
"""Strict F1AP UE identity evidence with duplicate-safe Wireshark field resolution."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import unittest

CU="f1ap.GNB_CU_UE_F1AP_ID"
DU="f1ap.GNB_DU_UE_F1AP_ID"

def resolve_field(registry, name, field_type=None):
    rows=[line.split("\t") for line in registry.splitlines() if line.startswith("F\t")]
    matching=[row for row in rows if len(row)>=4 and row[2].casefold()==name.casefold()]
    names={row[2] for row in matching}
    if len(names)!=1 or (field_type and any(row[3]!=field_type for row in matching)):
        near=[row[:4] for row in rows if len(row)>=4 and row[2].startswith(name.split(".")[0]+".") and "UE_F1AP_ID" in row[2].upper()]
        raise RuntimeError(f"Unresolved or ambiguous field {name}; matches={matching}; candidates={near[:20]}")
    return next(iter(names))

def complete_snapshot(source, dest):
    data=Path(source).read_bytes()
    if len(data)<24 or data[:4] not in (bytes.fromhex("d4c3b2a1"),bytes.fromhex("a1b2c3d4"),bytes.fromhex("4d3cb2a1"),bytes.fromhex("a1b23c4d")):
        raise RuntimeError("Expected classic PCAP")
    endian="<" if data[:4] in (bytes.fromhex("d4c3b2a1"),bytes.fromhex("4d3cb2a1")) else ">"
    pos=24
    while pos+16<=len(data):
        size=struct.unpack_from(endian+"I",data,pos+8)[0]
        if size>262144: raise RuntimeError("Invalid capture record length")
        if pos+16+size>len(data): break
        pos+=16+size
    if pos==24: raise RuntimeError("No complete capture records")
    Path(dest).write_bytes(data[:pos])

def unique_pair(rows):
    pairs=set()
    for line in rows.splitlines():
        cols=line.split("\t")
        if len(cols)!=2: raise RuntimeError("Malformed F1AP identity evidence")
        values=[]
        for col in cols:
            raw=col.split(",")
            if any(not v.isdecimal() or int(v)>4294967295 for v in raw):
                raise RuntimeError("Invalid F1AP UE identity value")
            unique={int(v) for v in raw}
            if len(unique)!=1: raise RuntimeError("Ambiguous per-frame F1AP identity")
            values.append(unique.pop())
        pairs.add(tuple(values))
    if len(pairs)!=1: raise RuntimeError("Expected one unique wire CU/DU UE F1AP ID pair")
    return pairs.pop()

def preflight(registry):
    return {name:resolve_field(registry,name,"FT_UINT32") for name in (CU,DU)}

class Tests(unittest.TestCase):
    def test_duplicate_rows(self):
        row="F\tGNB-CU-UE-F1AP-ID\t"+CU+"\tFT_UINT32\tf1ap"
        self.assertEqual(resolve_field(row+"\n"+row,CU,"FT_UINT32"),CU)
    def test_wrong_field_type(self):
        with self.assertRaises(RuntimeError):
            resolve_field("F\tUE\t"+CU+"\tFT_STRING",CU,"FT_UINT32")
    def test_missing(self):
        with self.assertRaises(RuntimeError):
            resolve_field("F\tDU\t"+DU+"\tFT_UINT32",CU,"FT_UINT32")
    def test_no_unrelated_fallback(self):
        with self.assertRaises(RuntimeError):
            resolve_field("F\tOther\tf1ap.new_GNB_CU_UE_F1AP_ID\tFT_UINT32",CU,"FT_UINT32")
    def test_repeated_id(self):
        self.assertEqual(unique_pair("0\t1\n0,0\t1,1"),(0,1))
    def test_multiple_pairs(self):
        with self.assertRaises(RuntimeError): unique_pair("0\t1\n1\t1")
    def test_multiple_ids_same_frame(self):
        with self.assertRaises(RuntimeError): unique_pair("0,1\t1")
    def test_missing_or_invalid(self):
        for row in ("","0\t","4294967296\t0","0\t0x1"):
            with self.subTest(row=row),self.assertRaises(RuntimeError): unique_pair(row)

if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("mode",choices=["self-test","preflight"])
    args=ap.parse_args()
    if args.mode=="self-test":
        if not unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful():
            raise SystemExit(1)
    else:
        registry=subprocess.check_output(["tshark","-G","fields"],text=True)
        print("RC_F1AP_DECODER_PREFLIGHT="+json.dumps(preflight(registry)))
