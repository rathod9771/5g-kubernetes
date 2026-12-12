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

def identity_aliases(registry, name):
    # Both spellings were observed in the Ubuntu 24.04 Wireshark 4.2.2 registry.
    allowed={name,name.replace(".GNB_",".gNB_")}
    matching=[r for r in (line.split("\t") for line in registry.splitlines() if line.startswith("F\t"))
              if len(r)>=4 and r[2].casefold()==name.casefold()]
    names={r[2] for r in matching}
    if not names or not names<=allowed or any(r[3]!="FT_UINT32" for r in matching):
        raise RuntimeError(f"Unexpected identity registry {name}: {matching}")
    return sorted(names)

def preflight(registry):
    return {name:identity_aliases(registry,name) for name in (CU,DU)}

def identity_query(ids, peer_filter):
    cu,du=ids[CU],ids[DU]
    expr=f"({peer_filter}) && ({' || '.join(cu)}) && ({' || '.join(du)})"
    args=[field for name in cu+du for field in ("-e",name)]
    return expr,args

def unique_alias_pair(rows, ids):
    ncu,ndu=len(ids[CU]),len(ids[DU])
    if not ncu or not ndu: raise RuntimeError("Missing identity alias columns")
    canonical=[]
    for line in rows.splitlines():
        cols=line.split("\t")
        if len(cols)!=ncu+ndu: raise RuntimeError("Malformed identity alias columns")
        # Blank columns mean this spelling was not present in this frame.
        # Conflicting nonempty aliases are rejected by unique_pair.
        canonical.append("\t".join(",".join(c for c in group if c) for group in (cols[:ncu],cols[ncu:])))
    return unique_pair("\n".join(canonical))

class Tests(unittest.TestCase):
    def aliases(self):
        registry="\n".join("F\tUE\t"+name+"\tFT_UINT32\tf1ap" for field in (CU,DU) for name in (field,field.replace(".GNB_",".gNB_")))
        return preflight(registry)
    def test_confirmed_case_alias_registry(self):
        ids=self.aliases()
        self.assertEqual(ids[CU],[CU,CU.replace(".GNB_",".gNB_")])
        self.assertEqual(ids[DU],[DU,DU.replace(".GNB_",".gNB_")])
        expr,args=identity_query(ids,"ip.src==10.244.0.9")
        self.assertIn(" || ".join(ids[CU]),expr)
        self.assertEqual(args[1::2],ids[CU]+ids[DU])
    def test_alias_columns_mixed(self):
        self.assertEqual(unique_alias_pair("0\t\t1\t\n\t0\t\t1\n0\t0\t1\t1",self.aliases()),(0,1))
    def test_alias_conflict(self):
        with self.assertRaises(RuntimeError): unique_alias_pair("0\t2\t1\t1",self.aliases())
    def test_alias_cross_frame_conflict(self):
        with self.assertRaises(RuntimeError): unique_alias_pair("0\t\t1\t\n\t2\t\t1",self.aliases())
    def test_alias_missing_role(self):
        with self.assertRaises(RuntimeError): unique_alias_pair("0\t0\t\t",self.aliases())
    def test_alias_wrong_type(self):
        with self.assertRaises(RuntimeError): identity_aliases("F\tUE\t"+CU+"\tFT_STRING",CU)
    def test_unexpected_case_alias(self):
        with self.assertRaises(RuntimeError): identity_aliases("F\tUE\t"+CU.lower()+"\tFT_UINT32",CU)
    def test_alias_single_spelling(self):
        ids={CU:[CU],DU:[DU]}
        self.assertEqual(unique_alias_pair("0\t1",ids),(0,1))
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
        controls={name:resolve_field(registry,"e2ap."+name+"_element") for name in ("E2setupRequest","E2setupResponse","E2setupFailure","RICcontrolRequest","RICcontrolAcknowledge","RICcontrolFailure")}
        print("RC_E2AP_DECODER_PREFLIGHT="+json.dumps(controls))
