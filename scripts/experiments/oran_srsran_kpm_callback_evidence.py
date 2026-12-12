#!/usr/bin/env python3
"""Count completed KPM format-1 callbacks independently of unqualified clock values."""
import argparse
import hashlib
from pathlib import Path
import re
import unittest

MARKER=re.compile(r"^KPM_FORMAT1_CALLBACK_COMPLETE seq=([1-9][0-9]*)$",re.M)

def callback_sequences(log):
    seq=[int(x) for x in MARKER.findall(log)]
    if seq!=list(range(1,len(seq)+1)):
        raise RuntimeError("Missing, duplicate or unordered callback sequence")
    return seq

def patch(raw):
    # This is the guarded srsRAN Style 1 monitor. Do not change subscriptions or decoding.
    old='    printf("\\n%7d KPM ind_msg latency = %ld [μs]\\n", counter, now - hdr_frm_1->collectStartTime); // xApp <-> E2 Node'
    new='    printf("KPM_TIMESTAMP_UNQUALIFIED seq=%d local_us=%lld collect_start_raw=%llu\\n", counter, (long long)now, (unsigned long long)hdr_frm_1->collectStartTime);'
    if raw.count(old)!=1:
        raise RuntimeError("Pinned KPM timestamp expression drift")
    raw=raw.replace(old,new,1)
    old='      log_kpm_measurements(&ind->msg.frm_1);'
    new=old+'\n      printf("KPM_FORMAT1_CALLBACK_COMPLETE seq=%d\\n", counter);'
    if raw.count(old)!=1:
        raise RuntimeError("Pinned Format 1 callback expression drift")
    return raw.replace(old,new,1)

class EvidenceTests(unittest.TestCase):
    def test_negative_legacy_latency_not_callback(self):
        self.assertEqual(callback_sequences("1 KPM ind_msg latency = -123 [μs]\n"),[])
    def test_positive_legacy_latency_not_callback(self):
        self.assertEqual(callback_sequences("1 KPM ind_msg latency = 123 [μs]\n"),[])
    def test_completed_callbacks(self):
        self.assertEqual(callback_sequences("KPM_TIMESTAMP_UNQUALIFIED seq=1 local_us=2 collect_start_raw=3\nKPM_FORMAT1_CALLBACK_COMPLETE seq=1\nKPM_FORMAT1_CALLBACK_COMPLETE seq=2\n"),[1,2])
    def test_duplicate(self):
        with self.assertRaises(RuntimeError):
            callback_sequences("KPM_FORMAT1_CALLBACK_COMPLETE seq=1\nKPM_FORMAT1_CALLBACK_COMPLETE seq=1\n")
    def test_gap(self):
        with self.assertRaises(RuntimeError):
            callback_sequences("KPM_FORMAT1_CALLBACK_COMPLETE seq=1\nKPM_FORMAT1_CALLBACK_COMPLETE seq=3\n")
    def test_partial_marker(self):
        self.assertEqual(callback_sequences("prefix KPM_FORMAT1_CALLBACK_COMPLETE seq=1\n"),[])
    def test_patch(self):
        raw='    printf("\\n%7d KPM ind_msg latency = %ld [μs]\\n", counter, now - hdr_frm_1->collectStartTime); // xApp <-> E2 Node\n      log_kpm_measurements(&ind->msg.frm_1);'
        updated=patch(raw)
        self.assertNotIn("now - hdr_frm_1",updated)
        self.assertIn("KPM_TIMESTAMP_UNQUALIFIED",updated)
        self.assertIn("KPM_FORMAT1_CALLBACK_COMPLETE",updated)
        with self.assertRaises(RuntimeError):
            patch(updated)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("source",type=Path,nargs="?")
    ap.add_argument("--self-test",action="store_true")
    args=ap.parse_args()
    if args.self_test:
        suite=unittest.defaultTestLoader.loadTestsFromTestCase(EvidenceTests)
        if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
            raise SystemExit(1)
        print("KPM_CALLBACK_EVIDENCE_SELF_TEST_PASS")
    else:
        if args.source is None: ap.error("source required")
        raw=args.source.read_text()
        updated=patch(raw)
        args.source.write_text(updated)
        print("KPM_CALLBACK_SOURCE_BEFORE="+hashlib.sha256(raw.encode()).hexdigest())
        print("KPM_CALLBACK_SOURCE_AFTER="+hashlib.sha256(updated.encode()).hexdigest())

if __name__=="__main__":
    main()
