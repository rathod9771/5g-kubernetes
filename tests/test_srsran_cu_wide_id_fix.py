"""Exact-scope transform and strict identity gate regression."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"/"experiments"))
from srsran_cu_wide_id_fix import corrected,corrected_test,OLD,NEW,TAIL,LEGACY,OLD_ASSERT,OLD_ASSERT2

class CUWideAllocatorPatch(unittest.TestCase):
    fixture="#include <unordered_map>\n"+OLD+TAIL
    def test_patch_exact_anchors(self):
        out=corrected(self.fixture)
        self.assertIn(NEW,out)
        self.assertIn("#include <atomic>",out)
        self.assertNotIn("next_cu_ue_f1ap_id",out)
    def test_source_drift(self):
        with self.assertRaises(ValueError): corrected(self.fixture.replace(OLD,""))
    def test_duplicate(self):
        with self.assertRaises(ValueError): corrected(self.fixture+self.fixture)
    def test_upstream_test_adjustment(self):
        out=corrected_test(LEGACY+"\n"+OLD_ASSERT+"\n"+OLD_ASSERT2)
        self.assertIn("two_du_context_lists_allocate_distinct_cu_ids",out)
        self.assertIn("ASSERT_NE(first, second)",out)
