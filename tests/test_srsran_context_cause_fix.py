"""Offline tests of exact-scope cause-reporting source correction."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"/"experiments"))
from srsran_context_cause_fix import corrected

class ContextCauseFix(unittest.TestCase):
    SOURCE="void initial_context_setup_routine::handle_failure(ngap_cause_t cause)\n{\n  fail_msg.cause = cause_protocol_t::unspecified;\n}\n"
    def test_exact_assignment_only(self):
        self.assertEqual(corrected(self.SOURCE),self.SOURCE.replace("cause_protocol_t::unspecified","cause"))
    def test_drift_rejected(self):
        with self.assertRaises(ValueError): corrected(self.SOURCE.replace("unspecified","unknown"))
    def test_duplicate_rejected(self):
        with self.assertRaises(ValueError): corrected(self.SOURCE*2)
    def test_already_patched_rejected(self):
        with self.assertRaises(ValueError): corrected(corrected(self.SOURCE))
