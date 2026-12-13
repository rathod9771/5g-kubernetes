"""Fail-closed qualification inventory audit, offline only."""
import copy
import json
import sys
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts/experiments"))
from production_qualification_audit import audit,main

class QualificationAuditTests(unittest.TestCase):
    def setUp(self):
        self.data=json.loads((ROOT/"config/eight-ran-production-qualification.json").read_text())
    def test_current_inventory(self):
        result=audit(self.data)
        self.assertEqual(result["requirements_open"],16)
        self.assertEqual(result["release_decision"],"NO_GO")
        self.assertEqual(result["requirements_closed"],0)
        self.assertEqual(result["authorization"],"NONE")
    def test_missing_requirement(self):
        self.data["required"].pop()
        with self.assertRaises(ValueError): audit(self.data)
    def test_duplicate_requirement(self):
        self.data["required"][1]=copy.deepcopy(self.data["required"][0])
        with self.assertRaises(ValueError): audit(self.data)
    def test_unknown_profile(self):
        self.data["profiles"][0]="unknown"
        with self.assertRaises(ValueError): audit(self.data)
    def test_unreviewed_pass(self):
        self.data["required"][0]["status"]="PASS"
        with self.assertRaises(ValueError): audit(self.data)
    def test_conflicting_candidate(self):
        self.data["candidate_results"]["failed"][self.data["candidate_results"]["passed"][0]]="failed"
        with self.assertRaises(ValueError): audit(self.data)
    def test_invalid_run(self):
        self.data["candidate_results"]["runs"]=[True]
        with self.assertRaises(ValueError): audit(self.data)
    def test_candidate_version_drift(self):
        self.data["candidate_results"]["version"]="other"
        with self.assertRaises(ValueError): audit(self.data)
    def test_connectivity_does_not_authorize(self):
        self.data["candidate_results"]["passed"]=self.data["profiles"][:]
        self.data["candidate_results"]["failed"]={}
        result=audit(self.data)
        self.assertEqual(result["release_decision"],"NO_GO")
        self.assertEqual(result["requirements_open"],16)
    def test_fabricated_go(self):
        self.data["release_decision"]="GO"
        with self.assertRaises(ValueError): audit(self.data)
    def test_fabricated_certification(self):
        self.data["formal_certification"]="CERTIFIED"
        with self.assertRaises(ValueError): audit(self.data)
    def test_require_ready_exit(self):
        from contextlib import redirect_stdout
        from io import StringIO
        with redirect_stdout(StringIO()):
            self.assertEqual(main(["--require-ready"]),2)
