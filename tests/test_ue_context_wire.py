"""Synthetic negative/positive pairing tests; no runtime/network interaction."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"/"experiments"))
from ue_context_wire import verify_pairs

class ContextPairing(unittest.TestCase):
    def check(self, response=((3,5),), failure=(), initial=((1,5),), request=((2,5),)):
        rows={"Initial":initial,"Request":request,"Response":response,"Failure":failure}
        def read(expr,field):
            return next(v for k,v in rows.items() if "."+k+"_element" in expr)
        return verify_pairs(read,"scope","ngap","Initial","Request","Response","Failure","id",1,"ul","dl","ul")
    def test_ordered(self):
        self.assertEqual(self.check(),[{"context_id":5,"initial_frame":1,"request_frame":2,"response_frame":3}])
    def test_wrong_id(self):
        with self.assertRaises(RuntimeError): self.check(response=((3,6),))
    def test_out_of_order(self):
        with self.assertRaises(RuntimeError): self.check(response=((1,5),))
    def test_failure(self):
        with self.assertRaises(RuntimeError): self.check(failure=((4,5),))
    def test_no_initial(self):
        with self.assertRaises(RuntimeError): self.check(initial=())
    def test_missing_response(self):
        with self.assertRaises(RuntimeError): self.check(response=())
