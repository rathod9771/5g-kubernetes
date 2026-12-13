"""Read-only route checks and context gate placement regression."""
import ast
import json
import sys
import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"/"experiments"))
from ue_tunnel_readiness import observe_tunnel,wait_tunnel

class TunnelReadiness(unittest.TestCase):
    def fake(self,route=True,up=True):
        def kub(*args,**kwargs):
            if "addr" in args:
                return json.dumps([{"ifname":"oaitun_ue1","flags":["UP"] if up else [],"addr_info":[{"family":"inet","local":"10.45.0.3"}]}])
            if "route" in args:
                return json.dumps([{"dev":"oaitun_ue1" if route else "eth0"}])
            raise AssertionError("unexpected observer call")
        return kub
    def test_ready(self):
        self.assertTrue(observe_tunnel(self.fake(),"fixture")["ready"])
    def test_wrong_route(self):
        self.assertFalse(observe_tunnel(self.fake(route=False),"fixture")["ready"])
    def test_down_tunnel(self):
        self.assertFalse(observe_tunnel(self.fake(up=False),"fixture")["ready"])
    def test_two_samples(self):
        ticks=iter(range(20))
        self.assertTrue(wait_tunnel(self.fake(),"fixture",clock=lambda:next(ticks),pause=lambda _:None)["ready"])
    def test_bounded_failure(self):
        ticks=iter(range(20))
        with self.assertRaises(RuntimeError):
            wait_tunnel(self.fake(route=False),"fixture",timeout=3,clock=lambda:next(ticks),pause=lambda _:None)
    def test_context_gate_in_main_only(self):
        tree=ast.parse((ROOT/"scripts/experiments/hcran_srsran_kind_ue.py").read_text())
        funcs={n.name:n for n in tree.body if isinstance(n,ast.FunctionDef)}
        def assignments(node):
            return [n for n in ast.walk(node) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Store) and n.id=="context_proof"]
        self.assertEqual(len(assignments(funcs["main"])),1)
        self.assertFalse(assignments(funcs["timeout_diagnostics"]))
