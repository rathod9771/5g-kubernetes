#!/usr/bin/env python3
"""Experimental transaction state model, NOT an OAI runtime adapter.

A token represents proven local request ownership, not an E1AP wire
transaction ID. An actual adapter must serialize each UE and prove response
correlation independently before passing events here.
"""
from dataclasses import dataclass
from enum import Enum, auto
import unittest
import json
import sys
from pathlib import Path

class Phase(Enum):
    E1_FORWARD=auto()
    RRC_FORWARD=auto()
    E1_ROLLBACK=auto()
    VERIFY_ROLLBACK=auto()
    COMMITTED=auto()
    ROLLED_BACK=auto()
    REJECTED=auto()
    HOLD=auto()

@dataclass(frozen=True)
class Identity:
    ran:int
    amf:int
    session:int
    generation:int

def snapshot(entries):
    entries=tuple(entries)
    if any(type(q) is not int or type(d) is not int or not 1<=q<=63 or not 1<=d<=32 for q,d in entries):
        raise ValueError("invalid QFI/DRB")
    if not entries or len({q for q,d in entries})!=len(entries):
        raise ValueError("empty or ambiguous mapping")
    return tuple(sorted(entries))

class Transaction:
    def __init__(self,identity,token,before,qfi,target,default_drb,eligible,quiescent):
        self.identity=identity
        self.token=token
        if not token or not quiescent or not eligible:
            raise ValueError("ownership or resource eligibility not proven")
        self.before=snapshot(before)
        old=dict(self.before)
        if qfi not in old or target not in old.values() or old[qfi]==target or default_drb in (old[qfi],target):
            raise ValueError("protected, missing or no-op mapping")
        if sum(d==old[qfi] for d in old.values())<2:
            raise ValueError("would empty source DRB")
        if sum(d==target for d in old.values())>=5:
            raise ValueError("aggregate target capacity")
        self.source=old[qfi]
        self.target=target
        old[qfi]=target
        self.after=snapshot(old.items())
        self.phase=Phase.E1_FORWARD
        self.xid=None
    def affected(self,state):
        return tuple((q,d) for q,d in state if d in (self.source,self.target))
    def owned(self,identity,token):
        return identity==self.identity and token==self.token
    def hold(self):
        self.phase=Phase.HOLD
        return "HOLD_NO_RETRY"
    def e1(self,identity,token,observed,success,unchanged_proven=False):
        if not self.owned(identity,token): return "IGNORE_UNRELATED"
        if self.phase not in (Phase.E1_FORWARD,Phase.E1_ROLLBACK): return "IGNORE_OUT_OF_PHASE"
        reverse=self.phase==Phase.E1_ROLLBACK
        if not success:
            if not reverse and unchanged_proven:
                self.phase=Phase.REJECTED
                return "REJECT_CONFIRMED_UNCHANGED"
            return self.hold()
        try: observed=snapshot(observed)
        except ValueError: return self.hold()
        expected=self.affected(self.before if reverse else self.after)
        if observed!=expected: return self.hold()
        if reverse:
            # RRC state was independently proven unchanged before rollback;
            # still require post-rollback complete mapping evidence.
            self.phase=Phase.VERIFY_ROLLBACK
            return "VERIFY_ROLLBACK"
        self.phase=Phase.RRC_FORWARD
        return "REQUEST_RRC"
    def bind_rrc_xid(self,xid):
        if self.phase!=Phase.RRC_FORWARD or self.xid is not None or type(xid) is not int or not 0<=xid<=3:
            raise ValueError("invalid transaction binding")
        self.xid=xid
    def rrc(self,identity,token,xid,success,observed,quiescent=False,ue_unchanged_proven=False):
        if not self.owned(identity,token): return "IGNORE_UNRELATED"
        if self.phase!=Phase.RRC_FORWARD or self.xid is None or self.xid!=xid: return "IGNORE_OUT_OF_PHASE"
        if not success:
            # Only reverse known applied E1 state when UE remains at original
            # mapping and there is no pending RRC transaction.
            if quiescent and ue_unchanged_proven:
                self.phase=Phase.E1_ROLLBACK
                return "REQUEST_E1_ROLLBACK"
            return self.hold()
        try: observed=snapshot(observed)
        except ValueError: return self.hold()
        if not quiescent or observed!=self.after: return self.hold()
        self.phase=Phase.COMMITTED
        return "COMMIT"
    def verify_rollback(self,identity,token,observed,ue_observed,quiescent,reverse_response_proven):
        if not self.owned(identity,token): return "IGNORE_UNRELATED"
        if self.phase!=Phase.VERIFY_ROLLBACK: return "IGNORE_OUT_OF_PHASE"
        try: good=snapshot(observed)==self.before and snapshot(ue_observed)==self.before
        except ValueError: good=False
        if not (good and quiescent and reverse_response_proven): return self.hold()
        self.phase=Phase.ROLLED_BACK
        return "ROLLED_BACK"
    def timeout(self):
        if self.phase in (Phase.E1_FORWARD,Phase.RRC_FORWARD,Phase.E1_ROLLBACK,Phase.VERIFY_ROLLBACK): return self.hold()
        return "IGNORE_TERMINAL"

I=Identity(1,1,1,1)
B=((1,1),(2,2),(3,2),(4,3),(5,3))
A=((1,1),(2,3),(3,2),(4,3),(5,3))
class Cases(unittest.TestCase):
    def start(self): return Transaction(I,"local-owner-1",B,2,3,1,True,True)
    def forward(self,t):
        self.assertEqual(t.e1(I,t.token,t.affected(A),True),"REQUEST_RRC")
        t.bind_rrc_xid(2)
    def rollback(self,t):
        self.forward(t)
        self.assertEqual(t.rrc(I,t.token,2,False,(),True,True),"REQUEST_E1_ROLLBACK")
    def test_forward_commit(self):
        t=self.start();self.forward(t)
        self.assertEqual(t.rrc(I,t.token,2,True,A,True),"COMMIT")
        self.assertEqual(t.phase,Phase.COMMITTED)
    def test_no_commit_on_e1_ack(self):
        t=self.start();self.forward(t);self.assertEqual(t.phase,Phase.RRC_FORWARD)
    def test_identity_isolation(self):
        t=self.start()
        for x in (Identity(2,1,1,1),Identity(1,2,1,1),Identity(1,1,2,1),Identity(1,1,1,2)):
            self.assertEqual(t.e1(x,t.token,t.affected(A),True),"IGNORE_UNRELATED")
        self.assertEqual(t.e1(I,"stale",t.affected(A),True),"IGNORE_UNRELATED")
        self.assertEqual(t.phase,Phase.E1_FORWARD)
    def test_incomplete_e1_mapping(self):
        t=self.start();self.assertEqual(t.e1(I,t.token,((2,3),),True),"HOLD_NO_RETRY")
    def test_duplicate_qfi_response(self):
        t=self.start();self.assertEqual(t.e1(I,t.token,((2,3),(2,2)),True),"HOLD_NO_RETRY")
    def test_known_unchanged_e1_failure(self):
        t=self.start();self.assertEqual(t.e1(I,t.token,(),False,True),"REJECT_CONFIRMED_UNCHANGED")
    def test_unknown_e1_failure(self):
        t=self.start();self.assertEqual(t.e1(I,t.token,(),False),"HOLD_NO_RETRY")
    def test_wrong_xid(self):
        t=self.start();self.forward(t)
        self.assertEqual(t.rrc(I,t.token,3,True,A,True),"IGNORE_OUT_OF_PHASE")
        self.assertEqual(t.phase,Phase.RRC_FORWARD)
    def test_rrc_mapping_mismatch(self):
        t=self.start();self.forward(t);self.assertEqual(t.rrc(I,t.token,2,True,B,True),"HOLD_NO_RETRY")
    def test_rrc_not_quiescent(self):
        t=self.start();self.forward(t);self.assertEqual(t.rrc(I,t.token,2,True,A),"HOLD_NO_RETRY")
    def test_rollback_success(self):
        t=self.start();self.rollback(t)
        self.assertEqual(t.e1(I,t.token,t.affected(B),True),"VERIFY_ROLLBACK")
        self.assertEqual(t.verify_rollback(I,t.token,B,B,True,True),"ROLLED_BACK")
    def test_rollback_not_assumed(self):
        t=self.start();self.rollback(t)
        self.assertEqual(t.verify_rollback(I,t.token,B,B,True,True),"IGNORE_OUT_OF_PHASE")
        self.assertEqual(t.e1(I,t.token,t.affected(B),True),"VERIFY_ROLLBACK")
        self.assertEqual(t.verify_rollback(I,t.token,B,B,True,False),"HOLD_NO_RETRY")
    def test_duplicate_rollback_ack_and_timeout(self):
        t=self.start();self.rollback(t)
        self.assertEqual(t.e1(I,t.token,t.affected(B),True),"VERIFY_ROLLBACK")
        self.assertEqual(t.e1(I,t.token,t.affected(B),True),"IGNORE_OUT_OF_PHASE")
        self.assertEqual(t.timeout(),"HOLD_NO_RETRY")
        self.assertEqual(t.verify_rollback(I,t.token,B,B,True,True),"IGNORE_OUT_OF_PHASE")
    def test_rollback_failure(self):
        t=self.start();self.rollback(t);self.assertEqual(t.e1(I,t.token,(),False),"HOLD_NO_RETRY")
    def test_rollback_ue_mismatch(self):
        t=self.start();self.rollback(t)
        self.assertEqual(t.e1(I,t.token,t.affected(B),True),"VERIFY_ROLLBACK")
        self.assertEqual(t.verify_rollback(I,t.token,B,A,True,True),"HOLD_NO_RETRY")
    def test_uncertain_rrc_failure(self):
        t=self.start();self.forward(t);self.assertEqual(t.rrc(I,t.token,2,False,(),False,True),"HOLD_NO_RETRY")
    def test_timeout_and_late_response(self):
        for phase in (Phase.E1_FORWARD,Phase.RRC_FORWARD,Phase.E1_ROLLBACK):
            t=self.start()
            if phase==Phase.RRC_FORWARD: self.forward(t)
            if phase==Phase.E1_ROLLBACK: self.rollback(t)
            self.assertEqual(t.timeout(),"HOLD_NO_RETRY")
            self.assertEqual(t.e1(I,t.token,t.affected(A),True),"IGNORE_OUT_OF_PHASE")
            self.assertEqual(t.phase,Phase.HOLD)
    def test_default_noop_missing_empty_and_capacity(self):
        for q,d in ((1,2),(2,1),(2,2),(63,3),(2,8)):
            with self.assertRaises(ValueError): Transaction(I,"t",B,q,d,1,True,True)
        with self.assertRaises(ValueError): Transaction(I,"t",((1,1),(2,2),(3,3)),2,3,1,True,True)
        full=B+((6,3),(7,3),(8,3))
        with self.assertRaises(ValueError): Transaction(I,"t",full,2,3,1,True,True)
    def test_precondition_gates(self):
        for eligible,quiet in ((False,True),(True,False),(False,False)):
            with self.assertRaises(ValueError): Transaction(I,"t",B,2,3,1,eligible,quiet)
    def test_terminal_duplicate(self):
        t=self.start();self.forward(t);t.rrc(I,t.token,2,True,A,True)
        self.assertEqual(t.rrc(I,t.token,2,True,A,True),"IGNORE_OUT_OF_PHASE")
        self.assertEqual(t.timeout(),"IGNORE_TERMINAL")

if __name__=="__main__":
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Cases))
    if not result.wasSuccessful(): sys.exit(1)
    receipt={"status":"OAI_RC_TRANSACTION_SAFETY_MODEL_PASS","tests":result.testsRun,
        "actual_oai_adapter":False,"wire_correlation":False,"actual_e1":False,"actual_rrc":False,
        "live_rollback":False,"production_decision":"NO_GO"}
    Path(sys.argv[1]).write_text(json.dumps(receipt,indent=2)+"\n")
    print(json.dumps(receipt))
