#!/usr/bin/env python3
"""Offline, fail-closed OAI RC UE transaction reservation model.

NOT wired to OAI RRC, E1AP, ITTI or Kubernetes. No live bearer mutation.
"""
import json,sys,unittest
from pathlib import Path
from oran_oai_rc_transaction_model import Identity,Phase,Transaction

class ReservationError(ValueError):pass

class Registry:
    """One pending RC transaction per RAN/AMF UE, across all PDU sessions."""
    def __init__(self):
        self.active={}
        self.retired=set()
        self.fenced=set()
    def key(self,identity):
        if not isinstance(identity,Identity) or any(type(v)!=int or v<=0 for v in (identity.ran,identity.amf,identity.session,identity.generation)):
            raise ReservationError("invalid UE identity")
        return identity.ran,identity.amf
    def reserve(self,identity,token,before,qfi,target,default_drb,eligible,quiescent):
        key=self.key(identity)
        if not isinstance(token,str) or not token or token in self.retired or any(t.token==token for t in self.active.values()):
            raise ReservationError("stale/reused owner token")
        if key in self.fenced or key in self.active:
            raise ReservationError("UE transaction already owned or fenced")
        # Exclusivity is for the entire UE, never merely a QFI or PDU session.
        transaction=Transaction(identity,token,before,qfi,target,default_drb,eligible,quiescent)
        self.active[key]=transaction
        return transaction
    def lookup(self,identity,token):
        key=self.key(identity)
        t=self.active.get(key)
        # No event can create ownership. Reject wrong session, generation or token.
        if not t or t.identity!=identity or t.token!=token:
            return None
        return t
    def e1(self,identity,token,observed,success,unchanged_proven=False):
        t=self.lookup(identity,token)
        return t.e1(identity,token,observed,success,unchanged_proven) if t else "IGNORE_UNOWNED"
    def bind_xid(self,identity,token,xid):
        t=self.lookup(identity,token)
        if not t:raise ReservationError("unowned RRC transaction")
        t.bind_rrc_xid(xid)
    def rrc(self,identity,token,xid,success,observed,quiescent=False,ue_unchanged_proven=False):
        t=self.lookup(identity,token)
        return t.rrc(identity,token,xid,success,observed,quiescent,ue_unchanged_proven) if t else "IGNORE_UNOWNED"
    def verify_reverse(self,identity,token,observed,ue_observed,quiescent,reverse_response_proven):
        t=self.lookup(identity,token)
        return t.verify_rollback(identity,token,observed,ue_observed,quiescent,reverse_response_proven) if t else "IGNORE_UNOWNED"
    def timeout(self,identity,token):
        t=self.lookup(identity,token)
        return t.timeout() if t else "IGNORE_UNOWNED"
    def release(self,identity,token):
        t=self.lookup(identity,token)
        if not t:raise ReservationError("cannot release unowned transaction")
        if t.phase==Phase.HOLD:
            self.fenced.add(self.key(identity))
            raise ReservationError("uncertain UE; explicit out-of-band reconciliation needed")
        if t.phase not in (Phase.COMMITTED,Phase.ROLLED_BACK,Phase.REJECTED):
            raise ReservationError("cannot release pending transaction")
        del self.active[self.key(identity)]
        self.retired.add(token)
        return t.phase.name
    def fence_hold(self,identity,token):
        t=self.lookup(identity,token)
        if not t or t.phase!=Phase.HOLD:raise ReservationError("no held owner")
        self.fenced.add(self.key(identity))
        # Do not free the reservation or auto-enable another transaction.
        return "FENCED_NO_RETRY"

I=Identity(1,1,1,1)
OTHER_SESSION=Identity(1,1,2,1)
NEW_GENERATION=Identity(1,1,1,2)
OTHER_UE=Identity(2,2,1,1)
B=((1,1),(2,2),(3,2),(4,3),(5,3))
A=((1,1),(2,3),(3,2),(4,3),(5,3))
class Tests(unittest.TestCase):
    def setUp(self):
        self.r=Registry()
    def begin(self,identity=I,token="owner-1"):
        return self.r.reserve(identity,token,B,2,3,1,True,True)
    def forward(self):
        t=self.begin()
        self.assertEqual(self.r.e1(I,t.token,t.affected(A),True),"REQUEST_RRC")
        self.r.bind_xid(I,t.token,2)
        return t
    def test_success_commit_releases_only_after_verified_rrc(self):
        t=self.forward()
        with self.assertRaises(ReservationError):self.r.release(I,t.token)
        self.assertEqual(self.r.rrc(I,t.token,2,True,A,True),"COMMIT")
        self.assertEqual(self.r.release(I,t.token),"COMMITTED")
        self.assertEqual(self.r.e1(I,t.token,t.affected(A),True),"IGNORE_UNOWNED")
        self.assertIsNotNone(self.begin(NEW_GENERATION,"owner-2"))
    def test_cross_session_conflict(self):
        self.begin()
        with self.assertRaisesRegex(ReservationError,"already owned"):self.begin(OTHER_SESSION,"other-session")
    def test_new_generation_cannot_steal_busy_ue(self):
        self.begin()
        with self.assertRaisesRegex(ReservationError,"already owned"):self.begin(NEW_GENERATION,"future-generation")
    def test_distinct_ues_can_progress(self):
        self.begin()
        self.assertIsNotNone(self.begin(OTHER_UE,"owner-2"))
    def test_duplicate_token_globally_rejected(self):
        self.begin()
        with self.assertRaisesRegex(ReservationError,"reused"):self.begin(OTHER_UE,"owner-1")
    def test_invalid_identity_and_reused_tokens(self):
        for invalid in (Identity(0,1,1,1),Identity(1,1,0,1),Identity(1,1,1,0)):
            with self.assertRaises(ReservationError):self.begin(invalid,"t")
        t=self.forward()
        self.assertEqual(self.r.rrc(I,t.token,2,True,A,True),"COMMIT")
        self.r.release(I,t.token)
        with self.assertRaises(ReservationError):self.begin(OTHER_UE,t.token)
    def test_wrong_callbacks_cannot_advance(self):
        t=self.begin()
        for identity,token in ((OTHER_SESSION,t.token),(NEW_GENERATION,t.token),(I,"forged")):
            self.assertEqual(self.r.e1(identity,token,t.affected(A),True),"IGNORE_UNOWNED")
            self.assertEqual(self.r.rrc(identity,token,2,True,A,True),"IGNORE_UNOWNED")
        self.assertEqual(t.phase,Phase.E1_FORWARD)
    def test_xid_collision_or_wrong_phase(self):
        t=self.forward()
        self.assertEqual(self.r.rrc(I,t.token,3,True,A,True),"IGNORE_OUT_OF_PHASE")
        with self.assertRaises(ValueError):self.r.bind_xid(I,t.token,3)
        with self.assertRaises(ReservationError):self.r.bind_xid(I,"wrong",1)
        self.assertEqual(t.phase,Phase.RRC_FORWARD)
    def test_timeout_fences_without_retry(self):
        t=self.forward()
        self.assertEqual(self.r.timeout(I,t.token),"HOLD_NO_RETRY")
        with self.assertRaises(ReservationError):self.r.release(I,t.token)
        self.assertEqual(self.r.fence_hold(I,t.token),"FENCED_NO_RETRY")
        with self.assertRaises(ReservationError):self.begin(NEW_GENERATION,"new-owner")
        self.assertEqual(self.r.rrc(I,t.token,2,True,A,True),"IGNORE_OUT_OF_PHASE")
    def test_rollback_requires_both_e1_and_ue_state_proof(self):
        t=self.forward()
        self.assertEqual(self.r.rrc(I,t.token,2,False,(),True,True),"REQUEST_E1_ROLLBACK")
        with self.assertRaises(ReservationError):self.r.release(I,t.token)
        self.assertEqual(self.r.e1(I,t.token,t.affected(B),True),"VERIFY_ROLLBACK")
        self.assertEqual(self.r.verify_reverse(I,t.token,B,B,True,False),"HOLD_NO_RETRY")
        with self.assertRaises(ReservationError):self.r.release(I,t.token)
    def test_rollback_success(self):
        t=self.forward()
        self.assertEqual(self.r.rrc(I,t.token,2,False,(),True,True),"REQUEST_E1_ROLLBACK")
        self.assertEqual(self.r.e1(I,t.token,t.affected(B),True),"VERIFY_ROLLBACK")
        self.assertEqual(self.r.verify_reverse(I,t.token,B,B,True,True),"ROLLED_BACK")
        self.assertEqual(self.r.release(I,t.token),"ROLLED_BACK")
    def test_explicit_unchanged_rejection_can_release(self):
        t=self.begin()
        self.assertEqual(self.r.e1(I,t.token,(),False,True),"REJECT_CONFIRMED_UNCHANGED")
        self.assertEqual(self.r.release(I,t.token),"REJECTED")
    def test_ambiguous_e1_failure_never_releases(self):
        t=self.begin()
        self.assertEqual(self.r.e1(I,t.token,(),False),"HOLD_NO_RETRY")
        with self.assertRaises(ReservationError):self.r.release(I,t.token)
        with self.assertRaises(ReservationError):self.begin(NEW_GENERATION,"new-owner")
    def test_precondition_denied_without_reservation(self):
        for eligible,quiescent in ((False,True),(True,False),(False,False)):
            with self.assertRaises(ValueError):self.r.reserve(I,"t",B,2,3,1,eligible,quiescent)
        self.assertFalse(self.r.active)
    def test_unowned_completion_never_clears_active_owner(self):
        self.begin()
        with self.assertRaises(ReservationError):self.r.release(OTHER_SESSION,"owner-1")
        self.assertIn((1,1),self.r.active)

if __name__=="__main__":
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    run=unittest.TextTestRunner(verbosity=2).run(suite)
    if not run.wasSuccessful():sys.exit(1)
    result={"status":"OAI_RC_UE_RESERVATION_MODEL_PASS","tests":run.testsRun,
            "scope":"offline_transaction_lease_model","cross_session_same_ue_exclusion":True,
            "stale_token_rejection":True,"held_state_fenced":True,"no_automatic_recovery":True,
            "live_ue_lock_installed":False,"live_e1":False,"live_rrc":False,
            "actual_oai_exclusive_ownership":False,"live_rc":False,
            "formal_conformance":False,"production_decision":"NO_GO"}
    Path(sys.argv[1]).write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result),flush=True)
