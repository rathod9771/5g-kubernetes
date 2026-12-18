"""Pure offline contracts; no Kubernetes, log read or journal access."""
import unittest
import sys
from types import SimpleNamespace
from unittest import mock
from scripts.assurance import l3_r37_protocol_reconcile as r


def pods():
    return {role:{"pod_uid":role+"-uid","pod_name":role+"-name",
                  "image_id":role+"-image"} for role in r.ROLE_KEYS}


def old():
    return {role:{"metadata":{"name":role+"-name"}} for role in r.ROLE_KEYS}


def marker():
    return {"mode":r.NATIVE_MODE,"live_mutations":0,"recovery_executor":"DISABLED",
        "status":"COMPLETE","transport_readiness":"TRANSPORT_AND_READINESS_OK",
        "six_scenarios":[{"status":"NO_TRIGGER"} for _ in range(6)],
        "protocol_sources":{k:{"availability":"READABLE"} for k in r.ROLE_KEYS},
        "protocol_assessment":{"f1_setup":"HEURISTIC_MARKER_ONLY_NOT_TRANSACTION_VERIFIED",
          "ng_setup":"UNKNOWN_NO_MATCHING_MARKER_IN_BOUNDED_SAMPLE",
          "nas_registration":"UNKNOWN_NO_MATCHING_MARKER_IN_BOUNDED_SAMPLE",
          "native_protocol_setup_verified":False,"fresh_failure_evidence_qualified":False,
          "nas_registration_verified":False}}


def research():
    return {"current_pods":pods(),"status":"READ_ONLY","executor":"DISABLED",
        "source_integrity":"PINNED_51_FILES_PASS",
        "historical_ci_classification":r.HISTORICAL_MODE,
        "runtime_f1ap_ngap":"PENDING_EXISTING_PCAP_DECODE",
        "governance":{"mode":"OBSERVE_ONLY","emergency_stop":False,
                      "executor":"DISABLED"}}


def verify(m=None,s=None,b=None,a=None,x=None,y=None):
    return r._validate_reports(m or marker(),s or research(),before=b or research(),
        after=a or research(),old_inventory_before=x or old(),old_inventory_after=y or old())


class ReconciliationTests(unittest.TestCase):
    def test_conservative_procedure_classification(self):
        out=verify()
        self.assertEqual(out["status"],"READ_ONLY_RECONCILED")
        self.assertEqual(out["current_procedure_authentication"],"NOT_ESTABLISHED")
        self.assertFalse(out["marker_assessment"]["native_protocol_setup_verified"])
        self.assertEqual(out["journal_writes"],0)
    def test_changed_uid_fails_closed(self):
        after=research();after["current_pods"]["du"]["pod_uid"]="changed"
        with self.assertRaises(r.ReconcileUnavailable):verify(a=after)
    def test_changed_image_fails_closed(self):
        after=research();after["current_pods"]["cu"]["image_id"]="changed"
        with self.assertRaises(r.ReconcileUnavailable):verify(a=after)
    def test_legacy_pod_name_mismatch_fails_closed(self):
        prior=old();prior["amf"]["metadata"]["name"]="other"
        with self.assertRaises(r.ReconcileUnavailable):verify(x=prior)
    def test_executor_change_fails_closed(self):
        m=marker();m["recovery_executor"]="ENABLED"
        with self.assertRaises(r.ReconcileUnavailable):verify(m=m)
    def test_governance_change_fails_closed(self):
        s=research();s["governance"]["mode"]="AUTO"
        with self.assertRaises(r.ReconcileUnavailable):verify(s=s)
    def test_markers_cannot_claim_procedure(self):
        m=marker();m["protocol_assessment"]["native_protocol_setup_verified"]=True
        with self.assertRaises(r.ReconcileUnavailable):verify(m=m)
    def test_log_gap_remains_inconclusive(self):
        m=marker();m["status"]="COMPLETE_WITH_LOG_GAPS"
        m["protocol_sources"]["du"]["availability"]="UNAVAILABLE"
        out=verify(m=m)
        self.assertEqual(out["marker_classification"],"LOG_GAPS_INCONCLUSIVE")
        self.assertEqual(out["runtime_f1ap_ngap"],"PENDING_EXISTING_PCAP_DECODE")
    def test_mocked_live_entrypoint_composes_without_writes(self):
        class Reader:
            def run(self,*args):
                self_args.append(args)
                return "expected-context"
        self_args=[]
        native=SimpleNamespace(
            ReadOnlyKubectl=lambda:Reader(), EXPECTED_CONTEXT="expected-context", NS="ns-x",
            _read_inventory=lambda _:old(), inspect_live=lambda **kw:marker())
        binding=SimpleNamespace(report=lambda namespace: research())
        # Importing via `from scripts.assurance import module` can reuse
        # package attributes cached by earlier test modules. Patch both
        # the package attributes and sys.modules to isolate this mocked call
        # independently of the combined test collection/import order.
        from scripts import assurance as assurance_package
        with mock.patch.dict(sys.modules, {
            "scripts.assurance.native_protocol_bridge":native,
            "scripts.assurance.l3_r36_research_protocol_bridge":binding,
        }), mock.patch.object(assurance_package,
                             "native_protocol_bridge", native, create=True), \
             mock.patch.object(assurance_package,
                               "l3_r36_research_protocol_bridge", binding,
                               create=True):
            result=r.run_live()
        self.assertEqual(result["status"],"READ_ONLY_RECONCILED")
        self.assertEqual(result["journal_writes"],0)
        self.assertEqual(self_args,[('config','current-context')])

    def test_six_scenarios_not_expanded(self):
        m=marker();m["six_scenarios"].append({"status":"NO_TRIGGER"})
        with self.assertRaises(r.ReconcileUnavailable):verify(m=m)

if __name__=="__main__":unittest.main()
