"""L3-R37: non-persistent reconciliation of existing Dell marker and R36 evidence.

Explicit --live-readonly calls the existing Dell native bridge's bounded
kubectl log/tail reads and the R36 read-only Kubernetes/governance inventory.
No journal, incident, recovery, systemd, Docker or Kubernetes mutation.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import time

SCHEMA = "l3-r37-compatibility-reconciliation-v1"
ROLE_KEYS = ("cu", "du", "amf")
NATIVE_MODE = "DELL_READ_ONLY_NATIVE_PROTOCOL_MARKER_AUDIT"
HISTORICAL_MODE = "HISTORICAL_ISOLATED_ONLY"


class ReconcileUnavailable(RuntimeError):
    """Observation or identity checks incomplete. Fail closed."""


def _identities(report):
    pods = report.get("current_pods")
    if not isinstance(pods, dict) or set(pods) != set(ROLE_KEYS):
        raise ReconcileUnavailable("Incomplete research Pod identities")
    result = {}
    for role in ROLE_KEYS:
        item = pods[role]
        if not isinstance(item, dict):
            raise ReconcileUnavailable("Invalid research identity")
        keys = ("pod_uid", "pod_name", "image_id")
        if not all(isinstance(item.get(k), str) and item[k] for k in keys):
            raise ReconcileUnavailable("Missing Pod identity")
        result[role] = {k: item[k] for k in keys}
    return result


def _legacy_names(inventory):
    if not isinstance(inventory, dict):
        raise ReconcileUnavailable("Legacy Pod inventory invalid")
    names = {}
    for role in ROLE_KEYS:
        item = inventory.get(role)
        if not isinstance(item, dict):
            raise ReconcileUnavailable("Legacy Pod identity missing")
        name = (item.get("metadata") or {}).get("name")
        if not isinstance(name, str) or not name:
            raise ReconcileUnavailable("Legacy Pod name missing")
        names[role] = name
    return names


def _validate_reports(marker, research, *, before, after,
                      old_inventory_before, old_inventory_after):
    if not isinstance(marker, dict) or not isinstance(research, dict):
        raise ReconcileUnavailable("Invalid source report")
    if marker.get("mode") != NATIVE_MODE or marker.get("live_mutations") != 0:
        raise ReconcileUnavailable("Unreviewed legacy bridge result")
    if marker.get("recovery_executor") != "DISABLED":
        raise ReconcileUnavailable("Legacy recovery executor state changed")
    assessment = marker.get("protocol_assessment") or {}
    if not isinstance(assessment, dict):
        raise ReconcileUnavailable("Legacy assessment missing")
    # This reconciliation never promotes a heuristic marker to procedure proof.
    if (assessment.get("native_protocol_setup_verified") is not False
        or assessment.get("fresh_failure_evidence_qualified") is not False
        or assessment.get("nas_registration_verified") is not False):
        raise ReconcileUnavailable("Legacy heuristic incorrectly promoted")
    if (research.get("status") != "READ_ONLY"
        or research.get("executor") != "DISABLED"
        or research.get("source_integrity") != "PINNED_51_FILES_PASS"
        or research.get("historical_ci_classification") != HISTORICAL_MODE
        or research.get("runtime_f1ap_ngap") != "PENDING_EXISTING_PCAP_DECODE"):
        raise ReconcileUnavailable("Research provenance or evidence boundary changed")
    control = research.get("governance") or {}
    if not (control.get("mode") == "OBSERVE_ONLY"
            and control.get("emergency_stop") is False
            and control.get("executor") == "DISABLED"):
        raise ReconcileUnavailable("Research governance not observe-only")
    expected = _identities(before)
    if expected != _identities(research) or expected != _identities(after):
        raise ReconcileUnavailable("Pod identity/image drift during observation")
    names = {r: row["pod_name"] for r, row in expected.items()}
    if (names != _legacy_names(old_inventory_before)
            or names != _legacy_names(old_inventory_after)):
        raise ReconcileUnavailable("Legacy and research Pod name binding differs")
    if marker.get("status") not in ("COMPLETE", "COMPLETE_WITH_LOG_GAPS"):
        raise ReconcileUnavailable("Legacy marker observation incomplete")
    sources = marker.get("protocol_sources") or {}
    if not isinstance(sources, dict) or any(k not in sources for k in ROLE_KEYS):
        raise ReconcileUnavailable("Legacy marker source inventory incomplete")
    availability={role: (sources[role].get("availability") if isinstance(sources[role],dict)
                         else "UNAVAILABLE") for role in ROLE_KEYS}
    if any(x not in ("READABLE","UNAVAILABLE") for x in availability.values()):
        raise ReconcileUnavailable("Unknown log-availability classification")
    marker_status = ("HEURISTIC_LOG_MARKERS_AVAILABLE" if all(
        x == "READABLE" for x in availability.values()) else "LOG_GAPS_INCONCLUSIVE")
    scenarios=marker.get("six_scenarios")
    if not isinstance(scenarios,list) or len(scenarios)!=6:
        raise ReconcileUnavailable("Legacy six-scenario inventory not available")
    # Outputs intentionally exclude log text, Pod IPs, raw packets and subscriber IDs.
    return {
        "schema": SCHEMA,
        "status": "READ_ONLY_RECONCILED",
        "source_integrity": "PINNED_51_FILES_PASS",
        "governance": "OBSERVE_ONLY",
        "executor": "DISABLED",
        "current_pod_identity": expected,
        "pod_name_agreement_pre_post": True,
        "uid_and_image_stable_pre_post": True,
        "transport_readiness": marker.get("transport_readiness", "UNKNOWN"),
        "six_scenario_inventory_count": len(scenarios),
        "marker_classification": marker_status,
        "marker_assessment": {
            "f1_setup": assessment.get("f1_setup", "UNKNOWN"),
            "ng_setup": assessment.get("ng_setup", "UNKNOWN"),
            "nas_registration": assessment.get("nas_registration", "UNKNOWN"),
            "native_protocol_setup_verified": False,
            "fresh_failure_evidence_qualified": False,
        },
        "runtime_f1ap_ngap": "PENDING_EXISTING_PCAP_DECODE",
        "historical_isolated_validation": HISTORICAL_MODE,
        "current_procedure_authentication": "NOT_ESTABLISHED",
        "limitation": ("Parallel name/UID/image observations are time-bounded, not a "
                       "transaction-bound F1AP/NGAP decode. No live alarm or recovery decision."),
        "journal_writes": 0,
        "kubernetes_mutations": 0,
    }


def run_live():
    # Do not import either source during offline self-test.
    from scripts.assurance import native_protocol_bridge as legacy
    from scripts.assurance import l3_r36_research_protocol_bridge as research
    # The legacy bridge pins the expected context and the namespace; the
    # R36 bridge pins the historical repo and the live governance record.
    reader = legacy.ReadOnlyKubectl()
    try:
        context = reader.run("config", "current-context").strip()
        if context != legacy.EXPECTED_CONTEXT:
            raise ReconcileUnavailable("Unexpected Kubernetes context")
        before = research.report(namespace=legacy.NS)
        old_start = legacy._read_inventory(reader)
        marker = legacy.inspect_live(reader=reader)
        old_end = legacy._read_inventory(reader)
        after = research.report(namespace=legacy.NS)
        return _validate_reports(marker, after, before=before, after=after,
                                 old_inventory_before=old_start,
                                 old_inventory_after=old_end)
    except (ReconcileUnavailable, KeyboardInterrupt):
        raise
    except Exception:
        # Sanitize failures; upstream messages can contain sensitive context.
        raise ReconcileUnavailable("Bounded Dell evidence collection unavailable") from None


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test",action="store_true")
    mode.add_argument("--live-readonly",action="store_true",
                      help="Explicit legacy log-tail and R36 read-only comparison")
    args=parser.parse_args(argv)
    if args.self_test:
        import importlib.util
        import unittest
        test_file = Path(__file__).resolve().parents[2] / "tests/test_l3_r37_protocol_reconcile.py"
        spec = importlib.util.spec_from_file_location("l3_r37_isolated_tests", test_file)
        tests = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tests)
        result=unittest.TextTestRunner(stream=sys.stdout,verbosity=0).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(tests.ReconciliationTests))
        if not result.wasSuccessful():
            return 1
        print("L3_R37_OFFLINE_SELF_TEST=PASS (10 cases); no cluster/journal access")
        return 0
    try:
        print(json.dumps(run_live(),indent=2,sort_keys=True))
        print("L3_R37_READ_ONLY_RECONCILIATION=COMPLETE")
    except ReconcileUnavailable:
        print("L3_R37=UNAVAILABLE: No unified evidence claim; live sources "
              "or identity checks incomplete",file=sys.stderr)
        return 2
    return 0

if __name__=="__main__":
    sys.exit(main())
