#!/usr/bin/env python3
"""Offline integrity audit of the eight-RAN qualification inventory.

This is deliberately a reporting/denial gate, not a release authorization
mechanism. No cluster, registry, GitHub API or OSM calls are made. Completing
a requirement requires a separately reviewed evidence and signoff contract.
"""
import argparse
import json
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
DEFAULT=ROOT/"config/eight-ran-production-qualification.json"
PROFILES=frozenset(f"{kind}-{stack}" for kind in ("cloudran","vcran","fran","hcran") for stack in ("oai","srsran"))
REQUIRED={
    "release_scope":"protocol","ngap_f1ap":"protocol","rrc_nas_session":"protocol",
    "gtpu_qos":"protocol","security":"protocol","mobility":"protocol",
    "rf_rrm":"formal","formal_protocol":"formal",
    "supported_kubernetes":"production","canonical_images":"production",
    "runtime_osm":"production","resilience":"production","performance":"production",
    "platform_security":"production","availability_backup":"production","site_acceptance":"production",
}

def audit(data):
    if not isinstance(data,dict) or type(data.get("schema_version")) is not int or data["schema_version"]!=1:
        raise ValueError("Unsupported inventory schema")
    profiles=data.get("profiles")
    if not isinstance(profiles,list) or len(profiles)!=len(PROFILES) or any(not isinstance(p,str) for p in profiles) or set(profiles)!=PROFILES:
        raise ValueError("Exact eight-profile coverage required")
    requirements=data.get("required")
    if not isinstance(requirements,list) or len(requirements)!=len(REQUIRED):
        raise ValueError("Missing or duplicate acceptance requirements")
    by_id={}
    for row in requirements:
        if not isinstance(row,dict):
            raise ValueError("Invalid requirement record")
        key=row.get("id")
        if not isinstance(key,str) or key not in REQUIRED or key in by_id or row.get("category")!=REQUIRED[key]:
            raise ValueError("Unknown, duplicate or misclassified requirement")
        if row.get("status") not in ("OPEN","PARTIAL","BLOCKED"):
            raise ValueError("Unreviewed completion status; evidence/signoff contract not implemented")
        if any(not isinstance(row.get(x),str) or not row[x].strip() for x in ("reference","acceptance")):
            raise ValueError("Missing requirement reference or acceptance criteria")
        by_id[key]=row
    candidate=data.get("candidate_results")
    if not isinstance(candidate,dict) or candidate.get("version")!=data.get("candidate") or not isinstance(data.get("candidate"),str):
        raise ValueError("Candidate version mismatch")
    passed=candidate.get("passed")
    failed=candidate.get("failed")
    if not isinstance(passed,list) or not isinstance(failed,dict) or any(not isinstance(x,str) for x in passed):
        raise ValueError("Malformed candidate results")
    if len(set(passed))!=len(passed) or not set(passed)<=PROFILES or not set(failed)<=PROFILES or set(passed)&set(failed):
        raise ValueError("Conflicting or unknown candidate results")
    if any(not isinstance(reason,str) or not reason.strip() for reason in failed.values()):
        raise ValueError("Missing candidate failure reason")
    runs=candidate.get("runs")
    if not isinstance(runs,list) or not runs or any(type(x) is not int or x<=0 for x in runs) or len(set(runs))!=len(runs):
        raise ValueError("Invalid candidate run references")
    if data.get("release_decision")!="NO_GO" or data.get("formal_certification")!="NOT_ESTABLISHED":
        raise ValueError("Inventory cannot authorize deployment or certification")
    groups={}
    for key,category in REQUIRED.items():
        groups.setdefault(category,[]).append({"id":key,"status":by_id[key]["status"],"reference":by_id[key]["reference"],"acceptance":by_id[key]["acceptance"]})
    return {
        "status":"INVENTORY_INTEGRITY_PASS","release_decision":"NO_GO",
        "formal_certification":"NOT_ESTABLISHED","scope":"Read-only inventory audit; CI run references are recorded, not independently revalidated by this script",
        "candidate_version":data["candidate"],"bounded_connectivity_passed":sorted(passed),
        "candidate_failed":failed,"candidate_not_tested":sorted(PROFILES-set(passed)-set(failed)),
        "requirements_closed":0,"requirements_open":len(REQUIRED),"blocking_requirements":groups,
        "authorization":"NONE","external_review_required":True,
    }

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory",type=Path,default=DEFAULT)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--require-ready",action="store_true",help="Return nonzero while release is not authorized")
    args=parser.parse_args(argv)
    try:
        result=audit(json.loads(args.inventory.read_text()))
    except (OSError,ValueError,TypeError) as exc:
        print("QUALIFICATION_INVENTORY_INVALID: "+str(exc),file=sys.stderr)
        return 1
    text=json.dumps(result,indent=2,sort_keys=True)+"\n"
    if args.output:
        args.output.write_text(text)
    print(text,end="")
    return 2 if args.require_ready else 0

if __name__=="__main__":
    sys.exit(main())
