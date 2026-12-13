# Eight-RAN production qualification programme (13 December 2026)

This is a release-blocking acceptance inventory, not certification or authorization to deploy. See `config/eight-ran-production-qualification.json` for required gates and historical evidence. Existing CI results are bounded simulations. 3GPP specifies interfaces and test cases; an applicable external scheme/laboratory determines formal certification. Select a supported release and feature applicability before exact clause/test-case mapping; do not assume all 3GPP features apply to each deployment label.

## Sequence

1. Resolve H-CRAN OAI thread assertion and srsRAN small-UE timeout. Preserve strict positive acceptance. The new maintained Kubernetes v1.36.8 CI candidate is independent of lab deployments; a PASS only establishes bounded protocol compatibility.
2. Freeze the supported 3GPP release, feature set and test applicability. Execute exact applicable RRC, F1AP, NGAP, NAS, session, QoS, security and mobility cases with ordered evidence; failures and unsupported cases remain visible. Formal UE cases require TS 38.523 and applicable RF/RRM tests need lab facilities.
3. Qualify the canonical digest-bound deployment (including exact cached images and any necessary overlays), OSM live lifecycle, monitoring/assurance, controlled recovery, performance/soak, supply-chain and workload security, backup/restore and availability.
4. Conduct representative site acceptance with capacity, version/add-on compatibility, rollback and authorized operator review. No automatic deployment or recovery is enabled by this inventory.

## Platform version

The upstream Kubernetes release history lists v1.29 end of life 2025-02-28 (final upstream patch v1.29.14), v1.32 end of life 2026-02-28, and v1.36.8 as a maintained candidate on the date of this record. The lab-reported v1.29.15 requires independent provenance verification. This programme does not upgrade or replace HP/Dell. A maintained cluster migration requires separately reviewed capacity, storage, CNI, OSM and monitoring compatibility, backups and change approval.

## Evidence policy

Historical pass is scoped to the exact test and run; no inference of untested functionality. A completed gate needs applicable case IDs, approved requirements and thresholds, immutable image and configuration identities, runtime evidence with hashes, and independent review for every applicable profile/site. Mark unsupported/blocked explicitly. Do not convert missing evidence to PASS. A green CI job on this branch is not production approval.

References: https://kubernetes.io/releases/ ; https://kubernetes.io/docs/setup/production-environment/ ; https://ttcn-3.etsi.org/index.php/downloads/publicts/publicts-3gpp/143-3gpp-5g-ue-test-suites .

## Automated inventory integrity audit

Run `python3 scripts/experiments/production_qualification_audit.py` for a structured report, or add `--require-ready` to obtain exit code 2 while production authorization is absent. Exit code 1 indicates an invalid inventory. The dedicated audit CI verifies that denial remains enforced, including when all eight basic connectivity results are marked passing. It does not validate external evidence or automatically authorize deployment. This audit is not wired into existing production deployment entrypoints; promotion requires a separately reviewed evidence/signoff contract. All 16 requirements remain open until such review.
