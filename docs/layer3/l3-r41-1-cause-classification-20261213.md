# R41.1 — Dell read-only cause classification (2026-12-13)

Baseline: integration/hp-to-dell-20261127, HEAD 2f2d2f3fcc96da4c5c71addb2f325ea9ab339fc8.
All 140 exported files verified by SHA-256. This patch adds a standalone module
and offline tests; it changes no existing file, CLI, scheduler, policy or engine.

The 23 rows use the exact simulation scenario IDs and their primary policies.
This is not a claim that all 44 policies have new cause detectors. R38/R39
binding is reused. Only CU/DU/AMF and the existing node/monitoring observations
are qualified for limited condition/hypothesis classification. Current native
protocol failures, causal sequencing, UPF identity and many other inputs are
not observable using this path. No root cause or recovery is qualified.

Offline tests:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -p 'test_l3_r41_1_cause_classification.py' -v
Optional one-shot live read-only inspection (not run by installer):
  python3 -B -m scripts.assurance.l3_r41_1_cause_classification --inspect-live-readonly
This uses the existing CLI inspect-once and R37 reconciliation only. The existing
collector may touch collection-lock metadata. No journal or workload mutations
are requested. The report omits Pod names/UIDs and raw packet/log content.
If R38 binding is not qualified, all 23 rows remain NOT_OBSERVABLE and CLI
returns nonzero. Do not weaken the gates to obtain a passing result.

Sandbox validation: 170 selected offline tests passed (14 new, 156 existing).
Broader test_l3_r* run: 103 tests, 3 existing periodic-governance tests stopped
because the inherited RLIMIT_AS was finite; no production safeguards changed.
No Dell live run, GitHub push, fault injection, or recovery performed.
