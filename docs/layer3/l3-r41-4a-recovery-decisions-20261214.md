# R41.4A — integrated offline recovery decision preview

Goal: recovery planner first, not additional standalone transport collection. This is a new entry point, not an executor and not a replacement for existing CLI/scheduler consumers. R41.3B.2 (authenticated current F1AP/NGAP procedure) remains open. The R34–R41 handoff documented no fresh live Setup procedures in two passive windows; prior captures do not establish current workload binding. R41.3B.1b qualified sampled DNAT tuples, not procedure outcomes.

## Contracts

- `--reports PATH` consumes an offline JSON object with optional `classifier`, `container`, `conntrack`, `native` keys; report values are outputs of R41.1, R41.3A, R41.3B.1b, and R6 native-cause ingest respectively. The historical replay included here extracts R41.1 and R41.3B.1b JSON from supplied Dell logs and reconstructs the relevant R41.3A fields from the pasted output. It is not a fresh capture. The reports lack a shared incident/time/identity envelope, so no cross-snapshot causal merge is allowed. Input origin claims are untrusted.
- `--case PATH` consumes `{ "scenario": "f1_loss", "facts": {...} }` with the legacy five-scenario facts schema. It normalizes `f1_failure` to `f1_loss` and distinguishes missing Setup failure from explicit false. Cause and Time To Wait with unknown/false Setup are conflicting. Cause labels are hypothetical, not independently decoded; the existing planner's bounded syntax and retry values are reused, not a claim of standards conformance. No safety/approval fields accepted. For other scenarios only an empty facts object is currently supported and returns an evidence request. `--inventory` gives all 23 safe fallback decisions.
- `--reports` maps allowlisted reported conditions to investigative actions only, and handles possible endpoint-dependent symptoms; a fresh OOM at the time of the recorded sample is not a current root cause. No sampled NAT entry is not proof of failure. Sampled established NAT is not proof of setup success. Native adapter cause context stays unauthenticated.
- All 23 scenario/policy pairs validated against simulation and the 44-policy catalog. Legacy five cause-rule families remain; 18 additional scenarios have explicit evidence-request fallbacks and some condition-specific report advice, not full cause-specific restoration rules. No current incident binding, no action authorization, no alarm/journal writes, no live readers or changes, no autonomous recovery.

## Run

From repository root:

```
PYTHONDONTWRITEBYTECODE=1 python3 -B -m scripts.assurance.l3_r41_4_recovery_decisions --reports docs/layer3/l3-r41-4a-replay-20261214.json
```

Next: use the integrated planner as the review target, extend verified cause-specific rules (and corresponding tests) across the 23 scenarios, and bind future procedure evidence to the current incident through an authorized staging plan. No need to repeat DNAT investigations unless new evidence demands it. The legacy planner and its existing callers remain unchanged; do not treat the new entry point as a repair of those callers until a reviewed migration. Recovery execution remains disabled.
