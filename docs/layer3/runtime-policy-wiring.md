# Layer 3 live pod-policy wiring (observe-only)

The existing 44 policy definitions and 16 original synthetic scenarios are already
executable through `scripts.assurance` and `PYTHONPATH=scripts python3 -m
assurance.cli --simulate all`, respectively. A synthetic scenario validates the
policy engine but never performs real network fault injection or recovery.

## Added current-state adapters

The `--observe-once` collector now maps two **existing** policies to actual
Kubernetes pod-state observations. No policy condition, persistence window,
recovery action or simulation provenance is altered:

| Policy | Live condition | Evidence source |
| --- | --- | --- |
| `RANPodUnavailable` | An identified CU/DU pod is not Ready | Bound-namespace Pod Ready condition and immutable Kubernetes UID |
| `PodCrashLoop` | An identified CU/DU/fog pod has a container in `CrashLoopBackOff` | Actual container status of the bound pod |

The collector evaluates only the explicitly bound active OSM instance and
`component=cu|du|fog` pod labels, with a Kubernetes UID as part of the alarm
resource identity. It refuses stale, unavailable or truncated pod inventories.
Missing container statuses cannot establish a resolved crash-loop condition.
A missing pod is *not* automatically classified as a failure; that requires a
separately validated desired-state inventory.

The existing 60-second firing/clearance persistence remains in force. Live
samples only enter the journal when the operator explicitly runs
`--observe-once` (or an already-approved collection). CI uses mocked Kubernetes
data; **no real pod outage was injected or witnessed**.

This is source/CI integration, not proof of full live outage validation.
Metrics that do not provide trustworthy current cause-specific evidence remain
UNKNOWN/UNAVAILABLE. In particular, `DUUnavailable` and `CUUnavailable`
require independent F1/NGAP corroboration to establish protocol failures, while
`UERegistrationFailureRateHigh` and `UPFUserPlaneDegraded` require their own
qualified upstream detectors.

## Operational boundaries

- The production recovery executor and `LIVE_AUTO` remain disabled.
- No deployment, restart, Kubernetes write, packet manipulation, or OSM action
  is introduced by this adapter.
- The original 44 policies and synthetic scenario catalog are unchanged.
- GitHub CI establishes source-level correctness only; HP/Dell runtime installation
  must be verified separately before claiming a deployed observer is updated.
