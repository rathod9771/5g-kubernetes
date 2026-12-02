# HP Layer 3 executable integration — 2026-12-02

This change is integrated directly into `/home/rclab/5g-kubernetes`, not another
installation. The existing integration working tree and all unrelated local work
are preserved. No service reload, restart, Kubernetes/OSM/Helm/Core change or live
fault injection is performed.

## Verified source and executable paths

The original 16 traces and seven additional offline-validated traces already exist
in `scripts/assurance/simulation.py`. Their tuple definitions (names, policy names,
synthetic observations and order) are byte-equivalent as Python constants before
and after integration. No replacement fault implementation is invented.

The executable gap was that CLI `--simulate all`, API discovery and the dashboard
still exposed 16. They now expose the existing complete 23-case inventory:

- `PYTHONPATH=scripts python3 -B -m assurance.cli --list-scenarios`
- `PYTHONPATH=scripts python3 -B -m assurance.cli --simulate all`
- `PYTHONPATH=scripts python3 -B -m assurance.cli --simulate NAME`
- Existing authenticated `POST /api/assurance/simulate` with `{"scenario":"NAME"}`.

See [all 23 names, alarm bindings and commands](scenario-executable-inventory.json).
`run_all()` retains its original 16-case library compatibility contract;
`run_extended()` runs all 23. Every simulation owns a temporary private SQLite
journal. The installed observation journal cannot be selected as a simulation
output. Synthetic API runs leave its alarm/incident/action/audit records unchanged.

## Existing engine, monitoring and safety integration

All 44 policies remain in `config/assurance-policies.json`, loaded by the existing
CLI, observation pipeline and API engine. No policy, persistence/clear threshold,
cooldown, retry limit, quarantine or audit hashing/schema is changed. Detection,
incident correlation, decision proposals and management projections remain in
`engine.py`, `policy.py`, `journal.py`, `model.py` and `store.py`.

The existing collector consumes Kubernetes observations, Prometheus targets,
Alertmanager alarms and configured read-only OSM metadata. The existing dashboard
reads the durable cache. Its API now also reports the actual 44-policy and
23-simulation counts. Configuration of additional telemetry and monitoring rules
is not silently applied. The dated support classification (8 supported, 27 partial,
9 unavailable) is not promoted to a fresh live qualification claim. A loaded policy
is not proof that its required live telemetry exists. Missing evidence stays UNKNOWN.

Verified upstream changes from `main` 0191f8b and `reproducible-installer` 3ffaadd
were fetched without resetting the working tree. Current owned-pod crash/readiness
mapping and its regression tests were brought into the HP executable source.
Existing upstream guards against the legacy autonomous watcher were incorporated
into the launcher, renderer and installer source: it cannot issue automatic
`/api/deploy` requests and cannot be enabled by installation. Stronger upstream
non-default credential checks are preserved. Existing installer ownership/locking
work is not overwritten, and no installer command is executed.

`ProductionExecutor` always refuses execution; `LIVE_AUTO` remains rejected.
The installed observe timer remains observe-only. The inactive legacy watcher is
not started. No native protocol experiment or recovery activation is implied.

## Publication boundary

Publication uses review branches based independently on the freshly fetched
`main` and `reproducible-installer` commits, with pull requests to those branches.
The bases were refreshed again to `main` c2f8c33 and installer 0de322e after
concurrent passive-capture publication; its six changed paths do not overlap
this eight-file scope. Those upstream commits are preserved as parents.
The existing HP integration branch and dirty work are not checked out, reset,
stashed or broadly committed. A private Git index constructs each reviewed source
commit inside the existing repository. Only the eight files in the publication
inventory are included. In particular, only the scenario-count line from
`ran-selector/assurance.js` is published; the unrelated local UI redesign remains
uncommitted. Existing P4/P5 work, experimental artifacts, backups, private paths,
subscriber data, runtime state and credentials are not published.

No workflow, chart, image, OSM package or deployment manifest changes. Research
branch pushes do not match the repository's production/onboarding triggers.
Both branch pushes and pull requests run the existing GitHub-hosted
`Offline Project Validation` workflow (`helm-validate.yml`). The installer-target
pull request additionally runs the existing offline release validation; its
attestation and release publication jobs cannot run for a pull request. The OSM
catalog preflight is manual-dispatch only and is not invoked. The GitHub API reported no branch-protection policy for either
base at inspection time; this change nevertheless uses pull requests rather than
direct base-branch pushes and does not merge them or alter protection settings.

## Validation and remaining qualification

Actual test counts, immutable publication commits and PR/check status are recorded
in the private integration report and final task response. Tests exercise actual
CLI subprocesses, all authenticated API scenario names, separate journals,
persistence/clear hysteresis, deduplication, audit validity, safety gates and a
network/executor-denied synthetic pipeline. Syntax checks include Python AST,
JavaScript and shell. Existing policy/scenario/native evidence hashes are preserved.

These are **synthetic offline** fault traces, not native fault injectors. The
additional NAS trace uses the existing `RANProtocolErrorRateHigh` policy and does
not establish an authoritative NAS-authentication detector. Native CU/DU, radio,
Core, transport and fog faults still require their own bounded approved runtime
experiments, verified identities/telemetry, effective owner fencing, restoration
and rollback evidence. Autonomous recovery remains disabled and unqualified.
