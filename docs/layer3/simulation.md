# Synthetic fault scenarios

`PYTHONPATH=scripts python3 -m assurance.cli --simulate all` creates separate temporary
SQLite journals and injects only bounded synthetic observations. It does not import
backend deployment logic or the production executor. No pods, services, network paths,
quotas or NS instances are touched. UI sandbox runs use the same implementation and
require an operator token solely to restrict resource use.

The 16 traces cover DU, CU, F1, NGAP, AMF, UPF, CPU, memory, fog latency, OSM failure,
monitoring loss, node failure, crash loops, congestion, protected-priority policy and
registration failures. Each trace includes a first condition observation, a repeated
observation 60 seconds later, analysis/correlation, reviewed policy, proposal,
synthetic outcome verification and a hash-linked audit check. Class C proposals show
EXECUTING/VERIFYING only inside this sandbox. Class A traces escalate and verify a
synthetic clear outcome. There is no invented real emergency call.

The sandbox action journal reserves an idempotent execution identity and a durable
cooldown, then records a explicitly synthetic verification outcome. A completed,
failed or TIMEOUT_AMBIGUOUS reservation cannot be resubmitted under the same ID.
This validates the journal contract without providing production execution authority.
The result artifact `simulation-results.json` contains all traces and their outcomes.

Offline tests patch the production executor, subprocess invocation and URL opener
to raise immediately if called. All 16 scenarios run under those traps. Simulation
provenance is enforced at the engine boundary as well as the authenticated webhook.
The production database cannot be selected as a simulation target. The sandbox API
accepts only a fixed scenario name, not arbitrary network commands or resource paths.

A synthetic verification pass proves decision-pipeline behavior only. It does not
validate OSM healing, protocol recovery, resource capacity, rollback, UE continuity
or emergency procedures on the installed network.


## HP executable integration (2026-12-02)

The original 16 traces and the seven previously offline-validated traces now share
one executable inventory. Their alarm types and synthetic observations are unchanged.
See [all 23 names and entry points](scenario-executable-inventory.json).

```bash
cd /home/rclab/5g-kubernetes
PYTHONPATH=scripts python3 -B -m assurance.cli --list-scenarios
PYTHONPATH=scripts python3 -B -m assurance.cli --simulate all
PYTHONPATH=scripts python3 -B -m assurance.cli --simulate nas_auth_failure
```

`--simulate all` executes all 23 in separate temporary SQLite journals, not the
installed observation journal. The library's existing `run_all()` keeps its
16-case compatibility contract; `run_extended()` runs all 23. The authenticated
existing `/api/assurance/simulate` route accepts each fixed name. API discovery
and the dashboard derive their scenario count from this inventory.

The seven added traces (`nas_auth_failure`, `pdu_failure`, `pfcp_failure`,
`gtpu_interruption`, `sbi_timeout`, `disk_pressure`, `oom`) exercise existing
policies with synthetic observations. In particular, `nas_auth_failure` uses
`RANProtocolErrorRateHigh`; it is not an invented NAS-specific standardized
alarm or proof of an authoritative authentication-failure detector.

All 44 policies, persistence/clear thresholds, incident correlation, proposal
logic, cooldown/quarantine and audit handling stay in the existing engine.
Live monitoring remains observe-only. Missing telemetry stays UNKNOWN; these
23 traces are not 23 live injectors. ProductionExecutor and LIVE_AUTO remain
disabled. No services are installed, restarted or switched by these commands.
