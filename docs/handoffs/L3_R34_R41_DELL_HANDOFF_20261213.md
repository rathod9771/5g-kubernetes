# Layer 3 Dell research handoff — 2026-12-13

**Purpose:** Start a new chat or hand over the research work without repeating earlier fault-assurance and protocol-evidence investigations. This is a checkpoint, **not** a certification report or a live-compliance declaration.

**Repository:** `rathod9771/5g-kubernetes` (default: `main`; local Dell branch must be checked before any merge).  
**Dell checkout:** `/home/administrator/rajdeep/dell-fresh-installer` on Dell Precision-3680 (Ubuntu).  
**Runtime:** local Kubernetes + srsRAN CU/DU + Open5GS.  
**Safety contract:** OBSERVE_ONLY / READ_ONLY_OFFLINE; autonomous recovery, Kubernetes writes, workload restarts, fault injection, OSM changes, and production execution remain **DISABLED** unless separately reviewed and authorized. Do **not** overwrite local modified files, especially `scripts/assurance/cli.py`. Preserve untracked files and Helm patches. Commands need user execution on Dell; GitHub connector activity cannot execute on the Dell host.

## A. Confirmed status at handoff

| Stage | What was established | What it does *not* establish |
|---|---|---|
| R34 | 51 pinned research files imported from GitHub isolated evidence in an earlier stage. | Dell production/conformance approval. |
| R35–R36 | Dell compatibility/guarded research bridge work completed in earlier stages; local source integrity/regression checks. | Authorization to mutate active workloads. |
| R37 | **READ_ONLY_RECONCILED**; current CU, DU and AMF Pod UID/image identity stable pre/post; **TRANSPORT_AND_READINESS_OK**; recovery disabled. | Fresh F1AP/NGAP procedure authentication. |
| R38 | Read-only telemetry collector overlay bound to current identities; earlier combined tests passed. | A fresh protocol decode or fault confirmation. |
| R39 | **READ_ONLY_FAULT_CAUSE_PREVIEW_COMPLETE**; six hypothesis labels, no alarms/journal writes, no confirmed root cause; CU/DU/AMF ready with nonzero accumulated historical restarts. | Six proven failures or six independently validated live protocol detectors. |
| R40 historical | 2026-11-27 srsRAN PCAP contains NGAP Setup request frame 117/response 121 and F1AP Setup request frame 135/response 140, correct PPIDs, selected IE fields and values, matching F1AP Transaction ID, and no malformed/expert warning on those selected frames. | Independently authenticated SCTP association or full 3GPP conformance; asymmetric IP endpoint issue remains. |
| R40 live | Capture permission repaired by adding `administrator` to `wireshark` and activating with `newgrp`; TShark/dumpcap diagnostics PASSED. Two authorized 15-second captures contained **22** and **26** SCTP endpoint rows; **0** F1AP/NGAP setup request/response/failure indicators. | A protocol failure, current setup exchange, or current procedure authentication. |
| **R41** | On Dell: **15/15** offline self-tests PASSED, **23/23** local research simulation IDs match reference, **44** reviewed alarm policies, **0** orphaned/unsafe policies, **6** R39 conceptual links, **0** live confirmed root causes, recovery disabled; `OFFLINE_CATALOG_RECONCILED__LIVE_CLASSIFICATION_PENDING`. | 23 validated live detectors or validated per-scenario causes. |

**Most recent evidence (R41, Dell user output 2026-12-13):**
```
L3_R41_OFFLINE_SELF_TEST=PASS; NO_EXTERNAL_READS
canonical_reference_count=23
local_scenarios_found=23
local_matches_reference_23=true
local_alarm_policy_count=44
catalog_schema_valid_and_live_auto_disabled=true
local_scenarios_with_unsafe_policy=[]
local_scenarios_without_reviewed_policy=[]
missing_reference_scenario_ids=[]
r39_research_links_identified=6
fresh_live_protocol_procedures_authenticated=0
live_root_causes_confirmed=0
result=OFFLINE_CATALOG_RECONCILED__LIVE_CLASSIFICATION_PENDING
recovery_executor=DISABLED
L3_R41_LOCAL_CATALOG_AUDIT=COMPLETE
```

## B. Historical F1AP/NGAP PCAP facts (not current validation)

- Capture: `install-logs/protocol-captures/cran-srsran-setup-20261127T053117Z.pcap` relative to the relevant home parent, on Dell. Another historical PCAP `cran-srsran-20261127T051324Z.pcap` lacked setup markers.
- NGAP Setup request **frame 117** / successful-outcome response **frame 121**; SCTP PPID **60**.
- F1AP Setup request **frame 135** / successful-outcome response **frame 140**; SCTP PPID **62**.
- TShark 4.2.2 selected-IE audit v7: `GNB_DU_ID`, `RRC_Version`, `TransactionID`; F1AP Transaction ID `MATCH`. NGAP `GlobalRANNodeID`, `PagingDRX`, `SupportedTAList`, `AMFName`, `PLMNSupportList`, `RelativeAMFCapacity`, `ServedGUAMIList` present in respective decoded messages.
- v8 selected-value guard: F1 Transaction ID **MATCH_IN_RANGE** (0–255); gNB-DU ID **IN_RANGE_IN_DECODE** (0–68719476735); NGAP Relative AMF Capacity **IN_RANGE_IN_DECODE** (0–255). All v8 checks passed against that PCAP on Dell.
- Selected four frames had blank `_ws.expert.severity` and no `_ws.malformed` hits.
- Handshake audit found one DATA-address-aligned tag/COOKIE candidate per protocol but request/response IPs were **not fully reversed**. Consequently **SCTP association_authenticated=false**; protocol authenticated=false; current workload binding=false.
- This is bounded historical evidence, **not** complete ASN.1 or 3GPP release-specific conformance and not current runtime proof.

## C. Current F1AP/NGAP and L3 observation details

- Native marker observer: AMF bounded log sample 0 bytes, CU 4096 bytes, DU 65536 bytes; all setup/NAS markers zero; warning-level logging may omit info events. Treat as **UNKNOWN/NOT_OBSERVED**, never claim failure.
- R37 pre/post identities stable; transport readiness OK. R39 six hypotheses: DU readiness, CU readiness, AMF readiness, F1AP unverified, NGAP unverified, UE registration unverified. **No confirmed root causes, alarms or incident modifications**.
- Two live passive 15s captures: 22 and 26 SCTP endpoint rows; no setup indicators. **Do not repeat short captures without a planned reason**. A current F1AP/NGAP setup exchange needs an authorized, independent identity/association-bound observation of a real setup event; do not restart CU, DU, AMF merely to manufacture one.

## D. Canonical 23 research scenarios and reviewed alarm types

The categories below are based on the actual `scripts/assurance/simulation.py` definitions, which R41 matched locally; scenario occurrence or root cause is **not** asserted.

| Scenario ID | Reviewed alarm |
|---|---|
| du_failure | DUUnavailable |
| cu_failure | CUUnavailable |
| f1_loss | F1AssociationLost |
| ngap_loss | NGAPAssociationLost |
| amf_unavailable | AMFUnavailable |
| upf_unavailable | UPFUnavailable |
| cpu_overload | HostCPUContentionHigh |
| memory_pressure | KubernetesMemoryPressure |
| fog_latency | FogProcessingLatencyHigh |
| osm_failure | OSMLifecycleOperationFailed |
| monitoring_loss | MonitoringPipelineDegraded |
| node_failure | KubernetesNodeNotReady |
| crash_loops | PodCrashLoop |
| network_congestion | NetworkCongestion |
| protected_emergency_policy | EmergencyServiceProtection |
| registration_failures | UERegistrationFailureRateHigh |
| nas_auth_failure | RANProtocolErrorRateHigh |
| pdu_failure | PDUSessionFailureRateHigh |
| pfcp_failure | PFCPAssociationLost |
| gtpu_interruption | UPFUserPlaneDegraded |
| sbi_timeout | SBIRequestFailureRateHigh |
| disk_pressure | KubernetesDiskPressure |
| oom | ContainerOOMKilled |

**Important R39 naming difference:** preview labels `f1_failure`, `ngap_loss`, `ue_registration_failure` map conceptually to research IDs `f1_loss`, `ngap_loss`, `registration_failures`. The R41 tool records these links; this is not code-level live detection proof.

## E. What was actually changed vs. only prepared

1. **Dell host changes reported by the user:** `administrator` was added to the local `wireshark` group; new shell via `newgrp wireshark` had `dumpcap` execution and interface enumeration PASS. No CU/DU/AMF restart or workload mutation reported as part of R40/R41.
2. **Dell diagnostics manually run from Downloads:** `l3_r31_passive_protocol_evidence_v2.py`, `l3_r40_selected_ie_audit_v7.py`, `l3_r40_selected_ie_value_guard_v8.py`, `l3_r41_scenario_policy_audit_v1.py`. Earlier R34–R39 guarded tooling was used in Dell, but this checkpoint does not assert a new code deployment to its running services.
3. **Earlier local files already present in Dell checkout**, per source inventory: `scripts/assurance/{native_protocol_bridge.py,l3_r39_fault_cause_preview.py,research_faults.py,dell_fault_workbench.py,hybrid_recovery_planner.py,hybrid_recovery_incident_bridge.py}` and tests; whether every file is committed or modified is **unknown** until `git status`.
4. **GitHub backup:** handoff and selected verified read-only diagnostic snapshots are stored on a separate `docs/l3-r41-handoff-20261213` branch. **No merge into main, no Helm/assurance runtime replacement.** The exact branch URL is in the accompanying README.
5. Most of R34–R40 work was incremental *inspection/research*, not evidence of 3GPP certification or production readiness.

## F. Read-only verification commands for the next chat (Dell)

```bash
cd /home/administrator/rajdeep/dell-fresh-installer

git status --short --branch
python3 -B "$HOME/Downloads/l3_r41_scenario_policy_audit_v1.py" --self-test
python3 -B "$HOME/Downloads/l3_r41_scenario_policy_audit_v1.py" --inspect-local --compact
# Previously validated (read only), when current Kubernetes access is available:
./research/protocol-ci-import/v1/bin/l3-protocol-dell-r37 --live-readonly
./research/protocol-ci-import/v1/bin/l3-protocol-dell-r39 --inspect-live-readonly
```

Do not claim R37/R39 fresh without re-running them. Do not automatically run packet capture, fault injection, recovery, Helm changes or Git write operations. Obtain operator review for any live activity.

## G. Next engineering work, ranked

1. **R41.1**: Inspect the actual local source of `l3_r39_fault_cause_preview.py`, `native_dell_observer.py`, `research_faults.py`, and tests before adding logic. Preserve modifications and pin source baselines. Design *fail-closed* evidence contracts for each of 23 scenarios: source, freshness, resource UID, correlation, policy and confidence; treat absent/stale inputs as UNKNOWN.
2. **R41.2**: Implement and test **read-only source-to-cause classification**, initially for non-protocol faults where strong, current Kubernetes/Prometheus evidence exists. Avoid classifying 23 events as confirmed merely because they appear in simulation. Test stale, missing, conflict, UID-change, monitoring-only loss and historical-restart cases.
3. **R41.3**: Add 23-row coverage report with states `SUPPORTED_BY_LIVE_EVIDENCE`, `HYPOTHESIS_ONLY`, `NOT_OBSERVABLE`, `NOT_TRIGGERED`, backed by timestamped provenance. Keep no alarms/recovery until explicitly approved.
4. **R40 pending**: Current fresh F1AP/NGAP setup procedure and SCTP-association authentication, RRC/NAS registration, PDU sessions and GTP-U need independently captured transaction-bound evidence under an authorized staging plan. The two 15s captures do not provide that.
5. **Production/3GPP**: Official full 3GPP conformance certification and production readiness remain **NOT ESTABLISHED**; neither historical marker matches nor selected IE checks can be used to assert certification.

## H. One-paragraph prompt for a NEW ChatGPT chat

> Continue my Dell Precision-3680 5G Kubernetes Layer-3 assurance project (`rathod9771/5g-kubernetes`). Read `docs/handoffs/L3_R34_R41_DELL_HANDOFF_20261213.md` from the `docs/l3-r41-handoff-20261213` GitHub branch (or my attached file). R37 read-only reconciliation and R39 six-hypothesis preview passed; R40 historical F1AP/NGAP selected IE and selected value checks passed with association identity unresolved, and two current 15-second passive captures had 22/26 SCTP rows but no setup indicators. R41 offline audit on Dell passed 15 self-tests, found 23/23 research simulation scenarios and 44 safe policies, but zero confirmed live root causes. Please proceed to R41.1: inspect actual Dell source first, preserve local changes, develop fail-closed evidence-based classification for all 23 scenarios, keep autonomous recovery disabled and do not mutate live workloads. Do not claim full 3GPP conformance or current setup authentication.

**Checkpoint date:** 2026-12-13. **Evidence boundary:** user-pasted Dell reports and reviewed code; no direct executor access to the live Dell host in this chat.
