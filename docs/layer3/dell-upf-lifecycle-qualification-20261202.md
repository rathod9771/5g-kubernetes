# Dell native UPF lifecycle qualification

The Dell Precision 3680 isolated C-RAN experiment completed the native
`UPFUserPlaneDegraded` lifecycle on 2026-12-02. It used a disposable Open5GS
2.7.2 instance and an opt-in forwarding impairment scoped to one private
PDU/PFCP session. The experiment did not qualify a production auto-remediation
path. Its recommended `observe_notify` action showed execution disabled.

| Transition | Time (IST) |
|---|---|
| Impairment armed | 14:50:31.300 |
| First closed loss observation | 14:50:33.231 |
| Capture-backed firing threshold met | 14:51:34.022 |
| Authenticated correlated incident | 14:51:34.635 |
| Exact rule handle removed | 14:51:34.673 |
| First verified healthy window | 14:51:35.940 |
| Alarm cleared observation | 14:52:37.228 |
| Same incident resolved | 14:52:37.922 |

Independent N3/N6 evidence covered 60.791 seconds of degradation and 61.288
seconds of healthy forwarding. There were 171 zero-interface-drop receipts
across 57 windows. Authenticated session ownership and reverse control probes
distinguished selected UPF-path loss from a session or capture interruption.
This establishes controlled forwarding impairment. An internal UPF defect
would require separate evidence. The independent supervisor unloaded without a
remaining cgroup. The node and shared Open5GS and OSM snapshots matched. One
host CNI peer disappeared during a Kubernetes sandbox teardown.

The earlier 41.840-second result exhausted the 48 capture phase IDs after
47 finalizable windows. The corrected Dell runner uses a separate bounded
lifecycle inventory, waits for the capture-backed firing interval before
removing the rule, and stops the unused terminal successor separately. Both
policy windows are still 60 seconds. The archive and source bundle were
verified against the Dell SHA-256 manifest. Native inputs and runtime captures
remain in the private Dell archive.

The accompanying tests use synthetic events to check 59-second rejection,
60-second clearance and incident identity, stale or missing observations,
and disabled execution. Canonical main does not yet have the Dell-only
supervised runner and instrumented producer inputs. This change records the
verified Dell result and exercises the portable policy contract.
