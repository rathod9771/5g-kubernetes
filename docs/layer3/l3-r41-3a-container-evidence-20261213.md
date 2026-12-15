# R41.3A — Container termination evidence (Dell)

Add-only companion observer for CU, DU and AMF application containers, following R41.2. The 44-policy catalog, R41.1 classifier, journal, periodic collection and recovery executor are unchanged. Scope is the previously reviewed fixed Dell namespace/context and application names, not all RAN scenarios, all containers or the entire cluster. The role gate binds the same Pod UID/name, image ID and creation time across two bounded Kubernetes PodList reads approximately ten seconds apart. An unavailable role, invalid evidence, context drift, governance failure, changed identity or counter reset makes the run inconclusive. This path does not require the R37 Ready-only gate, allowing unready application statuses to be inspected if their identities are present.

The explicit live command obtains the existing nonblocking collection lock, checks active-state namespace, configured kubeconfig context and observe-only governance before and after sampling. It calls the existing bounded reader twice for PodList JSON and twice for local kubeconfig context verification. Only allowlisted summaries leave memory; it never prints raw Pod objects or termination messages. No alarm or incident updates, fault injection, workload mutation or automatic recovery. Local lock metadata may be created/touched. The read-only governance check may open SQLite read-side metadata.

A fresh OOMKilled termination is a Kubernetes-reported condition within the last 120 seconds, not an independently proven root cause. A restart delta is computed only across matching identities and a bounded 1–45 s interval. A single observed restart with a changed container ID and a retained termination must match the previous running container ID. A new failure after recovery is not inferred from old history; fresh termination plus current unreadiness can suggest a contribution, not establish causal service impact. Exit code 137 alone is not OOM. Node-level vs container-limit OOM is not distinguished. Missing historical events are not zero incidents; no fresh OOM in sampled status is not health certification. API status may lag or omit termination history. The companion does not merge results into the R41.1 report or emit policy events. Live qualification is pending. Synthetic tests are not live fault-injection evidence.

Run from the Dell repository root with Python bytecode disabled:

```
python3 -B -m unittest discover -s tests -p 'test_l3_r41_3a_container_evidence.py' -v
python3 -B -m scripts.assurance.l3_r41_3a_container_evidence --inspect-live-readonly
```

Exit 2 means inconclusive; investigate without loosening gates or changing workloads. Do not run a fault drill to force a positive result. The new files are not committed or deployed automatically.
