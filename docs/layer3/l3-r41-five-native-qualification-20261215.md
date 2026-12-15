# R41 five-family native qualification — 2026-12-15

All five selected native fault experiments succeeded in disposable GitHub-hosted Kubernetes. The latest four regression receipts use commit `3e14d11e29a5907343cac0e769fd8f3c3c9950af`; AMF uses `aa039e94c46e4d30340efa1758d11c05768307a1`. Shared planner manifest SHA-256: `a40adee44501f675803f58d40b16214fb7e429f42b00eb66d1bd6ff5d3c6f9c9`.

| Family | Successful run | Artifact ID | Persistence (s) | Cause hypothesis |
|---|---:|---:|---:|---|
| DU | 49454450726 | 16840942047 | 62.02 | DU_CRASH_LOOP |
| CU | 49454450735 | 16841995031 | 63.85 | CU_CRASH_LOOP |
| F1 | 49454450758 | 16841260690 | 62.08 | F1_SERVICE_TARGET_MISMATCH |
| NGAP | 49454451257 | 16840249758 | 60.01 | NGAP_SERVICE_TARGET_MISMATCH |
| AMF | 49460110481 | 16842768694 | 60.18 | AMF_PROCESS_UNAVAILABLE |

SHA-256 of the retrieved raw JSON receipt bytes:
- DU: `2f3f87b4795f32458ee48a3ec64d189396458b63a9c453247e389d5a5fe3a588`
- CU: `38fbd8ec76432266373894dde5247db06b1f1b559add869f29f9704bb793eaba`
- F1: `64dcaf2ce5c31597b35811ff3927269796387fa77f7255ab6c4f88635e93d552`
- NGAP: `9bf3710c1a7c71bb41d7e517752a215a0e4e2d8cd9e49448f7e3d9353ca46b90`
- AMF: `3060812a2b6e8f54bdaf7f3e801fdfe1508f63b0010f1f8a2eb63f05f9129df2`

The AMF archive also contains baseline and restored PCAP files whose SHA-256 values match the receipt. These hashes verify bytes, not independent protocol conformance. All five receipts report disabled execution and successful supervised signaling restoration. The four source promotions for Dell are byte-identical to the tested hybrid planner, F1, NGAP, and AMF adapter code. A consolidated Dell research-review interface and receipt verification package passed 232 targeted offline regressions against the reconstructed Dell snapshot. Dell installation and live qualification remain pending. The consolidated research interface consumes caller assertions and does not authenticate current production incidents.

This is 5/5 selected native mechanism coverage, not full production recovery or certification. Remaining gates: live collector integration, authenticated Setup rejection, UE-service restoration, production approval/cooldown/rollback qualification. Autonomous recovery remains disabled; the other 18 scenario families are deferred. No workload mutations on Dell were performed.
