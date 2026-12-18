# R41 seven-phase native acceptance closeout

All seven selected isolated runtime phases have successful receipts across the three exact CI revisions. This is evidence of the selected experiments, not a formal conformance certificate or production recovery authorization.

| Run | Source revision | Completed phases |
|---|---|---|
| 49469028336 | 2c74bb994023656780c0a70ab3a136558ad98a10 | DU, CU, F1 transport, NGAP transport |
| 49480719108 | b9bd4f8b7fa27e32cd9191bb036ede9949537666 | AMF-triggered composite-Core failure |
| 49505469665 | 84b5e8a0b0378359988a9a6e0fc9e2c68579e12e | F1 Setup rejection, NG Setup rejection |

All seven phases include fresh UE registration, PDU session, tunnel IPv4, 4/4 ICMP, and bidirectional F1-U/N3 GTP-U restoration. The DU phase verifies one cause-bound rollback under an ephemeral CI test authority. Protected AMF execution remains prohibited.

The corrected wire decoder is byte-identical to the successful CI blob `6dc302f286bfb52e462bc444ec4b9a555f0b86ae`. Offline replay reproduces two F1AP failures (protocol Cause 3) and three NGAP failures (misc Cause 4, Time to Wait 10 seconds). Reciprocal SCTP tags and F1 transaction IDs are correlated; cryptographic peer authentication is not established.

The add-only v2 Dell review entry point binds transport and Setup context to the exact current peer identities, incident, active service, freshness and governance. When a matching active incident exists, it attempts passive metadata collection on the identity-bound local receiving Pod eth0; missing permissions, identity drift, incompatible capture fields and incomplete evidence fail closed. Setup rejection context does not independently establish association loss, application health or recovery authority. The legacy classifier is not replaced. The new active-incident integration has been tested using the real archived metadata and a synthetic incident/identity fixture in a temporary SQLite journal, not a current Dell fault. Live active-incident capture and production approval/execution are not qualified. Existing Dell source remains untouched by this add-only installer.

Local reconstructed-source regression: 118 five-family + 77 hybrid + 34 Cause IE + 25 procedure = 254 tests. No native workload rebuild is needed for historical verification. Run the new module only in the existing Dell repository under normal user credentials with approved read-only sudo access:

    python3 -B -m scripts.assurance.l3_r41_five_seven_acceptance
    python3 -B -m scripts.assurance.l3_r41_five_final_live_v2 --inspect-live-readonly

Do not inject live faults or enable recovery to manufacture a passing result.
