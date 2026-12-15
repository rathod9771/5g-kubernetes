# Dual O-RAN conformance closure plan — 2026-12-15

Freeze the existing experimental implementations; do not conflate standards validation with production hardening. Target pinned 5G SA RFsim lab capability, E2AP v3 and KPM v3.00. Exact implemented 3GPP release/version and E2SM-RC version declaration still needs a source/ASN.1 profile audit. No assertion of latest-spec compliance. Reference families: 3GPP TS 38.413 NGAP, 38.473 F1AP, 38.331 RRC, 24.501 NAS, 23.502 procedures, 29.281 GTP-U, 38.425 user plane, 37.324 SDAP; RF 38.141 and UE test suites 38.523 separate. O-RAN WG3 E2AP/E2SM and E2 test specifications; see https://www.o-ran.org/specifications and https://portal.3gpp.org/Specifications.aspx.

## Evidence reuse
CI audit revalidates original successful run/job/source identity and exact runtime receipts for 48948810930 (srs KPM), 48965675950 (srs RC), 49498847419 (OAI multi-flow). No network traffic generation, no new RAN compile. It checks ordered setup, four G-PDU directions, registration, PDU, KPM peer-bound frame order/counts, explicit srs scheduler reversal, OAI independent per-QFI traffic and unchanged read-only candidate. Five corrupted-evidence negative controls. The matrix has explicit OPEN and NOT_TESTED statuses; audit PASS is not conformance completion. Evidence linked to differing build identities, not proof of a single final binary.

## Remaining bounded work
1. 3GPP: declare supported release/features; trace procedure and IE evidence (RRC/NAS, NGAP, F1AP, SDAP/PDCP, user plane); close applicable negative paths/mobility or record gaps. RF and formal UE/BS test suites cannot be claimed from RFsim.
2. O-RAN: perform Global E2 Node ID, RAN function/request/action identifier audit and negative procedures on retained packet evidence or one consolidated capture per implementation. CU-CP KPM unsupported in pinned srs provider; KPM timestamp validity unresolved. Identify O1/Open Fronthaul applicability rather than requiring nonexistent interfaces to pass.
3. RC: srs bounded Style 2 Action 6 policy reversal proven, actual grant and aggregate-slice scope assessed separately; OAI Action 2 read-only ACK not actual effect. Existing run 49531012188 integrates SDAP lifetime and mapping, no mutation. Finish actual OAI live forward/reverse without broad production feature expansion, then independently prove RRC, SDAP and user plane.
4. Final per-implementation evidence matrix with explicit version/feature limits, unsupported, missing and failed tests. Only close tested applicable items, not formal certification.
5. Production track after standards closure: load/soak, fault recovery, security, OSM lifecycle, operational monitoring, HP/Dell release approval. No live host changes or autonomous recovery now.

No mandatory requirement is waived by this reordering; no arbitrary percentage of conformance is assigned. Production NO_GO.
