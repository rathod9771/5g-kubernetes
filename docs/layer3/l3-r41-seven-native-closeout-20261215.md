# R41 seven-phase native acceptance closeout — 2026-12-15

All seven selected isolated native phases passed across three exact CI revisions, not a single successful seven-phase run.

| Run | Source revision | Successful phases | Artifact |
|---|---|---|---|
| 49469028336 | 2c74bb994023656780c0a70ab3a136558ad98a10 | DU, CU, F1 transport, NGAP transport | 16848356872 |
| 49480719108 | b9bd4f8b7fa27e32cd9191bb036ede9949537666 | AMF-triggered composite-Core failure | 16853365963 |
| 49505469665 | 84b5e8a0b0378359988a9a6e0fc9e2c68579e12e | F1 Setup rejection, NG Setup rejection | 16863463666 |

Verified ZIP SHA-256 hashes, in the same order:
- df7a6d5c9201a93ff2913b8ff9444d5d78bea731d8d417cb5a32b12c70817ad7
- dd3092425492cbe64461c6827c948a0740d50c8b0801c04dd5a48425a5027c71
- 6ba7a41f98c9864b12f813b4f76d34620724b029325810a19f5c20c8d250fe25

All seven phases recorded fresh NAS registration and PDU session, tunnel IPv4, ICMP 4/4, and all four GTP-U directions. DU cause-bound rollback was executed under an ephemeral CI test authority, with replay rejected. AMF-triggered failure restoration replaced the composite Core; protected AMF execution is not authorized.

The successful corrected decoder blob is 6dc302f286bfb52e462bc444ec4b9a555f0b86ae (SHA-256 e9aa2db7baef281689a198fa6dcc6eaf699bc54b55932984c7fbb87a5fec0561). Offline replay of retained metadata reproduces two F1AP protocol Cause 3 rejections and three NGAP misc Cause 4 rejections (Time to Wait 10 seconds). The PCAP and metadata hashes were verified against the receipt. Wire correlation is not cryptographic peer authentication.

Dell closeout installer prepared: install_l3_r41_seven_native_closeout_dell.py, SHA-256 1de9f8efdb426484ea95d87d1cf9e995c0ea669d99cabdb14ab84ef038572661. The installer adds six files against 192 pinned baseline files, without overwriting existing source. New live v2 review entry point associates transport and Setup evidence with exact incident and peer identities, and fails closed. Archived wire evidence replay into temporary incident fixtures is not a current Dell fault. Reconstructed-source regression passed 254/254 (118 five-family, 77 hybrid, 34 Cause IE, 25 procedure). Dell installation and active-incident runtime qualification remain pending. This documentation commit does not publish the new Dell modules themselves.

No native rebuild is required to verify historical evidence. Production recovery remains disabled, no live Dell workloads modified, and the remaining 18 scenario families deferred. No formal certification or production approval is claimed.
