# Dell R41 closeout validation — 2026-12-15

Source: operator-provided Dell terminal output following installation of the six-file seven-native closeout. The installed source and cluster were not directly accessed by the GitHub review.

- Preflight and installation: PASS, 192 baseline hashes, six new files, zero existing file overwrites.
- Targeted regression: 118 five-family + 77 hybrid + 34 native Cause IE + 25 procedure correlation = 254/254 PASS.
- Historical acceptance: SEVEN_NATIVE_HISTORICAL_PHASES_PASS, five-family UE restoration true, isolated DU approval execution true. Offline wire replay: two F1 protocol Cause 3 rejections; three NG misc Cause 4 rejections with Time to Wait 10 seconds.
- Live v2 review: collection COMPLETE; DU/CU/AMF Pod and Node readiness and scope binding true in both samples; exact established assured SCTP DNAT tuples observed twice for F1 and NGAP. No transport collection errors.
- Active five-family alarms, incident transport contexts, incident Setup contexts, journal writes and Kubernetes mutations: all zero.
- Observe-only clear; execution allowed false; recovery executor DISABLED.

The nested conntrack evidence retains its NOT_MERGED_INTO_CLASSIFIER limitation. No active alarm is not proof of health or active incident classification. No current Dell Setup rejection was authenticated; wire correlation is not cryptographic peer authentication. No production recovery authorization is asserted. The isolated seven phases are complete for the tested mechanisms only. Other 18 scenario families remain deferred.

This record is a documentation update, not a source synchronization or a new runtime test. The previous remote Dell integration branch lookup returned 404; avoid blind overwrites or force-pushes. Preserve the 198 hash-reviewed installed source files separately before canonical integration.
