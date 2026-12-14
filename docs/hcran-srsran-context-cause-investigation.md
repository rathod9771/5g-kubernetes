# H-CRAN srsRAN Initial Context Setup failure investigation

Run 49107158931 reported NGAP InitialContextSetupFailure, RAN UE context 1, AMF UE context 2, protocol cause 6 (unspecified). F1AP UE Context Setup Request and Response were observed on the small DU. The N2 context identifiers are not automatically mapped to F1AP identifiers.

Pinned upstream source: herlesupreeth/srsRAN_Project @ 11c9bbabb69873752500d676f55e0034f6caa5c5, lib/cu_cp/routines/initial_context_setup_routine.cpp. The failure handler discards its cause parameter when setting the top-level failure cause. It retains that parameter for unsuccessful PDU session transfers. The isolated diagnostic build changes only the top-level assignment to use the supplied cause. It does not alter security mode, context acceptance, error handling, radio configuration, protocol timeouts or test criteria.

The diagnostic variant uses a separate local CI image tag, exact clean source pin, patch hash and binary evidence. It never replaces the installed HP/Dell image. A successful trial is evidence only for this variant; it cannot qualify the unmodified image or establish root cause or production readiness. A failed trial must retain the decoded cause and continue to fail the acceptance gate.

The latest default Kubernetes run 49107158953 passed both UEs with tunnel continuity; v1.36.8 remains blocked. See TS 38.413 clause 9.3.1.2 for Cause IE semantics.
