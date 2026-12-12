# Stage 28A — RC qualification boundary

Stage 27 run 48948810930 qualified simultaneous CU-UP and DU KPM (31 and 12 indication frames; 43 callbacks; 48/48 ICMP). CU-CP KPM is excluded, latency is unqualified and the full E2 identity IE audit is pending.

Pinned srsRAN 11c9bbabb69873752500d676f55e0034f6caa5c5 has E2SM-RC Style 2 Action 6 in lib/e2/e2sm/e2sm_rc/e2sm_rc_control_action_du_executor.cpp; it calls configure_ue_mac_scheduler. lib/du/du_high/du_manager/procedures/du_ue_ric_configuration_procedure.cpp selects the first policy group and computes PDSCH/PUSCH grant size limits for a UE. Multi-policy slice control is not proven by this path. Native tests exercise actual E2 control procedure code with test doubles, DU request-to-MAC configuration with test doubles, and simulated scheduler allocation. Four additional test cases validate empty-policy rejection, MAC rejection, and restrictive versus full grant-range mappings in separate fixtures. These do not demonstrate same-UE restoration or live RIC control.

The OAI source audit in docs/oran-rc-source-qualification-20261210.md remains unresolved. OAI acknowledgement is not evidence of bearer mutation.

Next live gate: encode a bounded synthetic Style 2 Action 6 request with verified UE identity, validate independent scheduler state or actual grant evidence before/after, restore original policy on the same UE, verify traffic and packet-level control request/outcome, then clean up. Until then live RC remains pending; production NO_GO. No HP/Dell deployment or autonomous recovery authorization.
