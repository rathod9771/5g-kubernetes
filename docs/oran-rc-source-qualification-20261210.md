# OAI E2SM-RC source boundary — 10 December 2026

The O-RAN OAI joint KPM run 48519859197 demonstrated three subscriptions, 90 indications and three deletion responses while a synthetic UE carried traffic. It is not RC control proof.

Reviewed public source `openair2/E2AP/RAN_FUNCTION/O-RAN/ran_func_rc.c` at both OAI tags `2026.w13` and `2026.w25`: `write_ctrl_rc_sm` handles action 2 (QoS flow mapping), parses DRB ID and QFI and mapping direction, prints values and returns a control outcome. The reviewed handler contains no actual bearer mutation. Therefore effective RC remains BLOCKED_PENDING_IMPLEMENTATION. An acknowledgement alone cannot close this gate. Implement actual supported state mutation and independent readback/reversal in an isolated test before production authorization. No RAN code or deployed configuration changed by this audit.
