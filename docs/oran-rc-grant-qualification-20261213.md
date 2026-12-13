# Stage 28B3 — actual scheduler allocation qualification

Stage 28B2 run 48965675950 confirmed three E2AP controls and acknowledgements, same UE 0, scheduler DL/UL limits 51→12→51, 640 G-PDUs and 48/48 live ICMP. The original default readback was 275; restoration is to the explicit 100% baseline, not the initial default. 

Stage 28B3 adds bounded 40-second bidirectional TCP traffic with two streams and independent allocation hooks after actual PDSCH/PUSCH grant construction. Only new transmissions are measured. Every grant must obey its active cap; baseline and restored phases must each demonstrate above-12 PRB grants in both directions; all six phase/direction groups require at least ten samples. Post-load connectivity, ordered E2AP wire proof and four G-PDU directions remain mandatory. This proves scheduler allocation only, not RF reception, aggregate slice quotas or production readiness. No HP/Dell or canonical changes.

## Stage 28B3 correction

Run 49083494139 reached successful xApp exit but iPerf3 bidirectional TCP never completed within the 50-second collection timeout. This establishes a traffic-harness timeout, not its underlying network cause. Replace TCP with independently bounded, source-bound UDP endpoints on the UE and UPF tunnel addresses. Both endpoints run 55 seconds at a target 16 Mbit/s in each direction, with per-second sent/unique-received counts, route checks, an overlapping traffic window covering all control phases, and independent process deadlines. UDP loss is measured and not conflated with scheduler failure. The original three-phase actual-grant gates are unchanged. Filtered scheduler evidence is collected even on load failure and before post-load ping traffic.
