# Stage 28B3 — actual scheduler allocation qualification

Stage 28B2 run 48965675950 confirmed three E2AP controls and acknowledgements, same UE 0, scheduler DL/UL limits 51→12→51, 640 G-PDUs and 48/48 live ICMP. The original default readback was 275; restoration is to the explicit 100% baseline, not the initial default. 

Stage 28B3 adds bounded 40-second bidirectional TCP traffic with two streams and independent allocation hooks after actual PDSCH/PUSCH grant construction. Only new transmissions are measured. Every grant must obey its active cap; baseline and restored phases must each demonstrate above-12 PRB grants in both directions; all six phase/direction groups require at least ten samples. Post-load connectivity, ordered E2AP wire proof and four G-PDU directions remain mandatory. This proves scheduler allocation only, not RF reception, aggregate slice quotas or production readiness. No HP/Dell or canonical changes.
