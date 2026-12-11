# srsRAN simulated RF UE-only recovery disposition

Status: BLOCKED — independent UE replacement with an unchanged DU is not qualified.

Evidence: runs 48711874076, 48714872240, 48718929429, 48723369578. The unmodified baseline registers and carries four-direction G-PDU traffic. The broad correlated REQ retry regressed initial random access. The one-shot RX reset preserved the initial baseline but did not restore registration. The dual RX/TX reset preserved the baseline and both reset markers appeared, yet the new UE repeatedly failed random access (RAR reception failed). The DU reported a partial 6/11520-sample read during disconnection. That observation is not sufficient to prove a particular sample-offset root cause. A radio timebase and stream-buffer investigation is required before another transport modification.

Do not promote experimental source patches or their images into production references. Do not equate cell synchronization, socket reset or a prior NAS acceptance with restored connectivity. The validated alternative is supervised DU and UE replacement (48704753456), with CU/core continuity, fresh F1AP and NAS/PDU, four G-PDU directions and 4/4 ICMP. This is a different recovery action, not evidence of independent UE-only success. No autonomous recovery is authorized.

Kubernetes live srsRAN NGAP/F1AP passed 48723369598 with zero explicit Setup Failure messages; the N3 loopback overlay is signaling-only and not a deployable user-plane configuration.
