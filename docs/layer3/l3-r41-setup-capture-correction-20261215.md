# R41 Setup wire qualification correction

Run 49498918351, artifact 16861197884 (SHA-256 fedd7b8cd09c45c13bfff989d352a9a8cdac1f673b5d85afcf9024f0940d236f), completed restoration in both rejection experiments, but strict wire qualification failed.

| Protocol | Backend metadata rows | INIT-ACK rows | Decoded Setup Requests | Decoded Setup Failures |
|---|---:|---:|---:|---:|
| F1AP | 22 | 2 | 0 | 2 |
| NGAP | 33 | 3 | 0 | 3 |

The old extractor used the INIT field for INIT-ACK and relative TSNs. Wireshark 4.2 distinguishes the INIT-ACK initiate-tag field and absolute TSN field. The archived metadata is insufficient to recover missing request or responder-tag evidence. Do not retrospectively qualify it by assuming expected fields.

The correction adds explicit INIT-ACK tags, raw TSNs and Cause-choice validation; captures on identity-bound server Pod eth0 rather than the node's any-interface capture; preserves bounded synthetic CI SCTP control-plane PCAP and decoded metadata; and reruns only the two remaining Setup phases. The duplicate-DNAT explanation for the missing request marker is a hypothesis to be tested, not a proven root cause. Fourteen local decoder/approval contracts passed. Prior five UE restorations and isolated DU approval remain valid for their exact tested revisions. No Dell runtime changes or production recovery authorization.
