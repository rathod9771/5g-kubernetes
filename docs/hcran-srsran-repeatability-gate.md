# H-CRAN srsRAN corrected-variant repeatability gate

The experimental source correction passed run 49210412089: independent macro and small UE CU F1AP IDs 0 and 1, two NGAP context IDs, 6/6 concurrent ICMP each, ordered context setup, no restarts and cleanup. The unmodified image is not thereby qualified. The allocator is monotonic and non-recycling.

The next gate executes three consecutive fresh namespace and workload deployments on the same disposable Kubernetes v1.36.8 node, with the same verified diagnostic image identities. This is a chosen engineering repeatability check, not a 3GPP-specified trial count or statistical reliability claim. Each execution must pass the complete prior gate, and the original runtime receipt is bound to the exact version receipt by SHA-256. Each trial gets its own evidence directory; no failed attempt is retried or converted to pass. Raw captures are not uploaded. A failure terminates the gate and retains available sanitized receipts/logs. Success is not production soak, multi-node qualification, mobility, context release/modification, allocator reclamation or formal certification.

The remaining qualification inventory stays NO_GO. No live lab changes or image promotion are authorized by this workflow.
