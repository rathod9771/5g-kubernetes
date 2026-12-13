# L3 R34–R41 GitHub/Dell handoff snapshot

This directory is an **add-only archival handoff**, not a runtime deployment. It is saved on the isolated branch `docs/l3-r41-handoff-20261213` so a fresh chat can reconstruct state without merging to `main`.

- `../L3_R34_R41_DELL_HANDOFF_20261213.md`: verified progress, limitations, full 23-scenario catalogue and next-chat prompt.
- `l3_r31_passive_protocol_evidence_v2.py`: explicitly opted-in, bounded **live** SCTP observation; do **not** execute `--capture` without research authorization. A Dell operator verified capture permissions and ran two 15-second passive captures with no setup messages observed.
- `l3_r40_aligned_cookie_ppid_probe_v5.py`: read-only historical SCTP candidate audit; supporting evidence, not association authentication.
- `l3_r40_selected_ie_audit_v7.py`: historical selected-IE check (Dell: 20 self-tests + inspection passed).
- `l3_r40_selected_ie_value_guard_v8.py`: selected-value guard (Dell: 17 self-tests + v7 source pin + inspection passed). **Requires v7 at the original pinned path `~/Downloads/l3_r40_selected_ie_audit_v7.py`**; the archival location alone is insufficient for v8's runtime import.
- `l3_r41_scenario_policy_audit_v1.py`: static local 23-scenario/44-policy research audit (Dell: 15 self-tests + full inventory passed).
- `SHA256SUMS.txt`: byte-exact hashes of these five scripts.

The branch does not alter the live assurance package or production code paths. Never replace locally modified scripts from this archive.

**Branch:** `https://github.com/rathod9771/5g-kubernetes/tree/docs/l3-r41-handoff-20261213`

**Dell installation:** Download and review `install_l3_handoff_on_dell.sh`. Run it first with `--dry-run`, then with `--install` only when desired. It fetches the backup from GitHub and only adds previously absent documentation files; existing different content is a blocking conflict. It does not change the checked-out branch, run diagnostics, or touch the cluster.
