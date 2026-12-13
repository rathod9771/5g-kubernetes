# L3 R34–R41 GitHub/Dell handoff snapshot

This directory is an **add-only archival handoff**, not a runtime deployment. It is intended to be committed on the isolated GitHub branch `docs/l3-r41-handoff-20261213` so that a fresh chat can reconstruct state.

- `L3_R34_R41_DELL_HANDOFF_20261213.md`: verified progress, limitations, 23-scenario catalogue, and next-chat prompt.
- `l3_r40_selected_ie_audit_v7.py`: historical selected-IE check. On Dell, 20 self-tests and inspection passed.
- `l3_r40_selected_ie_value_guard_v8.py`: selected-value check. On Dell, 17 self-tests, v7 source integrity and selected value checks passed. **Requires original v7 in `~/Downloads` because its source hash and local path are pinned.** Moving copies into this directory does not change that dependency.
- `l3_r41_scenario_policy_audit_v1.py`: local offline AST/JSON 23-scenario/44-policy audit. On Dell, 15 self-tests and 23-scenario comparison passed.

The GitHub branch does **not** add runtime imports or modify production code. Copies in this directory do not execute on import. Do not substitute an archived script for an existing locally modified script.

**GitHub branch:** `https://github.com/rathod9771/5g-kubernetes/tree/docs/l3-r41-handoff-20261213`

**Restoring documentation to the Dell checkout:** see the accompanying `install_l3_handoff_on_dell.sh` bundled separately. This script only adds an isolated documentation+diagnostics directory if files do not already exist; it refuses to replace different content. It never switches the current branch or touches active Kubernetes workloads.
