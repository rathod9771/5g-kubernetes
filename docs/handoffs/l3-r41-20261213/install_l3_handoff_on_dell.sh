#!/usr/bin/env bash
# Dell-side, add-only checkpoint restore from GitHub. No checkout or runtime changes.
set -euo pipefail

BRANCH='docs/l3-r41-handoff-20261213'
REPO='/home/administrator/rajdeep/dell-fresh-installer'
ACTION="${1:---dry-run}"
case "$ACTION" in
  --dry-run|--install) ;;
  *) printf 'Usage: bash %s [--dry-run|--install]\n' "$0" >&2; exit 2 ;;
esac

cd "$REPO"
git rev-parse --is-inside-work-tree >/dev/null
ORIGIN="$(git remote get-url origin)"
case "$ORIGIN" in
  https://github.com/rathod9771/5g-kubernetes|https://github.com/rathod9771/5g-kubernetes.git|git@github.com:rathod9771/5g-kubernetes|git@github.com:rathod9771/5g-kubernetes.git) ;;
  *) echo 'BLOCKED: origin does not match the expected GitHub repository'; exit 3 ;;
esac

# Fetch alters only Git metadata, not worktree or HEAD. Never switch branches.
git fetch --no-tags origin "refs/heads/$BRANCH"

FILES=(
  docs/handoffs/L3_R34_R41_DELL_HANDOFF_20261213.md
  docs/handoffs/l3-r41-20261213/README.md
  docs/handoffs/l3-r41-20261213/SHA256SUMS.txt
  docs/handoffs/l3-r41-20261213/l3_r31_passive_protocol_evidence_v2.py
  docs/handoffs/l3-r41-20261213/l3_r40_aligned_cookie_ppid_probe_v5.py
  docs/handoffs/l3-r41-20261213/l3_r40_selected_ie_audit_v7.py
  docs/handoffs/l3-r41-20261213/l3_r40_selected_ie_value_guard_v8.py
  docs/handoffs/l3-r41-20261213/l3_r41_scenario_policy_audit_v1.py
)

TMPDIR_CHECKPOINT="$(mktemp -d)"
trap 'rm -rf -- "$TMPDIR_CHECKPOINT"' EXIT

# First retrieve and verify *all* files. An existing differing file blocks
# the whole copy; no preexisting Dell file is overwritten.
for file in "${FILES[@]}"; do
  base="${file##*/}"
  git show "FETCH_HEAD:$file" > "$TMPDIR_CHECKPOINT/$base"
  if [[ -e "$file" ]]; then
    if ! cmp -s -- "$TMPDIR_CHECKPOINT/$base" "$file"; then
      printf 'BLOCKED_EXISTING_DIFFERENT_CONTENT=%s\n' "$file" >&2
      exit 4
    fi
    printf 'EXISTING_IDENTICAL=%s\n' "$file"
  else
    printf 'NEW_FILE=%s\n' "$file"
  fi
done

(cd "$TMPDIR_CHECKPOINT" && sha256sum -c SHA256SUMS.txt)

if [[ "$ACTION" == '--dry-run' ]]; then
  echo 'L3_R41_HANDOFF_PREFLIGHT=PASS; WORKTREE_WRITES=0'
  exit 0
fi

for file in "${FILES[@]}"; do
  if [[ ! -e "$file" ]]; then
    mkdir -p -- "$(dirname -- "$file")"
    # -n is the final no-clobber safeguard even if another process races.
    cp -n -- "$TMPDIR_CHECKPOINT/${file##*/}" "$file"
    cmp -s -- "$TMPDIR_CHECKPOINT/${file##*/}" "$file" || {
      echo "BLOCKED_COPY_MISMATCH=$file" >&2; exit 5;
    }
  fi
done

echo 'L3_R41_HANDOFF_SYNC=COMPLETE'
echo 'KUBERNETES_MUTATIONS=0; FAULT_INJECTION=0; RECOVERY=DISABLED'
echo 'Existing Dell files were not overwritten. Review git status before committing.'
git status --short -- docs/handoffs
