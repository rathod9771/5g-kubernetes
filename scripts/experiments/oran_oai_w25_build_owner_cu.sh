#!/usr/bin/env bash
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "$(kubectl config current-context)" = kind-oran-ci
test "$(kind get clusters)" = oran-ci
ROOT="$(pwd)"
SRC="$RUNNER_TEMP/oai-w25-cu-source"
PIN=31eb466a7d598a7f0a8850b0a7405dca16290b9a
STOCK=localhost/oran-ci/oai-gnb:w25-pinned
PATCHED=localhost/oran-ci/oai-gnb:w25-nssai-preserved
PROOF="$RUNNER_TEMP/oran-w25-cu-build-proof.txt"
test "$(docker image inspect "$STOCK" --format '{{.Id}}')" = sha256:baba005b4e05570353bbfa8e765667c8b3d735f002d5e430a82db19dd53124c9
git init -q "$SRC"
git -C "$SRC" remote add origin https://github.com/OPENAIRINTERFACE/openairinterface5g.git
git -C "$SRC" fetch --depth 1 origin "$PIN"
git -C "$SRC" checkout --detach FETCH_HEAD
test "$(git -C "$SRC" rev-parse HEAD)" = "$PIN"
git -C "$SRC" submodule update --init --recursive --depth 1
python3 "$ROOT/scripts/experiments/oran_oai_w25_preserve_nssai.py" "$SRC"
git -C "$SRC" diff --check
python3 "$ROOT/scripts/experiments/oran_oai_rc_rrc_preview.py" "$SRC" "$RUNNER_TEMP/rc-preview-source.json"
python3 "$ROOT/scripts/experiments/oran_oai_rc_direct_patch.py" "$SRC" "$RUNNER_TEMP/rc-direct-source.json"
python3 "$ROOT/scripts/experiments/oran_oai_rc_rrc_snapshot_patch.py" "$SRC" "$RUNNER_TEMP/rc-preview-source.json"
# Prepare extracted components before applying SDAP overlays; previous RRC
# patches are already present, so use clean temporary pinned source checkouts.
OLD="$RUNNER_TEMP/oai-w13-component"
CLEAN="$RUNNER_TEMP/oai-w25-component"
git init -q "$OLD"
git -C "$OLD" remote add origin https://github.com/OPENAIRINTERFACE/openairinterface5g.git
git -C "$OLD" fetch --depth 1 origin 4941f44043e6dcec81b2041e83dbae4bee6f737d
git -C "$OLD" checkout --detach FETCH_HEAD
git clone -q --no-hardlinks --no-checkout "$SRC" "$CLEAN"
git -C "$CLEAN" checkout --detach "$PIN"
python3 "$ROOT/scripts/experiments/oran_oai_rc_sdap_component.py" "$OLD" "$CLEAN" "$RUNNER_TEMP/prior-sdap"
python3 "$ROOT/scripts/experiments/oran_oai_rc_sdap_sync.py" "$SRC" "$RUNNER_TEMP/prior-sdap/sdap_component.c" "$RUNNER_TEMP/rc-sync"
python3 "$ROOT/scripts/experiments/oran_oai_rc_sdap_lifetime.py" "$SRC" "$RUNNER_TEMP/rc-sync/sync.c" "$RUNNER_TEMP/rc-lifetime"
python3 "$ROOT/scripts/experiments/oran_oai_rc_rrc_owner_probe.py" "$SRC" "$RUNNER_TEMP/rc-preview-source.json"
rm -rf "$OLD" "$CLEAN"
git -C "$SRC" diff --check
git -C "$SRC" diff > "$RUNNER_TEMP/rc-preview.patch"
git -C "$SRC" diff > "$RUNNER_TEMP/oran-w25-cu-nssai.patch"
printf '%s\n' "source=$PIN" "base_image=$STOCK" "E2AP_VERSION=E2AP_V3" "KPM_VERSION=KPM_V3_00" > "$PROOF"
git -C "$SRC" submodule status --recursive >> "$PROOF"
sha256sum "$RUNNER_TEMP/oran-w25-cu-nssai.patch" >> "$PROOF"
df -h /
docker build --progress=plain -t oran-w25-cu-builder-base:local -f "$SRC/docker/Dockerfile.base.ubuntu" "$SRC"
docker image inspect oran-w25-cu-builder-base:local --format 'build_base_image={{.Id}}' >> "$PROOF"
docker build --progress=plain -t oran-w25-cu-builder:local -f "$ROOT/scripts/experiments/oran_oai_w25_cu_builder.Dockerfile" "$SRC"
docker image inspect oran-w25-cu-builder:local --format 'builder_image={{.Id}}' >> "$PROOF"
ctx="$(mktemp -d "$RUNNER_TEMP/oran-cu-overlay.XXXXXX")"
cid="$(docker create oran-w25-cu-builder:local)"
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true; rm -rf "$ctx"' EXIT
docker cp "$cid:/oai-ran/cmake_targets/ran_build/build/nr-softmodem" "$ctx/nr-softmodem"
chmod 0755 "$ctx/nr-softmodem"
strings "$ctx/nr-softmodem" > "$ctx/strings.txt"
grep -F 'OAI_NSSAI_PRESERVED session=' "$ctx/strings.txt"
grep -F 'OAI_RC_PREVIEW_ENQUEUED' "$ctx/strings.txt"
grep -F 'OAI_RC_PREVIEW_REJECT RRC' "$ctx/strings.txt"
grep -F 'OAI_RC_RRC_SNAPSHOT_READY' "$ctx/strings.txt"
grep -F 'OAI_RC_OWNER_READONLY_PROBE' "$ctx/strings.txt"
rm "$ctx/strings.txt"
binary_sha="$(sha256sum "$ctx/nr-softmodem" | awk '{print $1}')"
cat > "$ctx/Dockerfile" <<'EOF'
FROM localhost/oran-ci/oai-gnb:w25-pinned
COPY nr-softmodem /opt/oai-gnb/bin/nr-softmodem
EOF
docker build --progress=plain -t "$PATCHED" "$ctx"
docker run --rm --network none --entrypoint /bin/sh "$PATCHED" -ec 'ldd /opt/oai-gnb/bin/nr-softmodem > /tmp/ldd.txt; cat /tmp/ldd.txt; ! grep -q "not found" /tmp/ldd.txt; test -s /usr/local/lib/flexric/libkpm_sm.so; test -s /usr/local/lib/flexric/librc_sm.so'
test "$(docker run --rm --network none --entrypoint sha256sum "$PATCHED" /opt/oai-gnb/bin/nr-softmodem | awk '{print $1}')" = "$binary_sha"
patched_id="$(docker image inspect "$PATCHED" --format '{{.Id}}')"
test "$patched_id" != "$(docker image inspect "$STOCK" --format '{{.Id}}')"
kind load docker-image "$PATCHED" --name oran-ci
actual="$(docker exec oran-ci-control-plane crictl inspecti "$PATCHED" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"]["id"])')"
test "$actual" = "$patched_id"
printf '%s\n' "patched_image=$patched_id" "patched_binary_sha256=$binary_sha" "kind_image=$actual" >> "$PROOF"
printf '%s\n' "ORAN_PATCHED_CU_IMAGE_ID=$patched_id" "ORAN_PATCHED_CU_BINARY_SHA=$binary_sha" >> "$GITHUB_ENV"
# Release only the build products/cache on this disposable GitHub-hosted runner.
# Keep stock/overlay images, kind node, DU, UE and Core images.
docker rm "$cid"
rm -rf "$ctx"
trap - EXIT
docker image rm oran-w25-cu-builder:local oran-w25-cu-builder-base:local
docker builder prune --all --force
{ df -h /; free -m; for f in /proc/pressure/{cpu,memory,io}; do echo "$f"; cat "$f"; done; } >> "$PROOF"

