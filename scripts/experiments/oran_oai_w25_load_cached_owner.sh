#!/usr/bin/env bash
set -euo pipefail
test "$GITHUB_ACTIONS" = true
test "$RUNNER_ENVIRONMENT" = github-hosted
test "$(kubectl config current-context)" = kind-oran-ci
test "$(kind get clusters)" = oran-ci
CACHE="$RUNNER_TEMP/oran-preview-binary-cache"
STOCK=localhost/oran-ci/oai-gnb:w25-pinned
PATCHED=localhost/oran-ci/oai-gnb:w25-nssai-preserved
test "$(docker image inspect "$STOCK" --format '{{.Id}}')" = sha256:baba005b4e05570353bbfa8e765667c8b3d735f002d5e430a82db19dd53124c9
[[ "$ORAN_CACHE_KEY" =~ ^[0-9a-f]{64}$ ]]
if [[ "$ORAN_CACHE_HIT" != true ]]; then
  bash scripts/experiments/oran_oai_w25_build_owner_cu.sh
  mkdir -p "$CACHE"
  cid="$(docker create "$PATCHED")"
  trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
  docker cp "$cid:/opt/oai-gnb/bin/nr-softmodem" "$CACHE/nr-softmodem"
  docker rm "$cid"
  trap - EXIT
  (cd "$CACHE"; sha256sum nr-softmodem > SHA256SUMS)
  printf '%s\n' "$ORAN_CACHE_KEY" > "$CACHE/source-key"
  cp "$RUNNER_TEMP/rc-preview-source.json" "$CACHE/source.json"
  cp "$RUNNER_TEMP/rc-preview.patch" "$CACHE/source.patch"
  cp "$RUNNER_TEMP/oran-w25-cu-build-proof.txt" "$CACHE/build-proof.txt"
  exit 0
fi
test "$(cat "$CACHE/source-key")" = "$ORAN_CACHE_KEY"
(cd "$CACHE"; sha256sum -c SHA256SUMS)
binary_sha="$(sha256sum "$CACHE/nr-softmodem" | awk '{print $1}')"
grep -Fx "patched_binary_sha256=$binary_sha" "$CACHE/build-proof.txt"
python3 - "$CACHE/source.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
assert d["pin"]=="31eb466a7d598a7f0a8850b0a7405dca16290b9a"
assert d["read_only"] and d["guami_decoder_component_cases"]==65536
assert d["rrc_snapshot_source_prepared"] and d["direct_route_source_prepared"]
assert d["sdap_lifetime_overlay"] and d["rrc_owner_probe_source"] and not d["live_rc"]
PY
ctx="$(mktemp -d)"
trap 'rm -rf "$ctx"' EXIT
install -m0755 "$CACHE/nr-softmodem" "$ctx/nr-softmodem"
printf 'FROM %s\nCOPY nr-softmodem /opt/oai-gnb/bin/nr-softmodem\n' "$STOCK" > "$ctx/Dockerfile"
docker build --network none -t "$PATCHED" "$ctx"
docker run --rm --network none --entrypoint /bin/sh "$PATCHED" -ec 'ldd /opt/oai-gnb/bin/nr-softmodem > /tmp/ldd; cat /tmp/ldd; ! grep -q "not found" /tmp/ldd; test -s /usr/local/lib/flexric/libkpm_sm.so; test -s /usr/local/lib/flexric/librc_sm.so'
test "$(docker run --rm --network none --entrypoint sha256sum "$PATCHED" /opt/oai-gnb/bin/nr-softmodem | awk '{print $1}')" = "$binary_sha"
kind load docker-image "$PATCHED" --name oran-ci
id="$(docker image inspect "$PATCHED" --format '{{.Id}}')"
test "$(docker exec oran-ci-control-plane crictl inspecti "$PATCHED" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"]["id"])')" = "$id"
cp "$CACHE/source.json" "$RUNNER_TEMP/rc-preview-source.json"
cp "$CACHE/source.patch" "$RUNNER_TEMP/rc-preview.patch"
cp "$CACHE/build-proof.txt" "$RUNNER_TEMP/oran-w25-cu-build-proof.txt"
printf '%s\n' "cache_reused=true" "current_kind_image=$id" >> "$RUNNER_TEMP/oran-w25-cu-build-proof.txt"
printf '%s\n' "ORAN_PATCHED_CU_IMAGE_ID=$id" "ORAN_PATCHED_CU_BINARY_SHA=$binary_sha" >> "$GITHUB_ENV"
