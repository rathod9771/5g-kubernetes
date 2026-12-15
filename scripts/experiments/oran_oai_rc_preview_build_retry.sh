#!/usr/bin/env bash
# Preserve all original build flags. Retry only a logged external transport error.
set -euo pipefail
test "$RUNNER_ENVIRONMENT" = github-hosted
test "$GITHUB_ACTIONS" = true
SRC="$1"
test "$(git -C "$SRC" rev-parse HEAD)" = 31eb466a7d598a7f0a8850b0a7405dca16290b9a
network_failure() {
  grep -Eqi 'fatal: unable to access .*requested URL returned error: (403|429|500|502|503|504)|HTTP response code said error|Could not resolve host|Failed to connect to .*port 443|Connection timed out|TLS connection was non-properly terminated|GnuTLS recv error|RPC failed; HTTP (403|429|500|502|503|504)' "$1"
}
build_checked() {
  local stage="$1" tag="$2" dockerfile="$3" i rc log
  local -a nocache
  for i in 1 2 3; do
    log="$RUNNER_TEMP/rc-preview-build-$stage-$i.log"
    nocache=()
    if (( i > 1 )); then nocache=(--no-cache); fi
    set +e
    docker build --progress=plain "${nocache[@]}" -t "$tag" -f "$dockerfile" "$SRC" 2>&1 | tee "$log"
    rc=$?
    set -e
    # Upstream dependency install may swallow clone failures. Treat a logged
    # failed clone/download as failure even if Docker returned zero.
    if network_failure "$log"; then
      printf 'OAI_PREVIEW_BUILD_NETWORK_ERROR stage=%s attempt=%s docker_rc=%s\n' "$stage" "$i" "$rc"
      if (( i == 3 )); then return 1; fi
      sleep "$((i*15))"
      continue
    fi
    if (( rc != 0 )); then
      printf 'OAI_PREVIEW_BUILD_NON_NETWORK_FAILURE stage=%s attempt=%s rc=%s\n' "$stage" "$i" "$rc"
      return "$rc"
    fi
    printf 'OAI_PREVIEW_BUILD_STAGE_PASS stage=%s attempt=%s\n' "$stage" "$i"
    return 0
  done
  return 1
}
build_checked base oran-w25-cu-builder-base:local "$SRC/docker/Dockerfile.base.ubuntu"
# Ensure the base actually provides the required compiler and libs before
# starting the expensive gNB build. No optional packages substituted.
docker run --rm --network none --entrypoint /bin/sh oran-w25-cu-builder-base:local -ec 'test -x /opt/asn1c/bin/asn1c; command -v cmake; command -v ninja; pkg-config --exists libconfig openssl; test -f /usr/include/netinet/sctp.h'
build_checked gnb oran-w25-rc-preview:local scripts/experiments/oran_oai_w25_cu_builder.Dockerfile
