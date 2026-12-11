#!/usr/bin/env bash
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "$(kubectl config current-context)" = kind-oran-ci
test "$(kind get clusters)" = oran-ci
SRC="$RUNNER_TEMP/flexric"
CTX="$(mktemp -d "$RUNNER_TEMP/ric-pod-image.XXXXXX")"
trap 'rm -rf "$CTX"' EXIT
mkdir -p "$CTX/ric/lib" "$CTX/ric/deps" "$CTX/plugins" "$CTX/conf"
cp "$SRC/build/examples/ric/nearRT-RIC" "$CTX/ric/"
cp "$SRC/build/examples/xApp/c/monitor/xapp_kpm_moni" "$CTX/ric/"
cp -aL "$SRC/build/src/lib/." "$CTX/ric/lib/"
cp -aL /usr/local/lib/flexric/. "$CTX/plugins/"
cp /usr/local/etc/flexric/flexric.conf "$CTX/conf/"
# Collect the actual ELF dependencies of the pinned build on this Ubuntu runner.
while IFS= read -r -d '' file; do
  if ! file -b "$file" | grep -q ELF; then continue; fi
  deps="$(ldd "$file" 2>&1)"
  if grep -q 'not found' <<< "$deps"; then printf '%s\n' "$deps"; exit 1; fi
  while IFS= read -r dep; do
    test -f "$dep"
    name="$(basename "$dep")"
    if test -e "$CTX/ric/deps/$name"; then cmp "$dep" "$CTX/ric/deps/$name"; else cp -L "$dep" "$CTX/ric/deps/$name"; fi
  done < <(awk '{for(i=1;i<=NF;i++) if($i ~ /^\//) {print $i;break}}' <<< "$deps")
done < <(find "$CTX/ric" "$CTX/plugins" -type f -print0)
test -x "$CTX/ric/deps/ld-linux-x86-64.so.2"
cat > "$CTX/ric/run" <<'EOF'
#!/bin/sh
set -eu
export LD_LIBRARY_PATH=/opt/ric/deps:/opt/ric/lib:/usr/local/lib/flexric
exec /opt/ric/deps/ld-linux-x86-64.so.2 --library-path "$LD_LIBRARY_PATH" "$@"
EOF
chmod 755 "$CTX/ric/run"
docker pull ubuntu:24.04
BASE="$(docker image inspect ubuntu:24.04 --format '{{index .RepoDigests 0}}')"
test -n "$BASE"
cat > "$CTX/Dockerfile" <<'EOF'
ARG BASE
FROM ${BASE}
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends iproute2 && rm -rf /var/lib/apt/lists/*
COPY ric/ /opt/ric/
COPY plugins/ /usr/local/lib/flexric/
COPY conf/ /usr/local/etc/flexric/
RUN /opt/ric/run --list /opt/ric/nearRT-RIC && /opt/ric/run --list /opt/ric/xapp_kpm_moni
EOF
IMAGE=localhost/oran-ci/flexric:pod-runtime
docker build --build-arg "BASE=$BASE" -t "$IMAGE" "$CTX"
kind load docker-image "$IMAGE" --name oran-ci
expected="$(docker image inspect "$IMAGE" --format '{{.Id}}')"
actual="$(docker exec oran-ci-control-plane crictl inspecti "$IMAGE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"]["id"])')"
test "$expected" = "$actual"
printf '%s %s\n' "$IMAGE" "$actual" >> "$RUNNER_TEMP/oran-k8s-image-proof.txt"
printf 'RIC_BASE=%s\nRIC_IMAGE=%s\n' "$BASE" "$actual" >> "$RUNNER_TEMP/oran-ue-evidence/source-pins.txt"
