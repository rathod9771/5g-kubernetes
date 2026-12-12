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
# Stage only known runtime ELF files, never the recursive CMake build tree.
install -m 0755 "$SRC/build/examples/ric/nearRT-RIC" "$CTX/ric/nearRT-RIC"
install -m 0755 "$SRC/build/examples/xApp/c/monitor/xapp_kpm_moni" "$CTX/ric/xapp_kpm_moni"
install -m 0755 "$SRC/build/examples/xApp/c/kpm_rc/xapp_kpm_rc" "$CTX/ric/xapp_rc_prb"
for plugin in libkpm_sm.so librc_sm.so; do
  install -m 0755 "/usr/local/lib/flexric/$plugin" "$CTX/plugins/$plugin"
done
install -m 0644 /usr/local/etc/flexric/flexric.conf "$CTX/conf/flexric.conf"
# The pinned monitor loads this non-ELF resource at runtime.
cmp "$SRC/src/sm/kpm_sm/28_552_kpm_meas.txt" "$SRC/build/28_552_kpm_meas.txt"
install -m 0644 "$SRC/build/28_552_kpm_meas.txt" "$CTX/ric/28_552_kpm_meas.txt"
test -s "$CTX/ric/28_552_kpm_meas.txt"
strings "$CTX/ric/xapp_kpm_moni" > "$CTX/monitor-strings.txt"
grep -Fx /opt/ric/28_552_kpm_meas.txt "$CTX/monitor-strings.txt"
rm "$CTX/monitor-strings.txt"
sha256sum "$CTX/ric/28_552_kpm_meas.txt" | tee -a "$RUNNER_TEMP/oran-ue-evidence/source-pins.txt"
# ldd reports transitive DT_NEEDED libraries for each executable and dlopen plugin.
# Use a synchronous fixed manifest, not process substitution with a live find producer.
manifest=("$CTX/ric/xapp_rc_prb" "$CTX/ric/nearRT-RIC" "$CTX/ric/xapp_kpm_moni" "$CTX/plugins/libkpm_sm.so" "$CTX/plugins/librc_sm.so")
for binary in "${manifest[@]}"; do
  printf 'Inspecting runtime ELF: %s\n' "$(basename "$binary")"
  readelf -h "$binary" | grep -E 'Type:.*(DYN|EXEC)'
  readelf -d "$binary" > "$CTX/elf-dynamic.txt"
  if ! grep -q '(NEEDED)' "$CTX/elf-dynamic.txt"; then
    printf 'No dynamic dependencies in %s\n' "$binary" >&2
    exit 1
  fi
  if ! deps="$(ldd "$binary" 2>&1)"; then
    printf 'ldd failed for %s:\n%s\n' "$binary" "$deps" >&2
    exit 1
  fi
  printf '%s\n' "$deps"
  if grep -q 'not found' <<< "$deps"; then exit 1; fi
  awk '{for(i=1;i<=NF;i++) if($i ~ /^\//) {print $i;break}}' <<< "$deps" > "$CTX/dependencies.txt"
  test -s "$CTX/dependencies.txt"
  while IFS= read -r dep; do
    test -f "$dep"
    name="$(basename "$dep")"
    if test -e "$CTX/ric/deps/$name"; then
      cmp "$dep" "$CTX/ric/deps/$name"
    else
      cp -L "$dep" "$CTX/ric/deps/$name"
    fi
  done < "$CTX/dependencies.txt"
done
rm -f "$CTX/elf-dynamic.txt" "$CTX/dependencies.txt"
printf 'RIC_RUNTIME_ELF_PACKAGING_PASS files=%s\n' "${#manifest[@]}"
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
RUN test -s /opt/ric/28_552_kpm_meas.txt
RUN /opt/ric/run --list /opt/ric/xapp_rc_prb && /opt/ric/run --list /opt/ric/nearRT-RIC && /opt/ric/run --list /opt/ric/xapp_kpm_moni && /opt/ric/run --list /usr/local/lib/flexric/libkpm_sm.so && /opt/ric/run --list /usr/local/lib/flexric/librc_sm.so
EOF
IMAGE=localhost/oran-ci/flexric:pod-runtime
docker build --build-arg "BASE=$BASE" -t "$IMAGE" "$CTX"
expected_resource="$(sha256sum "$CTX/ric/28_552_kpm_meas.txt" | cut -d ' ' -f1)"
actual_resource="$(docker run --rm --network none --entrypoint sha256sum "$IMAGE" /opt/ric/28_552_kpm_meas.txt | cut -d ' ' -f1)"
test "$expected_resource" = "$actual_resource"
printf 'KPM_CONTAINER_RESOURCE_PASS sha256=%s\n' "$actual_resource"
kind load docker-image "$IMAGE" --name oran-ci
expected="$(docker image inspect "$IMAGE" --format '{{.Id}}')"
actual="$(docker exec oran-ci-control-plane crictl inspecti "$IMAGE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"]["id"])')"
test "$expected" = "$actual"
printf '%s %s\n' "$IMAGE" "$actual" >> "$RUNNER_TEMP/oran-k8s-image-proof.txt"
printf 'RIC_BASE=%s\nRIC_IMAGE=%s\n' "$BASE" "$actual" >> "$RUNNER_TEMP/oran-ue-evidence/source-pins.txt"
