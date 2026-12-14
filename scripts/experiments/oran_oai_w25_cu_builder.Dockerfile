# Rebuild only the gNB from the pinned upstream source and its official base.
FROM oran-w25-cu-builder-base:local AS build
WORKDIR /oai-ran
COPY . .
RUN git rev-parse HEAD && git diff --check && cd cmake_targets && mkdir -p log && \
    ./build_oai --ninja --gNB --build-e2 --noavx512 \
      --cmake-opt -DKPM_VERSION=KPM_V3_00 --cmake-opt -DE2AP_VERSION=E2AP_V3 \
      --cmake-opt -DT_RECORD_DB=ON --build-tool-opt -j3 && \
    test -x ran_build/build/nr-softmodem
