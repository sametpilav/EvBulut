# syntax=docker/dockerfile:1.7
FROM ubuntu:24.04 AS deps

ARG DEBIAN_FRONTEND=noninteractive
ARG QT_VERSION=6.8.3

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        clang \
        libclang-rt-18-dev \
        cmake \
        git \
        libdbus-1-3 \
        libfontconfig1 \
        libfreetype6 \
        libgl1 \
        libgl1-mesa-dev \
        libglib2.0-0 \
        libgtest-dev \
        libopengl-dev \
        libssl-dev \
        libxkbcommon0 \
        libxkbcommon-dev \
        libzstd-dev \
        ninja-build \
        pkg-config \
        python3 \
        python3-pip \
        python3-venv

# Build and install official BLAKE3 C library (SIMD accelerated)
RUN git clone --depth 1 --branch 1.8.2 https://github.com/BLAKE3-team/BLAKE3.git /tmp/blake3 && \
    cmake -S /tmp/blake3/c -B /tmp/blake3/build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
        -DBUILD_SHARED_LIBS=ON && \
    cmake --build /tmp/blake3/build --parallel "$(nproc)" && \
    cmake --install /tmp/blake3/build && \
    ldconfig && \
    rm -rf /tmp/blake3

# Install official Qt 6.8 LTS binaries for Linux (Ubuntu 24.04 apt only ships Qt 6.4)
RUN python3 -m pip install --break-system-packages --no-cache-dir aqtinstall && \
    python3 -m aqt install-qt linux desktop "${QT_VERSION}" linux_gcc_64 \
        -O /opt/qt --archives qtbase qtdeclarative icu -b https://ftp.fau.de/qtproject/

FROM deps AS build
ARG PRESET=ubuntu-gcc-release
ARG JOBS=0
ARG QT_VERSION=6.8.3
ENV QT_DIR="/opt/qt/${QT_VERSION}/gcc_64"
ENV CMAKE_PREFIX_PATH="/opt/qt/${QT_VERSION}/gcc_64"
ENV LD_LIBRARY_PATH="/opt/qt/${QT_VERSION}/gcc_64/lib"
WORKDIR /src

COPY . .

RUN NPROC="$(nproc)"; \
    if [ "${JOBS}" -gt 0 ] 2>/dev/null; then NPROC="${JOBS}"; fi; \
    cmake --preset "${PRESET}" -DCMAKE_PREFIX_PATH="${CMAKE_PREFIX_PATH}" && \
    cmake --build "build/${PRESET}" --parallel "${NPROC}"

FROM build AS test
ARG PRESET=ubuntu-gcc-release
ARG JOBS=0
ENV PRESET="${PRESET}"
ENV QT_QPA_PLATFORM=offscreen
CMD ["sh", "-c", "NPROC=$(nproc); if [ \"$JOBS\" -gt 0 ] 2>/dev/null; then NPROC=\"$JOBS\"; fi; ctest --test-dir build/${PRESET} --output-on-failure --parallel ${NPROC}"]
