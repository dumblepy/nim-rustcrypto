FROM ubuntu:26.04

# prevent timezone dialogue
ENV DEBIAN_FRONTEND=noninteractive

RUN apt update && \
    apt upgrade -y && \
    apt install -y \
        build-essential \
        ca-certificates \
        # build blst for wasm
        clang \
        curl \
        git \
        python3

# rust
WORKDIR /root
ARG RUST_VERSION=1.99.1
RUN curl https://sh.rustup.rs -sSf | sh -s -- -y --default-toolchain "$RUST_VERSION"
ENV PATH $PATH:/root/.cargo/bin
RUN rustup component add llvm-tools-preview && \
    rustup target add wasm32-wasip1 wasm32-unknown-unknown

# nim
WORKDIR /root
RUN curl https://nim-lang.org/choosenim/init.sh -o init.sh
RUN sh init.sh -y
ARG NIM_VERSION=2.2.12
RUN /root/.nimble/bin/choosenim "$NIM_VERSION"
RUN rm -f init.sh
ENV PATH $PATH:/root/.nimble/bin

# WASI SDK (pinned; used by the Nim -> wasm32-wasip1 test build)
# https://github.com/WebAssembly/wasi-sdk/releases
ARG WASI_SDK_VERSION=35
ARG WASI_SDK_TARBALL_VERSION=35.0
ARG WASI_SDK_LLVM_VERSION=23.1.6
# sha256 of wasi-sdk-35.0-x86_64-linux.tar.gz
ARG WASI_SDK_SHA256=92848e3c1e3ba924d88489232ab916af7e7ff143ae9dd5f0e437ee0ba4e88d72
RUN curl -fsSL -o /tmp/wasi-sdk.tar.gz \
        "https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-${WASI_SDK_VERSION}/wasi-sdk-${WASI_SDK_TARBALL_VERSION}-x86_64-linux.tar.gz" && \
    echo "${WASI_SDK_SHA256}  /tmp/wasi-sdk.tar.gz" | sha256sum -c - && \
    mkdir -p /opt/wasi-sdk && \
    tar -xzf /tmp/wasi-sdk.tar.gz -C /opt/wasi-sdk --strip-components=1 && \
    rm /tmp/wasi-sdk.tar.gz && \
    /opt/wasi-sdk/bin/clang --version | grep -F "clang version ${WASI_SDK_LLVM_VERSION}-wasi-sdk"
ENV WASI_SDK_PATH=/opt/wasi-sdk

# Wasmer (pinned; WASI execution runner for the Nim test suite)
# https://github.com/wasmerio/wasmer/releases
ARG WASMER_VERSION=7.6.0
# sha256 of wasmer-linux-amd64.tar.gz
ARG WASMER_SHA256=82f7efcd2af16a79498d2edde4ea1b6588440c88e7ec82560feea92f6fd5c417
RUN curl -fsSL -o /tmp/wasmer.tar.gz \
        "https://github.com/wasmerio/wasmer/releases/download/v${WASMER_VERSION}/wasmer-linux-amd64.tar.gz" && \
    echo "${WASMER_SHA256}  /tmp/wasmer.tar.gz" | sha256sum -c - && \
    mkdir -p /opt/wasmer && \
    tar -xzf /tmp/wasmer.tar.gz -C /opt/wasmer && \
    rm /tmp/wasmer.tar.gz && \
    /opt/wasmer/bin/wasmer --version
ENV WASMER_DIR=/opt/wasmer
ENV PATH $PATH:/opt/wasmer/bin

# Host tool compatibility policy (mirrors ci/toolchain.env; validated by ci/lib/test_toolchain.sh).
ARG HOST_CLANG_MIN_MAJOR=17
ARG HOST_CLANG_MAX_MAJOR=23
ARG HOST_LLVM_MIN_MAJOR=17
ARG HOST_LLVM_MAX_MAJOR=23
ARG HOST_WASM_LD_MIN_MAJOR=17
ARG HOST_WASM_LD_MAX_MAJOR=23
ARG HOST_NM_POLICY=llvm-nm-or-gnu-nm
ARG HOST_NM_MIN_VERSION=2.38
ARG HOST_NM_MAX_VERSION=2.46
ENV HOST_CLANG_MIN_MAJOR=${HOST_CLANG_MIN_MAJOR} \
    HOST_CLANG_MAX_MAJOR=${HOST_CLANG_MAX_MAJOR} \
    HOST_LLVM_MIN_MAJOR=${HOST_LLVM_MIN_MAJOR} \
    HOST_LLVM_MAX_MAJOR=${HOST_LLVM_MAX_MAJOR} \
    HOST_WASM_LD_MIN_MAJOR=${HOST_WASM_LD_MIN_MAJOR} \
    HOST_WASM_LD_MAX_MAJOR=${HOST_WASM_LD_MAX_MAJOR} \
    HOST_NM_POLICY=${HOST_NM_POLICY} \
    HOST_NM_MIN_VERSION=${HOST_NM_MIN_VERSION} \
    HOST_NM_MAX_VERSION=${HOST_NM_MAX_VERSION}

RUN git config --global --add safe.directory /application
WORKDIR /application
