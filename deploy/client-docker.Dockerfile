# ==============================================================================
# NexusWAN Containerized Headless Mesh Client & Userspace Subnet Router
# Supports linux/amd64 & linux/arm64, both `--network host` and bridge mode
# ==============================================================================
FROM ubuntu:24.04 AS builder

ARG USE_CN_MIRROR=false
ENV DEBIAN_FRONTEND=noninteractive
ENV PATH="/root/.cargo/bin:${PATH}"

RUN if [ "${USE_CN_MIRROR}" = "true" ]; then \
      sed -i 's|http://archive.ubuntu.com/ubuntu/|http://mirrors.tuna.tsinghua.edu.cn/ubuntu/|g; s|http://security.ubuntu.com/ubuntu/|http://mirrors.tuna.tsinghua.edu.cn/ubuntu/|g; s|http://ports.ubuntu.com/ubuntu-ports/|http://mirrors.tuna.tsinghua.edu.cn/ubuntu-ports/|g' /etc/apt/sources.list.d/ubuntu.sources; \
    fi && \
    apt-get -o Acquire::Retries=3 update && \
    apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
      ca-certificates curl build-essential pkg-config && \
    rm -rf /var/lib/apt/lists/*

RUN if [ "${USE_CN_MIRROR}" = "true" ]; then \
      export RUSTUP_DIST_SERVER="https://rsproxy.cn" RUSTUP_UPDATE_ROOT="https://rsproxy.cn/rustup"; \
      curl --proto "=https" --tlsv1.2 -sSf https://rsproxy.cn/rustup-init.sh | sh -s -- -y --profile minimal --default-toolchain stable && \
      mkdir -p /root/.cargo && \
      printf '%s\n' \
        '[source.crates-io]' \
        'replace-with = "rsproxy-sparse"' \
        '[source.rsproxy-sparse]' \
        'registry = "sparse+https://rsproxy.cn/index/"' \
        > /root/.cargo/config.toml; \
    else \
      curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable; \
    fi

WORKDIR /build/client/src-tauri
COPY client/src-tauri ./
RUN cargo build --release -p nexuswan-daemon -p nexuswan-cli && \
    strip target/release/nexuswan-daemon target/release/nexuswan

FROM ubuntu:24.04

ARG USE_CN_MIRROR=false
ENV DEBIAN_FRONTEND=noninteractive

RUN if [ "${USE_CN_MIRROR}" = "true" ]; then \
      sed -i 's|http://archive.ubuntu.com/ubuntu/|http://mirrors.tuna.tsinghua.edu.cn/ubuntu/|g; s|http://security.ubuntu.com/ubuntu/|http://mirrors.tuna.tsinghua.edu.cn/ubuntu/|g; s|http://ports.ubuntu.com/ubuntu-ports/|http://mirrors.tuna.tsinghua.edu.cn/ubuntu-ports/|g' /etc/apt/sources.list.d/ubuntu.sources; \
    fi && \
    apt-get -o Acquire::Retries=3 update && \
    apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
      ca-certificates iproute2 iputils-ping && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/client/src-tauri/target/release/nexuswan /usr/bin/nexuswan
COPY --from=builder /build/client/src-tauri/target/release/nexuswan-daemon /usr/local/sbin/nexuswan-daemon
COPY deploy/client-docker-entrypoint.sh /usr/local/bin/client-entrypoint.sh
RUN chmod 0755 /usr/bin/nexuswan /usr/local/sbin/nexuswan-daemon /usr/local/bin/client-entrypoint.sh

VOLUME ["/var/lib/nexuswan"]
ENTRYPOINT ["/usr/local/bin/client-entrypoint.sh"]
