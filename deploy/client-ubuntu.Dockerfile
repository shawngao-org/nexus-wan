# ==============================================================================
# Stage 1: Build @nexuswan/client React Frontend Bundle
# ==============================================================================
FROM --platform=$BUILDPLATFORM node:20-alpine AS frontend-builder

ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable

WORKDIR /src
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml* tsconfig.base.json ./
COPY packages/shared/package.json ./packages/shared/package.json
COPY packages/ui/package.json ./packages/ui/package.json
COPY panel/package.json ./panel/package.json
COPY client/package.json ./client/package.json
COPY mobile/package.json ./mobile/package.json

RUN pnpm install --filter @nexuswan/shared --filter @nexuswan/ui --filter @nexuswan/client

COPY packages/shared ./packages/shared
COPY packages/ui ./packages/ui
COPY client/index.html client/tsconfig.json client/vite.config.ts ./client/
COPY client/src ./client/src

RUN pnpm run build:client

# ==============================================================================
# Stage 2: Compile Tauri Desktop Client + Headless CLI + Daemon on Ubuntu 24.04 amd64
# ==============================================================================
FROM ubuntu:24.04 AS ubuntu-builder

ARG USE_CN_MIRROR=false
ENV DEBIAN_FRONTEND=noninteractive
ENV PATH="/root/.cargo/bin:${PATH}"

RUN if [ "${USE_CN_MIRROR}" = "true" ]; then \
      sed -i 's|http://archive.ubuntu.com/ubuntu/|http://mirrors.tuna.tsinghua.edu.cn/ubuntu/|g; s|http://security.ubuntu.com/ubuntu/|http://mirrors.tuna.tsinghua.edu.cn/ubuntu/|g; s|http://ports.ubuntu.com/ubuntu-ports/|http://mirrors.tuna.tsinghua.edu.cn/ubuntu-ports/|g' /etc/apt/sources.list.d/ubuntu.sources; \
    fi && \
    env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy \
      apt-get -o Acquire::Retries=3 update && \
    env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy \
      apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
        ca-certificates \
        curl \
        build-essential \
        pkg-config \
        libssl-dev \
        libglib2.0-dev \
        libgtk-3-dev \
        libwebkit2gtk-4.1-dev \
        libayatana-appindicator3-dev \
        librsvg2-dev \
        patchelf \
        dpkg-dev \
        file && \
    rm -rf /var/lib/apt/lists/*

RUN if [ "${USE_CN_MIRROR}" = "true" ]; then \
      export RUSTUP_DIST_SERVER="https://rsproxy.cn" RUSTUP_UPDATE_ROOT="https://rsproxy.cn/rustup"; \
      env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy \
        sh -c 'curl --proto "=https" --tlsv1.2 -sSf https://rsproxy.cn/rustup-init.sh | sh -s -- -y --profile minimal --default-toolchain stable' && \
      mkdir -p /root/.cargo && \
      printf '%s\n' \
        '[source.crates-io]' \
        'replace-with = "rsproxy-sparse"' \
        '[source.rsproxy-sparse]' \
        'registry = "sparse+https://rsproxy.cn/index/"' \
        '[net]' \
        'git-fetch-with-cli = true' \
        > /root/.cargo/config.toml; \
    else \
      curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable; \
    fi

WORKDIR /build/client
COPY --from=frontend-builder /src/client/dist ./dist
COPY VERSION /build/VERSION
COPY client/src-tauri ./src-tauri

WORKDIR /build/client/src-tauri
RUN env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy \
      cargo build --release -p nexuswan-client --features custom-protocol && \
    env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy \
      cargo build --release -p nexuswan-daemon -p nexuswan-cli && \
    JS_BUNDLE_NAME="$(basename /build/client/dist/assets/index-*.js)" && \
    if ! grep -a -F -q "${JS_BUNDLE_NAME}" target/release/nexuswan-client; then \
      echo "ERROR: Embedded frontend bundle (${JS_BUNDLE_NAME}) not found in nexuswan-client!" >&2; exit 1; \
    fi && \
    strip target/release/nexuswan-client target/release/nexuswan-daemon target/release/nexuswan

# Package BOTH:
#   1) Headless CLI Server .deb (`nexuswan-cli_0.1.0_amd64.deb` — ZERO X11/GTK/WebKit dependencies!)
#   2) Full Desktop GUI + CLI .deb (`nexuswan-client_0.1.0_amd64.deb`)
ARG VERSION=""
RUN set -eux; \
    VERSION="${VERSION:-$(tr -d '[:space:]' < /build/VERSION)}"; \
    ARCH="$(dpkg --print-architecture)"; \
    OUT_DIR="/artifacts"; \
    mkdir -p "${OUT_DIR}"; \
    \
    # --- Shared systemd service unit & maintainer scripts ---
    UNIT_FILE="/tmp/nexuswan-daemon.service"; \
    printf '%s\n' \
      '[Unit]' \
      'Description=NexusWAN Privileged WireGuard Network Daemon' \
      'After=network-online.target' \
      'Wants=network-online.target' \
      '' \
      '[Service]' \
      'Type=simple' \
      'ExecStart=/usr/local/sbin/nexuswan-daemon' \
      'Restart=always' \
      'RestartSec=2' \
      'LimitNOFILE=65536' \
      '' \
      '[Install]' \
      'WantedBy=multi-user.target' \
      > "${UNIT_FILE}"; \
    \
    # ==========================================================
    # Package 1: Headless CLI Edition (`nexuswan-cli`)
    # ==========================================================
    CLI_ROOT="/tmp/debroot-cli"; \
    mkdir -p \
      "${CLI_ROOT}/DEBIAN" \
      "${CLI_ROOT}/usr/bin" \
      "${CLI_ROOT}/usr/local/sbin" \
      "${CLI_ROOT}/lib/systemd/system"; \
    install -m 0755 target/release/nexuswan "${CLI_ROOT}/usr/bin/nexuswan"; \
    install -m 0755 target/release/nexuswan-daemon "${CLI_ROOT}/usr/local/sbin/nexuswan-daemon"; \
    install -m 0644 "${UNIT_FILE}" "${CLI_ROOT}/lib/systemd/system/nexuswan-daemon.service"; \
    \
    CLI_KB=$(du -sk "${CLI_ROOT}/usr" "${CLI_ROOT}/lib" | awk '{s+=$1} END {print s}'); \
    printf '%s\n' \
      'Package: nexuswan-cli' \
      "Version: ${VERSION}" \
      'Section: net' \
      'Priority: optional' \
      "Architecture: ${ARCH}" \
      "Installed-Size: ${CLI_KB}" \
      'Depends: libc6, libgcc-s1, iproute2' \
      'Conflicts: nexuswan-client' \
      'Maintainer: NexusWAN Project <maintainers@nexuswan.local>' \
      'Description: NexusWAN Headless CLI Client and Autonomous WireGuard Daemon' \
      ' Zero-GUI command-line mesh client for headless Ubuntu/Debian servers,' \
      ' featuring boot auto-connect and 60s zero-downtime route hot-sync.' \
      > "${CLI_ROOT}/DEBIAN/control"; \
    \
    printf '%s\n' \
      '#!/bin/sh' \
      'set -e' \
      'if [ "$1" = "configure" ] && command -v systemctl >/dev/null 2>&1; then' \
      '  systemctl daemon-reload >/dev/null 2>&1 || true' \
      '  systemctl enable nexuswan-daemon.service >/dev/null 2>&1 || true' \
      '  systemctl restart nexuswan-daemon.service >/dev/null 2>&1 || true' \
      'fi' \
      'exit 0' \
      > "${CLI_ROOT}/DEBIAN/postinst"; \
    printf '%s\n' \
      '#!/bin/sh' \
      'set -e' \
      'if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1; then' \
      '  systemctl disable --now nexuswan-daemon.service >/dev/null 2>&1 || true' \
      'fi' \
      'exit 0' \
      > "${CLI_ROOT}/DEBIAN/prerm"; \
    chmod 0755 "${CLI_ROOT}/DEBIAN/postinst" "${CLI_ROOT}/DEBIAN/prerm"; \
    CLI_DEB="nexuswan-cli_${VERSION}_${ARCH}.deb"; \
    dpkg-deb --build --root-owner-group "${CLI_ROOT}" "${OUT_DIR}/${CLI_DEB}"; \
    \
    # ==========================================================
    # Package 2: Desktop GUI + CLI Edition (`nexuswan-client`)
    # ==========================================================
    GUI_ROOT="/tmp/debroot-gui"; \
    mkdir -p \
      "${GUI_ROOT}/DEBIAN" \
      "${GUI_ROOT}/usr/bin" \
      "${GUI_ROOT}/usr/local/sbin" \
      "${GUI_ROOT}/lib/systemd/system" \
      "${GUI_ROOT}/usr/share/applications" \
      "${GUI_ROOT}/usr/share/icons/hicolor/32x32/apps" \
      "${GUI_ROOT}/usr/share/icons/hicolor/128x128/apps" \
      "${GUI_ROOT}/usr/share/icons/hicolor/256x256/apps"; \
    install -m 0755 target/release/nexuswan-client "${GUI_ROOT}/usr/bin/nexuswan-client"; \
    install -m 0755 target/release/nexuswan "${GUI_ROOT}/usr/bin/nexuswan"; \
    install -m 0755 target/release/nexuswan-daemon "${GUI_ROOT}/usr/local/sbin/nexuswan-daemon"; \
    install -m 0644 "${UNIT_FILE}" "${GUI_ROOT}/lib/systemd/system/nexuswan-daemon.service"; \
    install -m 0644 icons/32x32.png "${GUI_ROOT}/usr/share/icons/hicolor/32x32/apps/nexuswan-client.png"; \
    install -m 0644 icons/128x128.png "${GUI_ROOT}/usr/share/icons/hicolor/128x128/apps/nexuswan-client.png"; \
    install -m 0644 icons/128x128@2x.png "${GUI_ROOT}/usr/share/icons/hicolor/256x256/apps/nexuswan-client.png"; \
    \
    printf '%s\n' \
      '[Desktop Entry]' \
      'Name=NexusWAN' \
      'Comment=NexusWAN Mesh & WireGuard Client' \
      'Exec=/usr/bin/nexuswan-client %u' \
      'Icon=nexuswan-client' \
      'Terminal=false' \
      'Type=Application' \
      'Categories=Network;VPN;' \
      'MimeType=x-scheme-handler/nexuswan;' \
      'StartupWMClass=nexuswan-client' \
      > "${GUI_ROOT}/usr/share/applications/nexuswan-client.desktop"; \
    \
    GUI_KB=$(du -sk "${GUI_ROOT}/usr" "${GUI_ROOT}/lib" | awk '{s+=$1} END {print s}'); \
    printf '%s\n' \
      'Package: nexuswan-client' \
      "Version: ${VERSION}" \
      'Section: net' \
      'Priority: optional' \
      "Architecture: ${ARCH}" \
      "Installed-Size: ${GUI_KB}" \
      'Depends: libc6, libgcc-s1, libgtk-3-0t64 | libgtk-3-0, libwebkit2gtk-4.1-0, libayatana-appindicator3-1 | libappindicator3-1, iproute2' \
      'Replaces: nexuswan-cli' \
      'Conflicts: nexuswan-cli' \
      'Maintainer: NexusWAN Project <maintainers@nexuswan.local>' \
      'Description: NexusWAN Desktop GUI + CLI Client and WireGuard Daemon' \
      ' Cross-platform Tauri v2 desktop client, CLI tool, and systemd daemon.' \
      > "${GUI_ROOT}/DEBIAN/control"; \
    \
    printf '%s\n' \
      '#!/bin/sh' \
      'set -e' \
      'if [ "$1" = "configure" ] && command -v systemctl >/dev/null 2>&1; then' \
      '  systemctl daemon-reload >/dev/null 2>&1 || true' \
      '  systemctl enable nexuswan-daemon.service >/dev/null 2>&1 || true' \
      '  systemctl restart nexuswan-daemon.service >/dev/null 2>&1 || true' \
      'fi' \
      'if command -v update-desktop-database >/dev/null 2>&1; then' \
      '  update-desktop-database -q /usr/share/applications || true' \
      'fi' \
      'exit 0' \
      > "${GUI_ROOT}/DEBIAN/postinst"; \
    cp "${CLI_ROOT}/DEBIAN/prerm" "${GUI_ROOT}/DEBIAN/prerm"; \
    chmod 0755 "${GUI_ROOT}/DEBIAN/postinst" "${GUI_ROOT}/DEBIAN/prerm"; \
    GUI_DEB="nexuswan-client_${VERSION}_${ARCH}.deb"; \
    dpkg-deb --build --root-owner-group "${GUI_ROOT}" "${OUT_DIR}/${GUI_DEB}"; \
    \
    # ==========================================================
    # Raw Binaries, Tarballs & SHA256SUMS
    # ==========================================================
    install -m 0755 target/release/nexuswan "${OUT_DIR}/nexuswan"; \
    install -m 0755 target/release/nexuswan-client "${OUT_DIR}/nexuswan-client"; \
    install -m 0755 target/release/nexuswan-daemon "${OUT_DIR}/nexuswan-daemon"; \
    tar -czf "${OUT_DIR}/nexuswan-cli-${VERSION}-linux-${ARCH}.tar.gz" \
      -C "${OUT_DIR}" nexuswan nexuswan-daemon; \
    tar -czf "${OUT_DIR}/nexuswan-client-${VERSION}-linux-${ARCH}.tar.gz" \
      -C "${OUT_DIR}" nexuswan-client nexuswan nexuswan-daemon; \
    (cd "${OUT_DIR}" && sha256sum \
      "${CLI_DEB}" \
      "${GUI_DEB}" \
      "nexuswan-cli-${VERSION}-linux-${ARCH}.tar.gz" \
      "nexuswan-client-${VERSION}-linux-${ARCH}.tar.gz" \
      nexuswan nexuswan-client nexuswan-daemon > SHA256SUMS)

# ==============================================================================
# Stage 3: Pure Artifact Export Stage (`docker build --output`)
# ==============================================================================
FROM scratch AS artifacts
COPY --from=ubuntu-builder /artifacts/ /
