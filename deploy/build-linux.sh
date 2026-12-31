#!/usr/bin/env bash
set -euo pipefail

# Native Debian / Ubuntu (.deb + .tar.gz) Packager for x64 (amd64) and ARM64 (arm64)
# Usage:
#   ./deploy/build-linux.sh amd64
#   ./deploy/build-linux.sh arm64

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${NEXUSWAN_VERSION:-$(tr -d '[:space:]' < "${ROOT_DIR}/VERSION" 2>/dev/null || echo "0.1.0")}"

RAW_ARCH="${1:-$(dpkg --print-architecture 2>/dev/null || uname -m)}"
case "${RAW_ARCH}" in
  amd64|x86_64|x64)
    ARCH="amd64"
    RUST_TARGET="x86_64-unknown-linux-gnu"
    ;;
  arm64|aarch64)
    ARCH="arm64"
    RUST_TARGET="aarch64-unknown-linux-gnu"
    ;;
  *)
    echo "Unsupported Linux architecture: ${RAW_ARCH} (expected amd64 or arm64)" >&2
    exit 1
    ;;
esac

OUT_DIR="${ROOT_DIR}/releases/linux-${ARCH}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/nexuswan-linux-deb.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

if command -v rustup >/dev/null 2>&1; then
  RUSTUP_BIN_DIR="$(dirname "$(rustup which rustc)")"
  export PATH="${RUSTUP_BIN_DIR}:${PATH}"
  rustup target add "${RUST_TARGET}" >/dev/null
fi

echo "==> [1/3] Building @nexuswan/client frontend bundle (v${VERSION})..."
cd "${ROOT_DIR}"
pnpm run build:client

echo "==> [2/3] Compiling Linux binaries (${RUST_TARGET})..."
cd "${ROOT_DIR}/client/src-tauri"
cargo build --release --target "${RUST_TARGET}" -p nexuswan-client --features custom-protocol
cargo build --release --target "${RUST_TARGET}" -p nexuswan-daemon -p nexuswan-cli

BIN_DIR="${ROOT_DIR}/client/src-tauri/target/${RUST_TARGET}/release"
JS_BUNDLE_NAME="$(basename "${ROOT_DIR}"/client/dist/assets/index-*.js)"
if ! grep -a -F -q "${JS_BUNDLE_NAME}" "${BIN_DIR}/nexuswan-client"; then
  echo "ERROR: Embedded frontend bundle (${JS_BUNDLE_NAME}) not found in nexuswan-client binary!" >&2
  exit 1
fi
strip "${BIN_DIR}/nexuswan-client" "${BIN_DIR}/nexuswan-daemon" "${BIN_DIR}/nexuswan"

echo "==> [3/3] Packaging Debian/Ubuntu .deb installers & tarballs (${ARCH})..."
mkdir -p "${OUT_DIR}"

UNIT_FILE="${WORK_DIR}/nexuswan-daemon.service"
cat > "${UNIT_FILE}" <<'EOF'
[Unit]
Description=NexusWAN Privileged WireGuard Network Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/nexuswan-daemon
Restart=always
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

# 1) Headless CLI Server Edition (`nexuswan-cli_<ver>_<arch>.deb`)
CLI_ROOT="${WORK_DIR}/debroot-cli"
mkdir -p "${CLI_ROOT}/DEBIAN" "${CLI_ROOT}/usr/bin" "${CLI_ROOT}/usr/local/sbin" "${CLI_ROOT}/lib/systemd/system"
install -m 0755 "${BIN_DIR}/nexuswan" "${CLI_ROOT}/usr/bin/nexuswan"
install -m 0755 "${BIN_DIR}/nexuswan-daemon" "${CLI_ROOT}/usr/local/sbin/nexuswan-daemon"
install -m 0644 "${UNIT_FILE}" "${CLI_ROOT}/lib/systemd/system/nexuswan-daemon.service"

CLI_KB=$(du -sk "${CLI_ROOT}/usr" "${CLI_ROOT}/lib" | awk '{s+=$1} END {print s}')
cat > "${CLI_ROOT}/DEBIAN/control" <<EOF
Package: nexuswan-cli
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${CLI_KB}
Depends: libc6, libgcc-s1, iproute2
Conflicts: nexuswan-client
Maintainer: NexusWAN Project <maintainers@nexuswan.local>
Description: NexusWAN Headless CLI Client and Autonomous WireGuard Daemon
 Zero-GUI command-line mesh client for headless Debian/Ubuntu servers.
EOF

cat > "${CLI_ROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable nexuswan-daemon.service >/dev/null 2>&1 || true
  systemctl restart nexuswan-daemon.service >/dev/null 2>&1 || true
fi
exit 0
EOF

cat > "${CLI_ROOT}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now nexuswan-daemon.service >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 0755 "${CLI_ROOT}/DEBIAN/postinst" "${CLI_ROOT}/DEBIAN/prerm"

CLI_DEB="nexuswan-cli_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "${CLI_ROOT}" "${OUT_DIR}/${CLI_DEB}"

# 2) Desktop GUI + CLI Edition (`nexuswan-client_<ver>_<arch>.deb`)
GUI_ROOT="${WORK_DIR}/debroot-gui"
mkdir -p \
  "${GUI_ROOT}/DEBIAN" \
  "${GUI_ROOT}/usr/bin" \
  "${GUI_ROOT}/usr/local/sbin" \
  "${GUI_ROOT}/lib/systemd/system" \
  "${GUI_ROOT}/usr/share/applications" \
  "${GUI_ROOT}/usr/share/icons/hicolor/32x32/apps" \
  "${GUI_ROOT}/usr/share/icons/hicolor/128x128/apps" \
  "${GUI_ROOT}/usr/share/icons/hicolor/256x256/apps"

install -m 0755 "${BIN_DIR}/nexuswan-client" "${GUI_ROOT}/usr/bin/nexuswan-client"
install -m 0755 "${BIN_DIR}/nexuswan" "${GUI_ROOT}/usr/bin/nexuswan"
install -m 0755 "${BIN_DIR}/nexuswan-daemon" "${GUI_ROOT}/usr/local/sbin/nexuswan-daemon"
install -m 0644 "${UNIT_FILE}" "${GUI_ROOT}/lib/systemd/system/nexuswan-daemon.service"
install -m 0644 "${ROOT_DIR}/client/src-tauri/icons/32x32.png" "${GUI_ROOT}/usr/share/icons/hicolor/32x32/apps/nexuswan-client.png"
install -m 0644 "${ROOT_DIR}/client/src-tauri/icons/128x128.png" "${GUI_ROOT}/usr/share/icons/hicolor/128x128/apps/nexuswan-client.png"
install -m 0644 "${ROOT_DIR}/client/src-tauri/icons/128x128@2x.png" "${GUI_ROOT}/usr/share/icons/hicolor/256x256/apps/nexuswan-client.png"

cat > "${GUI_ROOT}/usr/share/applications/nexuswan-client.desktop" <<'EOF'
[Desktop Entry]
Name=NexusWAN
Comment=NexusWAN Mesh & WireGuard Client
Exec=/usr/bin/nexuswan-client %u
Icon=nexuswan-client
Terminal=false
Type=Application
Categories=Network;VPN;
MimeType=x-scheme-handler/nexuswan;
StartupWMClass=nexuswan-client
EOF

GUI_KB=$(du -sk "${GUI_ROOT}/usr" "${GUI_ROOT}/lib" | awk '{s+=$1} END {print s}')
cat > "${GUI_ROOT}/DEBIAN/control" <<EOF
Package: nexuswan-client
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${GUI_KB}
Depends: libc6, libgcc-s1, libgtk-3-0t64 | libgtk-3-0, libwebkit2gtk-4.1-0, libayatana-appindicator3-1 | libappindicator3-1, iproute2
Replaces: nexuswan-cli
Conflicts: nexuswan-cli
Maintainer: NexusWAN Project <maintainers@nexuswan.local>
Description: NexusWAN Desktop GUI + CLI Client and WireGuard Daemon
 Cross-platform desktop client, CLI tool, and systemd daemon.
EOF

cat > "${GUI_ROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable nexuswan-daemon.service >/dev/null 2>&1 || true
  systemctl restart nexuswan-daemon.service >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
exit 0
EOF
cp "${CLI_ROOT}/DEBIAN/prerm" "${GUI_ROOT}/DEBIAN/prerm"
chmod 0755 "${GUI_ROOT}/DEBIAN/postinst" "${GUI_ROOT}/DEBIAN/prerm"

GUI_DEB="nexuswan-client_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "${GUI_ROOT}" "${OUT_DIR}/${GUI_DEB}"

# 3) Standalone Tarballs & SHA256SUMS
CLI_TAR="nexuswan-cli-${VERSION}-linux-${ARCH}.tar.gz"
GUI_TAR="nexuswan-client-${VERSION}-linux-${ARCH}.tar.gz"
tar -czf "${OUT_DIR}/${CLI_TAR}" -C "${BIN_DIR}" nexuswan nexuswan-daemon
tar -czf "${OUT_DIR}/${GUI_TAR}" -C "${BIN_DIR}" nexuswan-client nexuswan nexuswan-daemon

(
  cd "${OUT_DIR}"
  sha256sum "${CLI_DEB}" "${GUI_DEB}" "${CLI_TAR}" "${GUI_TAR}" > SHA256SUMS
)

echo "==> Done! Linux (${ARCH}) packages written to ${OUT_DIR}:"
ls -lh "${OUT_DIR}"
