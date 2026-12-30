#!/usr/bin/env bash
set -euo pipefail

# OpenWrt Static Musl Client + Daemon Builder & .ipk / .tar.gz Packager
# Usage:
#   ./deploy/build-openwrt.sh x86_64
#   ./deploy/build-openwrt.sh aarch64

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${NEXUSWAN_VERSION:-$(tr -d '[:space:]' < "${ROOT_DIR}/VERSION" 2>/dev/null || echo "0.1.0")}"

RAW_ARCH="${1:-$(uname -m)}"
case "${RAW_ARCH}" in
  x86_64|amd64|x64)
    ARCH_LABEL="x86_64"
    OPENWRT_ARCH="x86_64"
    RUST_TARGET="x86_64-unknown-linux-musl"
    ;;
  aarch64|arm64)
    ARCH_LABEL="aarch64"
    OPENWRT_ARCH="aarch64_generic"
    RUST_TARGET="aarch64-unknown-linux-musl"
    ;;
  *)
    echo "Unsupported OpenWrt architecture: ${RAW_ARCH} (expected x86_64 or aarch64)" >&2
    exit 1
    ;;
esac

OUT_DIR="${ROOT_DIR}/releases/openwrt-${ARCH_LABEL}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/nexuswan-openwrt.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

if command -v rustup >/dev/null 2>&1; then
  RUSTUP_BIN_DIR="$(dirname "$(rustup which rustc)")"
  export PATH="${RUSTUP_BIN_DIR}:${PATH}"
  rustup target add "${RUST_TARGET}" >/dev/null
fi

echo "==> [1/2] Compiling static musl OpenWrt binaries (${RUST_TARGET}, v${VERSION})..."
cd "${ROOT_DIR}/client/src-tauri"
cargo build --release --target "${RUST_TARGET}" -p nexuswan-daemon -p nexuswan-cli

BIN_DIR="${ROOT_DIR}/client/src-tauri/target/${RUST_TARGET}/release"
strip "${BIN_DIR}/nexuswan-daemon" "${BIN_DIR}/nexuswan"

echo "==> [2/2] Packaging OpenWrt .ipk and static .tar.gz (${OPENWRT_ARCH})..."
mkdir -p "${OUT_DIR}"

PROCD_INIT="${WORK_DIR}/nexuswan.init"
cat > "${PROCD_INIT}" <<'EOF'
#!/bin/sh /etc/rc.common
START=95
STOP=10
USE_PROCD=1

start_service() {
  procd_open_instance
  procd_set_param command /usr/sbin/nexuswan-daemon
  procd_set_param respawn 3600 5 5
  procd_set_param stdout 1
  procd_set_param stderr 1
  procd_close_instance
}
EOF
chmod 0755 "${PROCD_INIT}"

# 1) Build standard OpenWrt opkg .ipk package (tar.gz outer container)
IPK_STAGE="${WORK_DIR}/ipk_outer"
DATA_ROOT="${WORK_DIR}/data_root"
CTRL_ROOT="${WORK_DIR}/ctrl_root"
mkdir -p "${IPK_STAGE}" "${DATA_ROOT}/usr/bin" "${DATA_ROOT}/usr/sbin" "${DATA_ROOT}/etc/init.d" "${CTRL_ROOT}"

install -m 0755 "${BIN_DIR}/nexuswan" "${DATA_ROOT}/usr/bin/nexuswan"
install -m 0755 "${BIN_DIR}/nexuswan-daemon" "${DATA_ROOT}/usr/sbin/nexuswan-daemon"
install -m 0755 "${PROCD_INIT}" "${DATA_ROOT}/etc/init.d/nexuswan"

INSTALLED_BYTES=$(du -sb "${DATA_ROOT}" | awk '{print $1}')
cat > "${CTRL_ROOT}/control" <<EOF
Package: nexuswan
Version: ${VERSION}
Depends: libc, kmod-tun, ip-full, ca-bundle
Section: net
Architecture: ${OPENWRT_ARCH}
Installed-Size: ${INSTALLED_BYTES}
Maintainer: NexusWAN Project <maintainers@nexuswan.local>
Description: NexusWAN Static Mesh VPN Client, Userspace Subnet Router & Procd Daemon
EOF

cat > "${CTRL_ROOT}/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/nexuswan enable >/dev/null 2>&1 || true
/etc/init.d/nexuswan restart >/dev/null 2>&1 || true
exit 0
EOF

cat > "${CTRL_ROOT}/prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/nexuswan stop >/dev/null 2>&1 || true
/etc/init.d/nexuswan disable >/dev/null 2>&1 || true
exit 0
EOF
chmod 0755 "${CTRL_ROOT}/postinst" "${CTRL_ROOT}/prerm"

printf '2.0\n' > "${IPK_STAGE}/debian-binary"
tar --numeric-owner --owner=0 --group=0 -czf "${IPK_STAGE}/data.tar.gz" -C "${DATA_ROOT}" .
tar --numeric-owner --owner=0 --group=0 -czf "${IPK_STAGE}/control.tar.gz" -C "${CTRL_ROOT}" .

IPK_NAME="nexuswan_${VERSION}_${OPENWRT_ARCH}.ipk"
tar --numeric-owner --owner=0 --group=0 -czf "${OUT_DIR}/${IPK_NAME}" \
  -C "${IPK_STAGE}" ./debian-binary ./data.tar.gz ./control.tar.gz

# 2) Build universal static tarball for any router / embedded Linux
TAR_STAGE="${WORK_DIR}/tar_stage"
mkdir -p "${TAR_STAGE}"
install -m 0755 "${BIN_DIR}/nexuswan" "${TAR_STAGE}/nexuswan"
install -m 0755 "${BIN_DIR}/nexuswan-daemon" "${TAR_STAGE}/nexuswan-daemon"
install -m 0755 "${PROCD_INIT}" "${TAR_STAGE}/nexuswan.init"

TAR_NAME="nexuswan-openwrt-${VERSION}-${ARCH_LABEL}.tar.gz"
tar --numeric-owner --owner=0 --group=0 -czf "${OUT_DIR}/${TAR_NAME}" \
  -C "${TAR_STAGE}" nexuswan nexuswan-daemon nexuswan.init

(
  cd "${OUT_DIR}"
  sha256sum "${IPK_NAME}" "${TAR_NAME}" > SHA256SUMS
)

echo "==> Done! OpenWrt (${OPENWRT_ARCH}) artifacts written to ${OUT_DIR}:"
ls -lh "${OUT_DIR}"
