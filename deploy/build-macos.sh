#!/usr/bin/env bash
set -euo pipefail

# Reusable macOS Client + CLI + Daemon Builder & Installer Packager (.pkg + .dmg)
# Usage:
#   ./deploy/build-macos.sh x86_64     # Intel Mac (x86_64-apple-darwin)
#   ./deploy/build-macos.sh aarch64    # Apple Silicon (aarch64-apple-darwin)

ARCH_INPUT="${1:-x86_64}"
case "${ARCH_INPUT}" in
  x86_64|amd64|x64)
    ARCH_LABEL="x86_64"
    RUST_TARGET="x86_64-apple-darwin"
    ;;
  aarch64|arm64)
    ARCH_LABEL="arm64"
    RUST_TARGET="aarch64-apple-darwin"
    ;;
  *)
    echo "Unsupported macOS architecture: ${ARCH_INPUT} (expected x86_64 or arm64)" >&2
    exit 1
    ;;
esac

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${NEXUSWAN_VERSION:-$(tr -d '[:space:]' < "${ROOT_DIR}/VERSION" 2>/dev/null || echo "0.1.0")}"
APP_NAME="NexusWAN"
BUNDLE_ID="io.nexuswan.client"
OUT_DIR="${ROOT_DIR}/releases/macos-${ARCH_LABEL}"

# Prefer rustup-managed toolchain over standalone Homebrew rustc so cross-targets work
if command -v rustup >/dev/null 2>&1; then
  RUSTUP_BIN_DIR="$(dirname "$(rustup which rustc)")"
  export PATH="${RUSTUP_BIN_DIR}:${PATH}"
  rustup target add "${RUST_TARGET}" >/dev/null
fi

export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"

echo "==> [1/4] Building @nexuswan/client frontend bundle..."
cd "${ROOT_DIR}"
pnpm run build:client

echo "==> [2/4] Compiling Rust binaries (${RUST_TARGET}, macOS >= ${MACOSX_DEPLOYMENT_TARGET})..."
cd "${ROOT_DIR}/client/src-tauri"
cargo build --release --target "${RUST_TARGET}" -p nexuswan-client --features custom-protocol
cargo build --release --target "${RUST_TARGET}" -p nexuswan-daemon -p nexuswan-cli

BIN_DIR="${ROOT_DIR}/client/src-tauri/target/${RUST_TARGET}/release"

# Verify the compiled Vite JS bundle is embedded in nexuswan-client (prevents blank white screen)
JS_BUNDLE_NAME="$(basename "${ROOT_DIR}"/client/dist/assets/index-*.js)"
if ! grep -a -F -q "${JS_BUNDLE_NAME}" "${BIN_DIR}/nexuswan-client"; then
  echo "ERROR: Embedded frontend bundle (${JS_BUNDLE_NAME}) not found in nexuswan-client binary!" >&2
  exit 1
fi
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/nexuswan-macos-pkg.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

mkdir -p "${OUT_DIR}"

echo "==> [3/4] Assembling & signing ${APP_NAME}.app bundle..."
ICONSET_DIR="${WORK_DIR}/AppIcon.iconset"
SRC_ICON="${ROOT_DIR}/client/src-tauri/icons/icon.png"
mkdir -p "${ICONSET_DIR}"

for sz in 16 32 128 256 512; do
  sips -z "${sz}" "${sz}" "${SRC_ICON}" --out "${ICONSET_DIR}/icon_${sz}x${sz}.png" >/dev/null
  sz2=$((sz * 2))
  sips -z "${sz2}" "${sz2}" "${SRC_ICON}" --out "${ICONSET_DIR}/icon_${sz}x${sz}@2x.png" >/dev/null
done
ICNS_PATH="${WORK_DIR}/AppIcon.icns"
iconutil -c icns "${ICONSET_DIR}" -o "${ICNS_PATH}"

APP_BUNDLE="${WORK_DIR}/app_stage/${APP_NAME}.app"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources"

install -m 0755 "${BIN_DIR}/nexuswan-client" "${APP_BUNDLE}/Contents/MacOS/nexuswan-client"
install -m 0755 "${BIN_DIR}/nexuswan-daemon" "${APP_BUNDLE}/Contents/MacOS/nexuswan-daemon"
install -m 0755 "${BIN_DIR}/nexuswan" "${APP_BUNDLE}/Contents/MacOS/nexuswan"
strip -x \
  "${APP_BUNDLE}/Contents/MacOS/nexuswan-client" \
  "${APP_BUNDLE}/Contents/MacOS/nexuswan-daemon" \
  "${APP_BUNDLE}/Contents/MacOS/nexuswan"

install -m 0644 "${ICNS_PATH}" "${APP_BUNDLE}/Contents/Resources/AppIcon.icns"

cat > "${APP_BUNDLE}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>zh_CN</string>
  <key>CFBundleDisplayName</key>
  <string>${APP_NAME}</string>
  <key>CFBundleExecutable</key>
  <string>nexuswan-client</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>${BUNDLE_ID}</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>${APP_NAME}</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key>
  <string>${MACOSX_DEPLOYMENT_TARGET}</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSSupportsAutomaticGraphicsSwitching</key>
  <true/>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsArbitraryLoads</key>
    <true/>
  </dict>
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleURLName</key>
      <string>io.nexuswan.enroll</string>
      <key>CFBundleURLSchemes</key>
      <array>
        <string>nexuswan</string>
      </array>
    </dict>
  </array>
</dict>
</plist>
EOF

# Ad-hoc codesign inner Mach-O binaries first, then outer .app bundle
codesign --force --sign - "${APP_BUNDLE}/Contents/MacOS/nexuswan-daemon"
codesign --force --sign - "${APP_BUNDLE}/Contents/MacOS/nexuswan"
codesign --force --sign - "${APP_BUNDLE}/Contents/MacOS/nexuswan-client"
codesign --force --deep --sign - "${APP_BUNDLE}"

echo "==> [4/4] Building macOS .pkg installer, .dmg disk image & CLI tarball..."

# 1) Native macOS .pkg Installer (/Applications/NexusWAN.app + /usr/local/bin/nexuswan + LaunchDaemon)
PKG_ROOT="${WORK_DIR}/pkg_root"
PKG_SCRIPTS="${WORK_DIR}/pkg_scripts"
mkdir -p \
  "${PKG_ROOT}/Applications" \
  "${PKG_ROOT}/usr/local/bin" \
  "${PKG_ROOT}/usr/local/libexec" \
  "${PKG_SCRIPTS}"

ditto "${APP_BUNDLE}" "${PKG_ROOT}/Applications/${APP_NAME}.app"
install -m 0755 "${APP_BUNDLE}/Contents/MacOS/nexuswan" "${PKG_ROOT}/usr/local/bin/nexuswan"
install -m 0755 "${APP_BUNDLE}/Contents/MacOS/nexuswan-daemon" "${PKG_ROOT}/usr/local/libexec/nexuswan-daemon"
codesign --force --sign - "${PKG_ROOT}/usr/local/bin/nexuswan"
codesign --force --sign - "${PKG_ROOT}/usr/local/libexec/nexuswan-daemon"

cat > "${PKG_SCRIPTS}/postinstall" <<'EOF'
#!/bin/sh
set -e
if [ -x /usr/local/libexec/nexuswan-daemon ]; then
  /usr/local/libexec/nexuswan-daemon --install-service >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 0755 "${PKG_SCRIPTS}/postinstall"

COMPONENT_PKG="${WORK_DIR}/nexuswan-component.pkg"
FINAL_PKG_NAME="${APP_NAME}-${VERSION}-macos-${ARCH_LABEL}.pkg"
rm -f "${OUT_DIR}/${FINAL_PKG_NAME}"

pkgbuild \
  --root "${PKG_ROOT}" \
  --scripts "${PKG_SCRIPTS}" \
  --identifier "${BUNDLE_ID}.pkg" \
  --version "${VERSION}" \
  --install-location "/" \
  "${COMPONENT_PKG}" >/dev/null

productbuild \
  --package "${COMPONENT_PKG}" \
  "${OUT_DIR}/${FINAL_PKG_NAME}" >/dev/null

# 2) Standard macOS .dmg Drag-and-Drop Disk Image
DMG_STAGE="${WORK_DIR}/dmg_stage"
mkdir -p "${DMG_STAGE}"
ditto "${APP_BUNDLE}" "${DMG_STAGE}/${APP_NAME}.app"
ln -s /Applications "${DMG_STAGE}/Applications"

FINAL_DMG_NAME="${APP_NAME}-${VERSION}-macos-${ARCH_LABEL}.dmg"
rm -f "${OUT_DIR}/${FINAL_DMG_NAME}"

hdiutil create \
  -volname "${APP_NAME}" \
  -srcfolder "${DMG_STAGE}" \
  -ov \
  -format UDZO \
  "${OUT_DIR}/${FINAL_DMG_NAME}" >/dev/null

# 3) Headless macOS CLI + Daemon Tarball
CLI_STAGE="${WORK_DIR}/cli_stage"
mkdir -p "${CLI_STAGE}"
install -m 0755 "${PKG_ROOT}/usr/local/bin/nexuswan" "${CLI_STAGE}/nexuswan"
install -m 0755 "${PKG_ROOT}/usr/local/libexec/nexuswan-daemon" "${CLI_STAGE}/nexuswan-daemon"
FINAL_TAR_NAME="nexuswan-cli-${VERSION}-macos-${ARCH_LABEL}.tar.gz"
tar -czf "${OUT_DIR}/${FINAL_TAR_NAME}" -C "${CLI_STAGE}" nexuswan nexuswan-daemon

(
  cd "${OUT_DIR}"
  shasum -a 256 "${FINAL_PKG_NAME}" "${FINAL_DMG_NAME}" "${FINAL_TAR_NAME}" > SHA256SUMS
)

echo "==> Done! Artifacts written to ${OUT_DIR}:"
ls -lh "${OUT_DIR}"
