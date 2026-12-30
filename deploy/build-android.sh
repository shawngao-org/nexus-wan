#!/usr/bin/env bash
set -euo pipefail

# Reusable NexusWAN Android React Native + Rust WireGuard JNI Release Builder

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${NEXUSWAN_VERSION:-$(tr -d '[:space:]' < "${ROOT_DIR}/VERSION" 2>/dev/null || echo "0.1.0")}"
OUT_DIR="${ROOT_DIR}/releases/android"
APK_NAME="NexusWAN-${VERSION}-android.apk"

export ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
if [ ! -d "${ANDROID_HOME}" ]; then
  echo "ANDROID_HOME not found at ${ANDROID_HOME}" >&2
  exit 1
fi
export ANDROID_SDK_ROOT="${ANDROID_HOME}"

NDK_VERSION="27.1.12297006"
NDK_DIR="${ANDROID_HOME}/ndk/${NDK_VERSION}"
if [ ! -d "${NDK_DIR}" ]; then
  NDK_DIR="$(ls -1d "${ANDROID_HOME}"/ndk/* 2>/dev/null | sort -V | tail -n1)"
fi

HOST_PREBUILT="$(ls -1d "${NDK_DIR}"/toolchains/llvm/prebuilt/* | head -n1)"
NDK_BIN="${HOST_PREBUILT}/bin"

if command -v rustup >/dev/null 2>&1; then
  RUSTUP_BIN_DIR="$(dirname "$(rustup which rustc)")"
  export PATH="${RUSTUP_BIN_DIR}:${PATH}"
  rustup target add aarch64-linux-android x86_64-linux-android >/dev/null
fi

echo "==> [1/4] Type-checking @nexuswan/shared and @nexuswan/mobile..."
cd "${ROOT_DIR}"
pnpm --filter @nexuswan/shared typecheck
pnpm --filter @nexuswan/mobile typecheck

echo "==> [2/4] Cross-compiling Rust WireGuard JNI engine (arm64-v8a & x86_64, 16KB page aligned)..."
export CC_aarch64_linux_android="${NDK_BIN}/aarch64-linux-android24-clang"
export AR_aarch64_linux_android="${NDK_BIN}/llvm-ar"
export CC_x86_64_linux_android="${NDK_BIN}/x86_64-linux-android24-clang"
export AR_x86_64_linux_android="${NDK_BIN}/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${NDK_BIN}/aarch64-linux-android24-clang"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="${NDK_BIN}/x86_64-linux-android24-clang"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"

cd "${ROOT_DIR}/client/src-tauri"
cargo build --release -p nexuswan-android-jni --target aarch64-linux-android
cargo build --release -p nexuswan-android-jni --target x86_64-linux-android

JNI_DIR="${ROOT_DIR}/mobile/android/app/src/main/jniLibs"
mkdir -p "${JNI_DIR}/arm64-v8a" "${JNI_DIR}/x86_64"
cp target/aarch64-linux-android/release/libnexuswan_android.so "${JNI_DIR}/arm64-v8a/libnexuswan_android.so"
cp target/x86_64-linux-android/release/libnexuswan_android.so "${JNI_DIR}/x86_64/libnexuswan_android.so"
"${NDK_BIN}/llvm-strip" --strip-unneeded \
  "${JNI_DIR}/arm64-v8a/libnexuswan_android.so" \
  "${JNI_DIR}/x86_64/libnexuswan_android.so"

echo "==> [3/4] Assembling signed React Native Android Release APK..."
cd "${ROOT_DIR}/mobile/android"
printf 'sdk.dir=%s\n' "${ANDROID_HOME}" > local.properties

if [ ! -f app/nexuswan-release.keystore ]; then
  keytool -genkeypair -v \
    -keystore app/nexuswan-release.keystore \
    -alias nexuswan \
    -keyalg RSA \
    -keysize 2048 \
    -validity 10000 \
    -storepass NexusWAN2026Release \
    -keypass NexusWAN2026Release \
    -dname "CN=NexusWAN, OU=Network, O=NexusWAN, L=Cloud, ST=Cloud, C=CN" >/dev/null 2>&1
fi

./gradlew assembleRelease --no-daemon

BUILT_APK="${ROOT_DIR}/mobile/android/app/build/outputs/apk/release/app-release.apk"
mkdir -p "${OUT_DIR}"
cp "${BUILT_APK}" "${OUT_DIR}/${APK_NAME}"

echo "==> [4/4] Verifying APK cryptographic signature & generating SHA256SUMS..."
APKSIGNER="$(ls -1 "${ANDROID_HOME}"/build-tools/*/apksigner | sort -V | tail -n1)"
"${APKSIGNER}" verify --print-certs "${OUT_DIR}/${APK_NAME}"

(
  cd "${OUT_DIR}"
  shasum -a 256 "${APK_NAME}" > SHA256SUMS
)

echo "==> Done! Android Release APK ready at ${OUT_DIR}/${APK_NAME}:"
ls -lh "${OUT_DIR}"
