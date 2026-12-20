#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds tools/sapd (Rust + Unicorn 2.1.4 static library) into:
#   build/android/sapd   (aarch64-linux-android, packaged as lib/arm64-v8a/libsapd.so)
#   build/host/sapd      (host executable, for local testing)
# Usage: scripts/build-sapd.sh [android|host]   (both by default)
set -eu

cd "$(dirname "$0")/.."
ROOT=$(pwd)

UNICORN_VER="2.1.4"
UNICORN_URL="https://github.com/unicorn-engine/unicorn/archive/refs/tags/${UNICORN_VER}.tar.gz"
UNICORN_SHA256="ea8863f095a0136388694e5a6063afd9bb7650e30243dd6251af59c5ce5601f4"
UNICORN_TAR="work/unicorn-${UNICORN_VER}.tar.gz"
UNICORN_SRC="work/src/unicorn-${UNICORN_VER}"
PATCH_FILE="tools/sapd/patches/unicorn-android-wx.patch"

command -v cargo >/dev/null || { echo "build-sapd.sh: needs Rust cargo" >&2; exit 1; }
command -v cmake >/dev/null || { echo "build-sapd.sh: needs cmake" >&2; exit 1; }

if command -v ninja >/dev/null; then
  CMAKE_GEN=(-G Ninja)
else
  CMAKE_GEN=()
fi

JOBS="${JOBS:-$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)}"

sha256_file() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

prepare_unicorn_src() {
  mkdir -p work work/src
  local have_tar=0
  if [ -f "$UNICORN_TAR" ] && [ "$(sha256_file "$UNICORN_TAR")" = "$UNICORN_SHA256" ]; then
    have_tar=1
  fi
  if [ "$have_tar" -eq 0 ]; then
    echo "build-sapd.sh: downloading Unicorn ${UNICORN_VER}..."
    curl -fsSL "$UNICORN_URL" -o "${UNICORN_TAR}.tmp"
    local got
    got=$(sha256_file "${UNICORN_TAR}.tmp")
    if [ "$got" != "$UNICORN_SHA256" ]; then
      rm -f "${UNICORN_TAR}.tmp"
      echo "build-sapd.sh: Unicorn tarball SHA-256 mismatch: $got" >&2
      exit 1
    fi
    mv "${UNICORN_TAR}.tmp" "$UNICORN_TAR"
  fi

  local patch_hash
  patch_hash=$(sha256_file "$PATCH_FILE")
  if [ ! -f "$UNICORN_SRC/.idroid-patch-sha256" ] || \
     [ "$(cat "$UNICORN_SRC/.idroid-patch-sha256" 2>/dev/null || true)" != "$patch_hash" ]; then
    rm -rf "$UNICORN_SRC"
    tar -xzf "$UNICORN_TAR" -C work/src
    patch -d "$UNICORN_SRC" -p1 < "$PATCH_FILE"
    printf '%s\n' "$patch_hash" > "$UNICORN_SRC/.idroid-patch-sha256"
  fi
}

build_host() {
  prepare_unicorn_src
  local u_build="$ROOT/build/unicorn/host"
  if [ ! -f "$u_build/libunicorn.a" ] || [ "$UNICORN_SRC/.idroid-patch-sha256" -nt "$u_build/libunicorn.a" ]; then
    cmake -S "$UNICORN_SRC" -B "$u_build" "${CMAKE_GEN[@]}" \
      -DCMAKE_BUILD_TYPE=Release \
      -DBUILD_SHARED_LIBS=OFF \
      -DUNICORN_ARCH=x86 \
      -DUNICORN_BUILD_TESTS=OFF \
      -DUNICORN_INSTALL=OFF
    cmake --build "$u_build" -j"$JOBS"
  fi
  mkdir -p "$ROOT/build/host"
  (cd tools/sapd && SAPD_UNICORN_LIB="$u_build/libunicorn.a" cargo build --release)
  cp tools/sapd/target/release/sapd "$ROOT/build/host/sapd"
  echo "built build/host/sapd"
}

build_android() {
  prepare_unicorn_src
  local sdk="${ANDROID_HOME:-$HOME/dev/env/android-sdk}"
  local ndk="${ANDROID_NDK:-$sdk/ndk/29.0.14206865}"
  local toolchain="$ndk/build/cmake/android.toolchain.cmake"
  [ -f "$toolchain" ] || { echo "build-sapd.sh: missing NDK cmake toolchain at $toolchain" >&2; exit 1; }

  local host_tag
  host_tag=$(ls "$ndk/toolchains/llvm/prebuilt" | head -1)
  local ndk_bin="$ndk/toolchains/llvm/prebuilt/$host_tag/bin"
  local cc_wrap="" cxx_wrap=""
  case "${IDROID_HOST_OS:-$(uname -s)}" in
    MINGW*|MSYS*|CYGWIN*|Windows_NT)
      cc_wrap="$ndk_bin/aarch64-linux-android29-clang.cmd"
      cxx_wrap="$ndk_bin/aarch64-linux-android29-clang++.cmd" ;;
    *)
      cc_wrap="$ndk_bin/aarch64-linux-android29-clang"
      cxx_wrap="$ndk_bin/aarch64-linux-android29-clang++" ;;
  esac
  [ -x "$cc_wrap" ] || { echo "build-sapd.sh: missing NDK compiler $cc_wrap" >&2; exit 1; }

  local u_build="$ROOT/build/unicorn/android"
  if [ ! -f "$u_build/libunicorn.a" ] || [ "$UNICORN_SRC/.idroid-patch-sha256" -nt "$u_build/libunicorn.a" ]; then
    cmake -S "$UNICORN_SRC" -B "$u_build" "${CMAKE_GEN[@]}" \
      -DCMAKE_TOOLCHAIN_FILE="$toolchain" \
      -DANDROID_ABI=arm64-v8a \
      -DANDROID_PLATFORM=android-29 \
      -DCMAKE_BUILD_TYPE=Release \
      -DBUILD_SHARED_LIBS=OFF \
      -DUNICORN_ARCH=x86 \
      -DUNICORN_BUILD_TESTS=OFF \
      -DUNICORN_INSTALL=OFF
    cmake --build "$u_build" -j"$JOBS"
  fi

  mkdir -p "$ROOT/build/android"
  (
    cd tools/sapd
    export CC_aarch64_linux_android="$cc_wrap"
    export CXX_aarch64_linux_android="$cxx_wrap"
    export AR_aarch64_linux_android="$ndk_bin/llvm-ar"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$cc_wrap"
    export SAPD_UNICORN_LIB="$u_build/libunicorn.a"
    cargo build --release --target aarch64-linux-android
  )
  cp tools/sapd/target/aarch64-linux-android/release/sapd "$ROOT/build/android/sapd"
  echo "built build/android/sapd"
}

if [ "${1:-android}" = android ]; then
  build_android
fi
if [ "${1:-host}" = host ]; then
  build_host
fi
