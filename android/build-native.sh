#!/bin/sh
set -eu
cd "$(dirname "$0")"
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to your Android NDK directory}"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang"
cargo build --release --locked --target aarch64-linux-android --target-dir target
mkdir -p native/arm64-v8a
cp target/aarch64-linux-android/release/libhwandroid.so native/arm64-v8a/
