#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
command -v cargo >/dev/null || { echo 'Rust/Cargo missing: https://rustup.rs'; exit 1; }
command -v gradle >/dev/null || { echo 'Gradle missing: install Android Studio and Gradle 8.9'; exit 1; }
: "${ANDROID_HOME:=${ANDROID_SDK_ROOT:-}}"
[ -n "$ANDROID_HOME" ] || { echo 'Set ANDROID_HOME to Android SDK directory'; exit 1; }
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/27.2.12479018}"
[ -d "$ANDROID_NDK_HOME" ] || { echo "NDK not found: $ANDROID_NDK_HOME"; exit 1; }
rustup target add aarch64-linux-android
command -v cargo-ndk >/dev/null || cargo install cargo-ndk --locked
(
 cd native
 cargo ndk -t arm64-v8a --platform 26 -o ../android/app/src/main/jniLibs build --release --lib
)
(
 cd android
 gradle --no-daemon assembleDebug
)
echo "APK: $PWD/android/app/build/outputs/apk/debug/app-debug.apk"
