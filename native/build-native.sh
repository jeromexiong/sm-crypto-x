#!/usr/bin/env bash
# sm-crypto-x uasm App 原生库构建：Rust staticlib → uni-gyp → Android .so / iOS xcframework / HarmonyOS .so
# 用法：./build-native.sh [android|ios|harmony|all]
# 产物直接落到 ../uasm/app-android、../uasm/app-ios 与 ../uasm/app-harmony。
set -euo pipefail
cd "$(dirname "$0")"
PLUGIN="$(cd .. && pwd)"
WHAT=${1:-all}
UNI_GYP="$PLUGIN/native/node_modules/.bin/uni-gyp"
[ -x "$UNI_GYP" ] || UNI_GYP="$PLUGIN/../..//node_modules/.bin/uni-gyp"
[ -x "$UNI_GYP" ] || { echo "缺少 uni-gyp：cd native && npm install" >&2; exit 1; }

build_rust() {
  (cd rust && cargo build --release --target "$1")
}

if [ "$WHAT" = "android" ] || [ "$WHAT" = "all" ]; then
  for t in aarch64-linux-android x86_64-linux-android; do
    rustup target list --installed | grep -q "^$t\$" || rustup target add "$t"
    build_rust "$t"
  done
  rm -rf build/android
  SMX_RUST_TARGET=aarch64-linux-android "$UNI_GYP" --platform=android --depth=. --arch=arm64 --build=Release napi/binding.gyp
  SMX_RUST_TARGET=x86_64-linux-android "$UNI_GYP" --platform=android --depth=. --arch=x64 --build=Release napi/binding.gyp
  mkdir -p "$PLUGIN/uasm/app-android/libs/arm64-v8a" "$PLUGIN/uasm/app-android/libs/x86_64"
  cp build/android/arm64-v8a/Release/lib.target/libUasmSmCryptoX.so "$PLUGIN/uasm/app-android/libs/arm64-v8a/"
  cp build/android/x86_64/Release/lib.target/libUasmSmCryptoX.so "$PLUGIN/uasm/app-android/libs/x86_64/"
  echo "android done:"
  ls -la "$PLUGIN/uasm/app-android/libs/"*
fi

if [ "$WHAT" = "harmony" ] || [ "$WHAT" = "all" ]; then
  # uni-gyp 按 HARMONY_NDK_HOME / OHOS_NDK_HOME / OHOS_SDK_NATIVE / HARMONY_SDK_HOME 查找原生 SDK
  [ -n "${OHOS_NDK_HOME:-}${HARMONY_NDK_HOME:-}${OHOS_SDK_NATIVE:-}${HARMONY_SDK_HOME:-}" ] || {
    echo "缺少 HarmonyOS NDK：请设置 OHOS_NDK_HOME（或 HARMONY_NDK_HOME / OHOS_SDK_NATIVE / HARMONY_SDK_HOME）" >&2
    exit 1
  }
  for t in aarch64-unknown-linux-ohos x86_64-unknown-linux-ohos; do
    rustup target list --installed | grep -q "^$t\$" || rustup target add "$t"
    build_rust "$t"
  done
  rm -rf build/harmony
  # --runtime=dual：同一 so 内含 ArkTS + JSVM 双运行时加载入口
  SMX_RUST_TARGET=aarch64-unknown-linux-ohos "$UNI_GYP" --platform=harmony --runtime=dual --depth=. --arch=arm64 --build=Release napi/binding.gyp
  SMX_RUST_TARGET=x86_64-unknown-linux-ohos "$UNI_GYP" --platform=harmony --runtime=dual --depth=. --arch=x64 --build=Release napi/binding.gyp
  mkdir -p "$PLUGIN/uasm/app-harmony/libs/arm64-v8a" "$PLUGIN/uasm/app-harmony/libs/x86_64"
  cp build/harmony/arm64-v8a/Release/lib.target/libUasmSmCryptoX.so "$PLUGIN/uasm/app-harmony/libs/arm64-v8a/"
  cp build/harmony/x86_64/Release/lib.target/libUasmSmCryptoX.so "$PLUGIN/uasm/app-harmony/libs/x86_64/"
  echo "harmony done:"
  ls -la "$PLUGIN/uasm/app-harmony/libs/"*
fi

if [ "$WHAT" = "ios" ] || [ "$WHAT" = "all" ]; then
  for t in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios; do
    rustup target list --installed | grep -q "^$t\$" || rustup target add "$t"
    build_rust "$t"
  done
  mkdir -p rust-out/ios/iphoneos/arm64 rust-out/ios/iphonesimulator/arm64 rust-out/ios/iphonesimulator/x86_64
  cp rust/target/aarch64-apple-ios/release/libsm_crypto_core.a rust-out/ios/iphoneos/arm64/
  cp rust/target/aarch64-apple-ios-sim/release/libsm_crypto_core.a rust-out/ios/iphonesimulator/arm64/
  cp rust/target/x86_64-apple-ios/release/libsm_crypto_core.a rust-out/ios/iphonesimulator/x86_64/
  rm -rf build/ios
  "$UNI_GYP" --platform=ios --depth=. --sdk=all --arch=arm64,x64 --deployment-target=15.0 --build=Release napi/binding.gyp
  mkdir -p "$PLUGIN/uasm/app-ios/frameworks"
  rm -rf "$PLUGIN/uasm/app-ios/frameworks/UasmSmCryptoX.xcframework"
  cp -R build/ios/xcframework/Release/UasmSmCryptoX.xcframework "$PLUGIN/uasm/app-ios/frameworks/"
  echo "ios done:"
  ls -la "$PLUGIN/uasm/app-ios/frameworks/"
fi
