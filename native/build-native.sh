#!/usr/bin/env bash
# sm-crypto-x uasm App 原生库构建：Rust staticlib → uni-gyp → Android .so / iOS xcframework
# 用法：./build-native.sh [android|ios|all]
# 产物直接落到 ../uasm/app-android 与 ../uasm/app-ios。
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
