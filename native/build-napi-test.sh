#!/usr/bin/env bash
# 宿主端 NAPI 测试件：把 napi_binding.cc 编成 Node 可加载的 .node，
# 让 test/diff.mjs 用同一套对拍用例打 NAPI 胶水（与 wasm 胶水双跑，缺一不可）。
set -euo pipefail
cd "$(dirname "$0")"
(cd rust && cargo build --release)
clang++ -std=c++17 -fPIC -shared -undefined dynamic_lookup -O2 \
  -DNODE_GYP_MODULE_NAME=smx_napi_test \
  -I node_modules/@dcloudio/uni-gyp/include \
  napi/napi_binding.cc rust/target/release/libsm_crypto_core.a \
  -o ../test/smx_napi_test.node
echo "napi test addon: ../test/smx_napi_test.node"
