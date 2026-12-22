#!/usr/bin/env bash
# sm-crypto-x uasm web / 微信小程序产物构建（emscripten）
#
# 纯 C 导出 + post-js 胶水，不用 embind：胶水不含 BigInt 字面量（0n），
# 因此 Web 构建**不需要**加 -sWASM_BIGINT=0（该参数已弃用）。
# 产物直接落到 ../uasm/web 与 ../uasm/mp-weixin。
set -euo pipefail
cd "$(dirname "$0")"
PLUGIN="$(cd .. && pwd)"
OUT_WEB="$PLUGIN/uasm/web"
OUT_MP="$PLUGIN/uasm/mp-weixin"

rustup target list --installed | grep -q '^wasm32-unknown-emscripten$' || rustup target add wasm32-unknown-emscripten
(cd rust && cargo build --release --target wasm32-unknown-emscripten)

FUNCS=_smx_free,_smx_last_error,_smx_sm2_generate_keypair,_smx_sm2_pub_from_priv,_smx_sm2_compress,_smx_sm2_compare,_smx_sm2_verify_pub,_smx_sm2_encrypt,_smx_sm2_decrypt,_smx_sm2_sign,_smx_sm2_verify_sig,_smx_sm2_get_point,_smx_sm2_ecdh,_smx_sm2_compute_z,_smx_sm3,_smx_sm3_pbkdf2,_smx_sm4_encrypt,_smx_sm4_decrypt,_smx_sm4_ctr,_malloc,_free

mkdir -p "$OUT_WEB" "$OUT_MP"
emcc wasm/wasm_main.c rust/target/wasm32-unknown-emscripten/release/libsm_crypto_core.a \
  -O3 \
  -sMODULARIZE=1 -sEXPORT_ES6=1 -sENVIRONMENT=web -sDYNAMIC_EXECUTION=0 \
  -sEXPORTED_FUNCTIONS="$FUNCS" \
  -sEXPORTED_RUNTIME_METHODS=ccall,UTF8ToString \
  --post-js wasm/wasm_post.js \
  -o "$OUT_WEB/sm-crypto-x.js"

if grep -qE '\b[0-9]+n\b' "$OUT_WEB/sm-crypto-x.js"; then
  echo "FATAL: 胶水含 BigInt 字面量（0n），esbuild 低目标会拒绝" >&2
  exit 1
fi
# 小程序转换要求 Module 初始化位置唯一
COUNT=$(grep -cE '\bvar\s+Module\s*=\s*moduleArg\s*;?' "$OUT_WEB/sm-crypto-x.js" || true)
if [ "$COUNT" != "1" ]; then
  echo "FATAL: var Module=moduleArg 出现 $COUNT 次（小程序转换要求恰好 1 次）" >&2
  exit 1
fi

cp "$OUT_WEB/sm-crypto-x.js" "$OUT_MP/sm-crypto-x.js"
node -e "const z=require('zlib'),fs=require('fs');fs.writeFileSync(process.argv[2],z.brotliCompressSync(fs.readFileSync(process.argv[1]),{params:{[z.constants.BROTLI_PARAM_QUALITY]:11}}))" \
  "$OUT_WEB/sm-crypto-x.wasm" "$OUT_MP/sm-crypto-x.wasm.br"
rm -f "$OUT_MP/sm-crypto-x.wasm"
# uni-app（vue3）fallback 内嵌 wasm（utssdk/wasm-loader.js 引用；uni-app x 走 uasm，不用此文件）
node -e "const fs=require('fs');const b=fs.readFileSync(process.argv[1]);const b64=b.toString('base64');fs.writeFileSync(process.argv[2],'/* sm-crypto-x wasm 二进制的 base64 内嵌（构建生成物，由 native/build-wasm.sh 生成）\n *\n * 仅供 uni-app（vue3）fallback 加载使用（utssdk/wasm-loader.js）；\n * uni-app x 走 uasm 机制加载 uasm/web/sm-crypto-x.wasm，不引用本文件。\n * 来源：uasm/web/sm-crypto-x.wasm（'+b.length+' bytes → base64 '+b64.length+' chars）\n */\nexport const SMX_WASM_B64 = \"'+b64+'\"\n')" \
  "$OUT_WEB/sm-crypto-x.wasm" "$PLUGIN/utssdk/smx-wasm-b64.js"
ls -la "$OUT_WEB" "$OUT_MP"
