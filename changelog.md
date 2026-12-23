## 0.4.0 (2026-12-23)
**内部架构**：`native/rust` 拆为 Cargo workspace（`native/core` = 纯 Rust 核心 crate `sm-core`，`native/rust` = `smx_*` C ABI 薄壳，包 `sm-crypto-x-capi`，产物仍为 `libsm_crypto_core.a`）。

- `sm-core` 新增能力（供 `gmssl-fast` 等下游复用，暂未暴露到 UTS API）：SM2 字节级解密 `decrypt_bytes`（原始明文字节，不改 UTS 行为）；SM4-GCM 认证加密（nonce 12 字节 / tag 16 字节 / 恒定时间比对）。
- 全平台产物用 workspace 重建：H5 / 微信小程序 wasm、Android / iOS 原生库、HarmonyOS `.so`（DevEco Studio OpenHarmony NDK，HarmonyOS 26.0.1 / API 26）。
- 验证：`cargo test --workspace` 6 passed；691 项全矩阵对拍三后端（wasm / NAPI / fallback）全绿；mp-sim 15/0、harmony-sim 19/0；UTS API、C ABI 签名与失败语义不变。

## 0.3.0 (2026-12-22)
**uni-app（vue3）支持**：H5 与微信小程序新增兼容加载层，同一套 API 现可同时服务 uni-app x 与 uni-app（vue3）。

- fallback：`utssdk/wasm-loader.js` + `utssdk/smx-wasm-b64.js`（wasm 的 base64 内嵌，`build-wasm.sh` 生成）；经 emscripten `instantiateWasm` 钩子注入 `WebAssembly`（H5）/ `WXWebAssembly`（小程序，ArrayBuffer 入参）实例化，零静态资源拷贝、零 URL 解析。
- 双宿主隔离：`#ifdef UNI-APP-X` / `#ifndef UNI-APP-X` 条件编译切换加载路径（uni-app x 走 `uni.loadUasm`，uni-app（vue3）走 fallback），互不打包对方代码，产物零冗余。
- 范围：uni-app（vue3）≥ 3.9 仅支持 H5 / 微信小程序（App 端 uasm / Node-API 运行时为 uni-app x 专属）；vue2 不支持；App 端 uni-app（vue3）用户请用上游 sm-crypto。
- 声明：`engines."uni-app": "^3.9.0"`；`platforms.client."uni-app"`（vue3 / web / mp-weixin 支持，App 与 vue2 标 x）。
- 验证：691 项全矩阵对拍第三后端（`SMX_TEST_FALLBACK=1`）全绿；uni-app（vue3）真实项目 H5 浏览器实测（SM2/SM3/SM4/CTR/PBKDF2）与 mp-weixin 产物 `test/mp-vue3-sim.mjs` 冒烟（WXWebAssembly 仿真）；uni-app x H5 回归通过（uasm 路径不变、产物零 fallback 冗余）。

## 0.2.0 (2026-12-22)
**架构重构**：4 套实现（H5 JS vendor / Android Kotlin / iOS Swift+BigInt / 小程序 JS vendor）→ 单一 Rust 核心 + uasm 全平台输出，显著降低维护面。

- 核心：`native/rust`（sm2/sm3/sm4 + C ABI），语义对齐 sm-crypto 0.5.9，691 项全矩阵对拍通过（`test/diff.mjs`，wasm 与 NAPI 两套胶水各跑一遍）。
- 产物：H5 / 微信小程序 WebAssembly（emscripten 纯 C 导出 + post-js 胶水，**无 embind、无 `0n`，Web 构建不再需要 `-sWASM_BIGINT=0`**）；Android `libUasmSmCryptoX.so`（arm64-v8a / x86_64）；iOS `UasmSmCryptoX.xcframework`（真机 + 模拟器，最低 iOS 15）；HarmonyOS `libUasmSmCryptoX.so`（arm64-v8a / x86_64，`uni-gyp --runtime=dual` ArkTS / JSVM 双运行时）。
- 入口：`utssdk/web`、`utssdk/app-js`、`utssdk/app-harmony`、`utssdk/mp-weixin` 四入口签名一致；Android / iOS 蒸汽模式 / 原生引擎共用 `app-js`（`uni.loadUasmSync`），HarmonyOS 走 `app-harmony`（导出 `SmCryptoX` uasm 契约，编译器注入类型参数），不再区分 `app-android` / `app-ios` 实现。
- HarmonyOS：补齐 `uasm/app-harmony` 与 `utssdk/app-harmony`（需蒸汽模式；构建需 HarmonyOS NDK `OHOS_NDK_HOME`，`./build-native.sh harmony`）。
- 新增（参照 gmssl-rs）：`sm2Ecdh`、`sm2ComputeZ`、`sm3Pbkdf2`（PBKDF2-HMAC-SM3）、`sm4CtrCrypt`（SM4-CTR）。
- sm4 `output='array'` 全平台支持（0.1.0 仅 H5）；sm4 支持 `pkcs#5`、ECB/CBC、`none` 不填充（与 0.5.9 一致）。
- 小程序 RNG：`rng-shim.js` 改为 8KB 安全随机池 + 后台补池（原 32 字节一次性种子），耗尽抛 `SM2_RNG_EXHAUSTED`，仍不回退 `Math.random`。
- 统一失败语义与 0.5.9 一致：程序性错误抛错、业务失败返回 `''`/`false`（旧 Kotlin/Swift 有的抛错有的返回空串，现各端一致）。
- 移除：`utssdk/sm-crypto.esm.js`、`sm-crypto.mp.js`（90KB×2 JS vendor）、`app-android/Sm2Native.kt`、`app-ios/Sm2Native.swift` + 22 文件 BigInt；对拍参考换为 0.5.9（`test/ref/`，仅测试用）。
- 复核加固（code-review 发现）：多字节公钥不再触发切片 panic（`panic=abort` 会杀进程）；含 NUL 的明文/消息全保真往返（边界改 UTF-8 hex 编码）；App 侧抛 `Error` 与 web/小程序同型；`hash`/`der`/pbkdf2/cipherMode 省略值在各胶水一致（true/false/10000+32/1）；App 加载失败以 Promise 拒绝暴露（登录 loading 不再卡死）；错误槽改线程局部。
- 对齐上游 0.5.9 加固（0.5.7 → 0.5.9）：非 der 签名要求恰好 128 位纯 hex、der 签名纯 hex 校验、公钥含非 hex 判非法、doDecrypt 校验密文格式与长度（防签名可延展性）。
- 引擎要求：`engines.HBuilderX` ≥ 5.31、`uni-app-x` ≥ 5.31（uasm 最低 5.31）。`HBuilderX` 是 DCloud uni_modules 清单的固定键名（语义＝HBuilderX/cli 最低兼容版本），HBuilderV 5.39 沿用同一 schema，无需改键；本插件已用 HBuilderV 5.39 验证。
## 0.1.0（2026-10-24）
首个未发布版本（插件版本统一 0.1.0），对齐 sm-crypto 0.5.7 全量字符串 API。

- H5：`utssdk/web/index.uts` + sm-crypto 0.5.7 ESM vendor；全量 sm2/sm3/sm4。
- Android：`utssdk/app-android` Kotlin 原生（BigInteger + SecureRandom），蒸汽模式通过 uts-proxy 调用。
- iOS：`utssdk/app-ios` Swift + 内置 BigInt 5.7.0（不走 SPM），x86_64 模拟器已验证。
- 微信小程序：`utssdk/mp-weixin` 全量入口 + `rng-shim.js`（`wx.getRandomValues` 异步预取 + 同步 crypto 垫片）+ `sm-crypto.mp.js`（rng 懒初始化）。
- vendor 重新打包：`sm-crypto.esm.js` / `sm-crypto.mp.js` 中 jsbn 1.1.0 全部内联，**不再包含 `node_modules` 字样/模块 key**；保留 upstream MIT 头。
- 验证：H5 e2e 26 passed；Android 真机 uts-proxy 全 API 日志；iOS 473 项对拍 + 模拟器全 API 日志；mp DevTools 3.17.4 + Node 模拟全 API。
- 修复：`pages.json` privacy 页 `backgroundColor/backgroundColorContent: transparent`（非法 hexColor）→ `#FFFFFF`。
- 限制：`sm4 output='array'` 未支持；`sm2GetPoint` 的 k/x1 为 hex 字符串；签名 `pointPool` 未支持；HarmonyOS 未实现。
