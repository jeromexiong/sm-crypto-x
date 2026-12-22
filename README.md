# sm-crypto-x

国密 **SM2 / SM3 / SM4** 的 uni-app x / uni_modules 封装，对齐 sm-crypto **0.5.9**（最新）全量字符串 API，并参照 [gmssl-rs](https://github.com/GmSSL/gmssl-rs) 增加 ECDH、计算 Z、PBKDF2-HMAC-SM3、SM4-CTR。

**一套 Rust 核心，全平台同一实现**（uasm 插件体系）：

| 平台 | 载体 | 说明 |
| --- | --- | --- |
| H5 | WebAssembly（`uasm/web`） | emscripten 纯 C 导出 + post-js 胶水 |
| 微信小程序 | WebAssembly（`uasm/mp-weixin`） | 同一份胶水，编译器注入 `WXWebAssembly` 加载 |
| Android（蒸汽模式 / 原生引擎） | Node-API 原生库（`uasm/app-android`） | `libUasmSmCryptoX.so`（arm64-v8a / x86_64） |
| iOS（原生引擎） | Node-API 原生库（`uasm/app-ios`） | `UasmSmCryptoX.xcframework`（真机 + 模拟器） |

> 命名：`sm-crypto-x` = 上游 `sm-crypto` + uni-app x 适配后缀；目录名与 package.json 的 `id` 一致。它是本项目维护的 uni_modules 封装，**不是**上游 `sm-crypto` 的官方 x 版本。

## 用法

```uts
import { sm2Encrypt, ensureSm2Ready } from '@/uni_modules/sm-crypto-x'

const PUBLIC_KEY = '04...' // 04 开头，130 位十六进制

// 可选：await 一次确保核心就绪（App 端立即完成；H5/小程序模块加载时已开始异步装载）
await ensureSm2Ready()
const cipherText = sm2Encrypt('123456', PUBLIC_KEY)       // 默认 cipherMode = 1（C1C3C2）
const cipherText2 = sm2Encrypt('123456', PUBLIC_KEY, 0)   // 0 = C1C2C3
```

- 导入只写到插件根目录，不要写成 `@/uni_modules/sm-crypto-x/utssdk/...`。
- 各入口（`utssdk/web`、`utssdk/app-js`、`utssdk/mp-weixin`）导出同名同签名 API，见 [`utssdk/interface.uts`](utssdk/interface.uts)。
- 同步 API 未就绪时抛 `SM_CRYPTO_NOT_READY`；登录等首帧入口先 `await ensureSm2Ready()` 即可。

## API

| 分组 | 函数 |
| --- | --- |
| 生命周期 | `ensureSm2Ready()` |
| SM2 | `sm2Encrypt` `sm2Decrypt` `sm2GenerateKeyPair` `sm2GetPublicKeyFromPrivateKey` `sm2CompressPublicKey` `sm2ComparePublicKey` `sm2VerifyPublicKey` `sm2Sign` `sm2VerifySignature` `sm2GetPoint` |
| SM2 增强 | `sm2Ecdh(privateKey, peerPublicKey)` → 共享密钥 x 坐标 32 字节 hex；`sm2ComputeZ(publicKey, userId?)` → Z 值 |
| SM3 | `sm3(message, {key})`（key 为 hex 时是 HMAC-SM3）；`sm3Pbkdf2(password, saltHex, iterations?, outLength?)` |
| SM4 | `sm4Encrypt` `sm4Decrypt`（ECB/CBC、pkcs#5/#7/none、hex 或 `output:'array'`）；`sm4CtrCrypt(dataHex, keyHex, ivHex)` |

签名/验签选项与 0.5.9 一致：`{ der?: boolean, hash?: boolean = true, publicKey?: string, userId?: string = "1234567812345678" }`；
sm4 选项：`{ padding?: "pkcs#5"|"pkcs#7"|其他(不填充), mode?: "cbc", iv?: hex, output?: "array" }`。

## 语义（对齐 sm-crypto 0.5.9）

- **抛错**（程序性错误）：`sm2Encrypt` 非法公钥 → `Invalid public key`；sm4 密钥/IV/填充非法 → `key is invalid` / `iv is invalid` / `padding is invalid`；解密结果不是合法 UTF-8 → `Malformed UTF-8 data`。
- **空串 / false**（业务失败）：`sm2Decrypt` 解密失败（错私钥、密文被改、模式不符）→ `''`；验签失败 → `false`。
- 已与 0.5.9 做全矩阵对拍（691 项：加解密两模式、密钥操作、签名验签 hash×der×userId、严格 DER、SM3/HMAC、SM4 各填充/模式/数组输出、错误语义、0.5.9 加固项、复核回归），**wasm 与 NAPI 两套胶水各跑一遍全绿**，见 `test/diff.mjs`（`SMX_TEST_NAPI=1` 切换）。
- 含 0.5.9 的四条加固（签名可延展性修复）：
  - 非 der 签名必须是**恰好 128 位**纯 hex 的 `r||s`（s 前补 `00`、掺非 hex 字符一律验签失败）；
  - der 签名必须是纯 hex（空格/`+` 等不再被 jsbn 静默跳过）；
  - 公钥含非 hex 字符一律判非法（含压缩公钥）；
  - `sm2Decrypt` 入口校验密文是纯 hex 且长度 ≥ 192，其余返回 `''`。
- 已知的**故意差异**（均为垃圾输入；0.5.9 也未改这些点，属 jsbn 解析怪癖）：
  - 非十六进制私钥/公钥：jsbn 会把字母按 36 进制解析出「随机」结果，本实现直接报 `Invalid private key` / `Invalid public key`（含多字节字符，绝不 panic）；
  - `sm4` 的 `padding: null`：jsbn 版视为不填充，本实现与「省略」一致按 `pkcs#7`（写 `padding: "none"` 可显式不填充）；
  - `compressPublicKeyHex` 对非十六进制 y 的 jsbn 奇偶怪癖已保留（对拍覆盖）。
- 边界保真：出入核心的字符串按「UTF-8 字节 hex」过界，**含 NUL（`\0`）的消息/明文可完整往返**，不截断。

## 随机数

- H5：`window.crypto.getRandomValues`（需 HTTPS / localhost）。
- App：系统 CSPRNG（Rust `getrandom`）。
- 微信小程序：appservice 无全局 `crypto`，`utssdk/mp-weixin/rng-shim.js` 用 `wx.getRandomValues` 预取 8KB 安全随机池并安装同步 `getRandomValues` 垫片，耗尽时抛 `SM2_RNG_EXHAUSTED` 并后台补池，**绝不回退 `Math.random`**。

## 目录结构

```
sm-crypto-x/
├── package.json                 # 插件清单（engines ^5.31，uasm 需要）
├── readme.md / changelog.md / LICENSE
├── uasm/                        # 构建产物（全平台二进制 + 胶水）
│   ├── index.d.ts               # IDE 类型提示
│   ├── web/sm-crypto-x.js|.wasm
│   ├── mp-weixin/sm-crypto-x.js|.wasm.br
│   ├── app-android/libs/{arm64-v8a,x86_64}/libUasmSmCryptoX.so
│   └── app-ios/frameworks/UasmSmCryptoX.xcframework
├── utssdk/
│   ├── interface.uts            # 对外契约（仅类型，不在入口 runtime import）
│   ├── web/index.uts            # H5 入口（uni.loadUasm）
│   ├── app-js/index.uts         # App 入口（uni.loadUasmSync，蒸汽模式 / 原生引擎共用）
│   └── mp-weixin/
│       ├── index.uts            # 小程序入口（uni.loadUasm）
│       └── rng-shim.js          # wx.getRandomValues 安全随机池
├── native/                      # 构建工具链（不随 App 打包）
│   ├── rust/                    # Rust 核心（sm2/sm3/sm4 + C ABI）
│   ├── wasm/                    # emscripten 入口 + post-js 胶水
│   ├── napi/                    # Node-API 胶水 + binding.gyp
│   ├── build-wasm.sh            # → uasm/web、uasm/mp-weixin
│   └── build-native.sh          # → uasm/app-android、uasm/app-ios
└── test/
    ├── diff.mjs                 # 与 sm-crypto 0.5.9 的全矩阵对拍
    ├── mp-sim.mjs               # 微信小程序转换仿真（真实转换器 + WXWebAssembly 垫片）
    └── ref/sm-crypto-0.5.9.esm.js  # 对拍参考（仅测试用，不进任何构建）
```

### 重新构建（维护者）

工具链用 **HBuilderV 5.39** 验证（`/Applications/HBuilderV.app`；小程序转换仿真自动从 `~/.hbuilderv/extensions/dcloud.hbuilderx-uniapp-sdk-*` 取真实转换器）。
`package.json` 的 `engines.HBuilderX` 是 DCloud uni_modules 清单的**固定键名**（语义＝HBuilderX/cli 最低兼容版本），
HBuilderV 沿用同一 schema（官方随 HBuilderV 发布的示例插件同样写 `engines.HBuilderX`），不需要为 HBuilderV 改键。

```bash
cd uni_modules/sm-crypto-x/native
npm install                 # 装 @dcloudio/uni-gyp
./build-wasm.sh             # web + mp 产物（emscripten 3.x / rustup wasm32-unknown-emscripten）
./build-native.sh           # Android .so（NDK 27）+ iOS xcframework（Xcode，deployment target 15）
./build-napi-test.sh        # 宿主 .node（NAPI 胶水测试件）
npm test                    # 对拍 ×2（wasm 胶水 + NAPI 胶水各 691 例）+ 小程序转换仿真 15 例
```

Web 胶水**不需要** `emcc -sWASM_BIGINT=0`：实现刻意避开 embind，胶水不含 BigInt 字面量（`0n`），
不会触发 esbuild 低目标报错，构建脚本还会自动校验这一点。

## 平台边界

| 平台 | 状态 |
| --- | --- |
| H5 | 全量 API；`window.crypto` 需 HTTPS / localhost |
| Android（蒸汽模式） | 全量 API；`utssdk/app-js` 走 uasm 原生库（无需自定义基座） |
| Android（原生引擎） | 同上（同一份 Node-API 库） |
| iOS | 全量 API；`UasmSmCryptoX.xcframework` 含真机 arm64 + 模拟器（arm64 / x86_64），最低 iOS 15 |
| 微信小程序 | 全量 API；需基础库 ≥ 2.25.3（`wx.getRandomValues`） |
| HarmonyOS | 未实现（uasm 支持但暂未构建 `app-harmony`） |

> 蒸汽模式（`manifest.json` 的 `uni-app-x.vapor`）开关不再影响本插件：`utssdk/app-js` 对两种模式通用。

## 许可证与归属

- 本插件：MIT
- Rust 核心按 sm-crypto 0.5.9（MIT）语义实现，算法符合 GM/T 0003、GM/T 0004；增强 API 参照 gmssl-rs（Apache-2.0）
- 依赖的 RustCrypto 组件（sm2 / sm3 / sm4 / primeorder / elliptic-curve 等）：MIT OR Apache-2.0
- `test/ref/sm-crypto-0.5.9.esm.js`：MIT，来自 **sm-crypto 0.5.9**（JuneAndGreen）+ **jsbn 1.1.0**（Tom Wu / Andy Perlitch），仅用于对拍测试
