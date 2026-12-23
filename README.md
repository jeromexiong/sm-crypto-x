# sm-crypto-x

国密 **SM2 / SM3 / SM4** 的 uni-app x / uni-app（vue3）/ uni_modules 封装，对齐 sm-crypto **0.5.9** 的全量字符串 API，并参照 [gmssl-rs](https://github.com/GmSSL/gmssl-rs) 增加 ECDH、计算 Z、PBKDF2-HMAC-SM3 和 SM4-CTR。

一套 Rust 核心经 uasm 输出 H5 / 微信小程序 WebAssembly 与 Android / iOS / HarmonyOS 原生库，各平台导出同一套同名同签名 API。uni-app x 走 `uni.loadUasm` 机制；uni-app（vue3）没有 uasm，H5 / 微信小程序端自动走内嵌 wasm 的 fallback 加载（同一套 Rust 核心与 API）。

> 命名说明：`sm-crypto-x` 取「上游 `sm-crypto` + uni-app x 适配」之意，目录名与 `package.json` 的 `id` 一致。它是本项目维护的 uni_modules 封装，不是上游 `sm-crypto` 的官方 x 版本。

## 快速开始

### 1. 引入插件

把 `sm-crypto-x` 放到项目的 `uni_modules/sm-crypto-x` 目录。页面或模块中从插件根目录导入：

```uts
import { ensureSm2Ready, sm2Encrypt } from '@/uni_modules/sm-crypto-x'
```

导入路径只写到插件根目录，不要写成 `@/uni_modules/sm-crypto-x/utssdk/...`。uni-app x 要求 HBuilderX / uni-app-x ≥ 5.31；uni-app（vue3）要求 ≥ 3.9（仅 H5 / 微信小程序）。各平台要求见[平台支持](#平台支持)。

### 2. 等待核心就绪

H5 与微信小程序在模块加载时异步装载核心，App 端同步加载原生库。首次调用同步 API 前 `await ensureSm2Ready()` 一次；H5 / 微信小程序在未就绪时调用同步 API 会抛 `SM_CRYPTO_NOT_READY`。

### 3. 最小示例

```uts
import {
  ensureSm2Ready,
  sm2GenerateKeyPair,
  sm2Encrypt,
  sm2Decrypt,
} from '@/uni_modules/sm-crypto-x'

async function quickStart() {
  await ensureSm2Ready()

  const keyPair = sm2GenerateKeyPair()
  const privateKey = keyPair['privateKey'] as string
  const publicKey = keyPair['publicKey'] as string // 04 开头，130 位 hex

  const cipherText = sm2Encrypt('123456', publicKey)   // 默认 cipherMode = 1（C1C3C2）
  const plainText = sm2Decrypt(cipherText, privateKey) // '123456'
}
```

已有密钥时可直接传给 `sm2Encrypt` / `sm2Decrypt`。公钥通常为 04 开头的 130 位 hex，也支持 02 / 03 开头的 66 位压缩公钥；私钥为 hex 字符串（生成的私钥为 64 位）。

## 常见用法

以下示例假设已经执行过 `await ensureSm2Ready()` 并导入了对应函数，密钥变量均为 hex 字符串。

### SM2 密钥管理

```uts
const keyPair = sm2GenerateKeyPair()
const privateKey = keyPair['privateKey'] as string
const publicKey = keyPair['publicKey'] as string

const derived = sm2GetPublicKeyFromPrivateKey(privateKey)
const compressed = sm2CompressPublicKey(publicKey)      // 02/03 开头，66 位 hex
const valid = sm2VerifyPublicKey(publicKey)             // true
const same = sm2ComparePublicKey(publicKey, compressed) // true，压缩与非压缩可互比
```

### SM2 加解密

```uts
const PUBLIC_KEY = '04...' // 130 位 hex
const PRIVATE_KEY = '...'  // 64 位 hex

const cipherText = sm2Encrypt('123456', PUBLIC_KEY)     // 默认 cipherMode = 1（C1C3C2）
const plainText = sm2Decrypt(cipherText, PRIVATE_KEY)   // '123456'

const cipherText0 = sm2Encrypt('123456', PUBLIC_KEY, 0) // 0 = C1C2C3
const plainText0 = sm2Decrypt(cipherText0, PRIVATE_KEY, 0)

const failed = sm2Decrypt(cipherText, ANOTHER_PRIVATE_KEY) // ''
```

加解密两端的 `cipherMode` 必须一致。解密失败（错私钥、密文被修改、模式不一致、密文不是合法 hex 或长度不足）返回空串，不抛错。公钥非法时 `sm2Encrypt` 抛 `Invalid public key`。

### SM2 签名验签

```uts
const signature = sm2Sign('order-1001', PRIVATE_KEY)
const ok = sm2VerifySignature('order-1001', signature, PUBLIC_KEY) // true

const derSignature = sm2Sign('order-1001', PRIVATE_KEY, {
  der: true,
  userId: 'alice@example.com',
})
const derOk = sm2VerifySignature('order-1001', derSignature, PUBLIC_KEY, {
  der: true,
  userId: 'alice@example.com',
}) // true
```

默认 `hash: true`、`der: false`、`userId: '1234567812345678'`。默认签名是 128 位纯 hex 的 `r||s`；`der: true` 返回 DER 编码签名。签验双方的 `hash`、`der`、`userId` 必须一致；验签失败返回 `false`。

### SM2 ECDH 与 Z 值

```uts
const sharedA = sm2Ecdh(PRIVATE_KEY_A, PUBLIC_KEY_B) // 64 位 hex，共享点 x 坐标
const sharedB = sm2Ecdh(PRIVATE_KEY_B, PUBLIC_KEY_A) // 与 sharedA 相同

const z = sm2ComputeZ(PUBLIC_KEY_A)                              // 默认 userId
const z2 = sm2ComputeZ(PUBLIC_KEY_A, 'alice@example.com')        // 自定义 userId
```

`sm2Ecdh` 返回共享点的 x 坐标（32 字节 hex），双方用各自私钥和对方公钥得到相同结果。`sm2ComputeZ` 返回 64 位 hex 的 Z 值，默认 `userId = '1234567812345678'`。

### SM3 / HMAC-SM3 / PBKDF2

```uts
const digest = sm3('123456') // 64 位 hex 摘要
const hmac = sm3('123456', { key: '0123456789abcdeffedcba9876543210' }) // key 为 hex 时计算 HMAC-SM3

const derived = sm3Pbkdf2('password', '73616c74', 10000, 32) // saltHex 为 hex，返回 32 字节 hex
```

`sm3` 的 `options.key` 省略、为 `null` 或空串时计算普通 SM3。`sm3Pbkdf2` 默认 `iterations = 10000`、`outLength = 32`；`saltHex` 非空且不超过 64 字节，`iterations ≥ 1`，`outLength` 为输出字节数（1–4096），返回的 hex 字符串长度为字节数的两倍。

### SM4 加解密（ECB / CBC）

```uts
const SM4_KEY = '0123456789abcdeffedcba9876543210' // 16 字节 hex
const SM4_IV = '000102030405060708090a0b0c0d0e0f'  // 16 字节 hex

// 默认：ECB + pkcs#7，返回 hex 密文
const ecbCipher = sm4Encrypt('123456', SM4_KEY)
const ecbPlain = sm4Decrypt(ecbCipher, SM4_KEY) // '123456'

// CBC + pkcs#7
const cbcCipher = sm4Encrypt('123456', SM4_KEY, {
  padding: 'pkcs#7',
  mode: 'cbc',
  iv: SM4_IV,
})
const cbcPlain = sm4Decrypt(cbcCipher, SM4_KEY, {
  padding: 'pkcs#7',
  mode: 'cbc',
  iv: SM4_IV,
}) // '123456'
```

SM4 选项：

| 选项 | 说明 |
| --- | --- |
| `padding` | `'pkcs#5'` 或 `'pkcs#7'`（默认）启用填充；其他值（如 `'none'`、`''`）不填充。不填充时只处理完整的 16 字节块，末尾不足一块的字节会被忽略，加解密双方需保证数据长度为 16 字节的倍数。 |
| `mode` | 仅小写 `'cbc'` 启用 CBC；省略或其他值按 ECB 处理。CBC 必须同时提供 `iv`。 |
| `iv` | 32 位 hex（16 字节）；CBC 必填，ECB 忽略。 |
| `output` | 默认返回十六进制密文或 UTF-8 明文字符串；传 `'array'` 时运行时返回 `number[]`，加密返回密文字节，解密返回明文字节（全平台支持）。 |

`sm4Encrypt` / `sm4Decrypt` 的 `key` 为 32 位 hex（16 字节），CBC 时 `iv` 同为 32 位 hex；长度或格式解析后不是 16 字节时抛 `key is invalid` / `iv is invalid`，解密填充校验失败抛 `padding is invalid`。

### SM4-CTR

```uts
const dataHex = '00112233445566778899aabbccddeeff' // 明文或密文的 hex
const cipherHex = sm4CtrCrypt(dataHex, SM4_KEY, SM4_IV)
const plainHex = sm4CtrCrypt(cipherHex, SM4_KEY, SM4_IV) // 与 dataHex 相同
```

三个参数均为 hex 字符串；`keyHex` 与 `ivHex` 各 16 字节，返回与输入等长的 hex。加密与解密使用同一函数，同一密钥下不要重复使用相同 IV。

## 失败语义

程序性错误抛出 `Error`（消息如下），业务失败通过返回值 `''` 或 `false` 表示。调用方应同时处理异常返回值和失败返回值。

| 场景 | 行为 |
| --- | --- |
| H5 / 微信小程序未就绪 | 同步 API 抛 `SM_CRYPTO_NOT_READY`；先 `await ensureSm2Ready()` |
| 微信小程序随机源异常 | 随机池未就绪抛 `SM2_RNG_NOT_READY`；池耗尽抛 `SM2_RNG_EXHAUSTED` 并后台补池；基础库不支持或 API 失败抛 `SM2_RNG_UNAVAILABLE`。不会回退 `Math.random` |
| SM2 公钥非法 | `sm2Encrypt`、`sm2ComputeZ`、`sm2Ecdh` 抛 `Invalid public key` |
| SM2 私钥非法 | `sm2Decrypt`、`sm2Sign`、`sm2GetPublicKeyFromPrivateKey`、`sm2Ecdh` 抛 `Invalid private key` |
| SM2 解密失败 | 错私钥、密文被修改、`cipherMode` 不一致、密文不是合法 hex 或长度不足时，`sm2Decrypt` 返回 `''` |
| SM2 明文不是合法 UTF-8 | `sm2Decrypt` 抛 `Malformed UTF-8 data` |
| SM2 验签失败 | `sm2VerifySignature` 返回 `false` |
| SM4 密钥 / IV / 填充非法 | 抛 `key is invalid` / `iv is invalid` / `padding is invalid` |
| `sm3Pbkdf2` 参数非法 | 抛 `salt is invalid` / `iterations is invalid` / `out length is invalid` |
| `sm4CtrCrypt` 参数非法 | 抛 `key is invalid` / `iv is invalid` / `data is invalid` |

## API 参考

### 生命周期

| 函数 | 说明 |
| --- | --- |
| `ensureSm2Ready(): Promise<void>` | 等待核心就绪；微信小程序同时等待安全随机池就绪。App 端立即完成。 |

### SM2

| 函数 | 说明 |
| --- | --- |
| `sm2GenerateKeyPair(): { privateKey, publicKey }` | 生成密钥对；两者均为 hex，公钥为 04 开头 130 位 |
| `sm2GetPublicKeyFromPrivateKey(privateKey)` | 由私钥推导公钥 |
| `sm2Encrypt(message, publicKey, cipherMode = 1)` | 加密字符串，返回 hex 密文；`cipherMode`: `1` = C1C3C2（默认），`0` = C1C2C3 |
| `sm2Decrypt(cipherText, privateKey, cipherMode = 1)` | 解密为字符串；失败返回 `''`，`cipherMode` 需与加密一致 |
| `sm2Sign(message, privateKey, options?)` | 签名；默认输出 128 位 hex 的 `r||s` |
| `sm2VerifySignature(message, signature, publicKey, options?)` | 验签；通过返回 `true`，否则返回 `false` |
| `sm2CompressPublicKey(publicKey)` | 压缩公钥为 02 / 03 开头 66 位 hex |
| `sm2ComparePublicKey(publicKey1, publicKey2)` | 比较两个公钥是否等价，压缩与非压缩公钥可互比 |
| `sm2VerifyPublicKey(publicKey)` | 校验公钥合法性（含压缩公钥） |
| `sm2GetPoint()` | 返回 `{ privateKey, publicKey, k, x1 }`，用于调试或协议分析 |
| `sm2Ecdh(privateKey, peerPublicKey)` | ECDH 密钥协商，返回共享点 x 坐标（32 字节 hex） |
| `sm2ComputeZ(publicKey, userId?)` | 计算签名者 Z 值（64 位 hex）；`userId` 默认 `"1234567812345678"` |

签名 / 验签选项：

| 函数 | 选项 | 默认 | 说明 |
| --- | --- | --- | --- |
| `sm2Sign` | `der` | `false` | `true` 输出 DER 编码签名 |
| `sm2Sign` | `hash` | `true` | 是否走「ZA + SM3」摘要；`false` 时直接把消息内容作为 e；签验双方必须一致 |
| `sm2Sign` | `publicKey` | 由私钥推导 | 计算 Z 时使用的公钥，通常无需填写 |
| `sm2Sign` / `sm2VerifySignature` | `userId` | `"1234567812345678"` | 签名者标识；签验双方必须一致 |
| `sm2VerifySignature` | `der` | `false` | 是否按 DER 解析签名，需与签名时一致 |
| `sm2VerifySignature` | `hash` | `true` | 是否按带摘要模式验签，需与签名时一致 |

### SM3

| 函数 | 说明 |
| --- | --- |
| `sm3(message, options?)` | 返回 64 位 hex 摘要；`options.key` 为非空 hex 时计算 HMAC-SM3，省略、`null` 或空串时计算普通 SM3 |
| `sm3Pbkdf2(password, saltHex, iterations = 10000, outLength = 32)` | PBKDF2-HMAC-SM3，返回 hex 字符串。`saltHex` 非空 hex 且 ≤ 64 字节；`iterations` 范围 1–2147483647；`outLength` 为 1–4096 字节 |

### SM4

| 函数 | 说明 |
| --- | --- |
| `sm4Encrypt(message, key, options?)` | 加密 UTF-8 字符串；默认 ECB + `pkcs#7`，返回 hex 密文 |
| `sm4Decrypt(cipherText, key, options?)` | 解密为 UTF-8 明文字符串；选项需与加密一致 |
| `sm4CtrCrypt(dataHex, keyHex, ivHex)` | SM4-CTR，加解密同一函数；三个参数均为 hex，`keyHex` / `ivHex` 各 16 字节，返回 hex |

SM4 的 `padding`、`mode`、`iv`、`output` 选项见上文 [SM4 加解密](#sm4-加解密ecb--cbc)。

## 平台支持

| 平台 | 支持 | 要求与说明 |
| --- | --- | --- |
| H5 | 全量 API | WebAssembly；随机数使用 `window.crypto.getRandomValues`，需 HTTPS 或 localhost；Chrome ≥ 80 / Safari ≥ 12 |
| Android（蒸汽模式 / 原生引擎） | 全量 API | Node-API 原生库 `libUasmSmCryptoX.so`（arm64-v8a / x86_64）；Android API 级别 ≥ 23；`utssdk/app-js` 对两种模式通用，蒸汽模式无需自定义基座 |
| iOS | 全量 API | `UasmSmCryptoX.xcframework` 含真机 arm64 与模拟器 arm64 / x86_64；最低 iOS 15 |
| 微信小程序 | 全量 API | `WXWebAssembly`；需基础库 ≥ 2.25.3（`wx.getRandomValues`） |
| HarmonyOS（蒸汽模式） | 全量 API | Node-API 原生库 `libUasmSmCryptoX.so`（arm64-v8a / x86_64，ArkTS / JSVM 双运行时）；HarmonyOS NEXT（5.0.0+）；`utssdk/app-harmony` 入口（导出 `SmCryptoX` uasm 契约） |

> 蒸汽模式（`manifest.json` 的 `uni-app-x.vapor`）开关不再影响本插件：`utssdk/app-js` 对两种模式通用。
> HarmonyOS 仅支持蒸汽模式（uasm 鸿蒙端不支持 VDOM）；ArkTS 运行时需 HBuilderX ≥ 5.31，JSVM 运行时需 ≥ 5.41。

### uni-app（vue3）支持范围

| 宿主 | H5 | 微信小程序 | App | 说明 |
| --- | --- | --- | --- | --- |
| uni-app x（≥ 5.31） | ✅ | ✅ | ✅（Android / iOS / HarmonyOS） | 走 `uni.loadUasm`（uasm 机制） |
| uni-app vue3（≥ 3.9） | ✅ | ✅ | ❌ | 无 uasm 机制，H5 / 小程序走 `utssdk/wasm-loader.js` fallback（内嵌 wasm + `WebAssembly` / `WXWebAssembly`）；App 端请改用纯 JS 的上游 [sm-crypto](https://github.com/JuneAndGreen/sm-crypto) |
| uni-app vue2 | ❌ | ❌ | ❌ | 未适配（emscripten ESM 胶水不保证 webpack4 兼容） |

两宿主由条件编译（`UNI-APP-X`）自动切换加载路径，互不打包对方代码：uni-app x 产物零 fallback 冗余，uni-app（vue3）产物零 uasm 依赖。

## 实现与维护

### 架构

Cargo workspace 内的 Rust 核心（`native/core`：纯 Rust 核心 crate `sm-core`（SM2/SM3/SM4/SM4-GCM + hex 工具）；`native/rust`：`smx_*` C ABI 薄壳（包 `sm-crypto-x-capi`），产物仍为 `libsm_crypto_core.a`）经 uasm 输出全平台产物，各端共用同一套 API 契约（[`utssdk/interface.uts`](utssdk/interface.uts)）。SM4-GCM 已在 `sm-core` 中实现但暂未暴露到 UTS API：

| 平台 | 载体 | 说明 |
| --- | --- | --- |
| H5 | WebAssembly（`uasm/web`） | emscripten 纯 C 导出 + post-js 胶水 |
| 微信小程序 | WebAssembly（`uasm/mp-weixin`） | 同一份胶水，编译器注入 `WXWebAssembly` 加载 |
| Android（蒸汽模式 / 原生引擎） | Node-API 原生库（`uasm/app-android`） | `libUasmSmCryptoX.so`（arm64-v8a / x86_64） |
| iOS（原生引擎） | Node-API 原生库（`uasm/app-ios`） | `UasmSmCryptoX.xcframework`（真机 + 模拟器） |
| HarmonyOS（蒸汽模式） | Node-API 原生库（`uasm/app-harmony`） | `libUasmSmCryptoX.so`（arm64-v8a / x86_64，`uni-gyp --runtime=dual` ArkTS / JSVM 双运行时） |
| uni-app（vue3）H5 / 微信小程序 | 同一份 wasm，内嵌 base64（`utssdk/smx-wasm-b64.js`） | `utssdk/wasm-loader.js` 经 `instantiateWasm` 钩子注入 `WebAssembly` / `WXWebAssembly` 实例化，零静态资源拷贝；仅 `#ifndef UNI-APP-X` 分支编入 |

### 随机数

- H5：`window.crypto.getRandomValues`（需 HTTPS 或 localhost）。
- App：系统 CSPRNG（Rust `getrandom`）。
- 微信小程序：appservice 无全局 `crypto`，`utssdk/mp-weixin/rng-shim.js` 用 `wx.getRandomValues` 预取 8KB 安全随机池，并安装同步 `getRandomValues` 垫片；池耗尽时抛 `SM2_RNG_EXHAUSTED` 并后台补池，绝不回退 `Math.random`。

### 与 sm-crypto 0.5.9 的兼容性

已与 0.5.9 做全矩阵对拍（691 项，见 `test/diff.mjs`），覆盖加解密两模式、密钥操作、签名验签 `hash × der × userId`、严格 DER、SM3 / HMAC、SM4 各填充 / 模式 / 数组输出、错误语义、0.5.9 加固项与复核回归；**wasm、NAPI、uni-app（vue3）fallback 三套加载路径各跑一遍全绿**（`SMX_TEST_NAPI=1` 切换到宿主 `.node`，由 `native/build-napi-test.sh` 构建；`SMX_TEST_FALLBACK=1` 切换到 `utssdk/wasm-loader.js`）。`test/mp-sim.mjs` 使用真实小程序转换器仿真验证 mp 产物，`test/mp-vue3-sim.mjs` 模拟微信 appservice（`WXWebAssembly` + 内嵌 wasm）冒烟 uni-app（vue3）mp 产物，`test/harmony-sim.mjs` 用真实 app-harmony uasm 转换器校验 HarmonyOS 入口与产物。

包含 0.5.9 的四条加固（签名可延展性修复）：

- 非 DER 签名必须是恰好 128 位纯 hex 的 `r||s`（`s` 前补 `00`、含非 hex 字符一律验签失败）；
- DER 签名必须是纯 hex（空格、`+` 等不再被 jsbn 静默跳过）；
- 公钥含非 hex 字符一律判非法（含压缩公钥）；
- `sm2Decrypt` 入口校验密文是纯 hex 且长度至少 192 个 hex 字符，否则返回 `''`。

已知的故意差异（均为垃圾输入；0.5.9 也未改这些点，属 jsbn 解析怪癖）：

- 非十六进制私钥 / 公钥：jsbn 会把字母按 36 进制解析出结果，本实现直接抛 `Invalid private key` / `Invalid public key`（含多字节字符）；
- SM4 的 `padding: null`：jsbn 版视为不填充，本实现与省略时一致按 `pkcs#7` 处理，需要不填充请写 `padding: 'none'`；
- `sm2CompressPublicKey`（对应上游 `compressPublicKeyHex`）保留对非十六进制 `y` 的 jsbn 奇偶行为（对拍覆盖）。

边界保真：出入核心的字符串按「UTF-8 字节 hex」过界，**含 NUL（`\0`）的消息 / 明文可完整往返**，不被 C 字符串边界截断；多字节垃圾输入一律判非法（绝不 panic）。

### 目录结构

```
sm-crypto-x/
├── package.json                 # 插件清单（HBuilderX / uni-app-x ^5.31，uasm）
├── README.md / changelog.md / LICENSE
├── uasm/                        # 全平台构建产物（wasm、.so、xcframework、胶水）
│   ├── index.d.ts               # IDE 类型提示
│   ├── web/                     # H5 wasm + 胶水
│   ├── mp-weixin/               # 微信小程序 wasm.br + 胶水
│   ├── app-android/             # Android .so
│   ├── app-harmony/             # HarmonyOS .so（ArkTS / JSVM 双运行时）
│   └── app-ios/                 # iOS xcframework
├── utssdk/
│   ├── interface.uts            # API 类型契约
│   ├── wasm-loader.js           # uni-app（vue3）fallback 加载器（内嵌 wasm，经 instantiateWasm 注入）
│   ├── smx-wasm-b64.js          # wasm 的 base64 内嵌（构建生成物，build-wasm.sh 生成）
│   ├── web/index.uts            # H5 入口（uni-app x: uni.loadUasm；uni-app vue3: wasm-loader）
│   ├── app-js/index.uts         # Android / iOS 入口（uni.loadUasmSync，蒸汽模式 / 原生引擎共用）
│   ├── app-harmony/index.uts    # HarmonyOS 入口（uni.loadUasmSync，导出 SmCryptoX uasm 契约）
│   └── mp-weixin/
│       ├── index.uts            # 小程序入口（uni-app x: uni.loadUasm；uni-app vue3: wasm-loader）
│       └── rng-shim.js          # wx.getRandomValues 安全随机池
├── Cargo.toml                   # Cargo workspace 根（members: native/core、native/rust；release/dev profile）
├── native/                      # Rust 核心与构建工具链（不随 App 打包）
│   ├── core/                    # sm-core：纯 Rust 核心（SM2 / SM3 / SM4 / SM4-GCM + hex 工具）
│   ├── rust/                    # sm-crypto-x-capi：smx_* C ABI 薄壳 + 构建脚本（产物 libsm_crypto_core.a）
│   ├── wasm/                    # emscripten 入口 + post-js 胶水
│   ├── napi/                    # Node-API 胶水
│   ├── build-wasm.sh            # → uasm/web、uasm/mp-weixin、utssdk/smx-wasm-b64.js
│   └── build-native.sh          # → uasm/app-android、uasm/app-ios、uasm/app-harmony
└── test/
    ├── diff.mjs                 # 与 sm-crypto 0.5.9 全矩阵对拍（wasm / NAPI / fallback 三后端）
    ├── mp-sim.mjs               # 微信小程序转换仿真
    ├── mp-vue3-sim.mjs          # uni-app（vue3）mp 产物冒烟（WXWebAssembly + 内嵌 wasm）
    ├── harmony-sim.mjs          # HarmonyOS uasm 转换仿真 + 产物校验
    └── ref/                     # 对拍参考（仅测试用，不进任何构建）
```

### 重新构建（维护者）

```bash
cd uni_modules/sm-crypto-x/native
npm install                 # 装 @dcloudio/uni-gyp
./build-wasm.sh             # → uasm/web、uasm/mp-weixin（emscripten 3.x / rustup wasm32-unknown-emscripten）
./build-native.sh           # → uasm/app-android（NDK 27）、uasm/app-ios（Xcode，deployment target 15）
./build-native.sh harmony   # → uasm/app-harmony（OHOS_NDK_HOME，ArkTS / JSVM 双运行时）
./build-napi-test.sh        # 宿主 .node（NAPI 胶水测试件）
npm test                    # 对拍 ×3（wasm + NAPI + fallback 各 691 例）+ 小程序转换仿真 + harmony 仿真
```

`cargo` 命令可在 `native/rust`（或任意 workspace 成员目录）下运行：Cargo 会自动解析到仓库根的 workspace `Cargo.toml`（`sm-core` + `sm-crypto-x-capi`），产物路径不变；`native/rust/.cargo/config.toml` 中的 Android NDK linker 配置只在 `native/rust` 目录下调用时生效（各构建脚本已 `cd` 到该目录）。

构建 HarmonyOS 需要 HarmonyOS / OpenHarmony NDK（`OHOS_NDK_HOME`，需含 `ark_runtime/jsvm.h` 与 `libjsvm`）及 Rust 目标 `aarch64-unknown-linux-ohos` / `x86_64-unknown-linux-ohos`（脚本会自动 `rustup target add`）。

Web 胶水不使用 embind，不含 BigInt 字面量（`0n`），不会触发 esbuild 低目标报错，构建脚本会自动校验；不需要 `emcc -sWASM_BIGINT=0`。

工具链用 **HBuilderV 5.39** 验证（`/Applications/HBuilderV.app`；小程序 / harmony 仿真自动从 `~/.hbuilderv/extensions/dcloud.hbuilderx-uniapp-sdk-*` 取真实转换器）。
`package.json` 的 `engines.HBuilderX` 是 DCloud uni_modules 清单的**固定键名**（语义＝HBuilderX/cli 最低兼容版本），HBuilderV 沿用同一 schema（官方随 HBuilderV 发布的示例插件同样写 `engines.HBuilderX`），不需要为 HBuilderV 改键。

## 许可证与归属

- 本插件：MIT
- Rust 核心按 sm-crypto 0.5.9（MIT）语义实现，算法符合 GM/T 0003、GM/T 0004；增强 API 参照 gmssl-rs（Apache-2.0）
- 依赖的 RustCrypto 组件（sm2 / sm3 / sm4 / primeorder / elliptic-curve 等）：MIT OR Apache-2.0
- `test/ref/sm-crypto-0.5.9.esm.js`：MIT，来自 **sm-crypto 0.5.9**（JuneAndGreen）+ **jsbn 1.1.0**（Tom Wu / Andy Perlitch），仅用于对拍测试
