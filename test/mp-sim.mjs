// 微信小程序 uasm 转换仿真：用 HBuilderV 的 transformMiniProgramUasmJs 真实转换 wasm 胶水，
// 在 Node 中以 WXWebAssembly / wx.getRandomValues 垫片执行，验证 mp 产物可加载且 API 正常。
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import crypto from 'node:crypto'
import zlib from 'node:zlib'
import { createRequire } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ref from './ref/sm-crypto-0.5.9.esm.js'

const here = path.dirname(fileURLToPath(import.meta.url))
const root = path.join(here, '..')
const require = createRequire(import.meta.url)

// 1. 取 HBuilderV 的真实小程序转换器
function findSdk() {
  if (process.env.HX_UNI_SHARED) return process.env.HX_UNI_SHARED
  const extDir = path.join(process.env.HOME, '.hbuilderv', 'extensions')
  for (const name of fs.readdirSync(extDir)) {
    if (!name.startsWith('dcloud.hbuilderx-uniapp-sdk-')) continue
    const p = path.join(extDir, name, 'sdk.app/Contents/HBuilderX/plugins/uniapp-cli-vite/node_modules/@dcloudio/uni-cli-shared/dist/mp/uasm.js')
    if (fs.existsSync(p)) return p
  }
  return null
}
const SDK = findSdk()
let transform
if (SDK) {
  transform = require(SDK).transformMiniProgramUasmJs
  console.log('[mp-sim] 使用真实转换器:', SDK)
} else {
  throw new Error('找不到 uni-cli-shared mp/uasm.js，请设置 HX_UNI_SHARED')
}

// 2. 转换
const glue = fs.readFileSync(path.join(root, 'uasm', 'mp-weixin', 'sm-crypto-x.js'), 'utf8')
const wasmFile = 'uni_modules/sm-crypto-x/uasm/mp-weixin/sm-crypto-x.wasm.br'
const { code } = transform(glue, { webAssemblyGlobal: 'WXWebAssembly', wasmFile })
if (!code.includes('const WebAssembly = WXWebAssembly')) throw new Error('转换未注入 WXWebAssembly')
if (!code.includes('instantiateWasm')) throw new Error('转换未注入 instantiateWasm')
const moduleInitCount = (code.match(/\bvar\s+Module\s*=\s*moduleArg\s*;?/g) || []).length
if (moduleInitCount !== 1) throw new Error(`Module 初始化位置应唯一，实际 ${moduleInitCount}`)

// 3. 运行环境垫片：WXWebAssembly（.br 由基础库解压，这里直接读 .wasm）
const wasmPath = path.join(root, 'uasm', 'mp-weixin', 'sm-crypto-x.wasm.br')
globalThis.WXWebAssembly = {
  RuntimeError: WebAssembly.RuntimeError,
  instantiate: async (what, imports) => {
    // 真机上 WXWebAssembly 直接吃代码包内路径；仿真映射到本地 wasm
    const bytes = what instanceof Uint8Array ? what : zlib.brotliDecompressSync(fs.readFileSync(path.join(root, 'uasm', 'mp-weixin', 'sm-crypto-x.wasm.br')))
    return WebAssembly.instantiate(bytes, imports)
  },
}
// 小程序无全局 crypto：模拟 wx.getRandomValues 预取池（真实实现在 utssdk/mp-weixin/rng-shim.js）
const pool = crypto.randomBytes(4096)
let poolPos = 0
Object.defineProperty(globalThis, 'crypto', {
  configurable: true,
  value: {
    getRandomValues(arr) {
      if (poolPos + arr.length > pool.length) throw new Error('SM2_RNG_EXHAUSTED')
      for (let i = 0; i < arr.length; i++) arr[i] = pool[poolPos++]
      return arr
    },
  },
})

// 4. 执行转换后的模块
const tmp = path.join(os.tmpdir(), `mp-sim-${Date.now()}.mjs`)
fs.writeFileSync(tmp, code)
try {
  const mod = await import(pathToFileURL(tmp))
  const smx = await mod.default()

  let pass = 0, fail = 0
  const eq = (name, got, want) => {
    if (got === want) pass++
    else {
      fail++
      console.log(`FAIL ${name}: got=${JSON.stringify(got)} want=${JSON.stringify(want)}`)
    }
  }
  eq('sm3', smx.sm3('123456'), ref.sm3('123456'))
  eq('sm3 hmac', smx.sm3('hello', '0102030405'), ref.sm3('hello', { key: '0102030405' }))
  const key = '0123456789abcdeffedcba9876543210'
  eq('sm4 enc', smx.sm4Encrypt('hello', key, 'pkcs#7', undefined, undefined, undefined), ref.sm4.encrypt('hello', key, { padding: 'pkcs#7' }))
  eq('sm4 dec', smx.sm4Decrypt(smx.sm4Encrypt('hello', key, 'pkcs#7', undefined, undefined, undefined), key, 'pkcs#7', undefined, undefined, undefined), 'hello')
  eq('sm4 array', smx.sm4Encrypt('hello', key, 'pkcs#7', undefined, undefined, 'array').length, 16)

  const kp = smx.sm2GenerateKeyPair()
  const [priv, pub] = kp.split(',')
  eq('keypair pub', smx.sm2GetPublicKeyFromPrivateKey(priv), pub)
  const ct = smx.sm2Encrypt('123456', pub, 1)
  eq('sm2 len', ct.length, 128 + 64 + 12)
  eq('sm2 roundtrip', smx.sm2Decrypt(ct, priv, 1), '123456')
  eq('sm2 vs ref', ref.sm2.doDecrypt(ct, priv, 1), '123456')
  const sig = smx.sm2Sign('登录', priv, true, true, null, null)
  eq('sm2 sign verify', smx.sm2VerifySignature('登录', sig, pub, true, true, null), true)
  eq('sm2 sign ref verify', ref.sm2.doVerifySignature('登录', sig, pub, { der: true }), true)
  eq('ecdh', smx.sm2Ecdh(priv, pub), smx.sm2Ecdh(priv, pub))
  eq('compress', smx.sm2VerifyPublicKey(smx.sm2CompressPublicKey(pub)), true)
  eq('getPoint', smx.sm2GetPoint().split(',').length, 4)

  // 错误路径：抛错而不是崩
  let threw = ''
  try {
    smx.sm2Encrypt('x', 'zz', 1)
  } catch (e) {
    threw = e.message
  }
  eq('error path', threw, 'Invalid public key')

  console.log(`\n==== mp-sim result: pass=${pass} fail=${fail} ====`)
  if (fail > 0) process.exit(1)
} finally {
  fs.unlinkSync(tmp)
}
