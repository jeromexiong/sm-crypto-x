// uni-app（vue3）mp-weixin 编译产物冒烟仿真：
// 模拟微信 appservice（WXWebAssembly + wx.getRandomValues），验证 fallback 产物链可运行。
// 运行：SMX_MP_DIST=<项目>/unpackage/dist/dev/mp-weixin node test/mp-vue3-sim.mjs
import { createRequire } from 'node:module'
import path from 'node:path'
import crypto from 'node:crypto'

const require = createRequire(import.meta.url)
const DIST = process.env.SMX_MP_DIST
if (!DIST) {
  console.error('FATAL: 需要 SMX_MP_DIST 环境变量（uni-app vue3 mp-weixin 产物目录）')
  process.exit(1)
}

// 微信 appservice 环境垫片
globalThis.WXWebAssembly = WebAssembly
if (typeof globalThis.atob !== 'function') {
  globalThis.atob = (b64) => Buffer.from(b64, 'base64').toString('binary')
}

const MOD = path.join(DIST, 'uni_modules', 'sm-crypto-x')
const { loadSmxModule } = require(path.join(MOD, 'utssdk', 'wasm-loader.js'))

let pass = 0
let fail = 0
function eq(name, got, want) {
  if (got === want) {
    pass++
  } else {
    fail++
    console.log(`FAIL ${name}: got=${JSON.stringify(got)} want=${JSON.stringify(want)}`)
  }
}

const smx = await loadSmxModule()
console.log('[mp-vue3-sim] fallback 加载成功（WXWebAssembly + base64 wasm）')

const kp = smx.sm2GenerateKeyPair().split(',')
eq('sm2 keypair priv len', kp[0].length, 64)
eq('sm2 keypair pub len', kp[1].length, 130)

const ct = smx.sm2Encrypt('123456', kp[1], 1)
eq('sm2 roundtrip', smx.sm2Decrypt(ct, kp[0], 1), '123456')

const sig = smx.sm2Sign('hello', kp[0], true, false, null, null)
eq('sm2 sign/verify', smx.sm2VerifySignature('hello', sig, kp[1], true, false, null), true)

eq('sm3 abc', smx.sm3('abc', null), '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0')

const key = '0123456789abcdeffedcba9876543210'
const e = smx.sm4Encrypt('hello sm4', key, null, null, null, null)
eq('sm4 roundtrip', smx.sm4Decrypt(e, key, null, null, null, null), 'hello sm4')

const ctr = smx.sm4Ctr('00112233445566778899aabbccddeeff', key, '000102030405060708090a0b0c0d0e0f')
eq('sm4 ctr len', ctr.length, 32)

eq('pbkdf2 len', smx.sm3Pbkdf2('pwd', '0011', 100, 16).length, 32)

console.log(`==== mp-vue3-sim result: pass=${pass} fail=${fail} ====`)
process.exit(fail === 0 ? 0 : 1)
