// sm-crypto-x 对拍测试：Rust/uasm 实现 vs sm-crypto 0.5.9 参考实现
// 运行：node test/diff.mjs   （需要先 native/build-wasm.sh 生成 uasm 产物）
import fs from 'node:fs'
import path from 'node:path'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import ref from './ref/sm-crypto-0.5.9.esm.js'

const here = path.dirname(fileURLToPath(import.meta.url))
// SMX_TEST_NAPI=1 时打 NAPI 胶水（宿主 .node，用 native/build-napi-test.sh 构建），
// SMX_TEST_FALLBACK=1 时打 uni-app（vue3）fallback 加载器（utssdk/wasm-loader.js + 内嵌 wasm），
// 否则打 wasm 胶水（web/mp 共用，uasm 直连）。同一套用例必须各后端全绿。
let smx
if (process.env.SMX_TEST_NAPI === '1') {
  const require = createRequire(import.meta.url)
  smx = require(path.join(here, 'smx_napi_test.node'))
  console.log('[diff] 被测：NAPI 胶水（宿主 .node）')
} else if (process.env.SMX_TEST_FALLBACK === '1') {
  const { loadSmxModule } = await import('../utssdk/wasm-loader.js')
  smx = await loadSmxModule()
  console.log('[diff] 被测：uni-app（vue3）fallback 加载器（utssdk/wasm-loader.js）')
} else {
  const Module = (await import('../uasm/web/sm-crypto-x.js')).default
  const wasmBytes = fs.readFileSync(path.join(here, '..', 'uasm', 'web', 'sm-crypto-x.wasm'))
  smx = await Module({
    locateFile: (f) => path.join(here, '..', 'uasm', 'web', f),
    instantiateWasm: (imports, ok) => {
      WebAssembly.instantiate(wasmBytes, imports).then((r) => ok(r.instance, r.module))
      return {}
    },
  })
  console.log('[diff] 被测：wasm 胶水（uasm/web）')
}

let pass = 0
let fail = 0
const failures = []
function check(name, cond, detail) {
  if (cond) {
    pass++
  } else {
    fail++
    failures.push(`${name}${detail === undefined ? '' : ' :: ' + detail}`)
    console.log(`FAIL ${name}${detail === undefined ? '' : ' :: ' + detail}`)
  }
}
function eq(name, got, want) {
  check(name, got === want, `got=${JSON.stringify(got)} want=${JSON.stringify(want)}`)
}
function throws(name, fn, wantMsg) {
  let got = null
  try {
    fn()
  } catch (e) {
    got = e.message
  }
  if (wantMsg === undefined) {
    check(name, got !== null, 'expected throw, got none')
  } else {
    eq(name, got, wantMsg)
  }
}

/* ---------------- helpers ---------------- */
const hexToBytes = (h) => {
  const s2 = h.length % 2 ? '0' + h : h
  return s2 === '' ? [] : s2.match(/../g).map((x) => parseInt(x, 16) & 255)
}
const bytesToHex = (b) => b.map((x) => (x & 255).toString(16).padStart(2, '0')).join('')
const pad64 = (s) => (s.length >= 64 ? s : '0'.repeat(64 - s.length) + s)

// 独立参考：教材式 SM2 点乘（BigInt），用于 ECDH / 密钥推导交叉验证
const P = BigInt('0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF')
const AA = BigInt('0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC')
const BB = BigInt('0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93')
const N = BigInt('0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123')
const modp = (x) => ((x % P) + P) % P
const invp = (x) => {
  let a = modp(x), e = P - 2n, r = 1n
  while (e > 0n) {
    if (e & 1n) r = (r * a) % P
    a = (a * a) % P
    e >>= 1n
  }
  return r
}
function ptAdd(p1, p2) {
  if (p1 === null) return p2
  if (p2 === null) return p1
  const [x1, y1] = p1, [x2, y2] = p2
  if (x1 === x2 && modp(y1 + y2) === 0n) return null
  const lam = p1 === p2 ? modp(3n * x1 * x1 + AA) * invp(2n * y1) % P : modp(y2 - y1) * invp(modp(x2 - x1)) % P
  const x3 = modp(lam * lam - x1 - x2)
  return [x3, modp(lam * (x1 - x3) - y1)]
}
function ptMul(k, p) {
  let acc = null, add = p
  let d = ((k % N) + N) % N
  while (d > 0n) {
    if (d & 1n) acc = ptAdd(acc, add)
    add = ptAdd(add, add)
    d >>= 1n
  }
  return acc
}
const G = [
  BigInt('0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7'),
  BigInt('0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0'),
]
const hexToBig = (h) => BigInt('0x' + (h.length ? h : '0'))
const bigToHex = (v) => pad64(v.toString(16))

/* ---------------- 参考 Z / PBKDF2 / CTR（独立实现） ---------------- */
const refHmac = (keyBytes, msgBytes) => hexToBytes(ref.sm3(msgBytes, { key: bytesToHex(keyBytes) }))
function refZ(pubHex, userId) {
  if (pubHex.length === 66) {
    const x = hexToBig(pubHex.slice(2))
    const alpha = modp(x * x * x + AA * x + BB)
    let y = 1n, e = (P + 1n) / 4n, base = alpha
    while (e > 0n) {
      if (e & 1n) y = (y * base) % P
      base = (base * base) % P
      e >>= 1n
    }
    const wantOdd = pubHex.slice(0, 2) === '03'
    if ((y & 1n) === (wantOdd ? 0n : 1n)) y = P - y
    pubHex = '04' + bigToHex(x) + bigToHex(y)
  }
  const uid = []
  for (let i = 0; i < userId.length; i++) {
    const cp = userId.codePointAt(i)
    if (cp > 0xffff) i++
    if (cp <= 0x7f) uid.push(cp)
    else if (cp <= 0x7ff) uid.push(0xc0 | (cp >> 6), 0x80 | (cp & 63))
    else if (cp <= 0xffff) uid.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63))
    else uid.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63))
  }
  const entl = uid.length * 8
  const data = [entl >> 8, entl & 255, ...uid]
  for (const h of [
    'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC',
    '28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93',
    '32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7',
    'BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0',
    pubHex.slice(2, 66),
    pubHex.slice(66),
  ]) data.push(...hexToBytes(h))
  return ref.sm3(data)
}
function refPbkdf2(passwordBytes, saltBytes, iters, outLen) {
  const out = []
  let block = 1
  while (out.length < outLen) {
    const u1 = refHmac(passwordBytes, [...saltBytes, (block >> 24) & 255, (block >> 16) & 255, (block >> 8) & 255, block & 255])
    const acc = u1.slice()
    let u = u1
    for (let i = 1; i < iters; i++) {
      u = refHmac(passwordBytes, u)
      for (let j = 0; j < 32; j++) acc[j] ^= u[j]
    }
    out.push(...acc.slice(0, outLen - out.length))
    block++
  }
  return bytesToHex(out)
}
function refCtr(dataBytes, keyBytes, ivBytes) {
  const out = []
  const ctr = ivBytes.slice()
  for (let off = 0; off < dataBytes.length; off += 16) {
    const ks = hexToBytes(ref.sm4.encrypt(ctr, bytesToHex(keyBytes), { padding: 'none' }))
    for (let i = 0; i < 16 && off + i < dataBytes.length; i++) out.push(dataBytes[off + i] ^ ks[i])
    for (let i = 15; i >= 0; i--) {
      ctr[i] = (ctr[i] + 1) & 255
      if (ctr[i] !== 0) break
    }
  }
  return bytesToHex(out)
}

/* ================= 1. sm3 ================= */
const MSGS = ['', '123456', 'hello', '中文密码😀', 'a'.repeat(200)]
const KEYS = ['', '00', '0102030405', '0abc', 'zz'.repeat(16), 'ab'.repeat(35), '0123456789abcdeffedcba9876543210']
for (const m of MSGS) {
  for (const k of KEYS) {
    const want = k === '' ? ref.sm3(m) : ref.sm3(m, { key: k })
    eq(`sm3 key=${k || '(none)'} msg=${m.slice(0, 8)}`, smx.sm3(m, k === '' ? null : k), want)
  }
}

/* ================= 2. sm4 ================= */
const SM4_KEY = '0123456789abcdeffedcba9876543210'
const SM4_IV = '000102030405060708090a0b0c0d0e0f'
for (const msg of MSGS) {
  for (const padding of [undefined, 'pkcs#5', 'pkcs#7', 'none', '']) {
    for (const mode of [undefined, 'cbc']) {
      const keyOpts = {}
      if (padding !== undefined) keyOpts.padding = padding
      if (mode !== undefined) keyOpts.mode = mode
      if (mode === 'cbc') keyOpts.iv = SM4_IV
      const label = `sm4 pad=${padding} mode=${mode || 'ecb'} msg=${msg.slice(0, 8)}`
      let wantHex, gotHex
      try {
        wantHex = ref.sm4.encrypt(msg, SM4_KEY, keyOpts)
      } catch (e) {
        wantHex = 'THROW:' + e.message
      }
      try {
        gotHex = smx.sm4Encrypt(msg, SM4_KEY, padding, mode, SM4_IV, undefined)
      } catch (e) {
        gotHex = 'THROW:' + e.message
      }
      eq(label + ' enc', gotHex, wantHex)
      // output=array 与 hex 结果一致性
      if (!wantHex.startsWith('THROW')) {
        eq(label + ' enc array', smx.sm4Encrypt(msg, SM4_KEY, padding, mode, SM4_IV, 'array').join(','), hexToBytes(wantHex).join(','))
        let wantDec, gotDec
        try {
          wantDec = ref.sm4.decrypt(wantHex, SM4_KEY, keyOpts)
        } catch (e) {
          wantDec = 'THROW:' + e.message
        }
        try {
          gotDec = smx.sm4Decrypt(wantHex, SM4_KEY, padding, mode, SM4_IV, undefined)
        } catch (e) {
          gotDec = 'THROW:' + e.message
        }
        eq(label + ' dec', gotDec, wantDec)
        if (!wantDec.startsWith('THROW')) {
          eq(label + ' dec array', smx.sm4Decrypt(wantHex, SM4_KEY, padding, mode, SM4_IV, 'array').join(','), hexToBytes(bytesToHex(Array.isArray(wantDec) ? wantDec : Array.from(Buffer.from(wantDec, 'utf8')))).join(','))
        }
      }
    }
  }
}
throws('sm4 bad key', () => smx.sm4Encrypt('hi', '0123'), 'key is invalid')
throws('sm4 bad iv', () => smx.sm4Encrypt('hi', SM4_KEY, 'pkcs#7', 'cbc', '0011'), 'iv is invalid')
throws('sm4 cbc no iv', () => smx.sm4Encrypt('hi', SM4_KEY, 'pkcs#7', 'cbc', null), 'iv is invalid')
throws('ref sm4 bad key', () => ref.sm4.encrypt('hi', '0123'), 'key is invalid')
throws('ref sm4 bad iv', () => ref.sm4.decrypt('00', SM4_KEY, { mode: 'cbc', iv: '0011' }), 'iv is invalid')
{
  // 构造确定性非法填充：明文结尾 [9,9,9,9,9,5]，解密按 pkcs#7 校验必失败
  const pt = new Array(16).fill(7)
  pt[10] = 9; pt[11] = 9; pt[12] = 9; pt[13] = 9; pt[14] = 9; pt[15] = 5
  const ct = ref.sm4.encrypt(pt, SM4_KEY, { padding: 'none' })
  throws('sm4 bad padding', () => smx.sm4Decrypt(ct, SM4_KEY, 'pkcs#7', undefined, undefined, undefined), 'padding is invalid')
  throws('ref sm4 bad padding', () => ref.sm4.decrypt(ct, SM4_KEY, { padding: 'pkcs#7' }), 'padding is invalid')
}

/* ================= 3. sm2 公钥操作 ================= */
const K1 = { priv: '4c62eeb136f771702e809e0d72c8114395f7b1952a32d0f2f6d3bb52c37ae8f6', pub: '' }
K1.pub = ref.sm2.getPublicKeyFromPrivateKey(K1.priv)
const K2 = { priv: '0000000000000000000000000000000000000000000000000000000000000002', pub: '' }
K2.pub = ref.sm2.getPublicKeyFromPrivateKey(K2.priv)
eq('pub_from_priv K1', smx.sm2GetPublicKeyFromPrivateKey(K1.priv), K1.pub)
eq('pub_from_priv K2', smx.sm2GetPublicKeyFromPrivateKey(K2.priv), K2.pub)
throws('pub_from_priv zero', () => smx.sm2GetPublicKeyFromPrivateKey('0'), 'Invalid private key')

for (const [label, pub] of [
  ['K1 04', K1.pub],
  ['K2 04', K2.pub],
  ['K1 06', '06' + K1.pub.slice(2)],
  ['K1 07', '07' + K1.pub.slice(2)],
  ['K1 02', ref.sm2.compressPublicKeyHex(K1.pub)],
  ['K1 03', (s => (s.startsWith('02') ? '03' : '02') + s.slice(2))(ref.sm2.compressPublicKeyHex(K1.pub))],
  ['128 hex', K1.pub.slice(2)],
  ['00', '00'],
  ['0000', '0000'],
  ['empty', ''],
  ['nonhex', 'zz'],
  ['odd', K1.pub + '0'],
  ['05 prefix', '05' + K1.pub.slice(2)],
  ['off-curve', '04' + '11'.repeat(32) + '22'.repeat(32)],
  ['garbage y', '04' + K1.pub.slice(2, 66) + 'zz'.repeat(32)],
]) {
  eq(`verifyPublicKey ${label}`, smx.sm2VerifyPublicKey(pub), ref.sm2.verifyPublicKey(pub))
}
eq('compare 04 vs 06', smx.sm2ComparePublicKey(K1.pub, '06' + K1.pub.slice(2)), ref.sm2.comparePublicKeyHex(K1.pub, '06' + K1.pub.slice(2)))
eq('compare 04 vs 03', smx.sm2ComparePublicKey(K1.pub, '03' + K1.pub.slice(2)), ref.sm2.comparePublicKeyHex(K1.pub, '03' + K1.pub.slice(2)))
eq('compare bad vs bad', smx.sm2ComparePublicKey('x', 'y'), ref.sm2.comparePublicKeyHex('x', 'y'))
eq('compare K1 vs K2', smx.sm2ComparePublicKey(K1.pub, K2.pub), ref.sm2.comparePublicKeyHex(K1.pub, K2.pub))

for (const [label, pub] of [
  ['K1', K1.pub],
  ['K1 06', '06' + K1.pub.slice(2)],
  ['K1 05', '05' + K1.pub.slice(2)],
  ['garbage y', '04' + 'zz'.repeat(64)],
  ['garbage x', '04' + '0z'.repeat(32) + K1.pub.slice(66)],
  ['zeros', '04' + '00'.repeat(64)],
]) {
  let want
  try {
    want = ref.sm2.compressPublicKeyHex(pub)
  } catch (e) {
    want = 'THROW:' + e.message
  }
  let got
  try {
    got = smx.sm2CompressPublicKey(pub)
  } catch (e) {
    got = 'THROW:' + e.message
  }
  eq(`compress ${label}`, got, want)
}
throws('compress short', () => smx.sm2CompressPublicKey(K1.pub.slice(2)), 'Invalid public key to compress')
throws('ref compress short', () => ref.sm2.compressPublicKeyHex(K1.pub.slice(2)), 'Invalid public key to compress')

{
  const d = BigInt('0x' + K1.priv)
  const pt = ptMul(d, G)
  eq('independent pub K1', '04' + bigToHex(pt[0]) + bigToHex(pt[1]), K1.pub)
}

/* ================= 4. sm2 加解密 ================= */
const PUBS = [['K1', K1.pub, K1.priv], ['K1-02', ref.sm2.compressPublicKeyHex(K1.pub), K1.priv], ['K1-06', '06' + K1.pub.slice(2), K1.priv], ['K2', K2.pub, K2.priv]]
for (const [label, pub, priv] of PUBS) {
  for (const mode of [0, 1]) {
    for (const msg of MSGS) {
      const ct = smx.sm2Encrypt(msg, pub, mode)
      eq(`cross-decrypt ${label} m${mode} msg=${msg.slice(0, 8)}`, ref.sm2.doDecrypt(ct, priv, mode), msg)
      const refCt = ref.sm2.doEncrypt(msg, pub, mode)
      eq(`decrypt ref-ct ${label} m${mode} msg=${msg.slice(0, 8)}`, smx.sm2Decrypt(refCt, priv, mode), msg)
    }
  }
}
throws('encrypt bad pub', () => smx.sm2Encrypt('hi', 'zz'), 'Invalid public key')
throws('ref encrypt bad pub', () => ref.sm2.doEncrypt('hi', 'zz'), 'Invalid public key')
{
  const ct = smx.sm2Encrypt('', K1.pub, 1)
  eq('empty msg ct len', ct.length, 192)
  eq('empty msg roundtrip', smx.sm2Decrypt(ct, K1.priv, 1), '')
}
eq('decrypt wrong priv', smx.sm2Decrypt(smx.sm2Encrypt('hi', K1.pub, 1), K2.priv, 1), '')
eq('ref decrypt wrong priv', ref.sm2.doDecrypt(ref.sm2.doEncrypt('hi', K1.pub, 1), K2.priv, 1), '')
eq('decrypt short', smx.sm2Decrypt('00'.repeat(90), K1.priv, 1), '')
eq('ref decrypt short', ref.sm2.doDecrypt('00'.repeat(90), K1.priv, 1), '')
eq('decrypt mode mismatch', smx.sm2Decrypt(smx.sm2Encrypt('hi', K1.pub, 1), K1.priv, 0), '')
eq('ref decrypt mode mismatch', ref.sm2.doDecrypt(ref.sm2.doEncrypt('hi', K1.pub, 1), K1.priv, 0), '')
{
  const ct = smx.sm2Encrypt('hi', K1.pub, 1)
  eq('decrypt uppercase', smx.sm2Decrypt(ct.toUpperCase(), K1.priv, 1), 'hi')
}
{
  const ct = ref.sm2.doEncrypt([0xff, 0xfe, 0x41], K1.pub, 1)
  throws('decrypt bad utf8', () => smx.sm2Decrypt(ct, K1.priv, 1), 'Malformed UTF-8 data')
  throws('ref decrypt bad utf8', () => ref.sm2.doDecrypt(ct, K1.priv, 1), 'Malformed UTF-8 data')
}
{
  const ct = smx.sm2Encrypt('hi', ref.sm2.compressPublicKeyHex(K1.pub), 1)
  eq('encrypt with compressed pub', ref.sm2.doDecrypt(ct, K1.priv, 1), 'hi')
}

/* ================= 5. 签名 / 验签 ================= */
for (const [label, kp] of [['K1', K1], ['K2', K2]]) {
  for (const hash of [true, false]) {
    for (const der of [true, false]) {
      for (const userId of [undefined, '', '1234567812345678', '自定义 ID😀']) {
        for (const msg of ['hello', '中文', '']) {
          const opts = { hash, der }
          if (userId !== undefined) opts.userId = userId
          const sig = smx.sm2Sign(msg, kp.priv, hash, der, userId === undefined ? null : userId, null)
          eq(`verify oursig ${label} h${hash} d${der} u=${userId} ${msg}`, ref.sm2.doVerifySignature(msg, sig, kp.pub, opts), true)
          const refSig = ref.sm2.doSignature(msg, kp.priv, opts)
          eq(`oursig-verify refsig ${label} h${hash} d${der} u=${userId} ${msg}`, smx.sm2VerifySignature(msg, refSig, kp.pub, hash, der, userId === undefined ? null : userId), true)
          if (userId !== undefined && userId !== '') {
            eq(`userId mismatch ${label} h${hash} d${der}`, smx.sm2VerifySignature(msg, sig, kp.pub, hash, der, 'other'), ref.sm2.doVerifySignature(msg, sig, kp.pub, { hash, der, userId: 'other' }))
          }
        }
      }
    }
  }
}
{
  const sig = smx.sm2Sign('hi', K1.priv, true, false, null, K2.pub)
  eq('sign pub override verify K2', smx.sm2VerifySignature('hi', sig, K2.pub, true, false, null), false)
  eq('ref sign pub override verify K2', ref.sm2.doVerifySignature('hi', ref.sm2.doSignature('hi', K1.priv, { publicKey: K2.pub }), K2.pub, { hash: true }), false)
  const sig2 = smx.sm2Sign('hi', K1.priv, true, false, null, K1.pub.slice(2))
  eq('sign 128-hex pub verify', smx.sm2VerifySignature('hi', sig2, K1.pub, true, false, null), true)
}
const BAD_SIGS = ['', '1', '01'.repeat(32), '01'.repeat(64), '3006020100020100', '3000', '3080020101020101', 'zz', '01'.repeat(63) + 'zz']
for (const sig of BAD_SIGS) {
  for (const [der, label] of [[false, 'raw'], [true, 'der']]) {
    eq(`verify bad sig ${label} ${sig.slice(0, 12)}`, smx.sm2VerifySignature('hi', sig, K1.pub, true, der, null), ref.sm2.doVerifySignature('hi', sig, K1.pub, { der }))
  }
}
eq('verify bad pub', smx.sm2VerifySignature('hi', '00', 'zz', true, false, null), ref.sm2.doVerifySignature('hi', '00', 'zz', {}))
{
  const sig = smx.sm2Sign('hi', K1.priv, true, false, null, null)
  const cpub = ref.sm2.compressPublicKeyHex(K1.pub)
  eq('verify with compressed pub', smx.sm2VerifySignature('hi', sig, cpub, true, false, null), ref.sm2.doVerifySignature('hi', sig, cpub, {}))
}

/* ================= 6. getPoint / generateKeyPair ================= */
{
  const kp = smx.sm2GenerateKeyPair()
  const [priv, pub] = kp.split(',')
  eq('keypair priv len', priv.length, 64)
  eq('keypair pub prefix', pub.slice(0, 2), '04')
  eq('keypair pub len', pub.length, 130)
  eq('keypair verify', smx.sm2VerifyPublicKey(pub), true)
  eq('keypair pub_from_priv', smx.sm2GetPublicKeyFromPrivateKey(priv), pub)
  const point = smx.sm2GetPoint().split(',')
  eq('getPoint fields', point.length, 4)
  eq('getPoint k == priv', point[2], point[0])
  eq('getPoint x1 == pub x', point[3], point[1].slice(2, 66))
  const refPoint = ref.sm2.getPoint()
  eq('ref getPoint k hex', pad64(refPoint.k.toString(16)), refPoint.privateKey)
  eq('ref getPoint x1 hex', pad64(refPoint.x1.toString(16)), refPoint.publicKey.slice(2, 66))
}

/* ================= 7. 增强 API（gmssl 参照） ================= */
for (const [label, pub] of PUBS) {
  eq(`computeZ ${label}`, smx.sm2ComputeZ(pub, '1234567812345678'), refZ(pub, '1234567812345678'))
  eq(`computeZ empty id ${label}`, smx.sm2ComputeZ(pub, ''), refZ(pub, ''))
}
{
  const a = ptMul(hexToBig(K1.priv), [hexToBig(K2.pub.slice(2, 66)), hexToBig(K2.pub.slice(66))])
  eq('ecdh vs independent', smx.sm2Ecdh(K1.priv, K2.pub), bigToHex(a[0]))
  eq('ecdh symmetric', smx.sm2Ecdh(K2.priv, K1.pub), smx.sm2Ecdh(K1.priv, K2.pub))
  const selfPt = ptMul(hexToBig(K1.priv) * hexToBig(K1.priv), G)
  eq('ecdh self == [d^2]G x', smx.sm2Ecdh(K1.priv, K1.pub), bigToHex(selfPt[0]))
}
for (const [pw, saltHex, iters, outLen] of [
  ['password', '73616c74', 1, 32],
  ['password', '73616c74', 4096, 32],
  ['中文口令😀', '00', 100, 48],
  ['p', 'a1b2c3d4', 2, 16],
]) {
  eq(`pbkdf2 ${pw} i=${iters} n=${outLen}`, smx.sm3Pbkdf2(pw, saltHex, iters, outLen), refPbkdf2(Array.from(Buffer.from(pw, 'utf8')), hexToBytes(saltHex), iters, outLen))
}
throws('pbkdf2 empty salt', () => smx.sm3Pbkdf2('p', '', 1, 32), 'salt is invalid')
{
  const data = hexToBytes('00112233445566778899aabbccddeeff001122')
  const key = hexToBytes(SM4_KEY)
  const iv = hexToBytes(SM4_IV)
  eq('sm4Ctr', smx.sm4Ctr(bytesToHex(data), SM4_KEY, SM4_IV), refCtr(data, key, iv))
  eq('sm4Ctr roundtrip', smx.sm4Ctr(smx.sm4Ctr(bytesToHex(data), SM4_KEY, SM4_IV), SM4_KEY, SM4_IV), bytesToHex(data))
}

/* ================= 8. 0.5.9 加固（签名/公钥/密文严格化） ================= */
{
  const sig = smx.sm2Sign('hi', K1.priv, true, false, null, null)
  // 非 der：s 前补 00（长度 130）不许通过
  eq('0.5.9 raw sig 00-prefix s', smx.sm2VerifySignature('hi', sig.slice(0, 64) + '00' + sig.slice(64), K1.pub, true, false, null), ref.sm2.doVerifySignature('hi', sig.slice(0, 64) + '00' + sig.slice(64), K1.pub, {}))
  // 非 der：含非 hex 字符（'0' → ' '）不许通过
  eq('0.5.9 raw sig non-hex', smx.sm2VerifySignature('hi', ' ' + sig.slice(1), K1.pub, true, false, null), ref.sm2.doVerifySignature('hi', ' ' + sig.slice(1), K1.pub, {}))
  // 非 der：长度必须恰好 128
  eq('0.5.9 raw sig short', smx.sm2VerifySignature('hi', sig.slice(2), K1.pub, true, false, null), ref.sm2.doVerifySignature('hi', sig.slice(2), K1.pub, {}))
  eq('0.5.9 raw sig long', smx.sm2VerifySignature('hi', sig + '00', K1.pub, true, false, null), ref.sm2.doVerifySignature('hi', sig + '00', K1.pub, {}))
  // der：非 hex 字符不许通过
  const derSig = smx.sm2Sign('hi', K1.priv, true, true, null, null)
  eq('0.5.9 der sig non-hex', smx.sm2VerifySignature('hi', ' ' + derSig.slice(1), K1.pub, true, true, null), ref.sm2.doVerifySignature('hi', ' ' + derSig.slice(1), K1.pub, { der: true }))
  eq('0.5.9 der sig odd', smx.sm2VerifySignature('hi', derSig + '0', K1.pub, true, true, null), ref.sm2.doVerifySignature('hi', derSig + '0', K1.pub, { der: true }))
  // 公钥含非 hex 字符不许判合法
  eq('0.5.9 pub non-hex', smx.sm2VerifyPublicKey(' ' + K1.pub.slice(1)), ref.sm2.verifyPublicKey(' ' + K1.pub.slice(1)))
  eq('0.5.9 pub non-hex compressed', smx.sm2VerifyPublicKey(' ' + ref.sm2.compressPublicKeyHex(K1.pub).slice(1)), ref.sm2.verifyPublicKey(' ' + ref.sm2.compressPublicKeyHex(K1.pub).slice(1)))
  // doDecrypt 校验密文格式与长度
  const ct = smx.sm2Encrypt('hi', K1.pub, 1)
  eq('0.5.9 decrypt non-hex', smx.sm2Decrypt(' ' + ct.slice(1), K1.priv, 1), ref.sm2.doDecrypt(' ' + ct.slice(1), K1.priv, 1))
  eq('0.5.9 decrypt odd len', smx.sm2Decrypt(ct + '0', K1.priv, 1), ref.sm2.doDecrypt(ct + '0', K1.priv, 1))
  eq('0.5.9 decrypt empty', smx.sm2Decrypt('', K1.priv, 1), ref.sm2.doDecrypt('', K1.priv, 1))
  eq('0.5.9 decrypt short hex', smx.sm2Decrypt('00'.repeat(95), K1.priv, 1), ref.sm2.doDecrypt('00'.repeat(95), K1.priv, 1))
  // 大写密文仍可解（isHexString 允许 A-F）
  eq('0.5.9 decrypt uppercase ok', smx.sm2Decrypt(ct.toUpperCase(), K1.priv, 1), 'hi')
  // 奇长但内容合法的密文（尾部补 0）不许解出明文
  eq('0.5.9 decrypt odd valid body', smx.sm2Decrypt(ct.slice(0, 192) + ct.slice(192) + '0', K1.priv, 1), ref.sm2.doDecrypt(ct.slice(0, 192) + ct.slice(192) + '0', K1.priv, 1))
}

/* ================= 9. 复核修复回归（多字节/ NUL / 错误类型 / 默认值） ================= */
{
  // 多字节字符不得 panic（曾会按字节切片崩溃）
  const mbPub = '04' + 'a'.repeat(63) + '中' + 'b'.repeat(62)
  eq('multibyte verifyPublicKey', smx.sm2VerifyPublicKey(mbPub), ref.sm2.verifyPublicKey(mbPub))
  eq('multibyte compare', smx.sm2ComparePublicKey(mbPub, K1.pub), false)
  // 长度恰为 128（JS 字符数）的多字节"公钥"：0.5.9 走 getHash 的 128 分支按垃圾解析（不抛错），
  // 本实现严格判非法抛 Invalid public key（readme「故意差异」：垃圾输入一律报错，不再宽松解析）
  throws('multibyte computeZ', () => smx.sm2ComputeZ(mbPub, 'x'), 'Invalid public key')
  eq('multibyte verify sig', smx.sm2VerifySignature('hi', '00', mbPub, true, false, null), false)
  throws('multibyte encrypt', () => smx.sm2Encrypt('hi', mbPub, 1), 'Invalid public key')
  throws('ref multibyte encrypt', () => ref.sm2.doEncrypt('hi', mbPub, 1), 'Invalid public key')
  const mbSig = '中'.repeat(64)
  eq('multibyte sig', smx.sm2VerifySignature('hi', mbSig, K1.pub, true, false, null), ref.sm2.doVerifySignature('hi', mbSig, K1.pub, {}))
  // 含 NUL 明文往返（边界 hex 编码，不截断）
  const nulCt = ref.sm2.doEncrypt([0x41, 0x00, 0x42], K1.pub, 1)
  eq('nul plaintext decrypt', smx.sm2Decrypt(nulCt, K1.priv, 1), 'A\u0000B')
  const nulRound = smx.sm2Encrypt('A\u0000B', K1.pub, 1)
  eq('nul plaintext roundtrip', smx.sm2Decrypt(nulRound, K1.priv, 1), 'A\u0000B')
  eq('nul plaintext sm3', smx.sm3('A\u0000B', null), ref.sm3([0x41, 0x00, 0x42]))
  eq('nul plaintext sm4', smx.sm4Decrypt(smx.sm4Encrypt('A\u0000B', SM4_KEY, 'pkcs#7', undefined, undefined, undefined), SM4_KEY, 'pkcs#7', undefined, undefined, undefined), 'A\u0000B')
  // 抛错必须是 Error 且带 message（wasm 胶水与 NAPI 胶水同型）
  let errObj = null
  try { smx.sm2Encrypt('x', 'zz', 1) } catch (e) { errObj = e }
  eq('error instanceof Error', errObj instanceof Error, true)
  eq('error message', errObj.message, 'Invalid public key')
  // 默认值：hash 省略 = true（Z 杂凑签名），der 省略 = false
  const sigDefault = smx.sm2Sign('hi', K1.priv)
  eq('sign default hash=true verify', smx.sm2VerifySignature('hi', sigDefault, K1.pub, true, false, null), true)
  eq('sign default hash ref verify', ref.sm2.doVerifySignature('hi', sigDefault, K1.pub, {}), true)
  eq('sign default len', sigDefault.length, 128)
  // pbkdf2 省略迭代/长度 = 10000/32
  eq('pbkdf2 defaults', smx.sm3Pbkdf2('password', '73616c74'), smx.sm3Pbkdf2('password', '73616c74', 10000, 32))
  // cipherMode 省略 = 1（C1C3C2）
  const ctDefault = smx.sm2Encrypt('hi', K1.pub)
  eq('cipherMode default=1', smx.sm2Decrypt(ctDefault, K1.priv, 1), 'hi')
  eq('cipherMode default mismatch', smx.sm2Decrypt(ctDefault, K1.priv, 0), '')
}

console.log(`\n==== diff result: pass=${pass} fail=${fail} ====`)
if (fail > 0) {
  console.log('failures:')
  for (const f of failures) console.log(' -', f)
  process.exit(1)
}
