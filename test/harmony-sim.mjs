// HarmonyOS（app-harmony）uasm 转换仿真：用 uni-cli-shared 的真实 app-harmony uasm 转换器
// 处理 utssdk/app-harmony 入口，校验 lib 名/类型注入与产物布局（ELF 架构、导出符号）。
// 运行：node test/harmony-sim.mjs（需要先 native/build-native.sh harmony 生成 uasm/app-harmony）
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const root = path.join(here, '..')
const require = createRequire(import.meta.url)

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
function ok(name, cond, detail = '') {
  if (cond) {
    pass++
  } else {
    fail++
    console.log(`FAIL ${name}${detail ? ' :: ' + detail : ''}`)
  }
}

// 1. 取 HBuilderV 的真实 app-harmony uasm 转换器（与 uniXArkTSCompiler 同一份）
function findSdk() {
  if (process.env.HX_UNI_SHARED) {
    const p = process.env.HX_UNI_SHARED
    return p.endsWith('.js') ? p : path.join(p, 'uasm.js')
  }
  const extDir = path.join(process.env.HOME, '.hbuilderv', 'extensions')
  for (const name of fs.readdirSync(extDir)) {
    if (!name.startsWith('dcloud.hbuilderx-uniapp-sdk-')) continue
    const p = path.join(extDir, name, 'sdk.app/Contents/HBuilderX/plugins/uniapp-cli-vite/node_modules/@dcloudio/uni-cli-shared/dist/uasm.js')
    if (fs.existsSync(p)) return p
  }
  return null
}
function findTypeScript(sdk) {
  if (process.env.HX_UTS_TYPESCRIPT) return process.env.HX_UTS_TYPESCRIPT
  const pluginsDir = sdk.split(path.sep + 'uniapp-cli-vite' + path.sep)[0]
  return path.join(pluginsDir, 'uniapp-uts-v1/node_modules/@dcloudio/uni-uts-v1/lib/typescript/lib/typescript.js')
}

const SDK = findSdk()
if (!SDK) throw new Error('找不到 uni-cli-shared uasm.js，请设置 HX_UNI_SHARED')
const TS_PATH = findTypeScript(SDK)
if (!fs.existsSync(TS_PATH)) throw new Error(`找不到 uni-uts-v1 TypeScript：${TS_PATH}`)
const shared = require(SDK)
const ts = require(TS_PATH)
console.log('[harmony-sim] 使用真实转换器:', SDK)

// 2. 产物布局与 ELF 架构（arm64-v8a / x86_64，与 UNI_APP_X_TARGET_ARCHS / 设备 abilist 对齐）
const libName = 'libUasmSmCryptoX.so'
const archs = { 'arm64-v8a': 183, x86_64: 62 } // ELF e_machine: AArch64 / x86-64
for (const [arch, machine] of Object.entries(archs)) {
  const file = path.join(root, 'uasm', 'app-harmony', 'libs', arch, libName)
  ok(`libs/${arch}/${libName} 存在`, fs.existsSync(file))
  if (!fs.existsSync(file)) continue
  const buf = fs.readFileSync(file)
  ok(`libs/${arch} ELF magic`, buf.readUInt32BE(0) === 0x7f454c46, buf.subarray(0, 4).toString('hex'))
  eq(`libs/${arch} e_machine`, buf.readUInt16LE(18), machine)
}

// 导出符号（有 OHOS NDK 时校验 ArkTS + JSVM 双入口，跳过时仅提示）
const ndk = process.env.OHOS_NDK_HOME || process.env.HARMONY_NDK_HOME
const nm = ndk ? path.join(ndk, 'llvm', 'bin', 'llvm-nm') : ''
if (nm && fs.existsSync(nm)) {
  const { execFileSync } = require('node:child_process')
  for (const arch of Object.keys(archs)) {
    const file = path.join(root, 'uasm', 'app-harmony', 'libs', arch, libName)
    if (!fs.existsSync(file)) continue
    const out = execFileSync(nm, ['-D', '--defined-only', file], { encoding: 'utf8' })
    for (const sym of ['napi_register_module_v1', 'node_api_module_get_api_version_v1', 'uni_napi_jsvm_register_module_v1', 'uni_napi_jsvm_module_get_abi_version_v1']) {
      ok(`libs/${arch} 导出 ${sym}`, out.includes(' ' + sym))
    }
  }
} else {
  console.log('[harmony-sim] 未设置 OHOS_NDK_HOME，跳过导出符号校验')
}

// 3. uasm 扫描：uni_modules/<id>/uasm/app-harmony/libs/<abi>/libUasmSmCryptoX.so
const inputDir = fs.mkdtempSync(path.join(os.tmpdir(), 'harmony-sim-'))
fs.mkdirSync(path.join(inputDir, 'uni_modules'))
fs.symlinkSync(root, path.join(inputDir, 'uni_modules', 'sm-crypto-x'))
process.env.UNI_INPUT_DIR = inputDir
process.env.UNI_APP_X_DOM2 = 'true' // uasm 转换器仅在蒸汽模式注册
process.env.UNI_APP_X_TARGET_ARCHS = JSON.stringify(['arm64-v8a'])

const modules = shared.initUasmModules(inputDir)
const harmony = modules['sm-crypto-x']?.platforms?.['app-harmony']
ok('扫描到 app-harmony 资源', !!harmony)
eq('app-harmony 架构', Object.keys(harmony?.archs ?? {}).sort().join(','), 'arm64-v8a,x86_64')
eq('app-harmony lib 文件', harmony?.archs?.['arm64-v8a']?.file, `uni_modules/sm-crypto-x/uasm/app-harmony/libs/arm64-v8a/${libName}`)
eq('load 路径（Release）', shared.resolveUasmLoadPath('uni_modules/sm-crypto-x', 'app-harmony', true), libName)
eq('load 路径（开发）', shared.resolveUasmLoadPath('uni_modules/sm-crypto-x', 'app-harmony', false), libName)
eq(
  'copy assets（开发）',
  shared.resolveUasmCopyAssets('app-harmony', false).join(','),
  `uni_modules/sm-crypto-x/uasm/app-harmony/libs/arm64-v8a/**/*`
)

// 4. 转换 utssdk/app-harmony 入口：注入 lib 名 + 类型参数 SmCryptoX（= 插件 id 驼峰首字母大写）
const entry = path.join(root, 'utssdk', 'app-harmony', 'index.uts')
const code = fs.readFileSync(entry, 'utf8')
const creator = shared.initUasmTransformerCreator('app-harmony')
ok('注册 app-harmony uasm 转换器', !!creator)
const { before } = creator(ts)
const sf = ts.createSourceFile(entry, code, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS)
const result = ts.transform(sf, [before])
const out = ts.createPrinter().printFile(result.transformed[0])
result.dispose()
ok('loadUasmSync 注入 lib 名与类型参数', out.includes(`uni.loadUasmSync<SmCryptoX>("${libName}")`))
ok('注入 SmCryptoX 类型导入', out.includes(`import { SmCryptoX } from "@/uni_modules/sm-crypto-x"`), out.split('\n').slice(0, 12).join(' | '))
ok('入口导出 SmCryptoX 接口', /export interface SmCryptoX/.test(code))

// 5. 契约一致：app-harmony 与 app-js / web / mp-weixin 入口导出同名 API
const apiNames = (src) => [...src.matchAll(/^export function (\w+)/gm)].map((m) => m[1]).sort().join(',')
const harmonyApis = apiNames(code)
for (const entryFile of ['app-js/index.uts', 'web/index.uts', 'mp-weixin/index.uts']) {
  eq(`API 面与 ${entryFile} 一致`, harmonyApis, apiNames(fs.readFileSync(path.join(root, 'utssdk', entryFile), 'utf8')))
}

console.log(`\n==== harmony-sim result: pass=${pass} fail=${fail} ====`)
fs.rmSync(inputDir, { recursive: true, force: true })
if (fail > 0) process.exit(1)
