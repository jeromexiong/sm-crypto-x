/**
 * 微信小程序 SM2 安全随机池（sm-crypto-x / mp-weixin 专用，纯 JS）
 *
 * 背景
 * ----
 * Rust 核心通过 getrandom 取随机数，wasm 端最终落到 `crypto.getRandomValues`（同步）。
 * 微信小程序 appservice 没有全局 crypto（DevTools 3.17.4 实测），唯一的密码学
 * 安全随机源 `wx.getRandomValues` 是异步回调 API，无法在同步调用中等待。
 *
 * 方案
 * ----
 * 1. 模块加载即用 wx.getRandomValues 预取 8KB 安全随机池（实测 ~2ms）；
 * 2. 同步安装 globalThis.crypto.getRandomValues 垫片，从池中取字节；
 * 3. 消耗过半时后台异步补充新池；池耗尽时显式抛 SM2_RNG_EXHAUSTED，
 *    **绝不回退 Math.random**；
 * 4. 池只存内存，不落 Storage、不跨会话复用。
 *
 * 边界
 * ----
 * - 运行环境自带 crypto.getRandomValues（未来基础库 / 非微信端复用）时直接用原生，不装垫片；
 * - 基础库 < 2.25.3（无 wx.getRandomValues）或 API 失败：抛 SM2_RNG_UNAVAILABLE，明确失败；
 * - 调用方可 `await ensureRngReady()` 预热（登录前调用一次即可覆盖首帧极快点击）。
 */

const POOL_SIZE = 8192
const REFILL_WATERMARK = 2048

let status = 'idle' // idle | loading | ready | failed
let pool = null // Uint8Array | null
let pos = 0
let failure = null
let pending = null

function hasNativeCrypto() {
	try {
		return (
			typeof globalThis !== 'undefined' &&
			globalThis.crypto != null &&
			typeof globalThis.crypto.getRandomValues === 'function'
		)
	} catch (e) {
		return false
	}
}

function makeError(code, detail) {
	const err = new Error(code + ': ' + detail)
	err.name = 'SmCryptoRngError'
	return err
}

function markFailed(err) {
	status = 'failed'
	failure = err
	try {
		console.error('[sm-crypto-x/mp-weixin] ' + err.message)
	} catch (e) {}
}

function requestBytes(length) {
	return new Promise(function (resolve, reject) {
		if (typeof wx === 'undefined' || typeof wx.getRandomValues !== 'function') {
			reject(makeError('SM2_RNG_UNAVAILABLE', '当前微信基础库不支持 wx.getRandomValues（需 2.25.3+）'))
			return
		}
		try {
			wx.getRandomValues({
				length: length,
				success: function (res) {
					resolve(new Uint8Array(res.randomValues))
				},
				fail: function (err) {
					reject(
						makeError(
							'SM2_RNG_UNAVAILABLE',
							'wx.getRandomValues 失败：' + (err && err.errMsg ? err.errMsg : 'unknown')
						)
					)
				},
			})
		} catch (e) {
			reject(makeError('SM2_RNG_UNAVAILABLE', 'wx.getRandomValues 调用异常：' + String(e)))
		}
	})
}

function refill() {
	if (status === 'failed' || pending != null) return
	pending = requestBytes(POOL_SIZE)
		.then(function (bytes) {
			pool = bytes
			pos = 0
			status = 'ready'
			pending = null
		})
		.catch(function (e) {
			pending = null
			markFailed(e)
		})
}

function installShim() {
	if (hasNativeCrypto()) return
	try {
		globalThis.crypto = {
			getRandomValues: function (arr) {
				if (status === 'failed') throw failure
				if (status !== 'ready' || pool == null) {
					if (status === 'idle') prefetch()
					throw makeError('SM2_RNG_NOT_READY', '安全随机池尚未就绪，请稍后重试或先 await ensureRngReady()')
				}
				if (pos + arr.length > pool.length) {
					refill()
					throw makeError('SM2_RNG_EXHAUSTED', '安全随机池已耗尽，稍后重试（不会回退 Math.random）')
				}
				for (let i = 0; i < arr.length; i++) {
					arr[i] = pool[pos++]
				}
				if (pool.length - pos < REFILL_WATERMARK) refill()
				return arr
			},
		}
	} catch (e) {
		markFailed(makeError('SM2_RNG_UNAVAILABLE', '无法安装 getRandomValues 垫片：' + String(e)))
	}
}

function prefetch() {
	if (status === 'ready') return Promise.resolve()
	if (status === 'failed') return Promise.reject(failure)
	if (pending != null) return pending
	status = 'loading'
	pending = requestBytes(POOL_SIZE)
		.then(function (bytes) {
			pool = bytes
			pos = 0
			status = 'ready'
			pending = null
		})
		.catch(function (e) {
			pending = null
			markFailed(e)
			throw e
		})
	// 没人 await 也不产生 unhandledRejection
	pending.catch(function () {})
	return pending
}

/** 等待安全随机池就绪（可选预热）。 */
export function ensureRngReady() {
	if (hasNativeCrypto()) return Promise.resolve()
	installShim()
	return prefetch()
}

// 模块加载即安装垫片并开始预取（登录页加载 → 用户输入 → 点击登录，留足时间）
if (!hasNativeCrypto()) {
	installShim()
	prefetch().catch(function () {})
}
