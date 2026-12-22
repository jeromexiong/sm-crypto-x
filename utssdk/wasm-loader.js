/**
 * uni-app（vue3）fallback 加载器：不依赖 uni.loadUasm，直接实例化 emscripten 胶水。
 *
 * uni-app x 走 uasm 机制（uni.loadUasm / uni.loadUasmSync），本文件由
 * utssdk/web 与 utssdk/mp-weixin 入口在 `#ifndef UNI-APP-X` 分支引用。
 *
 * wasm 二进制内嵌为 base64（smx-wasm-b64.js），经 emscripten 的
 * instantiateWasm 钩子注入：H5 用 WebAssembly.instantiate，
 * 微信小程序用 WXWebAssembly.instantiate（支持 ArrayBuffer 入参），
 * 零静态资源拷贝、零 URL 解析，构建器无关。
 *
 * 与 uasm 路径产出同一 Module 形态（sm2* / sm3* / sm4* API，见 wasm_post.js）。
 */
import Module from '../uasm/web/sm-crypto-x.js'
import { SMX_WASM_B64 } from './smx-wasm-b64.js'

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'

/** 纯 JS base64 解码（小程序环境不保证存在 atob，统一走手写解码） */
function decodeBase64(b64) {
	const len = b64.length
	let padding = 0
	if (b64.charAt(len - 1) === '=') padding++
	if (b64.charAt(len - 2) === '=') padding++
	const out = new Uint8Array((len / 4) * 3 - padding)
	let o = 0
	for (let i = 0; i < len; i += 4) {
		const c0 = B64.indexOf(b64.charAt(i))
		const c1 = B64.indexOf(b64.charAt(i + 1))
		const c2 = B64.indexOf(b64.charAt(i + 2))
		const c3 = B64.indexOf(b64.charAt(i + 3))
		out[o++] = (c0 << 2) | (c1 >> 4)
		if (c2 !== -1 && b64.charAt(i + 2) !== '=') out[o++] = ((c1 & 15) << 4) | (c2 >> 2)
		if (c3 !== -1 && b64.charAt(i + 3) !== '=') out[o++] = ((c2 & 3) << 6) | c3
	}
	return out
}

/**
 * 实例化国密核心（Promise 解析为带 sm2 / sm3 / sm4 系列 API 的 Module）。
 * 微信小程序走 WXWebAssembly，其余环境走标准 WebAssembly。
 */
export function loadSmxModule() {
	const bytes = decodeBase64(SMX_WASM_B64)
	return Module({
		instantiateWasm(info, receive) {
			const WA = typeof WXWebAssembly !== 'undefined' ? WXWebAssembly : WebAssembly
			WA.instantiate(bytes, info).then((result) => {
				receive(result.instance, result.module)
			})
			return {}
		},
	})
}
