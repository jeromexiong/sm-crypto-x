// uasm 导出 API 类型提示（仅 IDE 语法提示用；UTS 侧契约见 ../utssdk/interface.uts）
/** uasm 模块导出 API（uni.loadUasm / uni.loadUasmSync 返回的模块结构） */
export interface SmCryptoXModule {
  /** 生成 SM2 密钥对。@returns "privateKey,publicKey"（逗号分隔，hex，公钥 04 开头 130 位） */
  sm2GenerateKeyPair(): string
  /** 由私钥推导公钥。@param privateKey hex 私钥 @returns 04 开头 hex 公钥 */
  sm2GetPublicKeyFromPrivateKey(privateKey: string): string
  /** 压缩公钥。@param publicKey 04 开头 hex 公钥 @returns 02/03 开头压缩公钥 */
  sm2CompressPublicKey(publicKey: string): string
  /** 比较两个公钥是否等价（压缩/非压缩可互比）。 */
  sm2ComparePublicKey(a: string, b: string): boolean
  /** 校验公钥合法性（含压缩公钥；非 hex 一律 false）。 */
  sm2VerifyPublicKey(publicKey: string): boolean
  /** SM2 加密。@param cipherMode 1=C1C3C2（默认）0=C1C2C3 @throws 公钥非法时抛 "Invalid public key" */
  sm2Encrypt(message: string, publicKey: string, cipherMode?: number): string
  /** SM2 解密。解密失败（错私钥/密文被改/模式不符）返回 ''，不抛错。@param cipherMode 需与加密一致 */
  sm2Decrypt(cipherText: string, privateKey: string, cipherMode?: number): string
  /** SM2 签名。@param hash 是否先做 SM3 摘要（默认 true）@param der 输出 DER 编码（默认 false，r||s 128 位 hex）@param userId 默认 "1234567812345678" */
  sm2Sign(message: string, privateKey: string, hash?: boolean, der?: boolean, userId?: string | null, publicKey?: string | null): string
  /** SM2 验签。验签失败返回 false，不抛错。参数需与签名时一致。 */
  sm2VerifySignature(message: string, signature: string, publicKey: string, hash?: boolean, der?: boolean, userId?: string | null): boolean
  /** 获取签名随机点。@returns "privateKey,publicKey,k,x1"（调试/协议用） */
  sm2GetPoint(): string
  /** SM2 ECDH 密钥协商。@returns 共享密钥 x 坐标 32 字节 hex */
  sm2Ecdh(privateKey: string, peerPublicKey: string): string
  /** 计算 SM2 用户 Z 值。@param userId 默认 "1234567812345678" */
  sm2ComputeZ(publicKey: string, userId?: string | null): string
  /** SM3 摘要。@param keyHex 为 hex 时计算 HMAC-SM3 @returns hex 摘要 */
  sm3(message: string, keyHex?: string | null): string
  /** PBKDF2-HMAC-SM3 密钥派生。@param iterations 默认 1024 @param outLen 输出字节数（默认 32）@returns hex */
  sm3Pbkdf2(password: string, saltHex: string, iterations?: number, outLen?: number): string
  /** SM4 加密。@param padding "pkcs#5"|"pkcs#7"（默认）|其他=不填充 @param mode "cbc"（默认）|省略为 ECB @param ivHex CBC 时必填 @param output "array" 返回 number[]，否则 hex 字符串 */
  sm4Encrypt(message: string, key: string, padding?: string | null, mode?: string | null, ivHex?: string | null, output?: string | null): string | number[]
  /** SM4 解密。失败（密文被改/密钥错）返回空结果；参数需与加密一致。 */
  sm4Decrypt(cipherText: string, key: string, padding?: string | null, mode?: string | null, ivHex?: string | null, output?: string | null): string | number[]
  /** SM4-CTR 流加密（加解密同一函数）。@param dataHex 明文/密文 hex @returns hex */
  sm4Ctr(dataHex: string, keyHex: string, ivHex: string): string
}

/**
 * 加载国密核心，返回 API 模块（uasm 体系：H5/小程序 WebAssembly 异步装载，App 原生库同步）。
 * 业务代码一般不直接用它，从 '@/uni_modules/sm-crypto-x' 导入具名函数 + ensureSm2Ready() 即可。
 */
declare const factory: () => Promise<SmCryptoXModule>
export default factory
