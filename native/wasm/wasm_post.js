/* sm-crypto-x uasm JS 胶水：对齐 sm-crypto 0.5.9 字符串 API（无 embind、无 BigInt 字面量）
 *
 * 边界编码：出入 C 层的字符串一律「UTF-8 字节的 hex」，天然不含 NUL，
 * 含 NUL 的消息/明文可完整往返（C 字符串边界不截断）。
 */
function __smxEnc(s) {
  if (s === null || s === undefined) return null;
  var esc = unescape(encodeURIComponent(String(s)));
  var out = '';
  for (var i = 0; i < esc.length; i++) {
    var h = esc.charCodeAt(i).toString(16);
    out += h.length < 2 ? '0' + h : h;
  }
  return out;
}
function __smxDec(h) {
  if (h === null || h === undefined) return '';
  var s = '';
  for (var i = 0; i < h.length; i += 2) {
    s += String.fromCharCode(parseInt(h.substr(i, 2), 16));
  }
  return decodeURIComponent(escape(s));
}
function __smxStr(fn, types, args) {
  var ptr = Module.ccall(fn, 'number', types, args);
  if (ptr === 0) {
    var errPtr = Module.ccall('smx_last_error', 'number', [], []);
    var msg = errPtr ? Module.UTF8ToString(errPtr) : 'sm-crypto error';
    throw new Error(msg);
  }
  var out = __smxDec(Module.UTF8ToString(ptr));
  Module._smx_free(ptr);
  return out;
}
function __smxInt(fn, types, args) {
  return Module.ccall(fn, 'number', types, args);
}
function __smxBool(fn, types, args) {
  return __smxInt(fn, types, args) === 1;
}
function __smxStrOrArray(csv, output) {
  if (output !== 'array') return csv;
  if (csv === '') return [];
  return csv.split(',').map(function (n) { return parseInt(n, 10); });
}
function __smxHash(hash) {
  return hash === undefined || hash === null ? 1 : (hash ? 1 : 0);
}
function __smxDer(der) {
  return der ? 1 : 0;
}

Module.sm2GenerateKeyPair = function () {
  return __smxStr('smx_sm2_generate_keypair', [], []);
};
Module.sm2GetPublicKeyFromPrivateKey = function (privateKey) {
  return __smxStr('smx_sm2_pub_from_priv', ['string'], [__smxEnc(privateKey)]);
};
Module.sm2CompressPublicKey = function (publicKey) {
  return __smxStr('smx_sm2_compress', ['string'], [__smxEnc(publicKey)]);
};
Module.sm2ComparePublicKey = function (a, b) {
  return __smxBool('smx_sm2_compare', ['string', 'string'], [__smxEnc(a), __smxEnc(b)]);
};
Module.sm2VerifyPublicKey = function (publicKey) {
  return __smxBool('smx_sm2_verify_pub', ['string'], [__smxEnc(publicKey)]);
};
Module.sm2Encrypt = function (message, publicKey, cipherMode) {
  return __smxStr('smx_sm2_encrypt', ['string', 'string', 'number'], [__smxEnc(message), __smxEnc(publicKey), cipherMode === undefined || cipherMode === null ? 1 : cipherMode]);
};
Module.sm2Decrypt = function (cipherText, privateKey, cipherMode) {
  return __smxStr('smx_sm2_decrypt', ['string', 'string', 'number'], [__smxEnc(cipherText), __smxEnc(privateKey), cipherMode === undefined || cipherMode === null ? 1 : cipherMode]);
};
Module.sm2Sign = function (message, privateKey, hash, der, userId, publicKey) {
  return __smxStr('smx_sm2_sign', ['string', 'string', 'number', 'number', 'string', 'string'], [__smxEnc(message), __smxEnc(privateKey), __smxHash(hash), __smxDer(der), __smxEnc(userId), __smxEnc(publicKey)]);
};
Module.sm2VerifySignature = function (message, signature, publicKey, hash, der, userId) {
  return __smxBool('smx_sm2_verify_sig', ['string', 'string', 'string', 'number', 'number', 'string'], [__smxEnc(message), __smxEnc(signature), __smxEnc(publicKey), __smxHash(hash), __smxDer(der), __smxEnc(userId)]);
};
Module.sm2GetPoint = function () {
  return __smxStr('smx_sm2_get_point', [], []);
};
Module.sm2Ecdh = function (privateKey, peerPublicKey) {
  return __smxStr('smx_sm2_ecdh', ['string', 'string'], [__smxEnc(privateKey), __smxEnc(peerPublicKey)]);
};
Module.sm2ComputeZ = function (publicKey, userId) {
  return __smxStr('smx_sm2_compute_z', ['string', 'string'], [__smxEnc(publicKey), __smxEnc(userId)]);
};
Module.sm3 = function (message, key) {
  return __smxStr('smx_sm3', ['string', 'string'], [__smxEnc(message), __smxEnc(key)]);
};
Module.sm3Pbkdf2 = function (password, saltHex, iterations, outLen) {
  return __smxStr('smx_sm3_pbkdf2', ['string', 'string', 'number', 'number'], [__smxEnc(password), __smxEnc(saltHex), iterations === undefined || iterations === null ? 10000 : iterations, outLen === undefined || outLen === null ? 32 : outLen]);
};
Module.sm4Encrypt = function (message, key, padding, mode, iv, output) {
  return __smxStrOrArray(__smxStr('smx_sm4_encrypt', ['string', 'string', 'string', 'string', 'string', 'string'], [__smxEnc(message), __smxEnc(key), __smxEnc(padding), __smxEnc(mode), __smxEnc(iv), __smxEnc(output)]), output);
};
Module.sm4Decrypt = function (cipherText, key, padding, mode, iv, output) {
  return __smxStrOrArray(__smxStr('smx_sm4_decrypt', ['string', 'string', 'string', 'string', 'string', 'string'], [__smxEnc(cipherText), __smxEnc(key), __smxEnc(padding), __smxEnc(mode), __smxEnc(iv), __smxEnc(output)]), output);
};
Module.sm4Ctr = function (dataHex, keyHex, ivHex) {
  return __smxStr('smx_sm4_ctr', ['string', 'string', 'string'], [__smxEnc(dataHex), __smxEnc(keyHex), __smxEnc(ivHex)]);
};
