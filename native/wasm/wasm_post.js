/* sm-crypto-x uasm JS 胶水：对齐 sm-crypto 0.5.7 字符串 API（无 embind、无 BigInt 字面量） */
function __smxStr(fn, types, args) {
  var ptr = Module.ccall(fn, 'number', types, args);
  if (ptr === 0) {
    var errPtr = Module.ccall('smx_last_error', 'number', [], []);
    var msg = errPtr ? Module.UTF8ToString(errPtr) : 'sm-crypto error';
    throw new Error(msg);
  }
  var out = Module.UTF8ToString(ptr);
  Module._smx_free(ptr);
  return out;
}
function __smxInt(fn, types, args) {
  return Module.ccall(fn, 'number', types, args);
}
function __smxArray(csv) {
  if (csv === '') return [];
  return csv.split(',').map(function (n) { return parseInt(n, 10); });
}
function __smxStrOrArray(csv, output) {
  return output === 'array' ? __smxArray(csv) : csv;
}
Module.sm2GenerateKeyPair = function () {
  return __smxStr('smx_sm2_generate_keypair', [], []);
};
Module.sm2GetPublicKeyFromPrivateKey = function (privateKey) {
  return __smxStr('smx_sm2_pub_from_priv', ['string'], [privateKey]);
};
Module.sm2CompressPublicKey = function (publicKey) {
  return __smxStr('smx_sm2_compress', ['string'], [publicKey]);
};
Module.sm2ComparePublicKey = function (a, b) {
  return __smxInt('smx_sm2_compare', ['string', 'string'], [a, b]) === 1;
};
Module.sm2VerifyPublicKey = function (publicKey) {
  return __smxInt('smx_sm2_verify_pub', ['string'], [publicKey]) === 1;
};
Module.sm2Encrypt = function (message, publicKey, cipherMode) {
  return __smxStr('smx_sm2_encrypt', ['string', 'string', 'number'], [message, publicKey, cipherMode === undefined ? 1 : cipherMode]);
};
Module.sm2Decrypt = function (cipherText, privateKey, cipherMode) {
  return __smxStr('smx_sm2_decrypt', ['string', 'string', 'number'], [cipherText, privateKey, cipherMode === undefined ? 1 : cipherMode]);
};
Module.sm2Sign = function (message, privateKey, hash, der, userId, publicKey) {
  return __smxStr('smx_sm2_sign', ['string', 'string', 'number', 'number', 'string', 'string'], [message, privateKey, hash ? 1 : 0, der ? 1 : 0, userId === undefined ? null : userId, publicKey === undefined ? null : publicKey]);
};
Module.sm2VerifySignature = function (message, signature, publicKey, hash, der, userId) {
  return __smxInt('smx_sm2_verify_sig', ['string', 'string', 'string', 'number', 'number', 'string'], [message, signature, publicKey, hash ? 1 : 0, der ? 1 : 0, userId === undefined ? null : userId]) === 1;
};
Module.sm2GetPoint = function () {
  return __smxStr('smx_sm2_get_point', [], []);
};
Module.sm2Ecdh = function (privateKey, peerPublicKey) {
  return __smxStr('smx_sm2_ecdh', ['string', 'string'], [privateKey, peerPublicKey]);
};
Module.sm2ComputeZ = function (publicKey, userId) {
  return __smxStr('smx_sm2_compute_z', ['string', 'string'], [publicKey, userId === undefined ? null : userId]);
};
Module.sm3 = function (message, key) {
  return __smxStr('smx_sm3', ['string', 'string'], [message, key === undefined ? null : key]);
};
Module.sm3Pbkdf2 = function (password, saltHex, iterations, outLen) {
  return __smxStr('smx_sm3_pbkdf2', ['string', 'string', 'number', 'number'], [password, saltHex, iterations, outLen]);
};
Module.sm4Encrypt = function (message, key, padding, mode, iv, output) {
  return __smxStrOrArray(__smxStr('smx_sm4_encrypt', ['string', 'string', 'string', 'string', 'string', 'string'], [message, key, padding === undefined ? null : padding, mode === undefined ? null : mode, iv === undefined ? null : iv, output === undefined ? null : output]), output);
};
Module.sm4Decrypt = function (cipherText, key, padding, mode, iv, output) {
  return __smxStrOrArray(__smxStr('smx_sm4_decrypt', ['string', 'string', 'string', 'string', 'string', 'string'], [cipherText, key, padding === undefined ? null : padding, mode === undefined ? null : mode, iv === undefined ? null : iv, output === undefined ? null : output]), output);
};
Module.sm4Ctr = function (dataHex, keyHex, ivHex) {
  return __smxStr('smx_sm4_ctr', ['string', 'string', 'string'], [dataHex, keyHex, ivHex]);
};
