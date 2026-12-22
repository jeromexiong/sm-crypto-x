// uasm App 平台 Node-API 胶水层：与 web/mp 的 wasm post-js 暴露同名同签名 API
//
// 边界编码：出入 C 层的字符串一律「UTF-8 字节的 hex」（见 rust/src/lib.rs），
// 含 NUL 的消息/明文可完整往返；JS 字符串与字节互转按显式长度，不截断。
#include <node_api.h>
#include <cstdlib>
#include <cstring>
#include <string>

#include "sm_crypto_core.h"

namespace {

std::string hex_encode(const std::string &raw) {
  static const char *kHex = "0123456789abcdef";
  std::string out;
  out.reserve(raw.size() * 2);
  for (unsigned char c : raw) {
    out.push_back(kHex[c >> 4]);
    out.push_back(kHex[c & 0x0f]);
  }
  return out;
}

int hex_val(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::string hex_decode(const std::string &h) {
  std::string out;
  out.reserve(h.size() / 2);
  for (size_t i = 0; i + 1 < h.size(); i += 2) {
    int hi = hex_val(h[i]), lo = hex_val(h[i + 1]);
    if (hi < 0 || lo < 0) return std::string();
    out.push_back(static_cast<char>((hi << 4) | lo));
  }
  return out;
}

// 读取 JS 字符串原文（UTF-8 字节）；hex 编码只发生在送入 C 之前（req_cstr/opt_cstr）
std::string read_string(napi_env env, napi_value value) {
  napi_valuetype t;
  napi_typeof(env, value, &t);
  if (t != napi_string) return std::string();
  size_t len = 0;
  napi_get_value_string_utf8(env, value, nullptr, 0, &len);
  std::string out(len, '\0');
  size_t actual = 0;
  napi_get_value_string_utf8(env, value, out.data(), len + 1, &actual);
  out.resize(actual);
  return out;
}

bool is_nullish(napi_env env, napi_value value) {
  napi_valuetype t;
  napi_typeof(env, value, &t);
  return t == napi_undefined || t == napi_null;
}

const char *opt_cstr(napi_env env, napi_value value, std::string &store) {
  if (is_nullish(env, value)) return nullptr;
  store = hex_encode(read_string(env, value));
  return store.c_str();
}

std::string req_cstr(napi_env env, napi_value value) {
  return hex_encode(read_string(env, value));
}

double read_number(napi_env env, napi_value value, double fallback) {
  if (is_nullish(env, value)) return fallback;
  double out = fallback;
  napi_get_value_double(env, value, &out);
  return out;
}

bool read_bool(napi_env env, napi_value value, bool fallback) {
  if (is_nullish(env, value)) return fallback;
  napi_valuetype t;
  napi_typeof(env, value, &t);
  if (t == napi_boolean) {
    bool b = fallback;
    napi_get_value_bool(env, value, &b);
    return b;
  }
  if (t == napi_number) {
    double d = 0;
    napi_get_value_double(env, value, &d);
    return d != 0;
  }
  return fallback;
}

napi_value make_string(napi_env env, const std::string &bytes) {
  napi_value out;
  // 显式长度：含 NUL 的明文不被截断
  napi_create_string_utf8(env, bytes.data(), bytes.size(), &out);
  return out;
}

napi_value make_bool(napi_env env, bool value) {
  napi_value out;
  napi_get_boolean(env, value, &out);
  return out;
}

void throw_error(napi_env env, const char *msg) {
  napi_value msg_value, err;
  napi_create_string_utf8(env, msg, NAPI_AUTO_LENGTH, &msg_value);
  napi_create_error(env, nullptr, msg_value, &err);
  napi_throw(env, err);
}

napi_value take_string(napi_env env, char *raw) {
  if (!raw) {
    const char *msg = smx_last_error();
    throw_error(env, msg ? msg : "sm-crypto error");
    return nullptr;
  }
  std::string bytes = hex_decode(std::string(raw));
  smx_free(raw);
  return make_string(env, bytes);
}

// C 侧 CSV（output='array'）→ JS number[]
napi_value take_string_or_array(napi_env env, char *raw, bool as_array) {
  if (!raw) return take_string(env, raw);
  std::string csv = hex_decode(std::string(raw));
  smx_free(raw);
  if (!as_array) return make_string(env, csv);
  napi_value arr;
  napi_create_array(env, &arr);
  uint32_t index = 0;
  size_t pos = 0;
  while (!csv.empty() && pos <= csv.size()) {
    size_t next = csv.find(',', pos);
    std::string part = csv.substr(pos, next == std::string::npos ? std::string::npos : next - pos);
    if (!part.empty()) {
      napi_value num;
      napi_create_uint32(env, (uint32_t)strtoul(part.c_str(), nullptr, 10), &num);
      napi_set_element(env, arr, index++, num);
    }
    if (next == std::string::npos) break;
    pos = next + 1;
  }
  return arr;
}

size_t argc_of(napi_env env, napi_callback_info info, napi_value *args, size_t max) {
  size_t argc = max;
  napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
  return argc;
}

napi_value arg_at(napi_env env, napi_value *args, size_t argc, size_t i) {
  if (i < argc) return args[i];
  napi_value undef;
  napi_get_undefined(env, &undef);
  return undef;
}

/* ---------------- sm2 ---------------- */

napi_value Sm2GenerateKeyPair(napi_env env, napi_callback_info) {
  return take_string(env, smx_sm2_generate_keypair());
}

napi_value Sm2GetPublicKeyFromPrivateKey(napi_env env, napi_callback_info info) {
  napi_value args[1];
  size_t argc = argc_of(env, info, args, 1);
  std::string priv = req_cstr(env, arg_at(env, args, argc, 0));
  return take_string(env, smx_sm2_pub_from_priv(priv.c_str()));
}

napi_value Sm2CompressPublicKey(napi_env env, napi_callback_info info) {
  napi_value args[1];
  size_t argc = argc_of(env, info, args, 1);
  std::string pub = req_cstr(env, arg_at(env, args, argc, 0));
  return take_string(env, smx_sm2_compress(pub.c_str()));
}

napi_value Sm2ComparePublicKey(napi_env env, napi_callback_info info) {
  napi_value args[2];
  size_t argc = argc_of(env, info, args, 2);
  std::string a = req_cstr(env, arg_at(env, args, argc, 0));
  std::string b = req_cstr(env, arg_at(env, args, argc, 1));
  return make_bool(env, smx_sm2_compare(a.c_str(), b.c_str()) == 1);
}

napi_value Sm2VerifyPublicKey(napi_env env, napi_callback_info info) {
  napi_value args[1];
  size_t argc = argc_of(env, info, args, 1);
  std::string pub = req_cstr(env, arg_at(env, args, argc, 0));
  return make_bool(env, smx_sm2_verify_pub(pub.c_str()) == 1);
}

napi_value Sm2Encrypt(napi_env env, napi_callback_info info) {
  napi_value args[3];
  size_t argc = argc_of(env, info, args, 3);
  std::string msg = req_cstr(env, arg_at(env, args, argc, 0));
  std::string pub = req_cstr(env, arg_at(env, args, argc, 1));
  unsigned int mode = (unsigned int)read_number(env, arg_at(env, args, argc, 2), 1);
  return take_string(env, smx_sm2_encrypt(msg.c_str(), pub.c_str(), mode));
}

napi_value Sm2Decrypt(napi_env env, napi_callback_info info) {
  napi_value args[3];
  size_t argc = argc_of(env, info, args, 3);
  std::string ct = req_cstr(env, arg_at(env, args, argc, 0));
  std::string priv = req_cstr(env, arg_at(env, args, argc, 1));
  unsigned int mode = (unsigned int)read_number(env, arg_at(env, args, argc, 2), 1);
  return take_string(env, smx_sm2_decrypt(ct.c_str(), priv.c_str(), mode));
}

napi_value Sm2Sign(napi_env env, napi_callback_info info) {
  napi_value args[6];
  size_t argc = argc_of(env, info, args, 6);
  std::string msg = req_cstr(env, arg_at(env, args, argc, 0));
  std::string priv = req_cstr(env, arg_at(env, args, argc, 1));
  int hash = read_bool(env, arg_at(env, args, argc, 2), true) ? 1 : 0;
  int der = read_bool(env, arg_at(env, args, argc, 3), false) ? 1 : 0;
  std::string user_id;
  std::string pub;
  const char *user_c = opt_cstr(env, arg_at(env, args, argc, 4), user_id);
  const char *pub_c = opt_cstr(env, arg_at(env, args, argc, 5), pub);
  return take_string(env, smx_sm2_sign(msg.c_str(), priv.c_str(), hash, der, user_c, pub_c));
}

napi_value Sm2VerifySignature(napi_env env, napi_callback_info info) {
  napi_value args[6];
  size_t argc = argc_of(env, info, args, 6);
  std::string msg = req_cstr(env, arg_at(env, args, argc, 0));
  std::string sig = req_cstr(env, arg_at(env, args, argc, 1));
  std::string pub = req_cstr(env, arg_at(env, args, argc, 2));
  int hash = read_bool(env, arg_at(env, args, argc, 3), true) ? 1 : 0;
  int der = read_bool(env, arg_at(env, args, argc, 4), false) ? 1 : 0;
  std::string user_id;
  const char *user_c = opt_cstr(env, arg_at(env, args, argc, 5), user_id);
  return make_bool(env, smx_sm2_verify_sig(msg.c_str(), sig.c_str(), pub.c_str(), hash, der, user_c) == 1);
}

napi_value Sm2GetPoint(napi_env env, napi_callback_info) {
  return take_string(env, smx_sm2_get_point());
}

napi_value Sm2Ecdh(napi_env env, napi_callback_info info) {
  napi_value args[2];
  size_t argc = argc_of(env, info, args, 2);
  std::string priv = req_cstr(env, arg_at(env, args, argc, 0));
  std::string peer = req_cstr(env, arg_at(env, args, argc, 1));
  return take_string(env, smx_sm2_ecdh(priv.c_str(), peer.c_str()));
}

napi_value Sm2ComputeZ(napi_env env, napi_callback_info info) {
  napi_value args[2];
  size_t argc = argc_of(env, info, args, 2);
  std::string pub = req_cstr(env, arg_at(env, args, argc, 0));
  std::string user_id;
  const char *user_c = opt_cstr(env, arg_at(env, args, argc, 1), user_id);
  return take_string(env, smx_sm2_compute_z(pub.c_str(), user_c));
}

/* ---------------- sm3 ---------------- */

napi_value Sm3(napi_env env, napi_callback_info info) {
  napi_value args[2];
  size_t argc = argc_of(env, info, args, 2);
  std::string msg = req_cstr(env, arg_at(env, args, argc, 0));
  std::string key;
  const char *key_c = opt_cstr(env, arg_at(env, args, argc, 1), key);
  return take_string(env, smx_sm3(msg.c_str(), key_c));
}

napi_value Sm3Pbkdf2(napi_env env, napi_callback_info info) {
  napi_value args[4];
  size_t argc = argc_of(env, info, args, 4);
  std::string password = req_cstr(env, arg_at(env, args, argc, 0));
  std::string salt = req_cstr(env, arg_at(env, args, argc, 1));
  unsigned int iterations = (unsigned int)read_number(env, arg_at(env, args, argc, 2), 10000);
  unsigned int out_len = (unsigned int)read_number(env, arg_at(env, args, argc, 3), 32);
  return take_string(env, smx_sm3_pbkdf2(password.c_str(), salt.c_str(), iterations, out_len));
}

/* ---------------- sm4 ---------------- */

bool wants_array(napi_env env, napi_value value) {
  if (is_nullish(env, value)) return false;
  return read_string(env, value) == "array";
}

napi_value Sm4Encrypt(napi_env env, napi_callback_info info) {
  napi_value args[6];
  size_t argc = argc_of(env, info, args, 6);
  std::string msg = req_cstr(env, arg_at(env, args, argc, 0));
  std::string key = req_cstr(env, arg_at(env, args, argc, 1));
  std::string padding, mode, iv, output;
  const char *padding_c = opt_cstr(env, arg_at(env, args, argc, 2), padding);
  const char *mode_c = opt_cstr(env, arg_at(env, args, argc, 3), mode);
  const char *iv_c = opt_cstr(env, arg_at(env, args, argc, 4), iv);
  const char *output_c = opt_cstr(env, arg_at(env, args, argc, 5), output);
  char *raw = smx_sm4_encrypt(msg.c_str(), key.c_str(), padding_c, mode_c, iv_c, output_c);
  return take_string_or_array(env, raw, wants_array(env, arg_at(env, args, argc, 5)));
}

napi_value Sm4Decrypt(napi_env env, napi_callback_info info) {
  napi_value args[6];
  size_t argc = argc_of(env, info, args, 6);
  std::string ct = req_cstr(env, arg_at(env, args, argc, 0));
  std::string key = req_cstr(env, arg_at(env, args, argc, 1));
  std::string padding, mode, iv, output;
  const char *padding_c = opt_cstr(env, arg_at(env, args, argc, 2), padding);
  const char *mode_c = opt_cstr(env, arg_at(env, args, argc, 3), mode);
  const char *iv_c = opt_cstr(env, arg_at(env, args, argc, 4), iv);
  const char *output_c = opt_cstr(env, arg_at(env, args, argc, 5), output);
  char *raw = smx_sm4_decrypt(ct.c_str(), key.c_str(), padding_c, mode_c, iv_c, output_c);
  return take_string_or_array(env, raw, wants_array(env, arg_at(env, args, argc, 5)));
}

napi_value Sm4Ctr(napi_env env, napi_callback_info info) {
  napi_value args[3];
  size_t argc = argc_of(env, info, args, 3);
  std::string data = req_cstr(env, arg_at(env, args, argc, 0));
  std::string key = req_cstr(env, arg_at(env, args, argc, 1));
  std::string iv = req_cstr(env, arg_at(env, args, argc, 2));
  return take_string(env, smx_sm4_ctr(data.c_str(), key.c_str(), iv.c_str()));
}

void add_fn(napi_env env, napi_value exports, const char *name, napi_callback fn) {
  napi_value value;
  napi_create_function(env, name, NAPI_AUTO_LENGTH, fn, nullptr, &value);
  napi_set_named_property(env, exports, name, value);
}

napi_value Init(napi_env env, napi_value exports) {
  add_fn(env, exports, "sm2GenerateKeyPair", Sm2GenerateKeyPair);
  add_fn(env, exports, "sm2GetPublicKeyFromPrivateKey", Sm2GetPublicKeyFromPrivateKey);
  add_fn(env, exports, "sm2CompressPublicKey", Sm2CompressPublicKey);
  add_fn(env, exports, "sm2ComparePublicKey", Sm2ComparePublicKey);
  add_fn(env, exports, "sm2VerifyPublicKey", Sm2VerifyPublicKey);
  add_fn(env, exports, "sm2Encrypt", Sm2Encrypt);
  add_fn(env, exports, "sm2Decrypt", Sm2Decrypt);
  add_fn(env, exports, "sm2Sign", Sm2Sign);
  add_fn(env, exports, "sm2VerifySignature", Sm2VerifySignature);
  add_fn(env, exports, "sm2GetPoint", Sm2GetPoint);
  add_fn(env, exports, "sm2Ecdh", Sm2Ecdh);
  add_fn(env, exports, "sm2ComputeZ", Sm2ComputeZ);
  add_fn(env, exports, "sm3", Sm3);
  add_fn(env, exports, "sm3Pbkdf2", Sm3Pbkdf2);
  add_fn(env, exports, "sm4Encrypt", Sm4Encrypt);
  add_fn(env, exports, "sm4Decrypt", Sm4Decrypt);
  add_fn(env, exports, "sm4Ctr", Sm4Ctr);
  return exports;
}

}  // namespace

NAPI_MODULE(NODE_GYP_MODULE_NAME, Init)
