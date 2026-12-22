//! C ABI for sm-crypto-x: one Rust core for web/mp (wasm) and Android/iOS
//! (Node-API glue). Mirrors sm-crypto 0.5.7 string semantics.

mod hexutf;
mod sm2ops;
mod sm3ops;
mod sm4ops;

use core::ffi::{c_char, CStr};
use core::ptr;
use std::cell::RefCell;
use std::ffi::CString;

/* ---------------- error state（线程局部：Node-API 多环境/多线程下互不干扰） ---------------- */

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

fn set_error(msg: &str) {
    LAST_ERROR.with(|c| *c.borrow_mut() = CString::new(msg).ok());
}

fn clear_error() {
    LAST_ERROR.with(|c| *c.borrow_mut() = None);
}

fn into_c(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

fn ok(s: String) -> *mut c_char {
    clear_error();
    into_c(hexutf::hex_encode(s.as_bytes()))
}

fn fail(msg: &str) -> *mut c_char {
    set_error(msg);
    ptr::null_mut()
}

/// 边界编码：所有字符串参数都是「UTF-8 字节的 hex」，天然不含 NUL，
/// 含 NUL 的消息/明文可完整往返（避开 C 字符串截断与 CString 内部 NUL 问题）。
fn arg(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let raw = unsafe { CStr::from_ptr(p) }.to_str().ok()?;
    let bytes = hexutf::hex_decode(raw)?;
    String::from_utf8(bytes).ok()
}

fn arg_or(p: *const c_char, default: &str) -> String {
    arg(p).unwrap_or_else(|| default.to_owned())
}

pub fn fill_random(buf: &mut [u8]) -> Result<(), &'static str> {
    getrandom::fill(buf).map_err(|_| "rng failed")
}

/* ---------------- exported C ABI ---------------- */

#[no_mangle]
pub extern "C" fn smx_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe { drop(CString::from_raw(ptr)); }
    }
}

#[no_mangle]
pub extern "C" fn smx_last_error() -> *const c_char {
    LAST_ERROR.with(|c| match &*c.borrow() {
        Some(s) => s.as_ptr(),
        None => ptr::null(),
    })
}

#[no_mangle]
pub extern "C" fn smx_sm2_generate_keypair() -> *mut c_char {
    match sm2ops::generate_key_pair() {
        Ok((priv_hex, pub_hex)) => ok(format!("{},{}", priv_hex, pub_hex)),
        Err(e) => fail(e),
    }
}

#[no_mangle]
pub extern "C" fn smx_sm2_pub_from_priv(priv_hex: *const c_char) -> *mut c_char {
    let priv_hex = match arg(priv_hex) {
        Some(v) => v,
        None => return fail("Invalid private key"),
    };
    match sm2ops::pub_from_priv(&priv_hex) {
        Ok(v) => ok(v),
        Err(e) => fail(e),
    }
}

#[no_mangle]
pub extern "C" fn smx_sm2_compress(pub_hex: *const c_char) -> *mut c_char {
    let pub_hex = match arg(pub_hex) {
        Some(v) => v,
        None => return fail("Invalid public key to compress"),
    };
    match sm2ops::compress_public_key(&pub_hex) {
        Ok(v) => ok(v),
        Err(e) => fail(e),
    }
}

#[no_mangle]
pub extern "C" fn smx_sm2_compare(a: *const c_char, b: *const c_char) -> i32 {
    let a = arg_or(a, "");
    let b = arg_or(b, "");
    let r = sm2ops::compare_public_key(&a, &b);
    clear_error();
    if r { 1 } else { 0 }
}

#[no_mangle]
pub extern "C" fn smx_sm2_verify_pub(pub_hex: *const c_char) -> i32 {
    let pub_hex = arg_or(pub_hex, "");
    let r = sm2ops::verify_public_key(&pub_hex);
    clear_error();
    if r { 1 } else { 0 }
}

#[no_mangle]
pub extern "C" fn smx_sm2_encrypt(
    msg: *const c_char,
    pub_hex: *const c_char,
    cipher_mode: u32,
) -> *mut c_char {
    let msg = arg_or(msg, "");
    let pub_hex = match arg(pub_hex) {
        Some(v) => v,
        None => return fail("Invalid public key"),
    };
    match sm2ops::encrypt(msg.as_bytes(), &pub_hex, cipher_mode) {
        Ok(v) => ok(v),
        Err(e) => fail(e),
    }
}

#[no_mangle]
pub extern "C" fn smx_sm2_decrypt(
    ct_hex: *const c_char,
    priv_hex: *const c_char,
    cipher_mode: u32,
) -> *mut c_char {
    let ct_hex = arg_or(ct_hex, "");
    let priv_hex = match arg(priv_hex) {
        Some(v) => v,
        None => return fail("Invalid private key"),
    };
    match sm2ops::decrypt(&ct_hex, &priv_hex, cipher_mode) {
        Ok(v) => ok(v),
        Err(e) => fail(e),
    }
}

#[no_mangle]
pub extern "C" fn smx_sm2_sign(
    msg: *const c_char,
    priv_hex: *const c_char,
    hash: i32,
    der: i32,
    user_id: *const c_char,
    pub_hex: *const c_char,
) -> *mut c_char {
    let msg = arg_or(msg, "");
    let priv_hex = match arg(priv_hex) {
        Some(v) => v,
        None => return fail("Invalid private key"),
    };
    let user_id = arg_or(user_id, sm2ops::DEFAULT_USER_ID);
    let pub_owned = arg(pub_hex);
    let opts = sm2ops::SignOpts {
        hash: hash != 0,
        der: der != 0,
        user_id: &user_id,
        public_key: pub_owned.as_deref(),
    };
    match sm2ops::sign(msg.as_bytes(), &priv_hex, &opts) {
        Ok(v) => ok(v),
        Err(e) => fail(e),
    }
}

#[no_mangle]
pub extern "C" fn smx_sm2_verify_sig(
    msg: *const c_char,
    sig_hex: *const c_char,
    pub_hex: *const c_char,
    hash: i32,
    der: i32,
    user_id: *const c_char,
) -> i32 {
    let msg = arg_or(msg, "");
    let sig_hex = arg_or(sig_hex, "");
    let pub_hex = arg_or(pub_hex, "");
    let user_id = arg_or(user_id, sm2ops::DEFAULT_USER_ID);
    let opts = sm2ops::VerifyOpts {
        hash: hash != 0,
        der: der != 0,
        user_id: &user_id,
    };
    let r = sm2ops::verify(msg.as_bytes(), &sig_hex, &pub_hex, &opts);
    clear_error();
    if r { 1 } else { 0 }
}

#[no_mangle]
pub extern "C" fn smx_sm2_get_point() -> *mut c_char {
    match sm2ops::get_point() {
        Ok((priv_hex, pub_hex, k, x1)) => ok(format!("{},{},{},{}", priv_hex, pub_hex, k, x1)),
        Err(e) => fail(e),
    }
}

#[no_mangle]
pub extern "C" fn smx_sm2_ecdh(priv_hex: *const c_char, peer_pub: *const c_char) -> *mut c_char {
    let priv_hex = match arg(priv_hex) {
        Some(v) => v,
        None => return fail("Invalid private key"),
    };
    let peer_pub = match arg(peer_pub) {
        Some(v) => v,
        None => return fail("Invalid public key"),
    };
    match sm2ops::ecdh(&priv_hex, &peer_pub) {
        Ok(v) => ok(v),
        Err(e) => fail(e),
    }
}

#[no_mangle]
pub extern "C" fn smx_sm2_compute_z(pub_hex: *const c_char, user_id: *const c_char) -> *mut c_char {
    let pub_hex = match arg(pub_hex) {
        Some(v) => v,
        None => return fail("Invalid public key"),
    };
    let user_id = arg_or(user_id, sm2ops::DEFAULT_USER_ID);
    match sm2ops::compute_z(&pub_hex, &user_id) {
        Ok(v) => ok(v),
        Err(e) => fail(e),
    }
}

#[no_mangle]
pub extern "C" fn smx_sm3(msg: *const c_char, key_hex: *const c_char) -> *mut c_char {
    let msg = arg_or(msg, "");
    let key = arg_or(key_hex, "");
    clear_error();
    if key.is_empty() {
        return ok(hexutf::hex_encode(&sm3ops::digest(msg.as_bytes())));
    }
    let key_bytes = hexutf::hex_to_array_lenient(&key);
    ok(hexutf::hex_encode(&sm3ops::hmac(msg.as_bytes(), &key_bytes)))
}

#[no_mangle]
pub extern "C" fn smx_sm3_pbkdf2(
    password: *const c_char,
    salt_hex: *const c_char,
    iterations: u32,
    out_len: u32,
) -> *mut c_char {
    let password = arg_or(password, "");
    let salt_hex = match arg(salt_hex) {
        Some(v) => v,
        None => return fail("salt is invalid"),
    };
    let salt = match hexutf::hex_decode(&salt_hex) {
        Some(v) => v,
        None => return fail("salt is invalid"),
    };
    let out_len = out_len as usize;
    if out_len == 0 || out_len > 4096 {
        return fail("out length is invalid");
    }
    let mut out = vec![0u8; out_len];
    match sm3ops::pbkdf2(password.as_bytes(), &salt, iterations, &mut out) {
        Ok(()) => ok(hexutf::hex_encode(&out)),
        Err(e) => fail(e),
    }
}

fn parse_sm4(
    key_hex: &str,
    padding: &str,
    mode: &str,
    iv_hex: Option<&str>,
) -> Result<(Vec<u8>, sm4ops::Sm4Options), &'static str> {
    let key = hexutf::hex_to_array_lenient(key_hex);
    if key.len() != 16 {
        return Err("key is invalid");
    }
    let cbc = mode == "cbc";
    let iv = if cbc {
        let bytes = hexutf::hex_to_array_lenient(iv_hex.unwrap_or(""));
        if bytes.len() != 16 {
            return Err("iv is invalid");
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&bytes);
        Some(arr)
    } else {
        None
    };
    Ok((
        key,
        sm4ops::Sm4Options {
            pad: padding == sm4ops::PKCS5 || padding == sm4ops::PKCS7,
            cbc,
            iv,
        },
    ))
}

fn bytes_to_csv(bytes: &[u8]) -> String {
    let parts: Vec<String> = bytes.iter().map(|b| b.to_string()).collect();
    parts.join(",")
}

fn sm4_result(bytes: Vec<u8>, output_array: bool, encrypting: bool) -> *mut c_char {
    if output_array {
        return ok(bytes_to_csv(&bytes));
    }
    if encrypting {
        return ok(hexutf::hex_encode(&bytes));
    }
    match hexutf::utf8_decode_lenient(&bytes) {
        Ok(s) => ok(s),
        Err(cp) => fail(&format!("Invalid code point {}", cp)),
    }
}

fn sm4_out_arg(output: *const c_char) -> bool {
    arg_or(output, "") == "array"
}

#[no_mangle]
pub extern "C" fn smx_sm4_encrypt(
    msg: *const c_char,
    key_hex: *const c_char,
    padding: *const c_char,
    mode: *const c_char,
    iv_hex: *const c_char,
    output: *const c_char,
) -> *mut c_char {
    let msg = arg_or(msg, "");
    let key_hex = arg_or(key_hex, "");
    let padding = arg_or(padding, sm4ops::PKCS7);
    let mode = arg_or(mode, "");
    let iv = arg(iv_hex);
    let (key, opt) = match parse_sm4(&key_hex, &padding, &mode, iv.as_deref()) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    match sm4ops::encrypt(msg.as_bytes(), &key, &opt) {
        Ok(v) => {
            clear_error();
            sm4_result(v, sm4_out_arg(output), true)
        }
        Err(e) => fail(e),
    }
}

#[no_mangle]
pub extern "C" fn smx_sm4_decrypt(
    ct_hex: *const c_char,
    key_hex: *const c_char,
    padding: *const c_char,
    mode: *const c_char,
    iv_hex: *const c_char,
    output: *const c_char,
) -> *mut c_char {
    let ct_hex = arg_or(ct_hex, "");
    let key_hex = arg_or(key_hex, "");
    let padding = arg_or(padding, sm4ops::PKCS7);
    let mode = arg_or(mode, "");
    let iv = arg(iv_hex);
    let (key, opt) = match parse_sm4(&key_hex, &padding, &mode, iv.as_deref()) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    let data = hexutf::hex_to_array_lenient(&ct_hex);
    match sm4ops::decrypt(&data, &key, &opt) {
        Ok(v) => {
            clear_error();
            sm4_result(v, sm4_out_arg(output), false)
        }
        Err(e) => fail(e),
    }
}

#[no_mangle]
pub extern "C" fn smx_sm4_ctr(
    data_hex: *const c_char,
    key_hex: *const c_char,
    iv_hex: *const c_char,
) -> *mut c_char {
    let data_hex = arg_or(data_hex, "");
    let key_hex = match arg(key_hex) {
        Some(v) => v,
        None => return fail("key is invalid"),
    };
    let iv_hex = match arg(iv_hex) {
        Some(v) => v,
        None => return fail("iv is invalid"),
    };
    let data = match hexutf::hex_decode(&data_hex) {
        Some(v) => v,
        None => return fail("data is invalid"),
    };
    let key = match hexutf::hex_decode(&key_hex) {
        Some(v) => v,
        None => return fail("key is invalid"),
    };
    let iv = match hexutf::hex_decode(&iv_hex) {
        Some(v) => v,
        None => return fail("iv is invalid"),
    };
    match sm4ops::ctr_crypt(&data, &key, &iv) {
        Ok(v) => ok(hexutf::hex_encode(&v)),
        Err(e) => fail(e),
    }
}
