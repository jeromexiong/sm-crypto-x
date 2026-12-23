//! SM3 hash / HMAC-SM3 / PBKDF2-HMAC-SM3 (gmssl `sm3_pbkdf2` semantics).

use sm3::{Digest, Sm3};

pub fn digest(data: &[u8]) -> [u8; 32] {
    let mut h = Sm3::new();
    h.update(data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// sm-crypto 0.5.7 `hmac(input, key)`: key > 64 bytes is hashed, key zero-padded
/// to 64, ipad/opad 0x36 / 0x5c.
pub fn hmac(msg: &[u8], key: &[u8]) -> [u8; 32] {
    let mut k = if key.len() > 64 {
        digest(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(64, 0);
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = digest(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    digest(&outer)
}

/// PBKDF2-HMAC-SM3 (RFC 2898), gmssl `sm3_pbkdf2` parameter semantics:
/// salt must be non-empty and <= 64 bytes, iterations >= 1.
pub fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) -> Result<(), &'static str> {
    if salt.is_empty() || salt.len() > 64 {
        return Err("salt is invalid");
    }
    if iterations == 0 || iterations > 0x7FFF_FFFF {
        return Err("iterations is invalid");
    }
    let mut block_index: u32 = 1;
    let mut offset = 0usize;
    while offset < out.len() {
        let mut u = {
            let mut data = Vec::with_capacity(salt.len() + 4);
            data.extend_from_slice(salt);
            data.extend_from_slice(&block_index.to_be_bytes());
            hmac(&data, password)
        };
        let mut acc = u;
        for _ in 1..iterations {
            u = hmac(&u, password);
            for i in 0..32 {
                acc[i] ^= u[i];
            }
        }
        let n = core::cmp::min(32, out.len() - offset);
        out[offset..offset + n].copy_from_slice(&acc[..n]);
        offset += n;
        block_index += 1;
    }
    Ok(())
}
