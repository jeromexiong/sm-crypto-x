//! SM4: sm-crypto 0.5.7 `sm4.encrypt/decrypt` semantics (ECB/CBC, pkcs#5/#7/none)
//! plus gmssl-style SM4-CTR one-shot.

use sm4::cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt, Key, KeyInit};
use sm4::Sm4;

pub const PKCS5: &str = "pkcs#5";
pub const PKCS7: &str = "pkcs#7";

fn encrypt_block(key: &Sm4, block: &mut [u8; 16]) {
    let mut b = Block::<Sm4>::from(*block);
    key.encrypt_block(&mut b);
    block.copy_from_slice(&b);
}

fn decrypt_block(key: &Sm4, block: &mut [u8; 16]) {
    let mut b = Block::<Sm4>::from(*block);
    key.decrypt_block(&mut b);
    block.copy_from_slice(&b);
}

pub struct Sm4Options {
    /// pkcs#5 / pkcs#7 padding on encrypt and strict unpadding on decrypt.
    pub pad: bool,
    pub cbc: bool,
    pub iv: Option<[u8; 16]>,
}

/// One-shot encrypt matching sm-crypto: only full blocks are processed when
/// padding is off (remainder silently dropped), pkcs#5/#7 always pads.
pub fn encrypt(data: &[u8], key_bytes: &[u8], opt: &Sm4Options) -> Result<Vec<u8>, &'static str> {
    if key_bytes.len() != 16 {
        return Err("key is invalid");
    }
    let iv = if opt.cbc {
        match opt.iv {
            Some(v) => v,
            None => return Err("iv is invalid"),
        }
    } else {
        [0u8; 16]
    };
    let mut key_arr = [0u8; 16];
    key_arr.copy_from_slice(key_bytes);
    let cipher = Sm4::new(&Key::<Sm4>::from(key_arr));

    let mut buf = data.to_vec();
    if opt.pad {
        let n = 16 - (buf.len() % 16);
        buf.resize(buf.len() + n, n as u8);
    }
    let mut out = Vec::with_capacity(buf.len());
    let mut prev = iv;
    for chunk in buf.chunks_exact(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        if opt.cbc {
            for i in 0..16 {
                block[i] ^= prev[i];
            }
        }
        encrypt_block(&cipher, &mut block);
        if opt.cbc {
            prev = block;
        }
        out.extend_from_slice(&block);
    }
    Ok(out)
}

/// One-shot decrypt matching sm-crypto (including its padding quirks).
pub fn decrypt(data: &[u8], key_bytes: &[u8], opt: &Sm4Options) -> Result<Vec<u8>, &'static str> {
    if key_bytes.len() != 16 {
        return Err("key is invalid");
    }
    let iv = if opt.cbc {
        match opt.iv {
            Some(v) => v,
            None => return Err("iv is invalid"),
        }
    } else {
        [0u8; 16]
    };
    let mut key_arr = [0u8; 16];
    key_arr.copy_from_slice(key_bytes);
    let cipher = Sm4::new(&Key::<Sm4>::from(key_arr));

    let mut out = Vec::with_capacity(data.len());
    let mut prev = iv;
    for chunk in data.chunks_exact(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        let chain = block;
        decrypt_block(&cipher, &mut block);
        if opt.cbc {
            for i in 0..16 {
                block[i] ^= prev[i];
            }
            prev = chain;
        }
        out.extend_from_slice(&block);
    }
    if opt.pad {
        let len = out.len();
        if len == 0 {
            return Ok(out);
        }
        let n = out[len - 1] as usize;
        for i in 1..=n {
            let idx = len as isize - i as isize;
            if idx < 0 || out[idx as usize] as usize != n {
                return Err("padding is invalid");
            }
        }
        out.truncate(len - n);
    }
    Ok(out)
}

/// SM4-CTR one-shot (gmssl `sm4_ctr_encrypt` semantics: 128-bit big-endian
/// counter incremented per block, encrypt == decrypt).
pub fn ctr_crypt(data: &[u8], key_bytes: &[u8], iv: &[u8]) -> Result<Vec<u8>, &'static str> {
    if key_bytes.len() != 16 {
        return Err("key is invalid");
    }
    if iv.len() != 16 {
        return Err("iv is invalid");
    }
    let mut key_arr = [0u8; 16];
    key_arr.copy_from_slice(key_bytes);
    let cipher = Sm4::new(&Key::<Sm4>::from(key_arr));
    let mut counter = [0u8; 16];
    counter.copy_from_slice(iv);
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let mut ks = counter;
        encrypt_block(&cipher, &mut ks);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
        for i in (0..16).rev() {
            let (v, carry) = counter[i].overflowing_add(1);
            counter[i] = v;
            if !carry {
                break;
            }
        }
    }
    Ok(out)
}
