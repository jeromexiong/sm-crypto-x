//! SM4-GCM (NIST SP 800-38D) with 12-byte nonce and 16-byte tag.

use sm4::cipher::{Block, BlockCipherEncrypt, Key, KeyInit};
use sm4::Sm4;

const R: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;

fn encrypt_block(cipher: &Sm4, block: &mut [u8; 16]) {
    let mut b = Block::<Sm4>::from(*block);
    cipher.encrypt_block(&mut b);
    block.copy_from_slice(&b);
}

fn gf_mul(x: u128, y: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v: u128 = y;
    for i in 0..128 {
        if (x >> (127 - i)) & 1 != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= R;
        }
    }
    z
}

fn ghash(h: u128, aad: &[u8], ciphertext: &[u8]) -> u128 {
    let mut y: u128 = 0;
    let mut feed = |chunk: &[u8]| {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        y = gf_mul(y ^ u128::from_be_bytes(block), h);
    };
    for chunk in aad.chunks(16) {
        feed(chunk);
    }
    for chunk in ciphertext.chunks(16) {
        feed(chunk);
    }
    let mut len_block = [0u8; 16];
    len_block[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_block[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    feed(&len_block);
    y
}

fn inc32(ctr: &mut [u8; 16]) {
    let n = u32::from_be_bytes([ctr[12], ctr[13], ctr[14], ctr[15]]).wrapping_add(1);
    ctr[12..16].copy_from_slice(&n.to_be_bytes());
}

fn gctr(cipher: &Sm4, j0: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut ctr = *j0;
    for chunk in data.chunks(16) {
        inc32(&mut ctr);
        let mut ks = ctr;
        encrypt_block(cipher, &mut ks);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

fn setup(key: &[u8; 16], nonce: &[u8; 12]) -> (Sm4, [u8; 16], u128) {
    let cipher = Sm4::new(&Key::<Sm4>::from(*key));
    let mut h_block = [0u8; 16];
    encrypt_block(&cipher, &mut h_block);
    let h = u128::from_be_bytes(h_block);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    (cipher, j0, h)
}

fn compute_tag(cipher: &Sm4, j0: &[u8; 16], h: u128, aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let s = ghash(h, aad, ct);
    let mut e_j0 = *j0;
    encrypt_block(cipher, &mut e_j0);
    let t = s ^ u128::from_be_bytes(e_j0);
    t.to_be_bytes()
}

fn eq_ct(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn encrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let (cipher, j0, h) = setup(key, nonce);
    let ct = gctr(&cipher, &j0, plaintext);
    let tag = compute_tag(&cipher, &j0, h, aad, &ct);
    (ct, tag)
}

pub fn decrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Option<Vec<u8>> {
    let (cipher, j0, h) = setup(key, nonce);
    let expected = compute_tag(&cipher, &j0, h, aad, ciphertext);
    if !eq_ct(&expected, tag) {
        return None;
    }
    Some(gctr(&cipher, &j0, ciphertext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hexutf::hex_decode;

    const KEY: &str = "0123456789abcdeffedcba9876543210";
    const NONCE: &str = "000102030405060708090a0b";

    const ZERO_KEY: &str = "00000000000000000000000000000000";
    const ZERO_NONCE: &str = "000000000000000000000000";

    fn fixed16(s: &str) -> [u8; 16] {
        let v = hex_decode(s).unwrap();
        let mut out = [0u8; 16];
        out.copy_from_slice(&v);
        out
    }

    fn fixed12(s: &str) -> [u8; 12] {
        let v = hex_decode(s).unwrap();
        let mut out = [0u8; 12];
        out.copy_from_slice(&v);
        out
    }

    // Frozen golden vectors (verified against GmSSL 3.1.1).
    // (key, nonce, aad, plaintext, ciphertext, tag) all hex.
    const VECTORS: [(&str, &str, &str, &str, &str, &str); 6] = [
        (
            KEY,
            NONCE,
            "686472",
            "736563726574",
            "26447be3d4c5",
            "5b8d08182ae6ce412e798b41a96be8cb",
        ),
        (
            KEY,
            NONCE,
            "",
            "",
            "",
            "a1af29f378b4e8f05c2ae596b99753f6",
        ),
        (
            KEY,
            NONCE,
            "616164",
            "68656c6c6f",
            "3d4474fdde",
            "16edf7c6dad7444ac28e07fedd270df0",
        ),
        (
            KEY,
            NONCE,
            "",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627",
            "55201a92b5b4af186c8989a0d751685a98e83bbe5444a8a85eadb3348cf00d646924ef79002c1b32",
            "283a2205179d0d87d5adefa476b15503",
        ),
        (
            KEY,
            NONCE,
            "3031323334353637383961626364656658",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "55201a92b5b4af186c8989a0d751685a98e83bbe5444a8a85eadb3348cf00d6469",
            "716552d0a2eb3f31e1edd9fa065b7057",
        ),
        (
            ZERO_KEY,
            ZERO_NONCE,
            "",
            "",
            "",
            "232f0cfe308b49ea6fc88229b5dc858d",
        ),
    ];

    #[test]
    fn golden_vectors_encrypt_decrypt() {
        for (i, (key, nonce, aad, pt, ct, tag)) in VECTORS.iter().enumerate() {
            let key = fixed16(key);
            let nonce = fixed12(nonce);
            let aad = hex_decode(aad).unwrap();
            let pt = hex_decode(pt).unwrap();
            let ct = hex_decode(ct).unwrap();
            let tag = fixed16(tag);

            let (out_ct, out_tag) = encrypt(&key, &nonce, &aad, &pt);
            assert_eq!(out_ct, ct, "vector {i}: ciphertext mismatch");
            assert_eq!(out_tag, tag, "vector {i}: tag mismatch");

            let dec = decrypt(&key, &nonce, &aad, &ct, &tag);
            assert_eq!(dec, Some(pt), "vector {i}: decrypt mismatch");
        }
    }

    #[test]
    fn tamper_tag_fails() {
        for (i, (key, nonce, aad, _pt, ct, tag)) in VECTORS.iter().enumerate() {
            let key = fixed16(key);
            let nonce = fixed12(nonce);
            let aad = hex_decode(aad).unwrap();
            let ct = hex_decode(ct).unwrap();
            let tag = fixed16(tag);
            for byte in 0..16 {
                let mut bad = tag;
                bad[byte] ^= 0x01;
                assert_eq!(
                    decrypt(&key, &nonce, &aad, &ct, &bad),
                    None,
                    "vector {i}: tampered tag byte {byte} accepted"
                );
            }
        }
    }

    #[test]
    fn tamper_ciphertext_fails() {
        for (i, (key, nonce, aad, _pt, ct, tag)) in VECTORS.iter().enumerate() {
            let key = fixed16(key);
            let nonce = fixed12(nonce);
            let aad = hex_decode(aad).unwrap();
            let ct = hex_decode(ct).unwrap();
            let tag = fixed16(tag);
            if ct.is_empty() {
                continue;
            }
            for byte in 0..ct.len() {
                let mut bad = ct.clone();
                bad[byte] ^= 0x80;
                assert_eq!(
                    decrypt(&key, &nonce, &aad, &bad, &tag),
                    None,
                    "vector {i}: tampered ct byte {byte} accepted"
                );
            }
        }
    }

    #[test]
    fn wrong_aad_fails() {
        for (i, (key, nonce, aad, _pt, ct, tag)) in VECTORS.iter().enumerate() {
            let key = fixed16(key);
            let nonce = fixed12(nonce);
            let aad = hex_decode(aad).unwrap();
            let ct = hex_decode(ct).unwrap();
            let tag = fixed16(tag);
            assert_eq!(
                decrypt(&key, &nonce, b"other", &ct, &tag),
                None,
                "vector {i}: wrong AAD accepted"
            );
            if !aad.is_empty() {
                assert_eq!(
                    decrypt(&key, &nonce, b"", &ct, &tag),
                    None,
                    "vector {i}: empty AAD accepted for non-empty AAD vector"
                );
            }
        }
    }
}
