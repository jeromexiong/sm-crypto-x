//! hex / UTF-8 helpers replicating sm-crypto 0.5.7 (jsbn + es5 utils) semantics.

const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX_CHARS[(b >> 4) as usize] as char);
        s.push(HEX_CHARS[(b & 15) as usize] as char);
    }
    s
}

fn digit_val(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some((c - b'0') as u32),
        b'a'..=b'f' => Some((c - b'a' + 10) as u32),
        b'A'..=b'F' => Some((c - b'A' + 10) as u32),
        _ => None,
    }
}

/// sm-crypto 0.5.9 `isHexString`：非空、偶数长度、纯 0-9a-fA-F。
pub fn is_hex_string(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() % 2 == 0 && b.iter().all(|&c| digit_val(c).is_some())
}

/// Strict hex string parse: even length, every char a hex digit.
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks(2) {
        let hi = digit_val(pair[0])?;
        let lo = digit_val(pair[1])?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// sm-crypto `hexToArray` semantics: odd length gets a leading "0" prepended
/// (shifting all pairs), each pair parsed like `parseInt(pair, 16)` and masked
/// to a byte. Garbage pairs become the longest valid hex prefix, else 0.
pub fn hex_to_array_lenient(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut padded: Vec<u8> = Vec::with_capacity(bytes.len() + 1);
    if bytes.len() % 2 != 0 {
        padded.push(b'0');
    }
    padded.extend_from_slice(bytes);
    let mut out = Vec::with_capacity(padded.len() / 2);
    for pair in padded.chunks(2) {
        let mut v: u32 = 0;
        let mut seen = false;
        for &c in pair {
            if let Some(d) = digit_val(c) {
                v = v * 16 + d;
                seen = true;
            } else {
                break;
            }
        }
        out.push((if seen { v } else { 0 }) as u8);
    }
    out
}

/// Strict parse of a fixed-width hex integer (e.g. 64-char coordinate).
pub fn parse_hex_u32_pair(s: &str) -> Option<u8> {
    let b = s.as_bytes();
    if b.len() != 2 {
        return None;
    }
    let hi = digit_val(b[0])?;
    let lo = digit_val(b[1])?;
    Some(((hi << 4) | lo) as u8)
}

/// jsbn `intAt`-style digit value used only for compressPublicKeyHex parity.
pub fn jsbn_int_at(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some((c - b'0') as u32),
        b'a'..=b'z' => Some((c - b'a' + 10) as u32),
        b'A'..=b'Z' => Some((c - b'A' + 10) as u32),
        _ => None,
    }
}

/// sm-crypto `arrayToUtf8` (sm2 utils variant): strict UTF-8, throws on garbage.
pub fn utf8_decode_strict(bytes: &[u8]) -> Result<String, ()> {
    String::from_utf8(bytes.to_vec()).map_err(|_| ())
}

/// sm-crypto sm4 `arrayToUtf8`: lenient continuation masking, throws only when
/// the assembled code point is out of range (JS `String.fromCodePoint`).
pub fn utf8_decode_lenient(bytes: &[u8]) -> Result<String, u32> {
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i] as u32;
        let cp = if (240..=247).contains(&b) {
            let b1 = *bytes.get(i + 1).unwrap_or(&0) as u32;
            let b2 = *bytes.get(i + 2).unwrap_or(&0) as u32;
            let b3 = *bytes.get(i + 3).unwrap_or(&0) as u32;
            i += 3;
            ((b & 7) << 18) + ((b1 & 63) << 12) + ((b2 & 63) << 6) + (b3 & 63)
        } else if (224..=239).contains(&b) {
            let b1 = *bytes.get(i + 1).unwrap_or(&0) as u32;
            let b2 = *bytes.get(i + 2).unwrap_or(&0) as u32;
            i += 2;
            ((b & 15) << 12) + ((b1 & 63) << 6) + (b2 & 63)
        } else if (192..=223).contains(&b) {
            let b1 = *bytes.get(i + 1).unwrap_or(&0) as u32;
            i += 1;
            ((b & 31) << 6) + (b1 & 63)
        } else {
            b
        };
        out.push(char::from_u32(cp).ok_or(cp)?);
        i += 1;
    }
    Ok(out)
}
