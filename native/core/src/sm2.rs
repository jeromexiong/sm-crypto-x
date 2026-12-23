//! SM2 with sm-crypto 0.5.7 exact semantics (encrypt/decrypt C1C2C3|C1C3C2,
//! sign/verify with Z hash + strict DER) plus gmssl-style ECDH / compute Z.

use sm2::elliptic_curve::ff::PrimeField;
use sm2::elliptic_curve::group::Group;
use sm2::elliptic_curve::ops::Reduce;
use sm2::elliptic_curve::point::{AffineCoordinates, DecompressPoint};
use sm2::elliptic_curve::subtle::{Choice, CtOption};
use sm2::{AffinePoint, FieldBytes, NonZeroScalar, ProjectivePoint, Scalar, U256};

use crate::hexutf::{hex_encode, jsbn_int_at};
use crate::sm3;

const P_HEX: &str = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF";
const A_HEX: &str = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC";
const B_HEX: &str = "28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93";
const GX_HEX: &str = "32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7";
const GY_HEX: &str = "BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0";
const N_HEX: &str = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123";
pub const DEFAULT_USER_ID: &str = "1234567812345678";

fn p_val() -> U256 {
    U256::from_be_hex(P_HEX)
}

pub fn scalar_from_be_bytes(bytes: &[u8]) -> Scalar {
    let mut acc = Scalar::from_u64(0);
    for &b in bytes {
        acc = acc * Scalar::from_u64(256) + Scalar::from_u64(b as u64);
    }
    acc
}

/// Big-endian integer text (hex, odd length allowed) -> raw bytes.
fn hex_int_to_bytes(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.is_empty() {
        return Some(Vec::new());
    }
    let mut bytes: Vec<u8> = Vec::with_capacity(b.len() / 2 + 1);
    let mut hi: Option<u8> = None;
    for &c in b {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return None,
        };
        if let Some(h) = hi.take() {
            bytes.push((h << 4) | d);
        } else {
            hi = Some(d);
        }
    }
    if let Some(h) = hi {
        bytes.insert(0, h);
    }
    Some(bytes)
}

fn scalar_from_u256(v: U256) -> Scalar {
    <Scalar as Reduce<U256>>::reduce(&v)
}

fn n_minus_one() -> U256 {
    U256::from_be_hex(N_HEX) - U256::from_u64(1)
}

/// Big-endian integer -> scalar, requiring 1 <= v <= n-1 (sm-crypto range
/// check on signature components). Leading zero bytes are allowed.
fn scalar_from_int_checked(bytes: &[u8]) -> Option<Scalar> {
    let mut start = 0;
    while start < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    let body = &bytes[start..];
    if body.is_empty() || body.len() > 32 {
        return None;
    }
    let mut padded = [0u8; 32];
    padded[32 - body.len()..].copy_from_slice(body);
    let u = U256::from_be_slice(&padded);
    if u > n_minus_one() {
        return None;
    }
    if u.is_zero().into() {
        return None;
    }
    Some(scalar_from_u256(u))
}

fn scalar_from_hex_checked(s: &str) -> Option<Scalar> {
    scalar_from_int_checked(&hex_int_to_bytes(s)?)
}

/// Parse a private key: big-endian hex integer (odd length ok, leading zeros
/// ok) reduced mod n; zero is invalid (JS reaches the point at infinity).
fn parse_private_key(priv_hex: &str) -> Option<Scalar> {
    let bytes = hex_int_to_bytes(priv_hex)?;
    let s = scalar_from_be_bytes(&bytes);
    if bool::from(s.is_zero()) {
        return None;
    }
    Some(s)
}

pub fn random_scalar() -> Result<Scalar, &'static str> {
    loop {
        let mut buf = [0u8; 32];
        crate::fill_random(&mut buf)?;
        let s = scalar_from_u256(U256::from_be_slice(&buf));
        if !bool::from(s.is_zero()) {
            return Ok(s);
        }
    }
}

pub fn nonzero(s: Scalar) -> Option<NonZeroScalar> {
    NonZeroScalar::new(s).into_option()
}

fn u256_to_field_bytes(v: U256) -> FieldBytes {
    let be = v.to_be_bytes();
    let mut out = FieldBytes::default();
    out.copy_from_slice(&be);
    out
}

fn fb_vec(b: &FieldBytes) -> Vec<u8> {
    let s: &[u8] = b.as_ref();
    s.to_vec()
}

fn scalar_to_hex(s: &Scalar) -> String {
    let repr = s.to_repr();
    hex_encode(fb_vec(&repr).as_slice())
}

fn point_coords(p: &AffinePoint) -> (String, String) {
    (hex_encode(&fb_vec(&p.x())), hex_encode(&fb_vec(&p.y())))
}

fn point_to_pub_hex(p: &AffinePoint) -> String {
    let (x, y) = point_coords(p);
    format!("04{}{}", x, y)
}

/// jsbn `decodePointHex` + curve check used by `verifyPublicKey`.
/// Accepts: "00" (infinity), 02/03 + 64 hex (compressed), 04/06/07 + 128 hex.
/// Coordinates are interpreted mod p like jsbn's field arithmetic.
fn decode_point(hex: &str) -> Option<Option<AffinePoint>> {
    let b = hex.as_bytes();
    // 必须是纯 ASCII hex 才能按字节偏移切片（多字节字符会让切片 panic → panic=abort 直接杀进程）
    if !hex.is_ascii() || b.len() < 2 || b.len() % 2 != 0 {
        return None;
    }
    let prefix = crate::hexutf::parse_hex_u32_pair(&hex[0..2])?;
    match prefix {
        0x00 => {
            if b.len() == 2 {
                Some(None)
            } else {
                None
            }
        }
        0x02 | 0x03 => {
            if b.len() != 66 {
                return None;
            }
            let x_bytes = crate::hexutf::hex_decode(&hex[2..])?;
            let x = rem_p(U256::from_be_slice(&x_bytes));
            let repr = u256_to_field_bytes(x);
            let ct: CtOption<AffinePoint> =
                DecompressPoint::decompress(&repr, Choice::from((prefix & 1) as u8));
            match ct.into_option() {
                Some(p) => Some(Some(p)),
                None => Some(None),
            }
        }
        0x04 | 0x06 | 0x07 => {
            if b.len() != 130 {
                return None;
            }
            let xb = crate::hexutf::hex_decode(&hex[2..66])?;
            let yb = crate::hexutf::hex_decode(&hex[66..130])?;
            let x = u256_to_field_bytes(rem_p(U256::from_be_slice(&xb)));
            let y = u256_to_field_bytes(rem_p(U256::from_be_slice(&yb)));
            let ct: CtOption<AffinePoint> = AffinePoint::from_coordinates(&x, &y);
            match ct.into_option() {
                Some(p) => Some(Some(p)),
                None => Some(None),
            }
        }
        _ => None,
    }
}

/// x mod p for x < 2^256: p > 2^255, so one conditional subtraction suffices.
fn rem_p(v: U256) -> U256 {
    let p = p_val();
    if v < p {
        v
    } else {
        v - p
    }
}

/// Format validation + non-infinity + on-curve, like sm-crypto `verifyPublicKey`.
pub fn verify_public_key(hex: &str) -> bool {
    match decode_point(hex) {
        Some(Some(_)) => true,
        _ => false,
    }
}

/// sm-crypto `comparePublicKeyHex`: both valid and same point (after mod-p).
pub fn compare_public_key(a: &str, b: &str) -> bool {
    let pa = match decode_point(a) {
        Some(Some(p)) => p,
        _ => return false,
    };
    let pb = match decode_point(b) {
        Some(Some(p)) => p,
        _ => return false,
    };
    fb_vec(&pa.x()) == fb_vec(&pb.x()) && fb_vec(&pa.y()) == fb_vec(&pb.y())
}

/// sm-crypto `compressPublicKeyHex`: must be exactly 130 chars; output prefix
/// follows the jsbn integer parity of the y substring (letters count as
/// digits 10-35 there), x hex is passed through verbatim.
pub fn compress_public_key(hex: &str) -> Result<String, &'static str> {
    let b = hex.as_bytes();
    if !hex.is_ascii() || b.len() != 130 {
        return Err("Invalid public key to compress");
    }
    let x_hex = &hex[2..66];
    let y = &hex[66..130];
    let mut odd = 0u32;
    for &c in y.as_bytes().iter().rev() {
        if let Some(v) = jsbn_int_at(c) {
            odd = v & 1;
            break;
        }
    }
    let prefix = if odd == 1 { "03" } else { "02" };
    Ok(format!("{}{}", prefix, x_hex))
}

pub fn generate_key_pair() -> Result<(String, String), &'static str> {
    let d = random_scalar()?;
    let d_nz = match nonzero(d) {
        Some(v) => v,
        None => return Err("rng failed"),
    };
    let p = ProjectivePoint::mul_by_generator(&*d_nz).to_affine();
    Ok((scalar_to_hex(&d), point_to_pub_hex(&p)))
}

pub fn pub_from_priv(priv_hex: &str) -> Result<String, &'static str> {
    let d = parse_private_key(priv_hex).ok_or("Invalid private key")?;
    let d_nz = nonzero(d).ok_or("Invalid private key")?;
    let p = ProjectivePoint::mul_by_generator(&*d_nz).to_affine();
    Ok(point_to_pub_hex(&p))
}

pub fn get_point() -> Result<(String, String, String, String), &'static str> {
    let (privk, pub_hex) = generate_key_pair()?;
    let x = pub_hex[2..66].to_string();
    Ok((privk.clone(), pub_hex, privk, x))
}

/// sm-crypto KDF: T_i = SM3(x2||y2||i_be32), i from 1.
fn kdf(z: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut counter: u32 = 1;
    while out.len() < len {
        let mut data = Vec::with_capacity(z.len() + 4);
        data.extend_from_slice(z);
        data.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&sm3::digest(&data));
        counter += 1;
    }
    out.truncate(len);
    out
}

pub fn encrypt(msg: &[u8], pub_hex: &str, cipher_mode: u32) -> Result<String, &'static str> {
    let p = match decode_point(pub_hex) {
        Some(Some(p)) => p,
        _ => return Err("Invalid public key"),
    };
    let k = random_scalar()?;
    let k_nz = nonzero(k).ok_or("Invalid public key")?;
    let c1 = ProjectivePoint::mul_by_generator(&*k_nz).to_affine();
    let p2 = (ProjectivePoint::from(p) * *k_nz).to_affine();
    let x1 = fb_vec(&c1.x());
    let y1 = fb_vec(&c1.y());
    let x2 = fb_vec(&p2.x());
    let y2 = fb_vec(&p2.y());

    let mut c3_data = Vec::with_capacity(64 + msg.len());
    c3_data.extend_from_slice(&x2);
    c3_data.extend_from_slice(msg);
    c3_data.extend_from_slice(&y2);
    let c3 = sm3::digest(&c3_data);

    let mut z = Vec::with_capacity(64);
    z.extend_from_slice(&x2);
    z.extend_from_slice(&y2);
    let t = kdf(&z, msg.len());
    let c2: Vec<u8> = msg.iter().zip(t.iter()).map(|(a, b)| a ^ b).collect();

    let c1_hex = format!("{}{}", hex_encode(&x1), hex_encode(&y1));
    let c2_hex = hex_encode(&c2);
    let c3_hex = hex_encode(&c3);
    if cipher_mode == 0 {
        Ok(format!("{}{}{}", c1_hex, c2_hex, c3_hex))
    } else {
        Ok(format!("{}{}{}", c1_hex, c3_hex, c2_hex))
    }
}

pub fn decrypt(ct_hex: &str, priv_hex: &str, cipher_mode: u32) -> Result<String, &'static str> {
    match decrypt_bytes(ct_hex, priv_hex, cipher_mode)? {
        None => Ok(String::new()),
        Some(msg) => crate::hexutf::utf8_decode_strict(&msg).map_err(|_| "Malformed UTF-8 data"),
    }
}

pub fn decrypt_bytes(
    ct_hex: &str,
    priv_hex: &str,
    cipher_mode: u32,
) -> Result<Option<Vec<u8>>, &'static str> {
    let d = parse_private_key(priv_hex).ok_or("Invalid private key")?;
    let d_nz = nonzero(d).ok_or("Invalid private key")?;
    // 0.5.9：密文必须是纯 hex 串且至少 C1(64B)+C3(32B)
    if !crate::hexutf::is_hex_string(ct_hex) || ct_hex.len() < 128 + 64 {
        return Ok(None);
    }
    let c1_hex = format!("04{}", &ct_hex[0..128]);
    let c1 = match decode_point(&c1_hex) {
        Some(Some(p)) => p,
        _ => return Ok(None),
    };
    let (c3_hex, c2_hex) = if cipher_mode == 0 {
        (
            ct_hex[ct_hex.len() - 64..].to_ascii_lowercase(),
            ct_hex[128..ct_hex.len() - 64].to_string(),
        )
    } else {
        (
            ct_hex[128..192].to_ascii_lowercase(),
            ct_hex[192..].to_string(),
        )
    };
    let c2 = crate::hexutf::hex_to_array_lenient(&c2_hex);
    let p2 = (ProjectivePoint::from(c1) * *d_nz).to_affine();
    let x2 = fb_vec(&p2.x());
    let y2 = fb_vec(&p2.y());
    let mut z = Vec::with_capacity(64);
    z.extend_from_slice(&x2);
    z.extend_from_slice(&y2);
    let t = kdf(&z, c2.len());
    let msg: Vec<u8> = c2.iter().zip(t.iter()).map(|(a, b)| a ^ b).collect();

    let mut c3_data = Vec::with_capacity(64 + msg.len());
    c3_data.extend_from_slice(&x2);
    c3_data.extend_from_slice(&msg);
    c3_data.extend_from_slice(&y2);
    if hex_encode(&sm3::digest(&c3_data)) != c3_hex {
        return Ok(None);
    }
    Ok(Some(msg))
}

/// ZA = SM3(ENTL || ID || a || b || Gx || Gy || Px || Py), sm-crypto `getHash` part 1.
pub fn compute_z(pub_hex: &str, user_id: &str) -> Result<String, &'static str> {
    let (px, py) = match pub_hex.as_bytes().len() {
        128 if pub_hex.is_ascii() => {
            let x = crate::hexutf::hex_decode(&pub_hex[0..64]).ok_or("Invalid public key")?;
            let y = crate::hexutf::hex_decode(&pub_hex[64..128]).ok_or("Invalid public key")?;
            (x, y)
        }
        _ => {
            let p = match decode_point(pub_hex) {
                Some(Some(p)) => p,
                _ => return Err("Invalid public key"),
            };
            (fb_vec(&p.x()), fb_vec(&p.y()))
        }
    };
    let uid = user_id.as_bytes();
    let entl = (uid.len() * 8) as u16;
    let mut data = Vec::with_capacity(2 + uid.len() + 192);
    data.extend_from_slice(&entl.to_be_bytes());
    data.extend_from_slice(uid);
    for hex in [A_HEX, B_HEX, GX_HEX, GY_HEX] {
        data.extend_from_slice(&crate::hexutf::hex_decode(hex).ok_or("Invalid public key")?);
    }
    data.extend_from_slice(&px);
    data.extend_from_slice(&py);
    Ok(hex_encode(&sm3::digest(&data)))
}

/// e = SM3(ZA || M) as a scalar (sm-crypto `getHash` result).
fn hash_to_scalar(msg: &[u8], pub_hex: &str, user_id: &str) -> Result<Scalar, &'static str> {
    let z_hex = compute_z(pub_hex, user_id)?;
    let z = crate::hexutf::hex_decode(&z_hex).ok_or("Invalid public key")?;
    let mut data = z;
    data.extend_from_slice(msg);
    Ok(scalar_from_be_bytes(&sm3::digest(&data)))
}

pub struct SignOpts<'a> {
    pub hash: bool,
    pub der: bool,
    pub user_id: &'a str,
    pub public_key: Option<&'a str>,
}

pub fn sign(msg: &[u8], priv_hex: &str, opts: &SignOpts) -> Result<String, &'static str> {
    let d = parse_private_key(priv_hex).ok_or("Invalid private key")?;
    let e = if opts.hash {
        let pub_hex = match opts.public_key {
            Some(p) => p.to_string(),
            None => pub_from_priv(priv_hex)?,
        };
        hash_to_scalar(msg, &pub_hex, opts.user_id)?
    } else {
        scalar_from_be_bytes(msg)
    };

    let one = Scalar::from_u64(1);
    for _ in 0..64 {
        let k = random_scalar()?;
        let k_nz = match nonzero(k) {
            Some(v) => v,
            None => continue,
        };
        let x1 = fb_vec(&ProjectivePoint::mul_by_generator(&*k_nz).to_affine().x());
        let x1_s = scalar_from_be_bytes(&x1);
        let r = e + x1_s;
        if bool::from(r.is_zero()) {
            continue;
        }
        // r + k == n (as integers) <=> k == n - r
        if k == -r {
            continue;
        }
        let inv = match (one + d).invert().into_option() {
            Some(v) => v,
            None => continue,
        };
        let s = inv * (k - r * d);
        if bool::from(s.is_zero()) {
            continue;
        }
        return if opts.der {
            der_encode(r, s)
        } else {
            Ok(format!("{}{}", scalar_to_hex(&r), scalar_to_hex(&s)))
        };
    }
    Err("sign failed")
}

pub struct VerifyOpts<'a> {
    pub hash: bool,
    pub der: bool,
    pub user_id: &'a str,
}

pub fn verify(msg: &[u8], sig_hex: &str, pub_hex: &str, opts: &VerifyOpts) -> bool {
    let p = match decode_point(pub_hex) {
        Some(Some(p)) => p,
        _ => return false,
    };
    let e = if opts.hash {
        match hash_to_scalar(msg, pub_hex, opts.user_id) {
            Ok(v) => v,
            Err(_) => return false,
        }
    } else {
        scalar_from_be_bytes(msg)
    };
    if !sig_hex.is_ascii() {
        return false;
    }
    let (r, s) = if opts.der {
        match der_decode(sig_hex) {
            Some(v) => v,
            None => return false,
        }
    } else {
        // 0.5.9：非 der 签名必须是定长 r||s（各 32 字节）的纯 hex 串
        if sig_hex.len() != 128 || !crate::hexutf::is_hex_string(sig_hex) {
            return false;
        }
        let r = match scalar_from_hex_checked(&sig_hex[0..64]) {
            Some(v) => v,
            None => return false,
        };
        let s = match scalar_from_hex_checked(&sig_hex[64..128]) {
            Some(v) => v,
            None => return false,
        };
        (r, s)
    };
    let t = r + s;
    if bool::from(t.is_zero()) {
        return false;
    }
    let t_nz = match nonzero(t) {
        Some(v) => v,
        None => return false,
    };
    let s_nz = match nonzero(s) {
        Some(v) => v,
        None => return false,
    };
    let q = ProjectivePoint::mul_by_generator(&*s_nz) + (ProjectivePoint::from(p) * *t_nz);
    if bool::from(q.is_identity()) {
        return false;
    }
    let x1 = fb_vec(&q.to_affine().x());
    let r_calc = e + scalar_from_be_bytes(&x1);
    r == r_calc
}

/// gmssl `sm2_do_ecdh`: x-coordinate of [d]P_peer, 32 bytes.
pub fn ecdh(priv_hex: &str, peer_pub_hex: &str) -> Result<String, &'static str> {
    let d = parse_private_key(priv_hex).ok_or("Invalid private key")?;
    let d_nz = nonzero(d).ok_or("Invalid private key")?;
    let p = match decode_point(peer_pub_hex) {
        Some(Some(p)) => p,
        _ => return Err("Invalid public key"),
    };
    let q = ProjectivePoint::from(p) * *d_nz;
    if bool::from(q.is_identity()) {
        return Err("Invalid public key");
    }
    Ok(hex_encode(&fb_vec(&q.to_affine().x())))
}

/* ---------------- strict DER (sm-crypto src/sm2/asn1.js) ---------------- */

fn der_len(n: usize) -> Vec<u8> {
    if n < 128 {
        return vec![n as u8];
    }
    let mut v = n;
    let mut tmp = Vec::new();
    while v > 0 {
        tmp.push((v & 0xff) as u8);
        v >>= 8;
    }
    tmp.reverse();
    let mut out = vec![(0x80 | tmp.len()) as u8];
    out.extend_from_slice(&tmp);
    out
}

fn der_integer_bytes(v: &Scalar) -> Vec<u8> {
    let repr = v.to_repr();
    let raw: &[u8] = repr.as_ref();
    let mut start = 0;
    while start + 1 < raw.len() && raw[start] == 0 {
        start += 1;
    }
    let mut value = raw[start..].to_vec();
    if value[0] & 0x80 != 0 {
        value.insert(0, 0);
    }
    let mut out = vec![0x02];
    out.extend_from_slice(&der_len(value.len()));
    out.extend_from_slice(&value);
    out
}

fn der_encode(r: Scalar, s: Scalar) -> Result<String, &'static str> {
    let mut content = der_integer_bytes(&r);
    content.extend_from_slice(&der_integer_bytes(&s));
    let mut out = vec![0x30];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(&content);
    Ok(hex_encode(&out))
}

struct DerParser<'a> {
    b: &'a [u8],
}

impl<'a> DerParser<'a> {
    fn parse_length(&self, off: usize) -> Option<(usize, usize)> {
        if off >= self.b.len() {
            return None;
        }
        let first = self.b[off];
        if first < 0x80 {
            return Some((first as usize, 1));
        }
        let num = (first & 0x7f) as usize;
        if num == 0 || num > 4 {
            return None;
        }
        if off + 1 + num > self.b.len() {
            return None;
        }
        let mut len = 0usize;
        for i in 0..num {
            len = (len << 8) | self.b[off + 1 + i] as usize;
        }
        if len < 0x80 {
            return None;
        }
        if self.b[off + 1] == 0 {
            return None;
        }
        Some((len, 1 + num))
    }

    fn tlv(&self, start: usize) -> Option<(u8, usize, usize, usize)> {
        if start + 2 > self.b.len() {
            return None;
        }
        let tag = self.b[start];
        let (len, len_of_l) = self.parse_length(start + 1)?;
        let value_start = start + 1 + len_of_l;
        let value_end = value_start + len;
        if value_end > self.b.len() {
            return None;
        }
        Some((tag, value_start, value_end, value_end))
    }
}

fn assert_minimal_integer(v: &[u8]) -> bool {
    if v.is_empty() {
        return false;
    }
    if v[0] & 0x80 != 0 {
        return false;
    }
    if v[0] == 0 {
        if v.len() == 1 {
            return true;
        }
        return v[1] & 0x80 != 0;
    }
    true
}

fn der_decode(input: &str) -> Option<(Scalar, Scalar)> {
    let bytes = crate::hexutf::hex_decode(input)?;
    if bytes.len() < 2 || bytes[0] != 0x30 {
        return None;
    }
    let p = DerParser { b: &bytes };
    let (seq_len, seq_len_of_l) = p.parse_length(1)?;
    let seq_value_offset = 1 + seq_len_of_l;
    if seq_value_offset + seq_len != bytes.len() {
        return None;
    }
    let (r_tag, r_start, r_end, next) = p.tlv(seq_value_offset)?;
    if r_tag != 0x02 || !assert_minimal_integer(&bytes[r_start..r_end]) {
        return None;
    }
    let (s_tag, s_start, s_end, next2) = p.tlv(next)?;
    if s_tag != 0x02 || !assert_minimal_integer(&bytes[s_start..s_end]) {
        return None;
    }
    if next2 != bytes.len() {
        return None;
    }
    let r = scalar_from_int_checked(&bytes[r_start..r_end])?;
    let s = scalar_from_int_checked(&bytes[s_start..s_end])?;
    Some((r, s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decrypt_bytes_returns_raw_binary_plaintext() {
        let priv_hex = "4c62eeb136f771702e809e0d72c8114395f7b1952a32d0f2f6d3bb52c37ae8f6";
        let pub_hex = pub_from_priv(priv_hex).unwrap();
        let msg = b"\xff\xfe\x00A";
        let ct = encrypt(msg, &pub_hex, 1).unwrap();
        assert_eq!(decrypt_bytes(&ct, priv_hex, 1), Ok(Some(msg.to_vec())));
        assert_eq!(decrypt(&ct, priv_hex, 1), Err("Malformed UTF-8 data"));
        assert_eq!(decrypt_bytes(&ct, priv_hex, 0), Ok(None));
    }

    #[test]
    fn decrypt_bytes_reports_business_failure_as_none() {
        let priv_hex = "4c62eeb136f771702e809e0d72c8114395f7b1952a32d0f2f6d3bb52c37ae8f6";
        assert_eq!(decrypt_bytes("", priv_hex, 1), Ok(None));
        assert_eq!(decrypt_bytes("00", priv_hex, 1), Ok(None));
        assert_eq!(decrypt_bytes("zz", priv_hex, 1), Ok(None));
        assert_eq!(decrypt_bytes(&"00".repeat(96), priv_hex, 1), Ok(None));
        assert_eq!(decrypt_bytes(&"00".repeat(96), "zz", 1), Err("Invalid private key"));
    }
}
