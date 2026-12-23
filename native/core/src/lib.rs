pub mod hexutf;
pub mod sm2;
pub mod sm3;
pub mod sm4;
pub mod sm4gcm;

pub(crate) fn fill_random(buf: &mut [u8]) -> Result<(), &'static str> {
    getrandom::fill(buf).map_err(|_| "rng failed")
}
