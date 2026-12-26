pub mod digest;
pub mod rolling;

pub use digest::{compute_block_digest, verify_block_digest};
pub use rolling::{
    pow_wrapping, CrcRollingHash, PolyRolling64, CRC32_CASTAGNOLI, CRC32_IEEE, PRIME_M3,
    PRIME_M3_ALT,
};
