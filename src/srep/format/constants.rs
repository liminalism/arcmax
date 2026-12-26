// Archive-level signatures (from srep.cpp and Compression.h)
pub const BULAT_ZIGANSHIN_SIGNATURE: u32 = 0x2635_1817;
pub const SREP_SIGNATURE: u32 = 0x5045_5253;

pub const FORMAT_VERSION_IO_LZ_ROUND: u8 = 1;
pub const FORMAT_VERSION_IO_LZ_NONROUND: u8 = 2;
pub const FORMAT_VERSION_FUTURE_LZ: u8 = 3;
pub const FORMAT_VERSION_INDEX_LZ: u8 = 4;

pub const FOOTER_VERSION: u8 = 1;

pub const ARCHIVE_HEADER_WORDS: usize = 4;
pub const BLOCK_HEADER_WORDS: usize = 3;
pub const INDEX_LZ_FOOTER_WORDS: usize = 6;

pub const MINIMAL_MIN_MATCH: usize = 16;
pub const DEFAULT_MIN_MATCH: usize = 32;
pub const MAX_HASH_SIZE_BYTES: usize = 256;

pub const ACCEL_VALUES: &[usize] = &[0, 1, 2, 4, 8, 16, 32, 64];
pub const DEFAULT_ACCEL: usize = 1;
pub const MAX_HASH_CHAIN: usize = 12;
