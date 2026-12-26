use crate::error::ArcError;
use std::{io::Read, sync::OnceLock};

pub(super) const MAGIC: &[u8; 5] = b"FOTF\x01";
pub(super) const RAW: u8 = 0;
pub(super) const TOKENS: u8 = 1;
pub(super) const FOLDED_TOKENS: u8 = 5;
pub(super) const CASE: u8 = 6;
pub(super) const SIZE: usize = 32640;
pub(super) const SHORT: usize = 128;
pub(super) const BIAS: u16 = 0x8000 - SHORT as u16;
pub(super) const MAX_LEN: usize = 24;
pub(super) const MAX_INPUT: u64 = 1 << 31;
pub(super) const INVALID: ArcError = ArcError::InvalidArchive("invalid FOTF v1 stream");

pub(super) struct Vocab {
    bytes: Vec<u8>,
    offsets: Vec<u32>,
}
impl Vocab {
    pub(super) fn word(&self, id: usize) -> &[u8] {
        &self.bytes[self.offsets[id] as usize..self.offsets[id + 1] as usize]
    }
}

pub(super) fn vocab() -> &'static Vocab {
    static TABLE: OnceLock<Vocab> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut reader = flate2::read::DeflateDecoder::new(&include_bytes!("fot.deflate")[..]);
        let mut bytes = Vec::new();
        reader
            .read_to_end(&mut bytes)
            .expect("embedded FOT vocabulary");
        let mut offsets = Vec::with_capacity(SIZE + 1);
        let mut pos = 0;
        let mut end = 0;
        while pos < bytes.len() {
            let n = bytes[pos] as usize;
            assert!((1..=MAX_LEN).contains(&n));
            offsets.push(end as u32);
            bytes.copy_within(pos + 1..pos + 1 + n, end);
            end += n;
            pos += 1 + n;
        }
        assert_eq!(offsets.len(), SIZE);
        offsets.push(end as u32);
        bytes.truncate(end);
        Vocab { bytes, offsets }
    })
}
