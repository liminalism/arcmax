mod legacy;
mod vhash;

use super::{HashKind, Result, SrepError};
use sha2::{Digest, Sha512};
use siphasher::sip::SipHasher24;
use vhash::VHash;

impl HashKind {
    pub(super) fn fields(self) -> (u8, usize, usize) {
        match self {
            Self::Md5 => (0, 0, 16),
            Self::None => (1, 0, 16),
            Self::Sha1 => (2, 0, 20),
            Self::Sha512 => (3, 0, 64),
            Self::Vmac => (4, 32, 16),
            Self::SipHash => (5, 16, 8),
        }
    }
}

pub(super) enum Check {
    Skip,
    Md5,
    Sha1,
    Sha512,
    Vmac(Box<VHash>),
    Sip(SipHasher24),
}

impl Check {
    pub fn new(id: u8, seed: &[u8], size: usize) -> Result<Self> {
        let kind = match id {
            0 => HashKind::Md5,
            1 => HashKind::None,
            2 => HashKind::Sha1,
            3 => HashKind::Sha512,
            4 => HashKind::Vmac,
            5 => HashKind::SipHash,
            _ => return Ok(Self::Skip),
        };
        let (_, key_len, max_len) = kind.fields();
        if seed.len() < key_len {
            return Err(SrepError::Format("short hash seed"));
        }
        if seed.len() > key_len || size > max_len || size == 0 {
            return Ok(Self::Skip);
        }
        Ok(match kind {
            HashKind::None => Self::Skip,
            HashKind::Md5 => Self::Md5,
            HashKind::Sha1 => Self::Sha1,
            HashKind::Sha512 => Self::Sha512,
            HashKind::Vmac => Self::Vmac(Box::new(VHash::new(seed.try_into().unwrap()))),
            HashKind::SipHash => Self::Sip(SipHasher24::new_with_key(seed.try_into().unwrap())),
        })
    }

    pub fn digest(&self, bytes: &[u8]) -> [u8; 64] {
        let mut result = [0; 64];
        match self {
            Self::Skip => (),
            Self::Md5 => result[..16].copy_from_slice(&legacy::md5(bytes)),
            Self::Sha1 => result[..20].copy_from_slice(&legacy::sha1(bytes)),
            Self::Sha512 => result.copy_from_slice(&Sha512::digest(bytes)),
            Self::Vmac(key) => result[..16].copy_from_slice(&key.hash(bytes)),
            Self::Sip(key) => result[..8].copy_from_slice(&key.hash(bytes).to_le_bytes()),
        }
        result
    }

    pub fn verify(&self, bytes: &[u8], expected: &[u8]) -> Result<()> {
        if matches!(self, Self::Skip) || self.digest(bytes).starts_with(expected) {
            return Ok(());
        }
        Err(SrepError::Format("block digest mismatch"))
    }
}
