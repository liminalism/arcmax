//! Encryption codec — AES-128/192/256, Blowfish-448, Twofish-128/192/256, and
//! Serpent-128/192/256 wrappers in CTR and CFB modes.
//!
//! Framing: the compressed output is raw ciphertext. Salt and IV are stored
//! separately in the archive's method string (`EncryptionOptions`). When
//! compressing, if `options.salt` or `options.iv` are empty the codec generates
//! random values and stores them in `self.options` so the caller can retrieve
//! them afterwards to embed in the archive header.

use std::fmt;
use std::io::{self, Read, Write};

use aes::{Aes128, Aes192, Aes256};
use blowfish::Blowfish;
use cfb_mode::cipher::{InnerIvInit, KeyInit, StreamCipher};
use cfb_mode::{BufDecryptor, BufEncryptor};
use crypto_common::generic_array::GenericArray;
use ctr::{Ctr128LE, Ctr64LE, CtrCore};
use rand::RngCore;
use serpent::Serpent;
use twofish::Twofish;

use crate::codec::traits::{Codec, CodecCapabilities, CodecReport, Direction, MemoryUsage};
use crate::crypto::{CipherAlgorithm, CipherMode, EncryptionOptions};
use crate::error::{ArcError, Result};

/// Bounded streaming buffer size (64 KiB).
const STREAM_BUF_SIZE: usize = 64 * 1024;

/// A codec that encrypts/decrypts using the cipher described by `EncryptionOptions`.
///
/// The password is passed at construction; it is never stored in the archive.
pub struct EncryptionCodec {
    options: EncryptionOptions,
    password: Vec<u8>,
}

impl fmt::Debug for EncryptionCodec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptionCodec")
            .field("options", &self.options)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl EncryptionCodec {
    pub fn new(options: EncryptionOptions, password: Vec<u8>) -> Self {
        Self { options, password }
    }

    /// After `compress()`, these options contain the generated salt and IV.
    /// Embed them in the archive method string so `decompress()` can recover them.
    pub fn options(&self) -> &EncryptionOptions {
        &self.options
    }

    /// Mutable access to the underlying `EncryptionOptions`.
    pub fn options_mut(&mut self) -> &mut EncryptionOptions {
        &mut self.options
    }

    /// Return a copy of this codec configured with a specific IV (useful for
    /// per-chunk IV derivation in parallel/blocked pipelines).
    pub fn with_iv(mut self, iv: Vec<u8>) -> Self {
        self.options.iv = iv;
        self
    }

    /// Derive a per-chunk IV by XORing `chunk_idx.to_le_bytes()` into the first
    /// 8 bytes of `base_iv`.
    pub fn derive_chunk_iv(base_iv: &[u8], chunk_idx: u64) -> Vec<u8> {
        let mut iv = base_iv.to_vec();
        let idx_bytes = chunk_idx.to_le_bytes();
        for (b, x) in iv.iter_mut().take(8).zip(idx_bytes.iter()) {
            *b ^= *x;
        }
        iv
    }

    fn key_len(&self) -> usize {
        self.options.cipher.key_len()
    }

    fn iv_len(&self) -> usize {
        self.options.cipher.iv_len()
    }

    /// Populate empty `salt` (32 bytes) and/or empty `iv` (`iv_len` bytes) using a CSPRNG.
    pub fn ensure_salt_and_iv(&mut self) {
        if self.options.salt.is_empty() {
            let mut salt = vec![0u8; 32];
            rand::rng().fill_bytes(&mut salt);
            self.options.salt = salt;
        }
        if self.options.iv.is_empty() {
            let mut iv = vec![0u8; self.iv_len()];
            rand::rng().fill_bytes(&mut iv);
            self.options.iv = iv;
        }
    }

    fn derive_key(&self) -> Result<Vec<u8>> {
        crate::crypto::derive_key(
            self.options.kdf,
            &self.password,
            &self.options.salt,
            self.options.iterations,
            self.key_len(),
        )
    }

    fn validate_iv(&self) -> Result<()> {
        if self.options.iv.is_empty() {
            return Err(ArcError::Codec {
                codec: "encryption",
                message: "IV is empty — cannot encrypt/decrypt without IV".to_string(),
            });
        }
        let expected = self.iv_len();
        if self.options.iv.len() != expected {
            return Err(ArcError::Codec {
                codec: "encryption",
                message: format!(
                    "{} requires {}-byte IV, got {} bytes",
                    self.options.cipher.canonical_name(),
                    expected,
                    self.options.iv.len()
                ),
            });
        }
        Ok(())
    }
}

enum StreamEncryptor {
    Aes128Ctr(Box<Ctr128LE<Aes128>>),
    Aes192Ctr(Box<Ctr128LE<Aes192>>),
    Aes256Ctr(Box<Ctr128LE<Aes256>>),
    BlowfishCtr(Box<Ctr64LE<Blowfish>>),
    TwofishCtr(Box<Ctr128LE<Twofish>>),
    SerpentCtr(Box<Ctr128LE<Serpent>>),
    Aes128Cfb(Box<BufEncryptor<Aes128>>),
    Aes192Cfb(Box<BufEncryptor<Aes192>>),
    Aes256Cfb(Box<BufEncryptor<Aes256>>),
    BlowfishCfb(Box<BufEncryptor<Blowfish>>),
    TwofishCfb(Box<BufEncryptor<Twofish>>),
    SerpentCfb(Box<BufEncryptor<Serpent>>),
}

enum StreamDecryptor {
    Aes128Ctr(Box<Ctr128LE<Aes128>>),
    Aes192Ctr(Box<Ctr128LE<Aes192>>),
    Aes256Ctr(Box<Ctr128LE<Aes256>>),
    BlowfishCtr(Box<Ctr64LE<Blowfish>>),
    TwofishCtr(Box<Ctr128LE<Twofish>>),
    SerpentCtr(Box<Ctr128LE<Serpent>>),
    Aes128Cfb(Box<BufDecryptor<Aes128>>),
    Aes192Cfb(Box<BufDecryptor<Aes192>>),
    Aes256Cfb(Box<BufDecryptor<Aes256>>),
    BlowfishCfb(Box<BufDecryptor<Blowfish>>),
    TwofishCfb(Box<BufDecryptor<Twofish>>),
    SerpentCfb(Box<BufDecryptor<Serpent>>),
}

fn init_block_cipher<C: KeyInit>(algo: CipherAlgorithm, key: &[u8]) -> Result<C> {
    C::new_from_slice(key).map_err(|_| ArcError::Codec {
        codec: "encryption",
        message: format!(
            "invalid key length {} for {}",
            key.len(),
            algo.canonical_name()
        ),
    })
}

impl StreamEncryptor {
    fn new(algo: CipherAlgorithm, mode: CipherMode, key: &[u8], iv: &[u8]) -> Result<Self> {
        match (algo, mode) {
            (CipherAlgorithm::Aes128, CipherMode::Ctr) => Ok(Self::Aes128Ctr(Box::new(
                Ctr128LE::from_core(CtrCore::inner_iv_init(
                    init_block_cipher::<Aes128>(algo, key)?,
                    GenericArray::from_slice(iv),
                )),
            ))),
            (CipherAlgorithm::Aes192, CipherMode::Ctr) => Ok(Self::Aes192Ctr(Box::new(
                Ctr128LE::from_core(CtrCore::inner_iv_init(
                    init_block_cipher::<Aes192>(algo, key)?,
                    GenericArray::from_slice(iv),
                )),
            ))),
            (CipherAlgorithm::Aes256, CipherMode::Ctr) => Ok(Self::Aes256Ctr(Box::new(
                Ctr128LE::from_core(CtrCore::inner_iv_init(
                    init_block_cipher::<Aes256>(algo, key)?,
                    GenericArray::from_slice(iv),
                )),
            ))),
            (CipherAlgorithm::Blowfish448, CipherMode::Ctr) => Ok(Self::BlowfishCtr(Box::new(
                Ctr64LE::from_core(CtrCore::inner_iv_init(
                    init_block_cipher::<Blowfish>(algo, key)?,
                    GenericArray::from_slice(iv),
                )),
            ))),
            (
                CipherAlgorithm::Twofish128 | CipherAlgorithm::Twofish192 | CipherAlgorithm::Twofish256,
                CipherMode::Ctr,
            ) => Ok(Self::TwofishCtr(Box::new(Ctr128LE::from_core(
                CtrCore::inner_iv_init(
                    init_block_cipher::<Twofish>(algo, key)?,
                    GenericArray::from_slice(iv),
                ),
            )))),
            (
                CipherAlgorithm::Serpent128 | CipherAlgorithm::Serpent192 | CipherAlgorithm::Serpent256,
                CipherMode::Ctr,
            ) => Ok(Self::SerpentCtr(Box::new(Ctr128LE::from_core(
                CtrCore::inner_iv_init(
                    init_block_cipher::<Serpent>(algo, key)?,
                    GenericArray::from_slice(iv),
                ),
            )))),
            (CipherAlgorithm::Aes128, CipherMode::Cfb) => Ok(Self::Aes128Cfb(Box::new(
                BufEncryptor::inner_iv_init(
                    init_block_cipher::<Aes128>(algo, key)?,
                    GenericArray::from_slice(iv),
                ),
            ))),
            (CipherAlgorithm::Aes192, CipherMode::Cfb) => Ok(Self::Aes192Cfb(Box::new(
                BufEncryptor::inner_iv_init(
                    init_block_cipher::<Aes192>(algo, key)?,
                    GenericArray::from_slice(iv),
                ),
            ))),
            (CipherAlgorithm::Aes256, CipherMode::Cfb) => Ok(Self::Aes256Cfb(Box::new(
                BufEncryptor::inner_iv_init(
                    init_block_cipher::<Aes256>(algo, key)?,
                    GenericArray::from_slice(iv),
                ),
            ))),
            (CipherAlgorithm::Blowfish448, CipherMode::Cfb) => Ok(Self::BlowfishCfb(Box::new(
                BufEncryptor::inner_iv_init(
                    init_block_cipher::<Blowfish>(algo, key)?,
                    GenericArray::from_slice(iv),
                ),
            ))),
            (
                CipherAlgorithm::Twofish128 | CipherAlgorithm::Twofish192 | CipherAlgorithm::Twofish256,
                CipherMode::Cfb,
            ) => Ok(Self::TwofishCfb(Box::new(BufEncryptor::inner_iv_init(
                init_block_cipher::<Twofish>(algo, key)?,
                GenericArray::from_slice(iv),
            )))),
            (
                CipherAlgorithm::Serpent128 | CipherAlgorithm::Serpent192 | CipherAlgorithm::Serpent256,
                CipherMode::Cfb,
            ) => Ok(Self::SerpentCfb(Box::new(BufEncryptor::inner_iv_init(
                init_block_cipher::<Serpent>(algo, key)?,
                GenericArray::from_slice(iv),
            )))),
        }
    }

    fn apply(&mut self, buf: &mut [u8]) {
        match self {
            Self::Aes128Ctr(c) => c.apply_keystream(buf),
            Self::Aes192Ctr(c) => c.apply_keystream(buf),
            Self::Aes256Ctr(c) => c.apply_keystream(buf),
            Self::BlowfishCtr(c) => c.apply_keystream(buf),
            Self::TwofishCtr(c) => c.apply_keystream(buf),
            Self::SerpentCtr(c) => c.apply_keystream(buf),
            Self::Aes128Cfb(c) => c.encrypt(buf),
            Self::Aes192Cfb(c) => c.encrypt(buf),
            Self::Aes256Cfb(c) => c.encrypt(buf),
            Self::BlowfishCfb(c) => c.encrypt(buf),
            Self::TwofishCfb(c) => c.encrypt(buf),
            Self::SerpentCfb(c) => c.encrypt(buf),
        }
    }
}

impl StreamDecryptor {
    fn new(algo: CipherAlgorithm, mode: CipherMode, key: &[u8], iv: &[u8]) -> Result<Self> {
        match (algo, mode) {
            (CipherAlgorithm::Aes128, CipherMode::Ctr) => Ok(Self::Aes128Ctr(Box::new(
                Ctr128LE::from_core(CtrCore::inner_iv_init(
                    init_block_cipher::<Aes128>(algo, key)?,
                    GenericArray::from_slice(iv),
                )),
            ))),
            (CipherAlgorithm::Aes192, CipherMode::Ctr) => Ok(Self::Aes192Ctr(Box::new(
                Ctr128LE::from_core(CtrCore::inner_iv_init(
                    init_block_cipher::<Aes192>(algo, key)?,
                    GenericArray::from_slice(iv),
                )),
            ))),
            (CipherAlgorithm::Aes256, CipherMode::Ctr) => Ok(Self::Aes256Ctr(Box::new(
                Ctr128LE::from_core(CtrCore::inner_iv_init(
                    init_block_cipher::<Aes256>(algo, key)?,
                    GenericArray::from_slice(iv),
                )),
            ))),
            (CipherAlgorithm::Blowfish448, CipherMode::Ctr) => Ok(Self::BlowfishCtr(Box::new(
                Ctr64LE::from_core(CtrCore::inner_iv_init(
                    init_block_cipher::<Blowfish>(algo, key)?,
                    GenericArray::from_slice(iv),
                )),
            ))),
            (
                CipherAlgorithm::Twofish128 | CipherAlgorithm::Twofish192 | CipherAlgorithm::Twofish256,
                CipherMode::Ctr,
            ) => Ok(Self::TwofishCtr(Box::new(Ctr128LE::from_core(
                CtrCore::inner_iv_init(
                    init_block_cipher::<Twofish>(algo, key)?,
                    GenericArray::from_slice(iv),
                ),
            )))),
            (
                CipherAlgorithm::Serpent128 | CipherAlgorithm::Serpent192 | CipherAlgorithm::Serpent256,
                CipherMode::Ctr,
            ) => Ok(Self::SerpentCtr(Box::new(Ctr128LE::from_core(
                CtrCore::inner_iv_init(
                    init_block_cipher::<Serpent>(algo, key)?,
                    GenericArray::from_slice(iv),
                ),
            )))),
            (CipherAlgorithm::Aes128, CipherMode::Cfb) => Ok(Self::Aes128Cfb(Box::new(
                BufDecryptor::inner_iv_init(
                    init_block_cipher::<Aes128>(algo, key)?,
                    GenericArray::from_slice(iv),
                ),
            ))),
            (CipherAlgorithm::Aes192, CipherMode::Cfb) => Ok(Self::Aes192Cfb(Box::new(
                BufDecryptor::inner_iv_init(
                    init_block_cipher::<Aes192>(algo, key)?,
                    GenericArray::from_slice(iv),
                ),
            ))),
            (CipherAlgorithm::Aes256, CipherMode::Cfb) => Ok(Self::Aes256Cfb(Box::new(
                BufDecryptor::inner_iv_init(
                    init_block_cipher::<Aes256>(algo, key)?,
                    GenericArray::from_slice(iv),
                ),
            ))),
            (CipherAlgorithm::Blowfish448, CipherMode::Cfb) => Ok(Self::BlowfishCfb(Box::new(
                BufDecryptor::inner_iv_init(
                    init_block_cipher::<Blowfish>(algo, key)?,
                    GenericArray::from_slice(iv),
                ),
            ))),
            (
                CipherAlgorithm::Twofish128 | CipherAlgorithm::Twofish192 | CipherAlgorithm::Twofish256,
                CipherMode::Cfb,
            ) => Ok(Self::TwofishCfb(Box::new(BufDecryptor::inner_iv_init(
                init_block_cipher::<Twofish>(algo, key)?,
                GenericArray::from_slice(iv),
            )))),
            (
                CipherAlgorithm::Serpent128 | CipherAlgorithm::Serpent192 | CipherAlgorithm::Serpent256,
                CipherMode::Cfb,
            ) => Ok(Self::SerpentCfb(Box::new(BufDecryptor::inner_iv_init(
                init_block_cipher::<Serpent>(algo, key)?,
                GenericArray::from_slice(iv),
            )))),
        }
    }

    fn apply(&mut self, buf: &mut [u8]) {
        match self {
            Self::Aes128Ctr(c) => c.apply_keystream(buf),
            Self::Aes192Ctr(c) => c.apply_keystream(buf),
            Self::Aes256Ctr(c) => c.apply_keystream(buf),
            Self::BlowfishCtr(c) => c.apply_keystream(buf),
            Self::TwofishCtr(c) => c.apply_keystream(buf),
            Self::SerpentCtr(c) => c.apply_keystream(buf),
            Self::Aes128Cfb(c) => c.decrypt(buf),
            Self::Aes192Cfb(c) => c.decrypt(buf),
            Self::Aes256Cfb(c) => c.decrypt(buf),
            Self::BlowfishCfb(c) => c.decrypt(buf),
            Self::TwofishCfb(c) => c.decrypt(buf),
            Self::SerpentCfb(c) => c.decrypt(buf),
        }
    }
}

fn read_chunk(input: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match input.read(buf) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

impl Codec for EncryptionCodec {
    fn name(&self) -> &'static str {
        "encryption"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        self.ensure_salt_and_iv();
        self.validate_iv()?;

        let key = self.derive_key()?;
        let mut cipher =
            StreamEncryptor::new(self.options.cipher, self.options.mode, &key, &self.options.iv)?;

        let mut buf = vec![0u8; STREAM_BUF_SIZE];
        let mut total = 0u64;
        loop {
            let n = read_chunk(input, &mut buf)?;
            if n == 0 {
                break;
            }
            cipher.apply(&mut buf[..n]);
            output.write_all(&buf[..n])?;
            total += n as u64;
        }

        Ok(CodecReport {
            bytes_in: total,
            bytes_out: total,
        })
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        if self.options.salt.is_empty() {
            return Err(ArcError::Codec {
                codec: "encryption",
                message: "salt is empty — cannot derive key without salt".to_string(),
            });
        }
        self.validate_iv()?;

        let key = self.derive_key()?;
        let mut cipher =
            StreamDecryptor::new(self.options.cipher, self.options.mode, &key, &self.options.iv)?;

        let mut buf = vec![0u8; STREAM_BUF_SIZE];
        let mut total = 0u64;
        loop {
            let n = read_chunk(input, &mut buf)?;
            if n == 0 {
                break;
            }
            cipher.apply(&mut buf[..n]);
            output.write_all(&buf[..n])?;
            total += n as u64;
        }

        Ok(CodecReport {
            bytes_in: total,
            bytes_out: total,
        })
    }

    fn memory_usage(&self, _direction: Direction) -> MemoryUsage {
        MemoryUsage {
            read_bytes: STREAM_BUF_SIZE as u64,
            write_bytes: STREAM_BUF_SIZE as u64,
            working_bytes: 1024,
        }
    }

    fn capabilities(&self) -> CodecCapabilities {
        CodecCapabilities {
            compress_speed_mb_per_sec: 5_000,
            decompress_speed_mb_per_sec: 5_000,
            typical_ratio_pct: 100,
            min_useful_bytes: 0,
            peak_memory_mib: 1,
            parallelizable: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    struct TinyChunkReader<'a> {
        data: &'a [u8],
        pos: usize,
        chunk_len: usize,
    }

    impl<'a> Read for TinyChunkReader<'a> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let take = (self.data.len() - self.pos).min(self.chunk_len).min(buf.len());
            buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            Ok(take)
        }
    }

    #[test]
    fn roundtrip_all_ciphers_ctr_and_cfb_streaming() {
        let ciphers = [
            CipherAlgorithm::Aes128,
            CipherAlgorithm::Aes192,
            CipherAlgorithm::Aes256,
            CipherAlgorithm::Blowfish448,
            CipherAlgorithm::Twofish128,
            CipherAlgorithm::Twofish192,
            CipherAlgorithm::Twofish256,
            CipherAlgorithm::Serpent128,
            CipherAlgorithm::Serpent192,
            CipherAlgorithm::Serpent256,
        ];
        // Larger than STREAM_BUF_SIZE (64 KiB) and unaligned to 16-byte blocks
        let plaintext: Vec<u8> = (0..70_003).map(|i| (i % 251) as u8).collect();

        for cipher in ciphers {
            for mode in [CipherMode::Ctr, CipherMode::Cfb] {
                let opts = EncryptionOptions {
                    cipher,
                    mode,
                    kdf: crate::crypto::KdfAlgorithm::Pbkdf2,
                    iterations: 10, // fast for unit tests
                    ..EncryptionOptions::default()
                };
                let mut enc = EncryptionCodec::new(opts, b"test-password".to_vec());
                let mut ct = Vec::new();
                let mut reader = TinyChunkReader {
                    data: &plaintext,
                    pos: 0,
                    chunk_len: 137, // awkward partial-block reads
                };
                let report = enc.compress(&mut reader, &mut ct).unwrap();
                assert_eq!(report.bytes_in, plaintext.len() as u64);
                assert_eq!(report.bytes_out, plaintext.len() as u64);
                assert_ne!(ct, plaintext);

                let mut dec = EncryptionCodec::new(enc.options().clone(), b"test-password".to_vec());
                let mut pt_out = Vec::new();
                let mut ct_reader = TinyChunkReader {
                    data: &ct,
                    pos: 0,
                    chunk_len: 211,
                };
                dec.decompress(&mut ct_reader, &mut pt_out).unwrap();
                assert_eq!(
                    pt_out, plaintext,
                    "roundtrip mismatch for {:?} {:?}",
                    cipher, mode
                );
            }
        }
    }

    #[test]
    fn empty_salt_or_iv_rejected_on_decompress() {
        let mut codec = EncryptionCodec::new(EncryptionOptions::default(), b"pw".to_vec());
        let mut out = Vec::new();
        assert!(codec.decompress(&mut Cursor::new(b"abc"), &mut out).is_err());

        let mut opts = EncryptionOptions::default();
        opts.salt = vec![1; 32];
        let mut codec = EncryptionCodec::new(opts, b"pw".to_vec());
        assert!(codec.decompress(&mut Cursor::new(b"abc"), &mut out).is_err());
    }

    #[test]
    fn derive_chunk_iv_is_distinct_per_chunk() {
        let base = [0xAAu8; 16];
        let iv0 = EncryptionCodec::derive_chunk_iv(&base, 0);
        let iv1 = EncryptionCodec::derive_chunk_iv(&base, 1);
        let iv2 = EncryptionCodec::derive_chunk_iv(&base, 2);
        assert_eq!(iv0, base);
        assert_ne!(iv1, base);
        assert_ne!(iv2, iv1);
    }
}
