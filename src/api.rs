//! Small public compression API for embedding arcmax in other programs.
//!
//! These helpers produce and consume self-describing ArcMax frame streams. The
//! chosen compression method is stored in the frame, so callers do not need to
//! remember external codec parameters when decompressing later.

use std::fmt;
use std::io::{Cursor, Read, Write};

use crate::error::{ArcError, Result};
use crate::method::{CodecPipeline, Method};

/// Options for creating a self-describing compressed frame.
#[derive(Clone)]
pub struct CompressionOptions {
    /// Compression method to apply. The method string is embedded in the frame.
    pub method: Method,
    /// Password for encrypted methods.
    ///
    /// Required whenever `method` contains [`Method::Encryption`]. Salt, IV,
    /// and a key-verification digest are automatically generated and embedded
    /// in the self-describing frame header.
    pub password: Option<Vec<u8>>,
    /// Maximum uncompressed block size. Defaults to 8 MiB.
    pub block_size: usize,
}

impl Default for CompressionOptions {
    fn default() -> Self {
        #[cfg(feature = "zstd")]
        let method = Method::Zstd(crate::codec::zstd::ZstdOptions { level: 3 });
        #[cfg(not(feature = "zstd"))]
        let method = Method::Lzma(crate::codec::lzma::LzmaOptions::default());

        Self {
            method,
            password: None,
            block_size: 8 * 1024 * 1024,
        }
    }
}

impl CompressionOptions {
    pub fn with_method(mut self, method: Method) -> Self {
        self.method = method;
        self
    }

    pub fn with_password(mut self, password: impl Into<Vec<u8>>) -> Self {
        self.password = Some(password.into());
        self
    }

    pub fn with_block_size(mut self, block_size: usize) -> Self {
        self.block_size = block_size;
        self
    }
}

impl fmt::Debug for CompressionOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompressionOptions")
            .field("method", &self.method)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("block_size", &self.block_size)
            .finish()
    }
}

/// Options for decompressing a self-describing compressed frame.
#[derive(Clone, Default)]
pub struct DecompressionOptions {
    /// Password for encrypted methods.
    pub password: Option<Vec<u8>>,
}

impl fmt::Debug for DecompressionOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecompressionOptions")
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl DecompressionOptions {
    pub fn with_password(mut self, password: impl Into<Vec<u8>>) -> Self {
        self.password = Some(password.into());
        self
    }
}

/// Compress bytes with the default public method (`zstd:3` when the `zstd`
/// feature is enabled, or `lzma` when built with `--no-default-features`).
pub fn compress(input: &[u8]) -> Result<Vec<u8>> {
    compress_with(input, CompressionOptions::default())
}

/// Compress bytes with explicit options.
pub fn compress_with(input: &[u8], options: CompressionOptions) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    compress_stream(Cursor::new(input), &mut output, options)?;
    Ok(output)
}

/// Decompress bytes from a self-describing frame.
pub fn decompress(input: &[u8]) -> Result<Vec<u8>> {
    decompress_with(input, DecompressionOptions::default())
}

/// Decompress bytes from a self-describing frame with explicit options.
pub fn decompress_with(input: &[u8], options: DecompressionOptions) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    decompress_stream(Cursor::new(input), &mut output, options)?;
    Ok(output)
}

/// Compress a stream to a self-describing frame.
pub fn compress_stream<R: Read, W: Write>(
    input: R,
    output: W,
    options: CompressionOptions,
) -> Result<()> {
    if options.block_size == 0 {
        return Err(ArcError::InvalidMethod(
            "block size must be greater than zero".to_string(),
        ));
    }
    if method_contains_encryption(&options.method) && options.password.is_none() {
        return Err(ArcError::PasswordRequired);
    }

    let mut pipeline = match options.password {
        Some(password) => CodecPipeline::with_password(options.method, password),
        None => CodecPipeline::new(options.method),
    }
    .with_block_size(options.block_size);
    pipeline.compress(input, output)
}

/// Decompress a self-describing frame stream.
pub fn decompress_stream<R: Read, W: Write>(
    input: R,
    output: W,
    options: DecompressionOptions,
) -> Result<()> {
    let mut pipeline = match options.password {
        Some(password) => CodecPipeline::with_password(Method::Store, password),
        None => CodecPipeline::new(Method::Store),
    };
    pipeline.decompress(input, output)
}

fn method_contains_encryption(method: &Method) -> bool {
    match method {
        Method::Encryption(_) => true,
        Method::Pipeline(stages) => stages.iter().any(method_contains_encryption),
        Method::Blocked(options) => method_contains_encryption(&options.inner),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::lzma::LzmaOptions;
    use crate::crypto::{CipherAlgorithm, CipherMode, EncryptionOptions, KdfAlgorithm};
    use crate::method::ast::BlockedOptions;

    #[test]
    fn default_compress_roundtrips_under_any_feature_set() {
        let payload = b"Default public compress/decompress roundtrip! ".repeat(64);
        let compressed = compress(&payload).unwrap();
        let plain = decompress(&compressed).unwrap();
        assert_eq!(plain, payload);
    }

    #[test]
    fn encrypted_roundtrip_multi_chunk_distinct_ivs() {
        // Two identical 4 KiB blocks with block_size = 4096 -> multi-chunk (> block_size)
        let block = vec![0x42u8; 4096];
        let mut payload = Vec::with_capacity(10_000);
        payload.extend_from_slice(&block);
        payload.extend_from_slice(&block);
        payload.extend_from_slice(&[0x99u8; 1808]);

        for (cipher, mode) in [
            (CipherAlgorithm::Aes256, CipherMode::Ctr),
            (CipherAlgorithm::Aes128, CipherMode::Cfb),
            (CipherAlgorithm::Blowfish448, CipherMode::Ctr),
            (CipherAlgorithm::Twofish256, CipherMode::Cfb),
            (CipherAlgorithm::Serpent256, CipherMode::Ctr),
        ] {
            let enc = EncryptionOptions {
                cipher,
                mode,
                kdf: KdfAlgorithm::Pbkdf2,
                iterations: 10,
                ..EncryptionOptions::default()
            };
            let opts = CompressionOptions::default()
                .with_method(Method::Encryption(enc))
                .with_password(b"hunter2".to_vec())
                .with_block_size(4096);

            let frame = compress_with(&payload, opts).unwrap();

            // Verify adjacent identical chunks did NOT produce identical ciphertext blocks.
            // Frame header: 4B magic + 1B ver + 4B block_size + 2B method_len + method_bytes
            let method_len = u16::from_le_bytes(frame[9..11].try_into().unwrap()) as usize;
            let pos0 = 11 + method_len;
            let len0 = u32::from_le_bytes(frame[pos0..pos0 + 4].try_into().unwrap()) as usize;
            let c0 = &frame[pos0 + 4..pos0 + 4 + len0];
            let pos1 = pos0 + 4 + len0;
            let len1 = u32::from_le_bytes(frame[pos1..pos1 + 4].try_into().unwrap()) as usize;
            let c1 = &frame[pos1 + 4..pos1 + 4 + len1];
            assert_eq!(len0, 4096);
            assert_eq!(len1, 4096);
            assert_ne!(
                c0, c1,
                "multi-chunk encryption must derive distinct IVs for {cipher:?}/{mode:?}"
            );

            let recovered = decompress_with(
                &frame,
                DecompressionOptions::default().with_password(b"hunter2".to_vec()),
            )
            .unwrap();
            assert_eq!(recovered, payload, "mismatch for {cipher:?}/{mode:?}");
        }
    }

    #[test]
    fn encrypted_pipeline_and_blocked_roundtrip() {
        let payload = b"Repeatable structured text for LZMA + Encryption! ".repeat(400);
        let enc = EncryptionOptions {
            cipher: CipherAlgorithm::Twofish256,
            mode: CipherMode::Ctr,
            kdf: KdfAlgorithm::Pbkdf2,
            iterations: 10,
            ..EncryptionOptions::default()
        };

        let pipeline_method = Method::Pipeline(vec![
            Method::Lzma(LzmaOptions::default()),
            Method::Encryption(enc.clone()),
        ]);
        let frame = compress_with(
            &payload,
            CompressionOptions::default()
                .with_method(pipeline_method)
                .with_password(b"pw123".to_vec())
                .with_block_size(4096),
        )
        .unwrap();
        let plain = decompress_with(
            &frame,
            DecompressionOptions::default().with_password(b"pw123".to_vec()),
        )
        .unwrap();
        assert_eq!(plain, payload);

        let blocked_method = Method::Blocked(BlockedOptions {
            inner: Box::new(Method::Encryption(enc)),
            block_size: 2048,
            threads: 2,
            min_compress_ratio: None,
        });
        let frame2 = compress_with(
            &payload,
            CompressionOptions::default()
                .with_method(blocked_method)
                .with_password(b"pw123".to_vec())
                .with_block_size(4096),
        )
        .unwrap();
        let plain2 = decompress_with(
            &frame2,
            DecompressionOptions::default().with_password(b"pw123".to_vec()),
        )
        .unwrap();
        assert_eq!(plain2, payload);
    }

    #[test]
    fn encrypted_api_missing_and_wrong_password_errors() {
        let enc = EncryptionOptions {
            cipher: CipherAlgorithm::Aes256,
            mode: CipherMode::Ctr,
            kdf: KdfAlgorithm::Pbkdf2,
            iterations: 10,
            ..EncryptionOptions::default()
        };

        // Missing password on compress
        let err = compress_with(
            b"secret",
            CompressionOptions::default().with_method(Method::Encryption(enc.clone())),
        )
        .unwrap_err();
        assert!(matches!(err, ArcError::PasswordRequired), "got {err:?}");

        let frame = compress_with(
            b"secret payload",
            CompressionOptions::default()
                .with_method(Method::Encryption(enc))
                .with_password(b"correct".to_vec()),
        )
        .unwrap();

        // Missing password on decompress
        let err = decompress_with(&frame, DecompressionOptions::default()).unwrap_err();
        assert!(matches!(err, ArcError::PasswordRequired), "got {err:?}");

        // Wrong password on decompress
        let err = decompress_with(
            &frame,
            DecompressionOptions::default().with_password(b"wrong".to_vec()),
        )
        .unwrap_err();
        assert!(
            matches!(err, ArcError::CryptoVerificationFailed),
            "got {err:?}"
        );
    }
}
