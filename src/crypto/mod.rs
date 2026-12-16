/// Key-derivation function selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KdfAlgorithm {
    #[default]
    Pbkdf2,
    Argon2id,
}

/// Derive a key from `password` using the selected KDF.
///
/// Returns `key_len` bytes. `salt` should be at least 16 bytes of random data.
/// `iterations` maps to PBKDF2 iterations or Argon2id time_cost.
pub fn derive_key(
    kdf: KdfAlgorithm,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    key_len: usize,
) -> crate::error::Result<Vec<u8>> {
    use crate::error::ArcError;
    match kdf {
        KdfAlgorithm::Pbkdf2 => {
            use pbkdf2::pbkdf2_hmac;
            use sha2::Sha512;
            let mut key = vec![0u8; key_len];
            pbkdf2_hmac::<Sha512>(password, salt, iterations, &mut key);
            Ok(key)
        }
        KdfAlgorithm::Argon2id => {
            #[cfg(feature = "argon2")]
            {
                use argon2::{Argon2, Params, Version};
                let params = Params::new(
                    64 * 1024,  // m_cost: 64 MiB
                    iterations, // t_cost
                    1,          // p_cost
                    Some(key_len),
                )
                .map_err(|e| ArcError::InvalidMethod(e.to_string()))?;
                let argon2 = Argon2::new(argon2::Algorithm::Argon2id, Version::V0x13, params);
                let mut key = vec![0u8; key_len];
                argon2
                    .hash_password_into(password, salt, &mut key)
                    .map_err(|e| ArcError::InvalidMethod(e.to_string()))?;
                Ok(key)
            }
            #[cfg(not(feature = "argon2"))]
            {
                let _ = (password, salt, iterations, key_len);
                Err(ArcError::InvalidMethod(
                    "argon2id requires the 'argon2' feature".to_string(),
                ))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherAlgorithm {
    Aes128,
    Aes192,
    Aes256,
    Blowfish448,
    Twofish128,
    Twofish192,
    Twofish256,
    Serpent128,
    Serpent192,
    Serpent256,
}

impl CipherAlgorithm {
    /// Key length in bytes required by this cipher variant.
    pub fn key_len(self) -> usize {
        match self {
            CipherAlgorithm::Aes128
            | CipherAlgorithm::Twofish128
            | CipherAlgorithm::Serpent128 => 16,
            CipherAlgorithm::Aes192
            | CipherAlgorithm::Twofish192
            | CipherAlgorithm::Serpent192 => 24,
            CipherAlgorithm::Aes256
            | CipherAlgorithm::Twofish256
            | CipherAlgorithm::Serpent256 => 32,
            CipherAlgorithm::Blowfish448 => 56,
        }
    }

    /// IV / block length in bytes required by this cipher variant.
    pub fn iv_len(self) -> usize {
        match self {
            CipherAlgorithm::Blowfish448 => 8,
            _ => 16,
        }
    }

    /// Canonical FreeArc-style cipher identifier (e.g. `"aes-256"`, `"twofish-256"`).
    pub fn canonical_name(self) -> &'static str {
        match self {
            CipherAlgorithm::Aes128 => "aes-128",
            CipherAlgorithm::Aes192 => "aes-192",
            CipherAlgorithm::Aes256 => "aes-256",
            CipherAlgorithm::Blowfish448 => "blowfish-448",
            CipherAlgorithm::Twofish128 => "twofish-128",
            CipherAlgorithm::Twofish192 => "twofish-192",
            CipherAlgorithm::Twofish256 => "twofish-256",
            CipherAlgorithm::Serpent128 => "serpent-128",
            CipherAlgorithm::Serpent192 => "serpent-192",
            CipherAlgorithm::Serpent256 => "serpent-256",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherMode {
    Ctr,
    Cfb,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionOptions {
    pub cipher: CipherAlgorithm,
    pub mode: CipherMode,
    pub kdf: KdfAlgorithm,
    pub iterations: u32,
    pub rounds: u32,
    pub salt: Vec<u8>,
    pub iv: Vec<u8>,
    pub verification_code: Vec<u8>,
    pub fixed_hex: bool,
}

/// Default Argon2id time cost (passes) with 64 MiB memory cost for new ArcMax encryption.
pub const DEFAULT_ARGON2_ITERATIONS: u32 = 3;

/// Default PBKDF2-HMAC-SHA512 iteration count when Argon2id is unavailable or PBKDF2 is chosen
/// for new ArcMax encryption (aligned with OWASP guidance).
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 210_000;

/// Legacy FreeArc 0.67 PBKDF2-HMAC-SHA512 iteration count preserved for backwards compatibility.
pub const LEGACY_FREEARC_PBKDF2_ITERATIONS: u32 = 1000;

impl EncryptionOptions {
    /// Legacy FreeArc-compatible defaults (`PBKDF2-HMAC-SHA512`, 1000 iterations).
    pub fn legacy_freearc() -> Self {
        Self {
            cipher: CipherAlgorithm::Aes256,
            mode: CipherMode::Ctr,
            kdf: KdfAlgorithm::Pbkdf2,
            iterations: LEGACY_FREEARC_PBKDF2_ITERATIONS,
            rounds: 0,
            salt: Vec::new(),
            iv: Vec::new(),
            verification_code: Vec::new(),
            fixed_hex: false,
        }
    }
}

impl Default for EncryptionOptions {
    fn default() -> Self {
        #[cfg(feature = "argon2")]
        let (kdf, iterations) = (KdfAlgorithm::Argon2id, DEFAULT_ARGON2_ITERATIONS);
        #[cfg(not(feature = "argon2"))]
        let (kdf, iterations) = (KdfAlgorithm::Pbkdf2, DEFAULT_PBKDF2_ITERATIONS);
        Self {
            cipher: CipherAlgorithm::Aes256,
            mode: CipherMode::Ctr,
            kdf,
            iterations,
            rounds: 0,
            salt: Vec::new(),
            iv: Vec::new(),
            verification_code: Vec::new(),
            fixed_hex: false,
        }
    }
}
