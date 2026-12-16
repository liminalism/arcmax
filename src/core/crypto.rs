//! Encryption/Decryption module for arcmax
//!
//! Handles password-based encryption for FreeARC and other formats.
//! Supports: Blowfish, AES, Twofish, Serpent (cascadable)

use anyhow::{anyhow, Result};
use thiserror::Error;

/// Encryption errors
#[allow(dead_code)]
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Unknown encryption method: {0}")]
    UnknownMethod(String),

    #[error("Invalid password")]
    InvalidPassword,

    #[error("Decryption failed: {0}")]
    DecryptionFailed(String),

    #[error("Key derivation failed")]
    KeyDerivationFailed,
}

/// Supported encryption algorithms
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherAlgorithm {
    None,
    Blowfish,
    AES,
    Twofish,
    Serpent,
}

/// Encryption metadata from block header
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct EncryptionInfo {
    /// Algorithm name(s), e.g. "blowfish-448/ctr"
    pub method: String,
    /// Cascaded ciphers parsed from method string
    pub algorithms: Vec<CipherAlgorithm>,
    /// Encryption mode (ctr or cfb)
    pub mode: String,
    /// Key size in bytes
    pub key_size: usize,
    /// Number of PBKDF2 iterations
    pub iterations: u32,
    /// Rounds parameter
    pub rounds: u32,
    /// Salt for key derivation (hex-decoded)
    pub salt: Option<Vec<u8>>,
    /// Verification code (hex-decoded)
    pub code: Option<Vec<u8>>,
    /// IV (hex-decoded)
    pub iv: Option<Vec<u8>>,
    /// Whether the :f flag was present (uses correct hex decoding)
    /// FreeARC had a bug in hex decoding where a-f mapped to 0-5 instead of 10-15
    /// Archives without :f flag use the buggy decoder
    pub fixed: bool,
}

impl EncryptionInfo {
    /// Parse encryption method string from block descriptor
    ///
    /// Format: "blowfish-448/ctr:n1000:r0:s<hex_salt>:c<hex_code>:i<hex_iv>"
    pub fn from_method_string(method: &str, crypto_flags: Option<&str>) -> Result<Self> {
        if method.is_empty() {
            return Ok(EncryptionInfo {
                method: String::new(),
                algorithms: vec![CipherAlgorithm::None],
                mode: String::new(),
                key_size: 0,
                iterations: 1000,
                rounds: 0,
                salt: None,
                code: None,
                iv: None,
                fixed: true, // empty method, use correct decoding
            });
        }

        // Split by colon to get main part and parameters
        let parts: Vec<&str> = method.split(':').collect();
        let main_part = parts[0];

        // Parse main part: "blowfish-448/ctr"
        let (cipher_part, mode) = if main_part.contains('/') {
            let slash_parts: Vec<&str> = main_part.split('/').collect();
            (
                slash_parts[0],
                slash_parts.get(1).unwrap_or(&"ctr").to_string(),
            )
        } else {
            (main_part, "ctr".to_string())
        };

        // Parse cipher and key size: "blowfish-448"
        let (cipher_name, key_size) = if cipher_part.contains('-') {
            let dash_parts: Vec<&str> = cipher_part.split('-').collect();
            let cipher = dash_parts[0];
            let bits: usize = dash_parts.get(1).unwrap_or(&"128").parse().unwrap_or(128);
            (cipher, bits / 8) // Convert bits to bytes
        } else {
            (cipher_part, 16) // Default 128 bits = 16 bytes
        };

        // Parse cipher algorithms (support cascaded encryption like "aes+serpent")
        let algorithms = if cipher_name.contains('+') {
            let mut algos = Vec::new();
            for alg in cipher_name.split('+') {
                let algorithm = match alg.trim().to_lowercase().as_str() {
                    "blowfish" => CipherAlgorithm::Blowfish,
                    "aes" => CipherAlgorithm::AES,
                    "twofish" => CipherAlgorithm::Twofish,
                    "serpent" => CipherAlgorithm::Serpent,
                    "none" => CipherAlgorithm::None,
                    other => return Err(CryptoError::UnknownMethod(other.to_string()).into()),
                };
                algos.push(algorithm);
            }
            algos
        } else {
            let algorithm = match cipher_name.to_lowercase().as_str() {
                "blowfish" => CipherAlgorithm::Blowfish,
                "aes" => CipherAlgorithm::AES,
                "twofish" => CipherAlgorithm::Twofish,
                "serpent" => CipherAlgorithm::Serpent,
                "none" => CipherAlgorithm::None,
                other => return Err(CryptoError::UnknownMethod(other.to_string()).into()),
            };
            vec![algorithm]
        };

        // Parse parameters
        let mut iterations = 1000u32;
        let mut rounds = 0u32;
        let mut salt_hex = None;
        let mut code_hex = None;
        let mut iv_hex = None;
        // The :f flag in FreeARC controls PASSWORD encoding (UTF-8 vs Latin-1),
        // NOT hex encoding. Hex encoding is always correct in FreeARC Haskell code.
        // See: freearc/app/Encryption.hs line 85:
        //   real_password = if params `contains` "f" then unicode2utf8 password else password
        let mut fixed = false; // :f flag means use UTF-8 password encoding

        // Check crypto flags first
        if let Some(flags) = crypto_flags {
            if flags.contains(":c") || flags.contains("c") || flags.contains(":f") || flags.contains("f") {
                fixed = true;
            }
        }

        // First pass: detect the :f flag in the method string
        if !fixed {
            for part in &parts[1..] {
                if *part == "f" {
                    fixed = true;
                    break;
                }
            }
        }

        // Second pass: parse all parameters
        for part in &parts[1..] {
            if *part == "f" {
                continue;
            } else if part.starts_with('n') {
                iterations = part[1..].parse().unwrap_or(1000);
            } else if part.starts_with('r') {
                rounds = part[1..].parse().unwrap_or(0);
            } else if part.starts_with('s') {
                salt_hex = Some(part[1..].to_string());
            } else if part.starts_with('c') && part.len() > 1 {
                code_hex = Some(part[1..].to_string());
            } else if part.starts_with('i') {
                iv_hex = Some(part[1..].to_string());
            } else if *part == "c" {
                fixed = true;
            }
        }

        // Salt and check-code are parsed by FreeARC's Haskell layer using standard hex.
        // IV is parsed by FreeARC's C++ ENCRYPTION_METHOD using `fixed ? decode16 : buggy_decode16`
        // (see freearc_cpp_lib/Compression/_Encryption/C_Encryption.cpp lines 348-350).
        let salt = if let Some(ref s) = salt_hex {
            Some(hex_decode(s)?)
        } else {
            None
        };
        let code = if let Some(ref c) = code_hex {
            Some(hex_decode(c)?)
        } else {
            None
        };
        let iv = if let Some(ref i) = iv_hex {
            Some(if fixed {
                hex_decode(i)?
            } else {
                buggy_hex_decode(i)?
            })
        } else {
            None
        };

        let code = if code.is_none() && !parts.is_empty() {
            let last_part = parts.last().unwrap();
            if last_part.starts_with('c') && last_part.len() > 1 {
                let hex_part = &last_part[1..];
                if hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
                    Some(hex_decode(hex_part)?)
                } else {
                    code
                }
            } else {
                code
            }
        } else {
            code
        };

        Ok(EncryptionInfo {
            method: method.to_string(),
            algorithms,
            mode,
            key_size,
            iterations,
            rounds,
            salt,
            code,
            iv,
            fixed,
        })
    }
}

/// Decode hex string to bytes (correct implementation)
fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        if i + 1 < s.len() {
            let byte_str = &s[i..i + 2];
            let byte = u8::from_str_radix(byte_str, 16)
                .map_err(|_| anyhow!("Invalid hex string: {}", s))?;
            bytes.push(byte);
        }
    }
    Ok(bytes)
}

/// FreeARC's buggy hex decoder
///
/// FreeARC had a bug where hex characters a-f mapped to 0-5 instead of 10-15.
/// Archives created without the :f flag use this buggy encoding.
/// See FreeARC source: Common.h buggy_char2int()
fn buggy_hex_decode(s: &str) -> Result<Vec<u8>> {
    fn buggy_char2int(c: char) -> u8 {
        if c.is_ascii_digit() {
            c as u8 - b'0'
        } else {
            // BUG: FreeARC maps 'a'->0, 'b'->1, 'c'->2, 'd'->3, 'e'->4, 'f'->5
            // instead of the correct 10, 11, 12, 13, 14, 15
            c.to_ascii_lowercase() as u8 - b'a'
        }
    }

    let mut bytes = Vec::with_capacity(s.len() / 2);
    let chars: Vec<char> = s.chars().collect();
    for i in (0..chars.len()).step_by(2) {
        if i + 1 < chars.len() {
            let high = buggy_char2int(chars[i]);
            let low = buggy_char2int(chars[i + 1]);
            bytes.push(high * 16 + low);
        }
    }
    Ok(bytes)
}

/// Simulate FreeARC's pre-`:f` C++ `buggy_decode16(encode16(bytes))` roundtrip.
///
/// FreeARC's Haskell layer derives the key via PBKDF2-HMAC-SHA512, hex-encodes it
/// with `encode16`, and passes `:k<hex>` to C++ `ENCRYPTION_METHOD`. Without `:f`,
/// C++ decoded hex letters `a-f` as `0-5` instead of `10-15`.
fn apply_buggy_hex_roundtrip(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .map(|&b| {
            let hi = b >> 4;
            let lo = b & 0x0F;
            let bhi = if hi >= 10 { hi - 10 } else { hi };
            let blo = if lo >= 10 { lo - 10 } else { lo };
            (bhi << 4) | blo
        })
        .collect()
}

/// Password-to-key derivation for FreeARC
///
/// FreeARC uses PKCS#5 v2 (PBKDF2-HMAC-SHA512) for key derivation.
/// See: unarc/Compression/_Encryption/C_Encryption.cpp:154-160
#[allow(dead_code)]
pub struct PasswordDeriver {
    /// Number of PBKDF2 iterations (default: 1000 in FreeARC)
    pub iterations: u32,
}

#[allow(dead_code)]
impl PasswordDeriver {
    /// Create a new password deriver with default iterations
    pub fn new() -> Self {
        PasswordDeriver { iterations: 1000 }
    }

    /// Create a new password deriver with custom iterations
    pub fn new_with_iterations(iterations: u32) -> Self {
        PasswordDeriver { iterations }
    }

    /// Derive encryption key from password using PBKDF2-HMAC-SHA512
    ///
    /// FreeARC uses:
    /// - Hash: SHA-512
    /// - Default iterations: 1000
    /// - Inputs: password + salt (optional)
    /// - Output: key of specified length
    pub fn derive_key(
        &self,
        password: &str,
        salt: Option<&[u8]>,
        key_len: usize,
    ) -> Result<Vec<u8>> {
        use pbkdf2::pbkdf2_hmac;
        use sha2::Sha512;

        let salt_bytes = salt.unwrap_or(&[]);
        let mut key = vec![0u8; key_len];

        pbkdf2_hmac::<Sha512>(password.as_bytes(), salt_bytes, self.iterations, &mut key);

        Ok(key)
    }

    /// Derive IV (initialization vector) from password
    ///
    /// For FreeARC, we derive the IV similarly to the key but with a different salt
    /// to ensure key and IV are independent.
    pub fn derive_iv(&self, password: &str, iv_len: usize) -> Result<Vec<u8>> {
        use pbkdf2::pbkdf2_hmac;
        use sha2::Sha512;

        // Use a fixed salt for IV derivation to ensure deterministic IV
        let iv_salt = b"FreeARC_IV_Salt";
        let mut iv = vec![0u8; iv_len];

        pbkdf2_hmac::<Sha512>(password.as_bytes(), iv_salt, self.iterations, &mut iv);

        Ok(iv)
    }
}

/// Blowfish cipher wrapper using CTR mode
///
/// FreeARC uses CTR (Counter) mode which is a stream cipher mode.
/// No padding is needed for CTR mode.
/// See: unarc/Compression/_Encryption/C_Encryption.cpp:90-138
pub struct BlowfishCipher {
    key: Vec<u8>,
    iv: Vec<u8>,
    cfb: bool,
}

impl BlowfishCipher {
    #[allow(dead_code)]
    pub fn new(key: &[u8], iv: &[u8]) -> Result<Self> {
        Self::new_with_mode(key, iv, "ctr")
    }

    pub fn new_with_mode(key: &[u8], iv: &[u8], mode: &str) -> Result<Self> {
        if iv.len() != 8 {
            return Err(anyhow!("Blowfish IV must be 8 bytes, got {}", iv.len()));
        }
        Ok(BlowfishCipher {
            key: key.to_vec(),
            iv: iv.to_vec(),
            cfb: mode.eq_ignore_ascii_case("cfb"),
        })
    }

    /// Decrypt data in CTR or CFB mode
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        use blowfish::cipher::{AsyncStreamCipher, KeyIvInit, StreamCipher};
        use blowfish::Blowfish;
        use crypto_common::generic_array::GenericArray;
        use ctr::Ctr64LE;

        let key = GenericArray::from_slice(&self.key);
        let iv = GenericArray::from_slice(&self.iv);
        let mut buffer = ciphertext.to_vec();

        if self.cfb {
            let cipher = cfb_mode::Decryptor::<Blowfish>::new(key, iv);
            cipher.decrypt(&mut buffer);
        } else {
            let mut cipher = Ctr64LE::<Blowfish>::new(key, iv);
            cipher.apply_keystream(&mut buffer);
        }

        Ok(buffer)
    }

    /// Encrypt data in CTR or CFB mode
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        use blowfish::cipher::{AsyncStreamCipher, KeyIvInit, StreamCipher};
        use blowfish::Blowfish;
        use crypto_common::generic_array::GenericArray;
        use ctr::Ctr64LE;

        let key = GenericArray::from_slice(&self.key);
        let iv = GenericArray::from_slice(&self.iv);
        let mut buffer = plaintext.to_vec();

        if self.cfb {
            let cipher = cfb_mode::Encryptor::<Blowfish>::new(key, iv);
            cipher.encrypt(&mut buffer);
        } else {
            let mut cipher = Ctr64LE::<Blowfish>::new(key, iv);
            cipher.apply_keystream(&mut buffer);
        }

        Ok(buffer)
    }
}

/// AES cipher wrapper supporting CTR and CFB modes
pub struct AesCipher {
    key: Vec<u8>,
    iv: Vec<u8>,
    cfb: bool,
}

impl AesCipher {
    #[allow(dead_code)]
    pub fn new(key: &[u8], iv: &[u8]) -> Result<Self> {
        Self::new_with_mode(key, iv, "ctr")
    }

    pub fn new_with_mode(key: &[u8], iv: &[u8], mode: &str) -> Result<Self> {
        match key.len() {
            16 | 24 | 32 => {}
            len => {
                return Err(anyhow!(
                    "Invalid AES key length: {} bytes (expected 16, 24, or 32)",
                    len
                ))
            }
        }
        if iv.len() != 16 {
            return Err(anyhow!("AES IV must be 16 bytes, got {}", iv.len()));
        }
        Ok(AesCipher {
            key: key.to_vec(),
            iv: iv.to_vec(),
            cfb: mode.eq_ignore_ascii_case("cfb"),
        })
    }

    /// Decrypt using AES-CTR (Ctr128LE, matching LibTomCrypt/7-Zip/FreeARC) or AES-CFB
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        use aes::cipher::{AsyncStreamCipher, KeyIvInit, StreamCipher};
        use crypto_common::generic_array::GenericArray;
        use ctr::Ctr128LE;

        let mut buffer = ciphertext.to_vec();

        if self.cfb {
            match self.key.len() {
                16 => {
                    let cipher = cfb_mode::Decryptor::<aes::Aes128>::new(
                        GenericArray::from_slice(&self.key),
                        GenericArray::from_slice(&self.iv),
                    );
                    cipher.decrypt(&mut buffer);
                }
                24 => {
                    let cipher = cfb_mode::Decryptor::<aes::Aes192>::new(
                        GenericArray::from_slice(&self.key),
                        GenericArray::from_slice(&self.iv),
                    );
                    cipher.decrypt(&mut buffer);
                }
                32 => {
                    let cipher = cfb_mode::Decryptor::<aes::Aes256>::new(
                        GenericArray::from_slice(&self.key),
                        GenericArray::from_slice(&self.iv),
                    );
                    cipher.decrypt(&mut buffer);
                }
                _ => return Err(anyhow!("Invalid AES key length: {}", self.key.len())),
            }
        } else {
            match self.key.len() {
                16 => {
                    let mut cipher = Ctr128LE::<aes::Aes128>::new(
                        GenericArray::from_slice(&self.key),
                        GenericArray::from_slice(&self.iv),
                    );
                    cipher.apply_keystream(&mut buffer);
                }
                24 => {
                    let mut cipher = Ctr128LE::<aes::Aes192>::new(
                        GenericArray::from_slice(&self.key),
                        GenericArray::from_slice(&self.iv),
                    );
                    cipher.apply_keystream(&mut buffer);
                }
                32 => {
                    let mut cipher = Ctr128LE::<aes::Aes256>::new(
                        GenericArray::from_slice(&self.key),
                        GenericArray::from_slice(&self.iv),
                    );
                    cipher.apply_keystream(&mut buffer);
                }
                _ => return Err(anyhow!("Invalid AES key length: {}", self.key.len())),
            }
        }

        Ok(buffer)
    }

    /// Encrypt using AES-CTR or AES-CFB
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        use aes::cipher::{AsyncStreamCipher, KeyIvInit, StreamCipher};
        use crypto_common::generic_array::GenericArray;
        use ctr::Ctr128LE;

        let mut buffer = plaintext.to_vec();

        if self.cfb {
            match self.key.len() {
                16 => {
                    let cipher = cfb_mode::Encryptor::<aes::Aes128>::new(
                        GenericArray::from_slice(&self.key),
                        GenericArray::from_slice(&self.iv),
                    );
                    cipher.encrypt(&mut buffer);
                }
                24 => {
                    let cipher = cfb_mode::Encryptor::<aes::Aes192>::new(
                        GenericArray::from_slice(&self.key),
                        GenericArray::from_slice(&self.iv),
                    );
                    cipher.encrypt(&mut buffer);
                }
                32 => {
                    let cipher = cfb_mode::Encryptor::<aes::Aes256>::new(
                        GenericArray::from_slice(&self.key),
                        GenericArray::from_slice(&self.iv),
                    );
                    cipher.encrypt(&mut buffer);
                }
                _ => return Err(anyhow!("Invalid AES key length: {}", self.key.len())),
            }
        } else {
            match self.key.len() {
                16 => {
                    let mut cipher = Ctr128LE::<aes::Aes128>::new(
                        GenericArray::from_slice(&self.key),
                        GenericArray::from_slice(&self.iv),
                    );
                    cipher.apply_keystream(&mut buffer);
                }
                24 => {
                    let mut cipher = Ctr128LE::<aes::Aes192>::new(
                        GenericArray::from_slice(&self.key),
                        GenericArray::from_slice(&self.iv),
                    );
                    cipher.apply_keystream(&mut buffer);
                }
                32 => {
                    let mut cipher = Ctr128LE::<aes::Aes256>::new(
                        GenericArray::from_slice(&self.key),
                        GenericArray::from_slice(&self.iv),
                    );
                    cipher.apply_keystream(&mut buffer);
                }
                _ => return Err(anyhow!("Invalid AES key length: {}", self.key.len())),
            }
        }

        Ok(buffer)
    }
}

/// Twofish cipher wrapper supporting CTR and CFB modes
pub struct TwofishCipher {
    key: Vec<u8>,
    iv: Vec<u8>,
    cfb: bool,
}

impl TwofishCipher {
    #[allow(dead_code)]
    pub fn new(key: &[u8], iv: &[u8]) -> Result<Self> {
        Self::new_with_mode(key, iv, "ctr")
    }

    pub fn new_with_mode(key: &[u8], iv: &[u8], mode: &str) -> Result<Self> {
        match key.len() {
            16 | 24 | 32 => {}
            len => {
                return Err(anyhow!(
                    "Invalid Twofish key length: {} bytes (expected 16, 24, or 32)",
                    len
                ))
            }
        }
        if iv.len() != 16 {
            return Err(anyhow!("Twofish IV must be 16 bytes, got {}", iv.len()));
        }
        Ok(TwofishCipher {
            key: key.to_vec(),
            iv: iv.to_vec(),
            cfb: mode.eq_ignore_ascii_case("cfb"),
        })
    }

    /// Decrypt using Twofish-CTR (Ctr128LE) or Twofish-CFB
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        use crypto_common::generic_array::GenericArray;
        use ctr::Ctr128LE;
        use twofish::cipher::{AsyncStreamCipher, InnerIvInit, KeyInit, StreamCipher};
        use twofish::Twofish;

        let block_cipher = Twofish::new_from_slice(&self.key)
            .map_err(|e| anyhow!("Invalid Twofish key: {:?}", e))?;
        let iv = GenericArray::from_slice(&self.iv);
        let mut buffer = ciphertext.to_vec();

        if self.cfb {
            let cipher = cfb_mode::Decryptor::<Twofish>::inner_iv_init(block_cipher, iv);
            cipher.decrypt(&mut buffer);
        } else {
            let mut cipher =
                Ctr128LE::<Twofish>::from_core(ctr::CtrCore::inner_iv_init(block_cipher, iv));
            cipher.apply_keystream(&mut buffer);
        }

        Ok(buffer)
    }

    /// Encrypt using Twofish-CTR (Ctr128LE) or Twofish-CFB
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        use crypto_common::generic_array::GenericArray;
        use ctr::Ctr128LE;
        use twofish::cipher::{AsyncStreamCipher, InnerIvInit, KeyInit, StreamCipher};
        use twofish::Twofish;

        let block_cipher = Twofish::new_from_slice(&self.key)
            .map_err(|e| anyhow!("Invalid Twofish key: {:?}", e))?;
        let iv = GenericArray::from_slice(&self.iv);
        let mut buffer = plaintext.to_vec();

        if self.cfb {
            let cipher = cfb_mode::Encryptor::<Twofish>::inner_iv_init(block_cipher, iv);
            cipher.encrypt(&mut buffer);
        } else {
            let mut cipher =
                Ctr128LE::<Twofish>::from_core(ctr::CtrCore::inner_iv_init(block_cipher, iv));
            cipher.apply_keystream(&mut buffer);
        }

        Ok(buffer)
    }
}

/// Serpent cipher wrapper supporting CTR and CFB modes
pub struct SerpentCipher {
    key: Vec<u8>,
    iv: Vec<u8>,
    cfb: bool,
}

impl SerpentCipher {
    #[allow(dead_code)]
    pub fn new(key: &[u8], iv: &[u8]) -> Result<Self> {
        Self::new_with_mode(key, iv, "ctr")
    }

    pub fn new_with_mode(key: &[u8], iv: &[u8], mode: &str) -> Result<Self> {
        match key.len() {
            16 | 24 | 32 => {}
            len => {
                return Err(anyhow!(
                    "Invalid Serpent key length: {} bytes (expected 16, 24, or 32)",
                    len
                ))
            }
        }
        if iv.len() != 16 {
            return Err(anyhow!("Serpent IV must be 16 bytes, got {}", iv.len()));
        }
        Ok(SerpentCipher {
            key: key.to_vec(),
            iv: iv.to_vec(),
            cfb: mode.eq_ignore_ascii_case("cfb"),
        })
    }

    /// Decrypt using Serpent-CTR (Ctr128LE) or Serpent-CFB
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        use crypto_common::generic_array::GenericArray;
        use ctr::Ctr128LE;
        use serpent::cipher::{AsyncStreamCipher, InnerIvInit, KeyInit, StreamCipher};
        use serpent::Serpent;

        let block_cipher = Serpent::new_from_slice(&self.key)
            .map_err(|e| anyhow!("Invalid Serpent key: {:?}", e))?;
        let iv = GenericArray::from_slice(&self.iv);
        let mut buffer = ciphertext.to_vec();

        if self.cfb {
            let cipher = cfb_mode::Decryptor::<Serpent>::inner_iv_init(block_cipher, iv);
            cipher.decrypt(&mut buffer);
        } else {
            let mut cipher =
                Ctr128LE::<Serpent>::from_core(ctr::CtrCore::inner_iv_init(block_cipher, iv));
            cipher.apply_keystream(&mut buffer);
        }

        Ok(buffer)
    }

    /// Encrypt using Serpent-CTR (Ctr128LE) or Serpent-CFB
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        use crypto_common::generic_array::GenericArray;
        use ctr::Ctr128LE;
        use serpent::cipher::{AsyncStreamCipher, InnerIvInit, KeyInit, StreamCipher};
        use serpent::Serpent;

        let block_cipher = Serpent::new_from_slice(&self.key)
            .map_err(|e| anyhow!("Invalid Serpent key: {:?}", e))?;
        let iv = GenericArray::from_slice(&self.iv);
        let mut buffer = plaintext.to_vec();

        if self.cfb {
            let cipher = cfb_mode::Encryptor::<Serpent>::inner_iv_init(block_cipher, iv);
            cipher.encrypt(&mut buffer);
        } else {
            let mut cipher =
                Ctr128LE::<Serpent>::from_core(ctr::CtrCore::inner_iv_init(block_cipher, iv));
            cipher.apply_keystream(&mut buffer);
        }

        Ok(buffer)
    }
}

/// Generic decryption dispatcher for cascaded ciphers
///
/// FreeARC can chain ciphers: "aes+serpent" means decrypt with serpent first, then AES
pub struct CascadedDecryptor {
    ciphers: Vec<Box<dyn CipherOp>>,
}

impl CascadedDecryptor {
    /// Verify password using the check code
    ///
    /// FreeARC stores a check code in the encryption parameters that allows
    /// quick verification of the password without attempting decryption.
    /// The check code is derived alongside the key using PBKDF2-HMAC-SHA512.
    fn verify_password(enc_info: &EncryptionInfo, password: &str) -> Result<bool> {
        let (check_code, salt) = match (&enc_info.code, &enc_info.salt) {
            (Some(code), Some(salt)) => (code, salt),
            _ => return Ok(true),
        };

        let check_code_size = check_code.len();
        if check_code_size == 0 {
            return Ok(true);
        }

        let total_size = enc_info.key_size + check_code_size;

        use pbkdf2::pbkdf2_hmac;
        use sha2::Sha512;

        // FreeARC password encoding: UTF-8 with :f, Latin-1 (low byte per char) without :f.
        let password_bytes = if enc_info.fixed {
            password.as_bytes().to_vec()
        } else {
            password.chars().map(|c| c as u8).collect::<Vec<u8>>()
        };

        let mut derived = vec![0u8; total_size];
        pbkdf2_hmac::<Sha512>(&password_bytes, salt, enc_info.iterations, &mut derived);

        let derived_check_code = &derived[enc_info.key_size..];
        Ok(derived_check_code == check_code.as_slice())
    }

    /// Create a cascaded decryptor from encryption info and password
    pub fn new(enc_info: &EncryptionInfo, password: &str) -> Result<Self> {
        if enc_info.algorithms.is_empty() || enc_info.algorithms[0] == CipherAlgorithm::None {
            return Ok(CascadedDecryptor { ciphers: vec![] });
        }

        if !Self::verify_password(enc_info, password)? {
            return Err(CryptoError::InvalidPassword.into());
        }

        let mut ciphers: Vec<Box<dyn CipherOp>> = vec![];
        let salt = enc_info.salt.as_ref().map(|s| s.as_slice());

        let password_bytes = if enc_info.fixed {
            password.as_bytes().to_vec()
        } else {
            password.chars().map(|c| c as u8).collect::<Vec<u8>>()
        };

        use pbkdf2::pbkdf2_hmac;
        use sha2::Sha512;

        let salt_bytes = salt.unwrap_or(&[]);
        let mut raw_key = vec![0u8; enc_info.key_size];
        pbkdf2_hmac::<Sha512>(&password_bytes, salt_bytes, enc_info.iterations, &mut raw_key);

        // Without `:f`, FreeARC's C++ ENCRYPTION_METHOD decoded the hex-encoded
        // key using `buggy_decode16` (mapping hex 'a'..'f' to 0..5).
        let key = if enc_info.fixed {
            raw_key
        } else {
            apply_buggy_hex_roundtrip(&raw_key)
        };

        let iv = enc_info
            .iv
            .as_ref()
            .ok_or_else(|| anyhow!("No IV provided in encryption parameters"))?;

        for algo in &enc_info.algorithms {
            let cipher: Box<dyn CipherOp> = match algo {
                CipherAlgorithm::None => continue,
                CipherAlgorithm::Blowfish => {
                    let blowfish_iv = if iv.len() >= 8 {
                        iv[..8].to_vec()
                    } else {
                        return Err(anyhow!(
                            "Blowfish requires 8-byte IV, got {} bytes",
                            iv.len()
                        ));
                    };
                    Box::new(BlowfishCipher::new_with_mode(
                        &key,
                        &blowfish_iv,
                        &enc_info.mode,
                    )?)
                }
                CipherAlgorithm::AES => {
                    if iv.len() != 16 {
                        return Err(anyhow!("AES requires 16-byte IV, got {} bytes", iv.len()));
                    }
                    Box::new(AesCipher::new_with_mode(&key, iv, &enc_info.mode)?)
                }
                CipherAlgorithm::Twofish => {
                    if iv.len() != 16 {
                        return Err(anyhow!(
                            "Twofish requires 16-byte IV, got {} bytes",
                            iv.len()
                        ));
                    }
                    Box::new(TwofishCipher::new_with_mode(&key, iv, &enc_info.mode)?)
                }
                CipherAlgorithm::Serpent => {
                    if iv.len() != 16 {
                        return Err(anyhow!(
                            "Serpent requires 16-byte IV, got {} bytes",
                            iv.len()
                        ));
                    }
                    Box::new(SerpentCipher::new_with_mode(&key, iv, &enc_info.mode)?)
                }
            };
            ciphers.push(cipher);
        }

        Ok(CascadedDecryptor { ciphers })
    }

    /// Decrypt data through all chained ciphers (in reverse order)
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if self.ciphers.is_empty() {
            return Ok(ciphertext.to_vec());
        }

        let mut data = ciphertext.to_vec();
        // Decrypt in reverse order: last cipher added is outermost
        for cipher in self.ciphers.iter().rev() {
            data = cipher.decrypt_op(&data)?;
        }
        Ok(data)
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.ciphers.is_empty() {
            return Ok(plaintext.to_vec());
        }

        let mut data = plaintext.to_vec();
        for cipher in &self.ciphers {
            data = cipher.encrypt_op(&data)?;
        }
        Ok(data)
    }

    /// Check if any encryption is configured
    #[allow(dead_code)]
    pub fn is_encrypted(&self) -> bool {
        !self.ciphers.is_empty()
    }
}

/// Trait for cipher operations (allows generic handling)
pub trait CipherOp: Send + Sync {
    fn decrypt_op(&self, ciphertext: &[u8]) -> Result<Vec<u8>>;
    fn encrypt_op(&self, plaintext: &[u8]) -> Result<Vec<u8>>;
}

impl CipherOp for BlowfishCipher {
    fn decrypt_op(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.decrypt(ciphertext)
    }
    fn encrypt_op(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.encrypt(plaintext)
    }
}

impl CipherOp for AesCipher {
    fn decrypt_op(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.decrypt(ciphertext)
    }
    fn encrypt_op(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.encrypt(plaintext)
    }
}

impl CipherOp for TwofishCipher {
    fn decrypt_op(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.decrypt(ciphertext)
    }
    fn encrypt_op(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.encrypt(plaintext)
    }
}

impl CipherOp for SerpentCipher {
    fn decrypt_op(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.decrypt(ciphertext)
    }
    fn encrypt_op(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.encrypt(plaintext)
    }
}

/// Create a decryptor from a compression method string with password
///
/// This is the main entry point for integrating decryption into the pipeline.
/// Call this when you detect encryption in the compression method.
#[allow(dead_code)]
pub fn create_decryptor(
    method_string: &str,
    password: &str,
    crypto_flags: Option<&str>,
) -> Result<CascadedDecryptor> {
    let enc_info = EncryptionInfo::from_method_string(method_string, crypto_flags)?;
    CascadedDecryptor::new(&enc_info, password)
}

/// Derived key/IV/mode for streaming decryption of a single FreeARC cipher spec.
pub struct DerivedCipherParams {
    pub algorithm: CipherAlgorithm,
    pub mode: String,
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
}

/// Parse a single FreeARC encryption spec, verify its password check code, and
/// return the exact derived key/IV ready for streaming decryption.
pub fn derive_cipher_params(method: &str, password: &str) -> Result<DerivedCipherParams> {
    let enc_info = EncryptionInfo::from_method_string(method, None)?;
    if enc_info.algorithms.len() != 1 {
        return Err(anyhow!(
            "Streaming decryption expects a single cipher per stage, got {}",
            method
        ));
    }
    if !CascadedDecryptor::verify_password(&enc_info, password)? {
        return Err(CryptoError::InvalidPassword.into());
    }

    let password_bytes = if enc_info.fixed {
        password.as_bytes().to_vec()
    } else {
        password.chars().map(|c| c as u8).collect::<Vec<u8>>()
    };

    use pbkdf2::pbkdf2_hmac;
    use sha2::Sha512;

    let salt_bytes = enc_info.salt.as_deref().unwrap_or(&[]);
    let mut raw_key = vec![0u8; enc_info.key_size];
    pbkdf2_hmac::<Sha512>(&password_bytes, salt_bytes, enc_info.iterations, &mut raw_key);

    let key = if enc_info.fixed {
        raw_key
    } else {
        apply_buggy_hex_roundtrip(&raw_key)
    };

    let iv = enc_info
        .iv
        .ok_or_else(|| anyhow!("No IV provided in encryption parameters"))?;

    Ok(DerivedCipherParams {
        algorithm: enc_info.algorithms[0],
        mode: enc_info.mode,
        key,
        iv,
    })
}

/// Decrypt data in the decompression pipeline
///
/// Usage in your decompression code:
/// ```ignore
/// let decryptor = create_decryptor(&compression_method, password, None)?;
/// if decryptor.is_encrypted() {
///     data = decryptor.decrypt(&data)?;
/// }
/// ```
#[allow(dead_code)]
pub fn decrypt_data(
    compression_method: &str,
    encrypted_data: &[u8],
    password: &str,
    crypto_flags: Option<&str>,
) -> Result<Vec<u8>> {
    let decryptor = create_decryptor(compression_method, password, crypto_flags)?;
    decryptor.decrypt(encrypted_data)
}

// ============================================================================
// Encryption Generation (for archive creation)
// ============================================================================

/// Encode bytes as lowercase hex string
fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Generate encryption parameters for archive creation
pub struct EncryptionGenerator {
    /// The encryption algorithm to use
    pub algorithm: CipherAlgorithm,
    /// Key size in bits (e.g., 448 for Blowfish, 256 for AES-256)
    pub key_bits: usize,
    /// Encryption mode ("ctr" or "cfb")
    pub mode: String,
    /// Number of PBKDF2 iterations
    pub iterations: u32,
}

impl EncryptionGenerator {
    /// Create a Blowfish-448 encryption generator (CTR mode by default)
    pub fn blowfish_448() -> Self {
        EncryptionGenerator {
            algorithm: CipherAlgorithm::Blowfish,
            key_bits: 448,
            mode: "ctr".to_string(),
            iterations: 1000,
        }
    }

    /// Create an AES-256 encryption generator (CTR mode by default)
    pub fn aes_256() -> Self {
        EncryptionGenerator {
            algorithm: CipherAlgorithm::AES,
            key_bits: 256,
            mode: "ctr".to_string(),
            iterations: 1000,
        }
    }

    /// Create an AES-192 encryption generator (CTR mode by default)
    pub fn aes_192() -> Self {
        EncryptionGenerator {
            algorithm: CipherAlgorithm::AES,
            key_bits: 192,
            mode: "ctr".to_string(),
            iterations: 1000,
        }
    }

    /// Create an AES-128 encryption generator (CTR mode by default)
    pub fn aes_128() -> Self {
        EncryptionGenerator {
            algorithm: CipherAlgorithm::AES,
            key_bits: 128,
            mode: "ctr".to_string(),
            iterations: 1000,
        }
    }

    /// Create a Twofish-256 encryption generator (CTR mode by default)
    pub fn twofish_256() -> Self {
        EncryptionGenerator {
            algorithm: CipherAlgorithm::Twofish,
            key_bits: 256,
            mode: "ctr".to_string(),
            iterations: 1000,
        }
    }

    /// Create a Twofish-192 encryption generator (CTR mode by default)
    pub fn twofish_192() -> Self {
        EncryptionGenerator {
            algorithm: CipherAlgorithm::Twofish,
            key_bits: 192,
            mode: "ctr".to_string(),
            iterations: 1000,
        }
    }

    /// Create a Twofish-128 encryption generator (CTR mode by default)
    pub fn twofish_128() -> Self {
        EncryptionGenerator {
            algorithm: CipherAlgorithm::Twofish,
            key_bits: 128,
            mode: "ctr".to_string(),
            iterations: 1000,
        }
    }

    /// Create a Serpent-256 encryption generator (CTR mode by default)
    pub fn serpent_256() -> Self {
        EncryptionGenerator {
            algorithm: CipherAlgorithm::Serpent,
            key_bits: 256,
            mode: "ctr".to_string(),
            iterations: 1000,
        }
    }

    /// Create a Serpent-192 encryption generator (CTR mode by default)
    pub fn serpent_192() -> Self {
        EncryptionGenerator {
            algorithm: CipherAlgorithm::Serpent,
            key_bits: 192,
            mode: "ctr".to_string(),
            iterations: 1000,
        }
    }

    /// Create a Serpent-128 encryption generator (CTR mode by default)
    pub fn serpent_128() -> Self {
        EncryptionGenerator {
            algorithm: CipherAlgorithm::Serpent,
            key_bits: 128,
            mode: "ctr".to_string(),
            iterations: 1000,
        }
    }

    /// Set the block cipher mode (`"ctr"` or `"cfb"`).
    pub fn with_mode(mut self, mode: &str) -> Result<Self> {
        self.mode = normalize_cipher_mode(mode)?;
        Ok(self)
    }

    /// Get the IV size for the algorithm
    fn iv_size(&self) -> usize {
        match self.algorithm {
            CipherAlgorithm::Blowfish => 8, // 64-bit block
            _ => 16,                        // 128-bit block for AES/Twofish/Serpent
        }
    }

    /// Get the algorithm name for the method string
    fn algorithm_name(&self) -> &'static str {
        match self.algorithm {
            CipherAlgorithm::Blowfish => "blowfish",
            CipherAlgorithm::AES => "aes",
            CipherAlgorithm::Twofish => "twofish",
            CipherAlgorithm::Serpent => "serpent",
            CipherAlgorithm::None => "none",
        }
    }

    /// Generate encryption setup for archive creation
    ///
    /// Returns: `(archive_method_string, CascadedDecryptor)`
    ///
    /// The returned method string can be stored in the archive block descriptor.
    /// Call `.encrypt(...)` on the returned `CascadedDecryptor` to encrypt data
    /// (always use `.encrypt(...)`, not `.decrypt(...)`, so CFB mode works properly).
    pub fn generate(&self, password: &str) -> Result<(String, CascadedDecryptor)> {
        use pbkdf2::pbkdf2_hmac;
        use rand::RngCore;
        use sha2::Sha512;

        let mode = normalize_cipher_mode(&self.mode)?;
        let mut rng = rand::rng();

        // Generate random IV and salt
        let mut iv = vec![0u8; self.iv_size()];
        let mut salt = vec![0u8; self.key_bits / 8];
        rng.fill_bytes(&mut iv);
        rng.fill_bytes(&mut salt);

        // FreeARC uses a 2-byte check code by default
        let check_code_size = 2;
        let key_size = self.key_bits / 8;

        // Derive key + check_code using PBKDF2-HMAC-SHA512
        let mut derived = vec![0u8; key_size + check_code_size];
        pbkdf2_hmac::<Sha512>(password.as_bytes(), &salt, self.iterations, &mut derived);

        let check_code = &derived[key_size..];

        // Format the method string for archive storage
        // Format: algorithm-bits/mode:nITER:s<salt>:c<code>:i<iv>:f
        // The :f flag indicates UTF-8 password encoding
        let method_string = format!(
            "{}-{}/{}:n{}:s{}:c{}:i{}:f",
            self.algorithm_name(),
            self.key_bits,
            mode,
            self.iterations,
            hex_encode(&salt),
            hex_encode(check_code),
            hex_encode(&iv)
        );

        let enc_info = EncryptionInfo::from_method_string(&method_string, None)?;
        let encryptor = CascadedDecryptor::new(&enc_info, password)?;

        Ok((method_string, encryptor))
    }
}

fn normalize_cipher_mode(mode: &str) -> Result<String> {
    if mode.is_empty() || mode.eq_ignore_ascii_case("ctr") {
        Ok("ctr".to_string())
    } else if mode.eq_ignore_ascii_case("cfb") {
        Ok("cfb".to_string())
    } else {
        Err(anyhow!(
            "Unsupported encryption mode: {}. Supported: ctr, cfb",
            mode
        ))
    }
}

/// Create an encryptor for archive creation from a simple specification
///
/// # Arguments
/// * `encryption_spec` - Encryption name with optional mode, e.g. `"blowfish"`, `"aes-256"`,
///   `"aes-128"`, `"twofish"`, `"twofish-256/cfb"`, `"serpent"`, `"serpent-128/ctr"`
/// * `password` - The password to use for encryption
///
/// # Returns
/// * `(method_string, encryptor)` - The method string to store in the archive and the encryptor to use
pub fn create_encryptor(
    encryption_spec: &str,
    password: &str,
) -> Result<(String, CascadedDecryptor)> {
    let trimmed = encryption_spec.trim();
    let (cipher_part, mode_part) = match trimmed.split_once('/') {
        Some((cipher, mode)) => (cipher.trim(), Some(mode.trim())),
        None => (trimmed, None),
    };

    let mut generator = match cipher_part.to_lowercase().as_str() {
        "blowfish" | "blowfish-448" => EncryptionGenerator::blowfish_448(),
        "aes" | "aes-256" => EncryptionGenerator::aes_256(),
        "aes-192" => EncryptionGenerator::aes_192(),
        "aes-128" => EncryptionGenerator::aes_128(),
        "twofish" | "twofish-256" => EncryptionGenerator::twofish_256(),
        "twofish-192" => EncryptionGenerator::twofish_192(),
        "twofish-128" => EncryptionGenerator::twofish_128(),
        "serpent" | "serpent-256" => EncryptionGenerator::serpent_256(),
        "serpent-192" => EncryptionGenerator::serpent_192(),
        "serpent-128" => EncryptionGenerator::serpent_128(),
        _ => {
            return Err(anyhow!(
                "Unknown encryption method: {}. Supported: blowfish, aes-128/192/256, twofish-128/192/256, serpent-128/192/256 (with optional /ctr or /cfb)",
                encryption_spec
            ))
        }
    };

    if let Some(mode) = mode_part {
        generator = generator.with_mode(mode)?;
    }

    generator.generate(password)
}

/// Encrypt data for archive storage
///
/// # Arguments
/// * `encryption_spec` - Simple encryption name like "blowfish", "aes-256"
/// * `plaintext` - The data to encrypt
/// * `password` - The password to use for encryption
///
/// # Returns
/// * `(method_string, encrypted_data)` - The method string and encrypted data
#[allow(dead_code)]
pub fn encrypt_data(
    encryption_spec: &str,
    plaintext: &[u8],
    password: &str,
) -> Result<(String, Vec<u8>)> {
    let (method_string, encryptor) = create_encryptor(encryption_spec, password)?;
    let encrypted = encryptor.encrypt(plaintext)?;
    Ok((method_string, encrypted))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn twofish_ctr_and_cfb_roundtrip_all_key_sizes() {
        let iv = [0x11u8; 16];
        let pt = b"Twofish CTR and CFB round-trip payload across multiple 16-byte blocks!";
        for key_len in [16usize, 24, 32] {
            let key: Vec<u8> = (0..key_len).map(|i| (i as u8).wrapping_mul(7)).collect();
            for mode in ["ctr", "cfb"] {
                let cipher = TwofishCipher::new_with_mode(&key, &iv, mode).unwrap();
                let ct = cipher.encrypt(pt).unwrap();
                assert_ne!(ct, pt);
                let dec = cipher.decrypt(&ct).unwrap();
                assert_eq!(dec, pt, "twofish-{key_len} {mode} failed");
            }
        }
    }

    #[test]
    fn serpent_ctr_and_cfb_roundtrip_all_key_sizes() {
        let iv = [0x22u8; 16];
        let pt = b"Serpent CTR and CFB round-trip payload across multiple 16-byte blocks!";
        for key_len in [16usize, 24, 32] {
            let key: Vec<u8> = (0..key_len).map(|i| (i as u8).wrapping_mul(11)).collect();
            for mode in ["ctr", "cfb"] {
                let cipher = SerpentCipher::new_with_mode(&key, &iv, mode).unwrap();
                let ct = cipher.encrypt(pt).unwrap();
                assert_ne!(ct, pt);
                let dec = cipher.decrypt(&ct).unwrap();
                assert_eq!(dec, pt, "serpent-{key_len} {mode} failed");
            }
        }
    }

    #[test]
    fn cfb_differs_between_encrypt_and_decrypt() {
        let key = [0x42u8; 32];
        let iv = [0x24u8; 16];
        let pt = b"CFB feedback requires distinct encrypt and decrypt directions on multi-block data";

        let tw = TwofishCipher::new_with_mode(&key, &iv, "cfb").unwrap();
        let tw_ct = tw.encrypt(pt).unwrap();
        assert_ne!(tw.decrypt(&pt[..]).unwrap(), tw_ct);
        assert_eq!(tw.decrypt(&tw_ct).unwrap(), pt);

        let sp = SerpentCipher::new_with_mode(&key, &iv, "cfb").unwrap();
        let sp_ct = sp.encrypt(pt).unwrap();
        assert_ne!(sp.decrypt(&pt[..]).unwrap(), sp_ct);
        assert_eq!(sp.decrypt(&sp_ct).unwrap(), pt);
    }

    #[test]
    fn create_encryptor_and_generator_modes() {
        let pt = b"EncryptionGenerator test data across 42 bytes!";
        for spec in [
            "blowfish",
            "blowfish/cfb",
            "aes",
            "aes-128",
            "aes-256/cfb",
            "twofish",
            "twofish-128",
            "twofish-256/cfb",
            "serpent",
            "serpent-128",
            "serpent-256/cfb",
        ] {
            let (method, encryptor) = create_encryptor(spec, "hunter2").unwrap();
            let expected_mode = if spec.ends_with("/cfb") { "cfb" } else { "ctr" };
            assert!(
                method.contains(&format!("/{expected_mode}:")),
                "spec {spec} produced {method}"
            );
            let ct = encryptor.encrypt(pt).unwrap();
            assert_ne!(ct, pt);
            let decryptor = create_decryptor(&method, "hunter2", None).unwrap();
            let dec = decryptor.decrypt(&ct).unwrap();
            assert_eq!(dec, pt, "roundtrip failed for {spec}");
            assert!(create_decryptor(&method, "wrong", None).is_err());
        }
    }

    #[test]
    fn freearc_067_twofish_and_serpent_ctr_cfb_interop() {
        let expected = b"Hello FreeArc Crypto Test! Hello FreeArc Crypto Test! Hello Free";

        let cases = [
            (
                "twofish-256/ctr:n1000:r0:i9127c1d1fb457425395854bc4574be6a:s38364c097bede2e562500c0ee6c24a81fbd25962d580c9be5c795b262bcff8ef:ce47c",
                "807bc0a63cf51fcca39355f88d0f5fbbd1592ff82bebc63288526ba6705d756352432a820cc92c9f9b27e742ae88a19a56ff1f4704ca5aafc14941a656e4a162",
            ),
            (
                "serpent-256/ctr:n1000:r0:ibaa32948f4ba3345b8e27297f5c35a2d:s857e9ecbc39f21e668cafa394340912e0c8ff97ec15857dcbdf04c12792d6664:cd4df",
                "d7a787ab399bc8d9105d84f1909e06c6a0cfea2e622f3584a85c6072043532b7e6e56d4852a521bbe3cf85c5d98faeb095683fcf18f9e2b78d5a8263d5533136",
            ),
            (
                "twofish-256/cfb:n1000:r0:ida9f4d9f1786ccf164d5c82df411052c:s4c5a4c561c98982ed9f81e893b911ffbf4f38592fdf437dffb14eec40cd96393:c36a3",
                "e43898d426e096e18d25bd8e9bbeb0daf05f8bb34d9811ad140ae2fc6b885a0e074c322debd23f027c226fc2de6469345c4c32d3bd2e93f357987103f2c6b1a3",
            ),
            (
                "serpent-256/cfb:n1000:r0:i6e914e80cd42610e7517104f9ce91c41:se0de001da19c152c79df147d4079d422a0644b0a30fcfc822c3ef920cef014ff:cb8c8",
                "d90dbc8baf8f4f367244c9b915638c25dd9049281a1a94d0821e1921b611552c92e5681ebd7d88d418d30e12a19989810860924bc69bf3b9e4cfd257207d324c",
            ),
        ];

        for (method, ct_hex) in cases {
            let ct = hex_decode(ct_hex).unwrap();
            let dec = decrypt_data(method, &ct, "secret", None).unwrap();
            assert_eq!(dec.as_slice(), expected, "Arc.exe interop failed for {method}");
        }
    }
}
