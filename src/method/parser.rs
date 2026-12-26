use std::str::FromStr;

use crate::codec::brotli::BrotliOptions;
use crate::codec::dict::DictOptions;
use crate::codec::filters::{
    AmxfMode, AmxfOptions, BcjArm64Options, BcjX86Options, DeltaOptions, DispackOptions,
    FloatPrecision, FloatXorOptions, GlbImageMode, GlbNormalMode, GlbOptions, JxlOptions, LpcOptions,
    RowFilterOptions,
};
use crate::codec::bwt::{BwtOptions, MAX_BLOCK_SIZE, MIN_BLOCK_SIZE};
use crate::codec::grzip::GrzipOptions;
use crate::codec::lz4::Lz4Options;
use crate::codec::lzma::LzmaOptions;
use crate::codec::lzp::LzpOptions;
use crate::codec::mm::MmOptions;
use crate::codec::ppmd::{PpmdOptions, PpmdRestoreMethod, PpmdVariant};
use crate::codec::rep::RepOptions;
use crate::codec::snappy::SnappyOptions;
use crate::codec::tornado::TornadoOptions;
use crate::codec::tta::TtaOptions;
use crate::codec::zstd::ZstdOptions;
use crate::crypto::{CipherAlgorithm, CipherMode, EncryptionOptions, KdfAlgorithm};
use crate::error::ArcError;
use crate::method::ast::{BlockedOptions, Method};
use crate::srep::SrepConfig;

impl FromStr for Method {
    type Err = ArcError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        MethodParser::new(s).parse()
    }
}

#[derive(Debug, Clone)]
pub struct MethodParser<'a> {
    input: &'a str,
}

impl<'a> MethodParser<'a> {
    pub fn new(input: &'a str) -> Self {
        Self { input }
    }

    pub fn parse(&self) -> Result<Method, ArcError> {
        let trimmed = self.input.trim();
        if trimmed.is_empty() {
            return Ok(Method::Store);
        }

        let stages = trimmed
            .split('+')
            .filter(|part| !part.trim().is_empty())
            .map(parse_stage)
            .collect::<Result<Vec<_>, _>>()?;

        match stages.as_slice() {
            [] => Ok(Method::Store),
            [single] => Ok(single.clone()),
            _ => Ok(Method::Pipeline(stages)),
        }
    }
}

fn parse_stage(stage: &str) -> Result<Method, ArcError> {
    let mut parts = stage.split(':');
    let name = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let params = parts
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>();

    if is_cipher_name(&name) {
        return parse_encryption(&name, &params);
    }

    match name.as_str() {
        "" | "store" | "storing" => Ok(Method::Store),
        "tornado" | "tor" => parse_tornado(&params),
        "rep" => parse_rep(&params),
        "srep" => parse_srep(&params),
        "dict" => parse_dict(&params),
        "lzp" => parse_lzp(&params),
        "grzip" => parse_grzip(&params),
        "bwt" => parse_bwt(&params),
        "lzma" => parse_lzma(false, &params),
        "lzma2" => parse_lzma(true, &params),
        "lz4" => Ok(Method::Lz4(Lz4Options::default())),
        "ppmd" | "ppmdi" | "ppmdi1" => parse_ppmd(PpmdVariant::I, &params),
        "ppmdh" | "ppmd7a" => parse_ppmd(PpmdVariant::H, &params),
        "ppmd7" => parse_ppmd(PpmdVariant::Seven, &params),
        "ppmd8" => parse_ppmd(PpmdVariant::Eight, &params),
        "ppmdj" => parse_ppmd(PpmdVariant::J, &params),
        "rar3ppmd" | "ppmdrar3" | "ppmd-rar3" => parse_ppmd(PpmdVariant::Rar3, &params),
        "ppmdg" => parse_ppmd(PpmdVariant::G, &params),
        "mm" => parse_mm(&params),
        "tta" => parse_tta(&params),
        "delta" => parse_delta(&params),
        "exe" | "bcj" | "bcj_x86" | "bcj-x86" | "x86" => Ok(Method::BcjX86(BcjX86Options)),
        "adaptive" | "auto" => Ok(Method::Adaptive),
        "bcj2" => Ok(Method::Bcj2),
        "jxl" => parse_jxl(&params),
        "arm64" | "aarch64" | "bcj_arm64" | "bcj-arm64" => parse_bcj_arm64(&params),
        "amxf" => parse_amxf(AmxfMode::Auto, &params),
        "safetensors" | "st" => parse_amxf(AmxfMode::Safetensors, &params),
        "gguf" => parse_amxf(AmxfMode::Gguf, &params),
        "tensor" | "bf16" => parse_amxf(AmxfMode::TensorBf16, &params),
        "fp16" | "f16" => parse_amxf(AmxfMode::TensorFp16, &params),
        "fp32" | "f32" => parse_amxf(AmxfMode::TensorFp32, &params),
        "coff" | "ar" | "rlib" => parse_amxf(AmxfMode::Coff, &params),
        "pdb" | "msf" => parse_amxf(AmxfMode::Pdb, &params),
        "pagededup" | "pages" => parse_amxf(AmxfMode::PageDedup, &params),
        "gpu" | "bcn" | "dds" | "ress" => parse_amxf(AmxfMode::Gpu, &params),
        "bc1" | "dxt1" => parse_amxf(AmxfMode::Bc1, &params),
        "bc3" | "dxt5" => parse_amxf(AmxfMode::Bc3, &params),
        "bc5" | "ati2" => parse_amxf(AmxfMode::Bc5, &params),
        "bc7" => parse_amxf(AmxfMode::Bc7, &params),
        "sqlite" => parse_amxf(AmxfMode::Sqlite, &params),
        "records" | "columnar" | "ofb" => parse_amxf(AmxfMode::Records, &params),
        "container" | "wad" | "ucas" | "pak" => parse_amxf(AmxfMode::Container, &params),
        "dispack" => Ok(Method::Dispack(DispackOptions::default())),
        "rawbayer" | "raw-bayer" | "raw_bayer" => {
            Ok(Method::RawBayer(crate::codec::filters::RawBayerOptions))
        }
        "rowfilter" | "row-filter" | "row_filter" | "png" => parse_row_filter(&params),
        "4x4" => parse_blocked(&params),
        "xz" => parse_xz(&params),
        "zstd" | "zst" => parse_zstd(&params),
        "brotli" | "br" => parse_brotli(&params),
        "snappy" | "snap" => Ok(Method::Snappy(SnappyOptions)),
        "ooxml" | "odf" => Ok(Method::Ooxml),
        "tokendict" | "tknd" => Ok(Method::TokenDict),
        "sqltemplate" | "sqlt" => Ok(Method::SqlTemplate),
        "floatxor" | "float-xor" | "float_xor" => parse_floatxor(&params),
        "lpc" => parse_lpc(&params),
        "fot" => crate::codec::FotOptions::parse(&params).map(Method::Fot),
        "glb" | "gltf" => parse_glb(&params),
        "encrypt" | "encryption" => parse_encryption(&name, &params),
        _ => Err(ArcError::InvalidMethod(format!("unknown method: {stage}"))),
    }
}

fn is_cipher_name(name: &str) -> bool {
    name.starts_with("aes")
        || name.starts_with("blowfish")
        || name.starts_with("twofish")
        || name.starts_with("serpent")
}

fn parse_lzma(lzma2: bool, params: &[&str]) -> Result<Method, ArcError> {
    let mut options = LzmaOptions {
        lzma2,
        ..LzmaOptions::default()
    };
    for param in params {
        if let Some(v) = param.strip_prefix('d') {
            options.dict_size = parse_size_u32(v)?;
        } else if let Some(v) = param.strip_prefix("lc") {
            options.lc = v
                .parse::<u32>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid LZMA lc: {param}")))?;
        } else if let Some(v) = param.strip_prefix("lp") {
            options.lp = v
                .parse::<u32>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid LZMA lp: {param}")))?;
        } else if let Some(v) = param.strip_prefix("pb") {
            options.pb = v
                .parse::<u32>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid LZMA pb: {param}")))?;
        } else if let Some(v) = param
            .strip_prefix("fb")
            .or_else(|| param.strip_prefix("nice"))
        {
            options.nice_len =
                Some(v.parse::<u32>().map_err(|_| {
                    ArcError::InvalidMethod(format!("invalid LZMA nice_len: {param}"))
                })?);
        } else if let Some(v) = param.strip_prefix('l') {
            options.level =
                Some(v.parse::<u8>().map_err(|_| {
                    ArcError::InvalidMethod(format!("invalid LZMA level: {param}"))
                })?);
        } else if let Ok(level) = param.parse::<u8>() {
            options.level = Some(level);
        } else {
            return Err(ArcError::InvalidMethod(format!(
                "unknown LZMA parameter: {param}"
            )));
        }
    }
    Ok(Method::Lzma(options))
}

fn parse_srep(params: &[&str]) -> Result<Method, ArcError> {
    use crate::srep::config::{Acceleration, Method as SrepMethod};
    let mut config = SrepConfig::default();
    for param in params {
        if let Some(v) = param.strip_prefix('m') {
            config.method = match v {
                "0" => SrepMethod::M0,
                "1" => SrepMethod::M1,
                "2" => SrepMethod::M2,
                "3" => SrepMethod::M3,
                "4" => SrepMethod::M4,
                "5" => SrepMethod::M5,
                _ => {
                    return Err(ArcError::InvalidMethod(format!(
                        "invalid SREP method: {param}"
                    )))
                }
            };
        } else if let Some(v) = param.strip_prefix('b') {
            config.block_size = parse_size(v)?;
        } else if let Some(v) = param.strip_prefix('l') {
            config.min_match = parse_usize(v, param)?;
        } else if let Some(v) = param.strip_prefix('a') {
            let accel = v.parse::<u8>().map_err(|_| {
                ArcError::InvalidMethod(format!("invalid SREP acceleration: {param}"))
            })?;
            config.acceleration = Acceleration(accel);
        } else {
            return Err(ArcError::InvalidMethod(format!(
                "unknown SREP parameter: {param}"
            )));
        }
    }
    Ok(Method::Srep(config))
}

fn parse_rep(params: &[&str]) -> Result<Method, ArcError> {
    let mut options = RepOptions::default();
    for param in params {
        if let Some(v) = param.strip_prefix("mem") {
            options.block_size = parse_size(v)?;
        } else if let Some(v) = param.strip_prefix('b') {
            options.block_size = parse_size(v)?;
        } else if let Some(v) = param.strip_prefix('l') {
            options.min_match_len = parse_i32(v, param)?;
        } else if let Some(v) = param.strip_prefix('m') {
            options.min_match_len = parse_i32(v, param)?;
        } else if let Some(v) = param.strip_prefix('c') {
            options.chunk_size = parse_usize(v, param)?;
        } else if let Some(v) = param.strip_prefix('h') {
            options.hash_size_log = parse_u32(v, param)?;
        } else if let Some(v) = param.strip_prefix('d') {
            options.barrier = parse_i32(v, param)?;
        } else if let Some(v) = param.strip_prefix('s') {
            options.smallest_len = parse_i32(v, param)?;
        } else if let Some(v) = param.strip_prefix('a') {
            options.amplifier = parse_i32(v, param)?;
        } else if param.ends_with('%') {
            let n = param.trim_end_matches('%');
            options.min_compression = parse_i32(n, param)?;
        } else if *param == "f" {
            options.amplifier = 99;
        } else {
            match param.parse::<i32>() {
                Ok(n) => options.min_match_len = n,
                Err(_) => options.block_size = parse_size(param)?,
            }
        }
    }
    Ok(Method::Rep(options))
}

fn parse_dict(params: &[&str]) -> Result<Method, ArcError> {
    let mut options = DictOptions::default();
    for param in params {
        if *param == "p" {
            options.min_large_cnt = 8192;
            options.min_medium_cnt = 400;
            options.min_small_cnt = 100;
            options.min_ratio = 4;
        } else if *param == "f" {
            options.min_large_cnt = 2048;
            options.min_medium_cnt = 100;
            options.min_small_cnt = 50;
            options.min_ratio = 0;
        } else if let Some(v) = param.strip_prefix('b') {
            options.block_size = parse_size(v)?;
        } else if let Some(v) = param.strip_prefix('c') {
            options.min_weak_chars = parse_i32(v, param)?;
        } else if let Some(v) = param.strip_prefix('l') {
            options.min_large_cnt = parse_i32(v, param)?;
        } else if let Some(v) = param.strip_prefix('m') {
            options.min_medium_cnt = parse_i32(v, param)?;
        } else if let Some(v) = param.strip_prefix('s') {
            options.min_small_cnt = parse_i32(v, param)?;
        } else if let Some(v) = param.strip_prefix('r') {
            options.min_ratio = parse_i32(v, param)?;
        } else if param.ends_with('%') {
            let n = param.trim_end_matches('%');
            options.min_compression = parse_i32(n, param)?;
        } else {
            match param.parse::<i32>() {
                Ok(n) => options.min_weak_chars = n,
                Err(_) => options.block_size = parse_size(param)?,
            }
        }
    }
    Ok(Method::Dict(options))
}

fn parse_encryption(name: &str, params: &[&str]) -> Result<Method, ArcError> {
    let (cipher_part, mode_part) = match name.find('/') {
        Some(pos) => (&name[..pos], Some(&name[pos + 1..])),
        None => (name, None),
    };

    let cipher = match cipher_part {
        "aes" | "aes-256" | "encrypt" | "encryption" => CipherAlgorithm::Aes256,
        "aes-128" => CipherAlgorithm::Aes128,
        "aes-192" => CipherAlgorithm::Aes192,
        "blowfish" | "blowfish-448" => CipherAlgorithm::Blowfish448,
        "twofish" | "twofish-256" => CipherAlgorithm::Twofish256,
        "twofish-128" => CipherAlgorithm::Twofish128,
        "twofish-192" => CipherAlgorithm::Twofish192,
        "serpent" | "serpent-256" => CipherAlgorithm::Serpent256,
        "serpent-128" => CipherAlgorithm::Serpent128,
        "serpent-192" => CipherAlgorithm::Serpent192,
        _ => {
            return Err(ArcError::InvalidMethod(format!(
                "unknown cipher: {cipher_part}"
            )))
        }
    };

    let mode = match mode_part {
        None | Some("ctr") => CipherMode::Ctr,
        Some("cfb") => CipherMode::Cfb,
        Some(other) => {
            return Err(ArcError::InvalidMethod(format!(
                "unknown cipher mode: {other}"
            )))
        }
    };

    let mut options = EncryptionOptions {
        cipher,
        mode,
        ..EncryptionOptions::default()
    };
    let mut saw_kdf = false;
    let mut saw_iterations = false;

    for param in params {
        let lower = param.to_ascii_lowercase();
        if let Some(kdf_name) = lower.strip_prefix("kdf=") {
            options.kdf = match kdf_name {
                "pbkdf2" => KdfAlgorithm::Pbkdf2,
                "argon2id" | "argon2" => KdfAlgorithm::Argon2id,
                _ => {
                    return Err(ArcError::InvalidMethod(format!(
                        "unknown KDF algorithm: {param}"
                    )))
                }
            };
            saw_kdf = true;
        } else if lower == "pbkdf2" {
            options.kdf = KdfAlgorithm::Pbkdf2;
            saw_kdf = true;
        } else if lower == "argon2id" || lower == "argon2" {
            options.kdf = KdfAlgorithm::Argon2id;
            saw_kdf = true;
        } else if let Some(v) = lower.strip_prefix('n') {
            options.iterations = v.parse::<u32>().map_err(|_| {
                ArcError::InvalidMethod(format!("invalid encryption iterations: {param}"))
            })?;
            saw_iterations = true;
        } else if let Some(v) = lower.strip_prefix('r') {
            options.rounds = v.parse::<u32>().map_err(|_| {
                ArcError::InvalidMethod(format!("invalid encryption rounds: {param}"))
            })?;
        } else if let Some(v) = lower.strip_prefix('s') {
            options.salt = decode_hex(v, param)?;
        } else if let Some(v) = lower.strip_prefix('i') {
            options.iv = decode_hex(v, param)?;
        } else if lower == "c" {
            options.fixed_hex = true;
        } else if let Some(v) = lower.strip_prefix('c') {
            options.verification_code = decode_hex(v, param)?;
        } else if lower == "f" {
            options.fixed_hex = true;
        } else if let Some(v) = lower.strip_prefix('f') {
            options.fixed_hex = match v {
                "1" | "true" => true,
                "0" | "false" => false,
                _ => {
                    return Err(ArcError::InvalidMethod(format!(
                        "invalid encryption fixed_hex flag: {param}"
                    )))
                }
            };
        } else {
            return Err(ArcError::InvalidMethod(format!(
                "unknown encryption parameter: {param}"
            )));
        }
    }

    let has_legacy_wire_params = !options.salt.is_empty()
        || !options.iv.is_empty()
        || !options.verification_code.is_empty()
        || options.fixed_hex;

    if !saw_kdf && has_legacy_wire_params {
        options.kdf = KdfAlgorithm::Pbkdf2;
    }

    if !saw_iterations {
        options.iterations = match options.kdf {
            KdfAlgorithm::Argon2id => crate::crypto::DEFAULT_ARGON2_ITERATIONS,
            KdfAlgorithm::Pbkdf2 if has_legacy_wire_params => {
                crate::crypto::LEGACY_FREEARC_PBKDF2_ITERATIONS
            }
            KdfAlgorithm::Pbkdf2 => crate::crypto::DEFAULT_PBKDF2_ITERATIONS,
        };
    }

    Ok(Method::Encryption(options))
}

fn decode_hex(hex: &str, original: &str) -> Result<Vec<u8>, ArcError> {
    if hex.len() % 2 != 0 {
        return Err(ArcError::InvalidMethod(format!(
            "odd-length hex parameter: {original}"
        )));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let byte = u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| {
            ArcError::InvalidMethod(format!("invalid hex parameter: {original}"))
        })?;
        out.push(byte);
    }
    Ok(out)
}

fn parse_tornado(params: &[&str]) -> Result<Method, ArcError> {
    let level = params
        .first()
        .and_then(|p| p.parse::<u8>().ok())
        .unwrap_or(5);
    Ok(Method::Tornado(TornadoOptions::preset(level)?))
}

fn parse_lzp(params: &[&str]) -> Result<Method, ArcError> {
    let mut options = LzpOptions::default();
    for param in params {
        if let Some(value) = param.strip_prefix('m') {
            options.min_match = parse_usize(value, param)?;
        } else if let Some(value) = param.strip_prefix('h') {
            options.hash_size_log = value
                .parse::<u8>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid LZP hash size: {param}")))?;
        }
    }
    Ok(Method::Lzp(options))
}

fn parse_jxl(params: &[&str]) -> Result<Method, ArcError> {
    let mut options = JxlOptions::default();
    for param in params {
        options.effort = param
            .strip_prefix('e')
            .and_then(|effort| effort.parse().ok())
            .filter(|effort| (1..=9).contains(effort))
            .ok_or_else(|| ArcError::InvalidMethod(format!("jxl effort must be e1..e9: {param}")))?;
    }
    Ok(Method::Jxl(options))
}

fn parse_bwt(params: &[&str]) -> Result<Method, ArcError> {
    let mut opts = BwtOptions::default();
    for param in params {
        let size = param.strip_prefix(['b', 'B']).ok_or_else(|| {
            ArcError::InvalidMethod(format!("unknown bwt parameter: {param}"))
        })?;
        opts.block_size = parse_size(size)?;
    }
    if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&opts.block_size) {
        return Err(ArcError::InvalidMethod(
            "bwt block size must be between 64k and 256m".to_string(),
        ));
    }
    Ok(Method::Bwt(opts))
}

fn parse_grzip(params: &[&str]) -> Result<Method, ArcError> {
    let mode = params
        .first()
        .map(|value| {
            value
                .parse::<i32>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid GRZip mode: {value}")))
        })
        .transpose()?
        .unwrap_or_default();
    Ok(Method::Grzip(GrzipOptions { mode }))
}

fn parse_ppmd(variant: PpmdVariant, params: &[&str]) -> Result<Method, ArcError> {
    let mut options = PpmdOptions {
        variant,
        ..PpmdOptions::default()
    };
    for param in params {
        let lower = param.to_ascii_lowercase();
        if lower == "r" || lower == "r1" {
            options.restore_method = PpmdRestoreMethod::CutOff;
        } else if lower == "r0" {
            options.restore_method = PpmdRestoreMethod::Restart;
        } else if lower == "r2" {
            options.restore_method = PpmdRestoreMethod::Freeze;
        } else if let Some(value) = lower.strip_prefix('r') {
            let code = value.parse::<u8>().map_err(|_| {
                ArcError::InvalidMethod(format!("invalid PPMD restore method: {param}"))
            })?;
            options.restore_method = PpmdRestoreMethod::try_from(code)?;
        } else if let Some(value) = lower.strip_prefix("mem") {
            options.memory_size = parse_size(value)?;
        } else if let Some(value) = lower.strip_prefix('m') {
            options.memory_size = parse_size(value)?;
        } else if let Some(value) = lower.strip_prefix('o') {
            options.order = value
                .parse::<u8>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid PPMD order: {param}")))?;
        } else if let Some(value) = lower.strip_prefix('c') {
            let _ = parse_size(value)?;
        } else if let Ok(order) = lower.parse::<u8>() {
            options.order = order;
        } else {
            options.memory_size = parse_size(&lower)?;
        }
    }
    options.validate()?;
    Ok(Method::Ppmd(options))
}

fn parse_mm(params: &[&str]) -> Result<Method, ArcError> {
    let mut options = MmOptions::default();
    for param in params {
        let lower = param.to_ascii_lowercase();
        if lower == "d" || lower == "d1" {
            options.skip_header = true;
        } else if lower == "d0" {
            options.skip_header = false;
        } else if lower == "f" || lower == "f1" {
            options.is_float = true;
        } else if lower == "f0" {
            options.is_float = false;
        } else if lower == "r" {
            options.reorder = 1;
        } else if let Some(v) = lower.strip_prefix('r') {
            options.reorder = v
                .parse::<u8>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid MM reorder: {param}")))?;
        } else if let Some(v) = lower.strip_prefix('c') {
            options.num_chan = v
                .parse::<u8>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid MM channels: {param}")))?;
        } else if let Some(v) = lower.strip_prefix('w') {
            options.word_size = v
                .parse::<u8>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid MM word_size: {param}")))?;
        } else if let Some(v) = lower.strip_prefix('o') {
            options.offset = parse_size_u32(v)?;
        } else if let Some(v) = lower.strip_prefix('m') {
            options.mode = v
                .parse::<u8>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid MM mode: {param}")))?;
        } else if let Ok(mode) = lower.parse::<u8>() {
            options.mode = mode;
        } else {
            return Err(ArcError::InvalidMethod(format!(
                "unknown MM parameter: {param}"
            )));
        }
    }
    Ok(Method::Mm(options))
}

fn parse_tta(params: &[&str]) -> Result<Method, ArcError> {
    let mut options = TtaOptions::default();
    for param in params {
        let lower = param.to_ascii_lowercase();
        if lower == "d" || lower == "d1" {
            options.skip_header = true;
        } else if lower == "d0" {
            options.skip_header = false;
        } else if lower == "f" || lower == "f1" {
            options.is_float = true;
        } else if lower == "f0" {
            options.is_float = false;
        } else if lower == "r" {
            options.raw_data = 1;
        } else if let Some(v) = lower.strip_prefix('r') {
            options.raw_data = v
                .parse::<u8>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid TTA raw_data: {param}")))?;
        } else if let Some(v) = lower.strip_prefix('c') {
            options.num_chan = v
                .parse::<u8>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid TTA channels: {param}")))?;
        } else if let Some(v) = lower.strip_prefix('w') {
            options.word_size = v
                .parse::<u8>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid TTA word_size: {param}")))?;
        } else if let Some(v) = lower.strip_prefix('o') {
            options.offset = parse_size_u32(v)?;
        } else if let Some(v) = lower.strip_prefix('m') {
            options.level = v
                .parse::<u8>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid TTA level: {param}")))?;
        } else if let Ok(level) = lower.parse::<u8>() {
            options.level = level;
        } else {
            return Err(ArcError::InvalidMethod(format!(
                "unknown TTA parameter: {param}"
            )));
        }
    }
    if options.level > 3 {
        return Err(ArcError::InvalidMethod(format!(
            "TTA level must be 0..=3, got {}",
            options.level
        )));
    }
    if options.raw_data > 1 {
        return Err(ArcError::InvalidMethod(format!(
            "TTA raw_data must be 0..=1, got {}",
            options.raw_data
        )));
    }
    Ok(Method::Tta(options))
}

fn parse_delta(params: &[&str]) -> Result<Method, ArcError> {
    let stride = params
        .first()
        .map(|value| parse_usize(value, value))
        .transpose()?
        .unwrap_or(1);
    if stride == 0 {
        return Err(ArcError::InvalidMethod(
            "delta stride must be greater than zero".to_string(),
        ));
    }
    Ok(Method::Delta(DeltaOptions { stride }))
}

fn parse_bcj_arm64(params: &[&str]) -> Result<Method, ArcError> {
    let mut opts = BcjArm64Options::default();
    for param in params {
        let lower = param.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix('o') {
            opts.start_offset = parse_size_u32(v)?;
        } else {
            return Err(ArcError::InvalidMethod(format!(
                "unknown arm64 parameter: {param}"
            )));
        }
    }
    Ok(Method::BcjArm64(opts))
}

fn parse_glb(params: &[&str]) -> Result<Method, ArcError> {
    let mut opts = GlbOptions::default();
    for param in params {
        match param.to_ascii_lowercase().as_str() {
            "reorder" | "r" | "canon" => opts.reorder = true,
            "exact" | "lossless" => opts.reorder = false,
            "fast" | "f" => opts.fast = true,
            "max" => opts.fast = false,
            "nrm=auto" | "normal=auto" => opts.normal_mode = GlbNormalMode::Auto,
            "nrm=off" | "normal=off" | "nonrm" => opts.normal_mode = GlbNormalMode::Off,
            "img=lossless" | "img=auto" => opts.image_mode = GlbImageMode::Lossless,
            "img=raw" | "noimg" => opts.image_mode = GlbImageMode::Raw,
            _ => {
                return Err(ArcError::InvalidMethod(format!(
                    "unknown glb parameter: {param}"
                )));
            }
        }
    }
    Ok(Method::Glb(opts))
}

fn parse_amxf(default_mode: AmxfMode, params: &[&str]) -> Result<Method, ArcError> {
    let mut opts = AmxfOptions::with_mode(default_mode);
    for param in params {
        let lower = param.to_ascii_lowercase();
        if lower == "canonical" || lower == "canon" || lower == "reorder" || lower == "vacuum" {
            opts.canonical = true;
        } else if let Some(mode) = AmxfMode::parse(&lower) {
            opts.mode = mode;
        } else if let Some(v) = lower.strip_prefix("mem") {
            opts.max_mem_bytes = parse_size(v)?;
        } else if let Some(v) = lower.strip_prefix('c').filter(|v| v.starts_with(|c: char| c.is_ascii_digit())) {
            opts.chunk_bytes = parse_size(v)?;
        } else if let Some(v) = lower.strip_prefix('p').filter(|v| v.starts_with(|c: char| c.is_ascii_digit())) {
            opts.page_size = parse_size_u32(v)?;
        } else if let Some(v) = lower.strip_prefix('s').filter(|v| v.starts_with(|c: char| c.is_ascii_digit())) {
            let st = parse_usize(v, param)?;
            if st == 0 || st > u16::MAX as usize {
                return Err(ArcError::InvalidMethod(format!(
                    "AMXF record stride out of range: {param}"
                )));
            }
            opts.record_stride = Some(st as u16);
        } else {
            return Err(ArcError::InvalidMethod(format!(
                "unknown AMXF parameter: {param}"
            )));
        }
    }
    Ok(Method::Amxf(opts))
}

fn parse_blocked(params: &[&str]) -> Result<Method, ArcError> {
    let mut block_size = 16 * 1024 * 1024;
    let mut threads = 1usize;
    let mut min_compress_ratio = None;
    let mut inner_start = params.len();

    for (idx, param) in params.iter().enumerate() {
        let lower = param.to_ascii_lowercase();
        if let Some(value) = lower.strip_prefix('b') {
            if let Ok(sz) = parse_size(value) {
                if sz == 0 {
                    return Err(ArcError::InvalidMethod(
                        "4x4 block size must be greater than zero".to_string(),
                    ));
                }
                block_size = sz;
                continue;
            }
        } else if let Some(value) = lower.strip_prefix('t') {
            if let Ok(t) = parse_usize(value, param) {
                threads = t;
                continue;
            }
        } else if let Some(value) = lower.strip_prefix('r') {
            if let Ok(r) = value.parse::<u8>() {
                min_compress_ratio = Some(r);
                continue;
            }
        } else if let Some(value) = lower.strip_prefix('i') {
            if value.parse::<usize>().is_ok() {
                continue;
            }
        } else if let Some(value) = lower.strip_prefix('c') {
            if parse_size(value).is_ok() {
                continue;
            }
        }
        inner_start = idx;
        break;
    }

    let inner = if inner_start < params.len() {
        let inner_str = params[inner_start..].join(":");
        Method::from_str(&inner_str)?
    } else {
        Method::Store
    };

    Ok(Method::Blocked(BlockedOptions {
        inner: Box::new(inner),
        block_size,
        threads,
        min_compress_ratio,
    }))
}

fn parse_xz(params: &[&str]) -> Result<Method, ArcError> {
    use crate::codec::xz::XzOptions;
    let mut opts = XzOptions::default();
    for param in params {
        if let Ok(level) = param.parse::<u8>() {
            opts.level = Some(level.min(9));
        } else if let Some(v) = param.strip_prefix('d') {
            opts.dict_size = parse_size(v)? as u32;
        } else {
            return Err(ArcError::InvalidMethod(format!(
                "unknown xz parameter: {param}"
            )));
        }
    }
    Ok(Method::Xz(opts))
}

fn parse_zstd(params: &[&str]) -> Result<Method, ArcError> {
    let level = params
        .first()
        .map(|value| {
            value
                .parse::<i32>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid zstd level: {value}")))
        })
        .transpose()?
        .unwrap_or(3);
    Ok(Method::Zstd(ZstdOptions { level }))
}

fn parse_row_filter(params: &[&str]) -> Result<Method, ArcError> {
    let mut options = RowFilterOptions::default();
    for param in params {
        if let Some(v) = param.strip_prefix('s') {
            options.row_stride = parse_size(v)?;
        } else if let Some(v) = param.strip_prefix("bpp") {
            options.bytes_per_pixel = v
                .parse::<usize>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid row_filter bpp: {param}")))?;
        } else {
            return Err(ArcError::InvalidMethod(format!(
                "unknown row_filter parameter: {param}"
            )));
        }
    }
    Ok(Method::RowFilter(options))
}

fn parse_brotli(params: &[&str]) -> Result<Method, ArcError> {
    let mut options = BrotliOptions::default();
    for param in params {
        if let Some(v) = param.strip_prefix('q') {
            options.quality = v
                .parse::<u32>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid brotli quality: {param}")))?;
            if options.quality > 11 {
                return Err(ArcError::InvalidMethod(format!(
                    "brotli quality must be 0..=11, got {}",
                    options.quality
                )));
            }
        } else if let Some(v) = param.strip_prefix('w') {
            options.lgwin = v
                .parse::<u32>()
                .map_err(|_| ArcError::InvalidMethod(format!("invalid brotli lgwin: {param}")))?;
            if !(10..=24).contains(&options.lgwin) {
                return Err(ArcError::InvalidMethod(format!(
                    "brotli lgwin must be 10..=24, got {}",
                    options.lgwin
                )));
            }
        } else if let Ok(q) = param.parse::<u32>() {
            if q > 11 {
                return Err(ArcError::InvalidMethod(format!(
                    "brotli quality must be 0..=11, got {q}"
                )));
            }
            options.quality = q;
        } else {
            return Err(ArcError::InvalidMethod(format!(
                "unknown brotli parameter: {param}"
            )));
        }
    }
    Ok(Method::Brotli(options))
}

fn parse_i32(value: &str, original: &str) -> Result<i32, ArcError> {
    value
        .parse::<i32>()
        .map_err(|_| ArcError::InvalidMethod(format!("invalid numeric parameter: {original}")))
}

fn parse_u32(value: &str, original: &str) -> Result<u32, ArcError> {
    value
        .parse::<u32>()
        .map_err(|_| ArcError::InvalidMethod(format!("invalid numeric parameter: {original}")))
}

fn parse_usize(value: &str, original: &str) -> Result<usize, ArcError> {
    value
        .parse::<usize>()
        .map_err(|_| ArcError::InvalidMethod(format!("invalid numeric parameter: {original}")))
}

fn parse_size(value: &str) -> Result<usize, ArcError> {
    let lower = value.to_ascii_lowercase();
    let (digits, multiplier) = if let Some(digits) = lower.strip_suffix('g') {
        (digits, 1024usize * 1024 * 1024)
    } else if let Some(digits) = lower.strip_suffix('m') {
        (digits, 1024usize * 1024)
    } else if let Some(digits) = lower.strip_suffix('k') {
        (digits, 1024usize)
    } else {
        (lower.as_str(), 1usize)
    };

    let base = digits
        .parse::<usize>()
        .map_err(|_| ArcError::InvalidMethod(format!("invalid size: {value}")))?;
    base.checked_mul(multiplier)
        .ok_or_else(|| ArcError::InvalidMethod(format!("size overflows usize: {value}")))
}

fn parse_floatxor(params: &[&str]) -> Result<Method, ArcError> {
    let mut opts = FloatXorOptions::default();
    for param in params {
        match *param {
            "f32" | "32" => opts.precision = FloatPrecision::F32,
            "f64" | "64" => opts.precision = FloatPrecision::F64,
            _ => {
                if let Some(v) = param.strip_prefix('s') {
                    opts.stride = parse_usize(v, param)?;
                } else if let Ok(n) = param.parse::<usize>() {
                    opts.stride = n;
                } else {
                    return Err(ArcError::InvalidMethod(format!(
                        "unknown floatxor parameter: {param}"
                    )));
                }
            }
        }
    }
    if opts.stride == 0 {
        return Err(ArcError::InvalidMethod(
            "floatxor stride must be > 0".to_string(),
        ));
    }
    Ok(Method::FloatXor(opts))
}

fn parse_lpc(params: &[&str]) -> Result<Method, ArcError> {
    let mut opts = LpcOptions::default();
    for param in params {
        if let Ok(n) = param.parse::<usize>() {
            opts.max_order = n;
        } else if let Some(v) = param.strip_prefix('o') {
            opts.max_order = parse_usize(v, param)?;
        } else {
            return Err(ArcError::InvalidMethod(format!(
                "unknown lpc parameter: {param}"
            )));
        }
    }
    Ok(Method::Lpc(opts))
}

fn parse_size_u32(value: &str) -> Result<u32, ArcError> {
    let n = parse_size(value)?;
    u32::try_from(n)
        .map_err(|_| ArcError::InvalidMethod(format!("size too large for 32-bit field: {value}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bwt_parses_and_displays_canonically() {
        for (spec, canonical) in [("bwt", "bwt:b33554432"), ("bwt:b1m", "bwt:b1048576")] {
            let method = Method::from_str(spec).unwrap();
            assert_eq!(method.to_string(), canonical);
            assert_eq!(Method::from_str(canonical).unwrap(), method);
        }
        for bad in ["bwt:b0", "bwt:b512m", "bwt:x"] {
            assert!(Method::from_str(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parses_lzma_fast_bytes() {
        let method = Method::from_str("lzma2:9:d128m:fb273").expect("parse lzma2 fb");
        match method {
            Method::Lzma(options) => {
                assert!(options.lzma2);
                assert_eq!(options.level, Some(9));
                assert_eq!(options.dict_size, 128 * 1024 * 1024);
                assert_eq!(options.nice_len, Some(273));
            }
            other => panic!("expected lzma method, got {other:?}"),
        }
    }

    #[test]
    fn parses_argon2id_default_and_explicit_iterations() {
        match Method::from_str("aes-256/ctr:kdf=argon2id").expect("parse argon2id default") {
            Method::Encryption(opts) => {
                assert_eq!(opts.kdf, KdfAlgorithm::Argon2id);
                assert_eq!(opts.iterations, 3);
            }
            other => panic!("expected encryption method, got {other:?}"),
        }

        match Method::from_str("aes-256/ctr:kdf=argon2id:n7").expect("parse argon2id explicit") {
            Method::Encryption(opts) => {
                assert_eq!(opts.kdf, KdfAlgorithm::Argon2id);
                assert_eq!(opts.iterations, 7);
            }
            other => panic!("expected encryption method, got {other:?}"),
        }

        match Method::from_str("aes-256/ctr:n5:kdf=argon2id")
            .expect("parse argon2id explicit before kdf")
        {
            Method::Encryption(opts) => {
                assert_eq!(opts.kdf, KdfAlgorithm::Argon2id);
                assert_eq!(opts.iterations, 5);
            }
            other => panic!("expected encryption method, got {other:?}"),
        }

        match Method::from_str("aes-256/ctr").expect("parse strong default") {
            Method::Encryption(opts) => {
                #[cfg(feature = "argon2")]
                {
                    assert_eq!(opts.kdf, KdfAlgorithm::Argon2id);
                    assert_eq!(opts.iterations, crate::crypto::DEFAULT_ARGON2_ITERATIONS);
                }
                #[cfg(not(feature = "argon2"))]
                {
                    assert_eq!(opts.kdf, KdfAlgorithm::Pbkdf2);
                    assert_eq!(opts.iterations, crate::crypto::DEFAULT_PBKDF2_ITERATIONS);
                }
            }
            other => panic!("expected encryption method, got {other:?}"),
        }

        match Method::from_str("aes-256/ctr:kdf=pbkdf2").expect("parse pbkdf2 strong default") {
            Method::Encryption(opts) => {
                assert_eq!(opts.kdf, KdfAlgorithm::Pbkdf2);
                assert_eq!(opts.iterations, crate::crypto::DEFAULT_PBKDF2_ITERATIONS);
            }
            other => panic!("expected encryption method, got {other:?}"),
        }

        match Method::from_str("aes-256/ctr:s01020304:i05060708")
            .expect("parse legacy serialized method")
        {
            Method::Encryption(opts) => {
                assert_eq!(opts.kdf, KdfAlgorithm::Pbkdf2);
                assert_eq!(
                    opts.iterations,
                    crate::crypto::LEGACY_FREEARC_PBKDF2_ITERATIONS
                );
            }
            other => panic!("expected encryption method, got {other:?}"),
        }
    }
}
