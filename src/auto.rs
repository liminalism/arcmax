use std::io::Cursor;
use std::time::{Duration, Instant};

use crate::codec::bwt::BwtOptions;
use crate::codec::ppmd::{PpmdOptions, PpmdVariant};
use crate::error::Result;
use crate::method::pipeline::CodecPipeline;
use crate::method::Method;

pub const DEFAULT_SAMPLE_SIZE: usize = 1024 * 1024;

pub const MIN_INPUT_FOR_SAMPLING: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct SelectionResult {
    pub winner_label: String,
    pub winner_method: Method,
    pub trials: Vec<Trial>,
}

#[derive(Debug, Clone)]
pub struct Trial {
    pub label: String,
    pub compressed_size: Option<usize>,
    pub elapsed: Duration,
}

impl Trial {
    pub fn ratio(&self, sample_size: usize) -> Option<f64> {
        self.compressed_size.map(|n| n as f64 / sample_size as f64)
    }
}

pub fn select_by_sampling(
    data: &[u8],
    candidates: &[(String, Method)],
    sample_size: usize,
) -> Result<SelectionResult> {
    if candidates.is_empty() {
        return Err(crate::error::ArcError::InvalidMethod(
            "select_by_sampling: candidates list is empty".to_string(),
        ));
    }

    if data.len() < MIN_INPUT_FOR_SAMPLING {
        let (label, method) = &candidates[0];
        return Ok(SelectionResult {
            winner_label: label.clone(),
            winner_method: method.clone(),
            trials: vec![Trial {
                label: label.clone(),
                compressed_size: None,
                elapsed: Duration::ZERO,
            }],
        });
    }

    let sample = build_sample(data, sample_size);
    let mut trials = Vec::with_capacity(candidates.len());

    for (label, method) in candidates {
        let t0 = Instant::now();
        let mut compressed = Vec::with_capacity(sample.len() / 2);
        let result =
            CodecPipeline::new(method.clone()).compress(Cursor::new(&sample), &mut compressed);
        let elapsed = t0.elapsed();
        match result {
            Ok(_) => trials.push(Trial {
                label: label.clone(),
                compressed_size: Some(compressed.len()),
                elapsed,
            }),
            Err(_) => trials.push(Trial {
                label: label.clone(),
                compressed_size: None,
                elapsed,
            }),
        }
    }

    let best_idx = trials
        .iter()
        .enumerate()
        .filter_map(|(i, t)| t.compressed_size.map(|sz| (i, sz, t.elapsed)))
        .min_by(|a, b| a.1.cmp(&b.1).then(a.2.cmp(&b.2)))
        .map(|(i, _, _)| i);

    let winner_idx = best_idx.unwrap_or(0);
    let (label, method) = &candidates[winner_idx];

    Ok(SelectionResult {
        winner_label: label.clone(),
        winner_method: method.clone(),
        trials,
    })
}

fn build_sample(data: &[u8], sample_size: usize) -> Vec<u8> {
    if data.len() <= sample_size {
        return data.to_vec();
    }

    let third = sample_size / 3;
    let head = &data[..third];
    let mid_start = (data.len() - third) / 2;
    let mid = &data[mid_start..mid_start + third];
    let tail = &data[data.len() - third..];

    let mut sample = Vec::with_capacity(third * 3);
    sample.extend_from_slice(head);
    sample.extend_from_slice(mid);
    sample.extend_from_slice(tail);
    sample
}

pub fn standard_candidates() -> Vec<(String, Method)> {
    use crate::codec::lz4::Lz4Options;
    use crate::codec::lzma::LzmaOptions;
    use crate::codec::ppmd::PpmdOptions;
    use crate::codec::zstd::ZstdOptions;

    vec![
        ("lz4".to_string(), Method::Lz4(Lz4Options::default())),
        ("zstd:3".to_string(), Method::Zstd(ZstdOptions { level: 3 })),
        (
            "zstd:11".to_string(),
            Method::Zstd(ZstdOptions { level: 11 }),
        ),
        ("ppmd:o6".to_string(), Method::Ppmd(PpmdOptions::default())),
        (
            "lzma:d16m".to_string(),
            Method::Lzma(LzmaOptions {
                dict_size: 16 * 1024 * 1024,
                ..LzmaOptions::default()
            }),
        ),
    ]
}

pub fn fast_candidates() -> Vec<(String, Method)> {
    use crate::codec::brotli::BrotliOptions;
    use crate::codec::lz4::Lz4Options;
    use crate::codec::snappy::SnappyOptions;
    use crate::codec::zstd::ZstdOptions;

    vec![
        ("lz4".to_string(), Method::Lz4(Lz4Options::default())),
        ("snappy".to_string(), Method::Snappy(SnappyOptions)),
        ("zstd:1".to_string(), Method::Zstd(ZstdOptions { level: 1 })),
        ("zstd:3".to_string(), Method::Zstd(ZstdOptions { level: 3 })),
        (
            "brotli:q3".to_string(),
            Method::Brotli(BrotliOptions {
                quality: 3,
                lgwin: 22,
            }),
        ),
    ]
}

#[derive(Debug, Clone, Copy)]
pub struct CompressibilityEstimate {
    pub entropy_bits_per_byte: f64,
    pub probe_ratio: f64,
    pub likely_incompressible: bool,
}

pub fn estimate_shannon_entropy(sample: &[u8]) -> f64 {
    if sample.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in sample {
        counts[b as usize] += 1;
    }
    let len = sample.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub fn estimate_compressibility(data: &[u8]) -> CompressibilityEstimate {
    if data.len() < 4096 {
        let entropy = estimate_shannon_entropy(data);
        return CompressibilityEstimate {
            entropy_bits_per_byte: entropy,
            probe_ratio: (entropy / 8.0).clamp(0.0, 1.0),
            likely_incompressible: false,
        };
    }

    let sample = build_sample(data, 64 * 1024);
    let entropy = estimate_shannon_entropy(&sample);

    #[cfg(feature = "lz4")]
    let probe_ratio = {
        let compressed = lz4_flex::compress(&sample);
        compressed.len() as f64 / sample.len().max(1) as f64
    };
    #[cfg(not(feature = "lz4"))]
    let probe_ratio = (entropy / 8.0).clamp(0.0, 1.0);

    let likely_incompressible = entropy >= 7.85 && probe_ratio >= 0.985;
    CompressibilityEstimate {
        entropy_bits_per_byte: entropy,
        probe_ratio,
        likely_incompressible,
    }
}

pub fn select_for_block(
    first_path: &str,
    data: &[u8],
    cfg: &crate::filetype::SuggestionConfig,
) -> Method {
    use crate::filetype::{detect, suggest_pipeline, FileTypeHint};

    let header = &data[..data.len().min(HEADER_LEN)];
    let hint = detect(first_path, header);
    let mut suggested = suggest_pipeline(hint, cfg);
    if hint == FileTypeHint::Executable && is_arm64(header) {
        use_arm64_filter(&mut suggested);
    }
    if suggested == Method::Ppmd(PpmdOptions::default()) {
        let size = cfg.input_size_hint.unwrap_or(data.len() as u64);
        suggested = text_codec_for(size);
    }

    if matches!(suggested, Method::Store) {
        return Method::Store;
    }

    let allow_incompressible_bypass = matches!(
        hint,
        FileTypeHint::Unknown
            | FileTypeHint::CompressedImage
            | FileTypeHint::CompressedMedia
            | FileTypeHint::Archive
            | FileTypeHint::ArcmaxArchive
    );

    if allow_incompressible_bypass && data.len() >= 16 * 1024 {
        let est = estimate_compressibility(data);
        if est.likely_incompressible {
            return Method::Store;
        }
    }

    if data.len() >= 128 * 1024 {
        if let Method::Pipeline(ref stages) = suggested {
            if stages.len() == 2 && is_lightweight_prefilter(&stages[0]) {
                let sample = build_sample(data, 64 * 1024);
                let mut planned = crate::method::planner::plan(&stages[0]);
                if planned.len() == 1 {
                    if let Ok(filtered) = planned[0].compress(&sample) {
                        let raw_est = estimate_compressibility(&sample);
                        let flt_est = estimate_compressibility(&filtered);
                        if flt_est.probe_ratio > raw_est.probe_ratio + 0.03
                            && filtered.len() >= sample.len()
                        {
                            return stages[1].clone();
                        }
                    }
                }
            }
        }
    }

    suggested
}

const HEADER_LEN: usize = 4096;
const BWT_TEXT_MIN: u64 = 8 << 20;

fn text_codec_for(size: u64) -> Method {
    if size >= BWT_TEXT_MIN {
        return Method::Bwt(BwtOptions::default());
    }
    let memory = (size * 16).next_power_of_two().clamp(16 << 20, 128 << 20);
    Method::Ppmd(PpmdOptions {
        order: 16,
        memory_size: memory as usize,
        variant: PpmdVariant::H,
        ..PpmdOptions::default()
    })
}


fn is_arm64(header: &[u8]) -> bool {
    let u16_at = |at: usize| Some(u16::from_le_bytes(*header.get(at..)?.first_chunk()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(*header.get(at..)?.first_chunk()?));
    let machine = match header {
        [b'M', b'Z', ..] => u32_at(0x3C)
            .map(|pe| pe as usize)
            .filter(|&pe| header.get(pe..).is_some_and(|h| h.starts_with(b"PE\0\0")))
            .and_then(|pe| u16_at(pe + 4))
            .map(|machine| machine == 0xAA64),
        [0x7F, b'E', b'L', b'F', ..] => u16_at(18).map(|machine| machine == 183),
        [0xCF, 0xFA, 0xED, 0xFE, ..] => u32_at(4).map(|cpu| cpu == 0x0100_000C),
        _ => None,
    };
    machine.unwrap_or(false)
}

fn use_arm64_filter(method: &mut Method) {
    let Method::Pipeline(stages) = method else {
        return;
    };
    for stage in stages.iter_mut().filter(|s| matches!(s, Method::Bcj2)) {
        *stage = Method::BcjArm64(Default::default());
    }
}

fn is_lightweight_prefilter(method: &Method) -> bool {
    matches!(
        method,
        Method::Delta(_)
            | Method::BcjX86(_)
            | Method::BcjArm64(_)
            | Method::FloatXor(_)
            | Method::RowFilter(_)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressibility_distinguishes_text_from_pseudorandom() {
        let repetitive = b"The quick brown fox jumps over the lazy dog.\n".repeat(1000);
        let est_text = estimate_compressibility(&repetitive);
        assert!(!est_text.likely_incompressible);
        assert!(est_text.entropy_bits_per_byte < 5.5);

        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut random_bytes = vec![0u8; 64 * 1024];
        for b in &mut random_bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state >> 56) as u8;
        }
        let est_rand = estimate_compressibility(&random_bytes);
        assert!(est_rand.entropy_bits_per_byte > 7.9);
        assert!(est_rand.likely_incompressible);
    }

    #[test]
    fn select_for_block_stores_incompressible_unknown_data() {
        let mut state: u64 = 0xD1B5_4A32_D192_ED03;
        let mut random_bytes = vec![0u8; 64 * 1024];
        for b in &mut random_bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state >> 56) as u8;
        }
        let cfg = crate::filetype::SuggestionConfig::default();
        let method = select_for_block("blob.bin", &random_bytes, &cfg);
        assert_eq!(method, Method::Store);
    }

    fn pe(machine: u16) -> Vec<u8> {
        let mut image = vec![0u8; 8192];
        image[..2].copy_from_slice(b"MZ");
        image[0x3C] = 0xF8;
        image[0xF8..0xFC].copy_from_slice(b"PE\0\0");
        image[0xFC..0xFE].copy_from_slice(&machine.to_le_bytes());
        image
    }

    fn first_stage(path: &str, data: &[u8]) -> Method {
        let cfg = crate::filetype::SuggestionConfig::default();
        match select_for_block(path, data, &cfg) {
            Method::Pipeline(stages) => stages[0].clone(),
            other => other,
        }
    }

    #[test]
    fn executables_are_filtered_by_architecture() {
        assert_eq!(first_stage("a.exe", &pe(0x8664)), Method::Bcj2);
        assert_eq!(first_stage("a.dll", &pe(0x014C)), Method::Bcj2);
        assert!(matches!(first_stage("a.dll", &pe(0xAA64)), Method::BcjArm64(_)));
        assert_eq!(first_stage("a.exe", b"MZ"), Method::Bcj2);
    }

    #[test]
    fn text_codec_follows_block_size() {
        let text = b"A line of plain text to be packed.\n".repeat(400);
        let route = |size: u64| {
            let cfg = crate::filetype::SuggestionConfig::default().with_input_size(size);
            select_for_block("notes.txt", &text, &cfg).to_string()
        };
        assert_eq!(route(1000), "ppmdh:o16:mem16777216:r0");
        assert_eq!(route(7 << 20), "ppmdh:o16:mem134217728:r0");
        assert!(route(8 << 20).starts_with("bwt"));
    }

    #[test]
    fn images_are_never_routed_to_jxl() {
        let cfg = crate::filetype::SuggestionConfig::default();
        let pixels = vec![7u8; 200_000];
        for path in ["a.jpg", "a.png", "a.tif", "a.bmp", "a.ppm"] {
            let method = select_for_block(path, &pixels, &cfg).to_string();
            assert!(!method.contains("jxl"), "{path} went to {method}");
        }
    }
}
