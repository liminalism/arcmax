//! Sampling-based automatic codec selection.
//!
//! Given a slice of input data and a list of candidate codecs, [`select_by_sampling`]
//! compresses a representative sample of the data with each candidate and returns
//! the candidate that produced the smallest output.  This lets callers avoid
//! hand-tuning the codec per workload — useful as a fallback when the
//! [`crate::filetype`] routing has no opinion (`FileTypeHint::Unknown` /
//! `FileTypeHint::Binary` of unusual structure).
//!
//! ## When to use this
//!
//! - You don't know what kind of data you're compressing.
//! - You're benchmarking and want the *best* of a small set of codecs without
//!   running the full corpus N times.
//! - You're streaming an unknown content type and need a quick decision.
//!
//! ## When NOT to use this
//!
//! - Already-routed file types: prefer [`crate::filetype::suggest_pipeline`].
//! - Tiny inputs: the sampling overhead dominates.  Below ~64 KiB just pick a
//!   sensible default (LZMA or PPMd) directly.
//! - Latency-critical paths where the sampling pass itself is too expensive.
//!
//! ## Sampling strategy
//!
//! We take three slices — head, middle, tail — concatenated, totalling
//! `sample_size` bytes.  This catches content that varies across the file
//! (e.g., a tar with text at the start and binaries later).

use std::io::Cursor;
use std::time::{Duration, Instant};

use crate::error::Result;
use crate::method::pipeline::CodecPipeline;
use crate::method::Method;

/// Default sample size: 1 MiB.  Large enough to characterize most workloads,
/// small enough that even the slowest candidate (lzma:max) finishes in
/// sub-second time.
pub const DEFAULT_SAMPLE_SIZE: usize = 1024 * 1024;

/// Below this input size, sampling doesn't pay back — just use the first
/// candidate as a sensible default.
pub const MIN_INPUT_FOR_SAMPLING: usize = 64 * 1024;

/// Outcome of [`select_by_sampling`] — winner plus the trial table.
#[derive(Debug, Clone)]
pub struct SelectionResult {
    /// Label and method of the winning candidate (smallest sample output).
    pub winner_label: String,
    pub winner_method: Method,
    /// Per-candidate trial output for transparency / logging.
    pub trials: Vec<Trial>,
}

#[derive(Debug, Clone)]
pub struct Trial {
    pub label: String,
    /// `Some(size)` on success; `None` if compression failed for this candidate.
    pub compressed_size: Option<usize>,
    /// Wall-clock time taken to compress the sample.
    pub elapsed: Duration,
}

impl Trial {
    /// Compression ratio over the sample (`compressed_size / sample_size`).
    pub fn ratio(&self, sample_size: usize) -> Option<f64> {
        self.compressed_size.map(|n| n as f64 / sample_size as f64)
    }
}

/// Sample `data`, compress with each `(label, method)` pair, return the winner.
///
/// `sample_size` is the *total* number of bytes sampled from `data`.  When
/// `data.len() <= sample_size` the whole input is used.  When larger, three
/// equal-sized slices are taken from head, middle, and tail.
///
/// Returns `Err` only if `candidates` is empty.  Per-candidate failures are
/// recorded in [`Trial::compressed_size`] = `None`; they do not abort the
/// selection (the winner is chosen from the candidates that succeeded).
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

    // Tiny inputs: skip sampling, return the first candidate.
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

    // Pick the smallest successful trial.  Ties broken by lower elapsed time.
    let best_idx = trials
        .iter()
        .enumerate()
        .filter_map(|(i, t)| t.compressed_size.map(|sz| (i, sz, t.elapsed)))
        .min_by(|a, b| a.1.cmp(&b.1).then(a.2.cmp(&b.2)))
        .map(|(i, _, _)| i);

    let winner_idx = best_idx.unwrap_or(0); // fall back to first candidate if all failed
    let (label, method) = &candidates[winner_idx];

    Ok(SelectionResult {
        winner_label: label.clone(),
        winner_method: method.clone(),
        trials,
    })
}

/// Build a representative sample from `data`.
///
/// When `data.len() <= sample_size`: return the whole input.
/// When larger: head + middle + tail, each roughly `sample_size / 3` bytes.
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

// ─────────────────────────────────────────────────────────────────────────────
// Standard candidate sets
// ─────────────────────────────────────────────────────────────────────────────

/// A small, well-balanced candidate list covering the speed/ratio spectrum.
///
/// Order matches "fastest first," which becomes the tiebreaker when sample
/// sizes are equal.  Use this when you want a general-purpose `auto:` knob.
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

/// Smaller, faster candidate set — only "fast" codecs.  For real-time scenarios.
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

// ─────────────────────────────────────────────────────────────────────────────
// Fast compressibility estimation & smart block-level selection
// ─────────────────────────────────────────────────────────────────────────────

/// Result of a fast sample-based compressibility check.
#[derive(Debug, Clone, Copy)]
pub struct CompressibilityEstimate {
    /// Shannon byte entropy in bits per byte (`0.0..=8.0`).
    pub entropy_bits_per_byte: f64,
    /// Estimated compressed/raw ratio from a fast probe (`<= 1.0` means compressible).
    pub probe_ratio: f64,
    /// `true` when the sample looks random or already compressed (storing is preferred).
    pub likely_incompressible: bool,
}

/// Compute exact order-0 Shannon entropy in bits per byte (`0.0..=8.0`).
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

/// Quickly estimate whether `data` is compressible using a bounded head/mid/tail sample.
///
/// Runs in microseconds (sampling at most 64 KiB) so archive writers can skip
/// heavy compression on already-compressed media, ciphertext, or random data.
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

/// Select an effective pipeline for a block, combining file-type routing,
/// sample-based compressibility bypass, and early rejection of ineffective filters.
pub fn select_for_block(
    first_path: &str,
    data: &[u8],
    cfg: &crate::filetype::SuggestionConfig,
) -> Method {
    use crate::filetype::{detect, suggest_pipeline, FileTypeHint};

    let header = &data[..data.len().min(64)];
    let hint = detect(first_path, header);
    let suggested = suggest_pipeline(hint, cfg);

    if matches!(suggested, Method::Store) {
        return Method::Store;
    }

    // Specialized structural filters (GLB, AMXF tensors/GPU, RAW Bayer, TTA audio,
    // executables) can expose strong structure inside high-entropy floats or machine
    // code, so only short-circuit on incompressible data for generic/unstructured hints.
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

    // Early rejection of ineffective prefilters on generic multi-stage pipelines:
    // test a 64 KiB sample through the filter; if the filtered output has higher
    // probe size than raw data, drop the ineffective leading filter stage.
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

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressibility_distinguishes_text_from_pseudorandom() {
        let repetitive = b"The quick brown fox jumps over the lazy dog.\n".repeat(1000);
        let est_text = estimate_compressibility(&repetitive);
        assert!(!est_text.likely_incompressible);
        assert!(est_text.entropy_bits_per_byte < 5.5);

        // Deterministic xorshift64 pseudo-random buffer (incompressible)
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
}
