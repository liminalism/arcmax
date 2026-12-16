//! Reproducible benchmark suite for ArcMax across representative workloads.
//!
//! Run with:
//! ```bash
//! cargo test --release --test benchmark_suite -- --ignored --nocapture
//! ```
//!
//! Measures:
//! - Compression throughput (MiB/s)
//! - Decompression throughput (MiB/s)
//! - Compression ratio (%)
//! - Random single-entry access latency (ms)
//! - Multi-block streaming throughput under a bounded `--memory-limit`

use std::io::Cursor;
use std::time::Instant;

use arcmax::archive::{AnyArchiveReader, ArchiveWriter, Preset};
use arcmax::Method;

struct BenchRow {
    workload: &'static str,
    preset: &'static str,
    raw_bytes: usize,
    compressed_bytes: usize,
    comp_mib_s: f64,
    decomp_mib_s: f64,
    random_access_ms: f64,
}

fn gen_source_code(bytes: usize) -> Vec<u8> {
    let snippet = br#"pub fn process_block(input: &[u8], out: &mut Vec<u8>) -> Result<usize, std::io::Error> {
    let mut checksum: u32 = 0;
    for (idx, chunk) in input.chunks(64).enumerate() {
        checksum = checksum.wrapping_add(chunk.len() as u32 ^ (idx as u32));
        out.extend_from_slice(chunk);
    }
    Ok(checksum as usize)
}
"#;
    let mut buf = Vec::with_capacity(bytes);
    while buf.len() < bytes {
        buf.extend_from_slice(snippet);
    }
    buf.truncate(bytes);
    buf
}

fn gen_fp32_tensor(bytes: usize) -> Vec<u8> {
    let n = bytes / 4;
    let mut buf = Vec::with_capacity(n * 4);
    for i in 0..n {
        let v = ((i as f32) * 0.0013).sin() * 0.5 + ((i % 97) as f32) * 0.0001;
        buf.extend_from_slice(&v.to_le_bytes());
    }
    buf
}

fn gen_incompressible(bytes: usize) -> Vec<u8> {
    let mut state: u64 = 0xA076_1D64_78BD_642F;
    let mut buf = vec![0u8; bytes];
    for b in &mut buf {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *b = (state >> 56) as u8;
    }
    buf
}

fn run_workload(
    workload: &'static str,
    preset_label: &'static str,
    method: Method,
    files: &[(String, Vec<u8>)],
    block_size: usize,
    threads: usize,
) -> BenchRow {
    let raw_bytes: usize = files.iter().map(|(_, d)| d.len()).sum();

    let t0 = Instant::now();
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new()))
        .unwrap()
        .with_method(method)
        .try_with_block_threshold(block_size)
        .unwrap()
        .with_threads(threads);
    for (name, data) in files {
        writer.add_file(name, data).unwrap();
    }
    let archive = writer.finish().unwrap().into_inner();
    let comp_secs = t0.elapsed().as_secs_f64().max(1e-9);

    let t1 = Instant::now();
    let mut reader = AnyArchiveReader::open(Cursor::new(&archive), None).unwrap();
    let (count, verified_bytes) = reader.verify_all().unwrap();
    let decomp_secs = t1.elapsed().as_secs_f64().max(1e-9);
    assert_eq!(count, files.len());
    assert_eq!(verified_bytes as usize, raw_bytes);

    let mid_name = &files[files.len() / 2].0;
    let t2 = Instant::now();
    let mut reader2 = AnyArchiveReader::open(Cursor::new(&archive), None).unwrap();
    let extracted = reader2.extract_entry(mid_name).unwrap();
    let random_access_ms = t2.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(extracted, files[files.len() / 2].1);

    let raw_mib = raw_bytes as f64 / (1024.0 * 1024.0);
    BenchRow {
        workload,
        preset: preset_label,
        raw_bytes,
        compressed_bytes: archive.len(),
        comp_mib_s: raw_mib / comp_secs,
        decomp_mib_s: raw_mib / decomp_secs,
        random_access_ms,
    }
}

#[test]
#[ignore]
fn reproducible_benchmark_suite() {
    let src_files: Vec<(String, Vec<u8>)> = (0..16)
        .map(|i| (format!("src/mod_{i:02}.rs"), gen_source_code(256 * 1024)))
        .collect();
    let tensor_files: Vec<(String, Vec<u8>)> = (0..8)
        .map(|i| (format!("weights/layer_{i:02}.fp32"), gen_fp32_tensor(512 * 1024)))
        .collect();
    let random_files: Vec<(String, Vec<u8>)> = (0..8)
        .map(|i| (format!("media/clip_{i:02}.bin"), gen_incompressible(512 * 1024)))
        .collect();
    let many_small: Vec<(String, Vec<u8>)> = (0..2000)
        .map(|i| {
            (
                format!("tiny/dir_{}/f_{i:04}.txt", i / 100),
                gen_source_code(1024),
            )
        })
        .collect();

    let mut rows = Vec::new();
    for (label, files) in [
        ("source-4MiB", &src_files),
        ("fp32-tensor-4MiB", &tensor_files),
        ("incompressible-4MiB", &random_files),
        ("many-small-2000x1KiB", &many_small),
    ] {
        rows.push(run_workload(label, "fast (1t)", Preset::Fast.arcmax_method(), files, 1024 * 1024, 1));
        rows.push(run_workload(label, "balanced (1t)", Preset::Balanced.arcmax_method(), files, 1024 * 1024, 1));
        rows.push(run_workload(label, "balanced (4t)", Preset::Balanced.arcmax_method(), files, 1024 * 1024, 4));
        rows.push(run_workload(label, "auto (4t)", Method::Auto, files, 1024 * 1024, 4));
    }

    println!();
    println!("| Workload | Preset | Raw (KiB) | Packed (KiB) | Ratio (%) | Comp (MiB/s) | Decomp (MiB/s) | Random Access (ms) |");
    println!("|---|---|---:|---:|---:|---:|---:|---:|");
    for r in &rows {
        let ratio = r.compressed_bytes as f64 / r.raw_bytes.max(1) as f64 * 100.0;
        println!(
            "| {} | {} | {} | {} | {:.1}% | {:.1} | {:.1} | {:.2} |",
            r.workload,
            r.preset,
            r.raw_bytes / 1024,
            r.compressed_bytes / 1024,
            ratio,
            r.comp_mib_s,
            r.decomp_mib_s,
            r.random_access_ms,
        );
    }
}
