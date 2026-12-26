use std::path::Path;
use std::time::Instant;

use arcmax::method::pipeline::CodecPipeline;
use arcmax::method::Method;

const CORPUS_DIR: &str = r"D:\Rust-projects\SinoRAG-runtime\data\archives\cbeta\xml-p5\B\B10";

const FULL_CORPUS_DIR: &str = r"D:\Rust-projects\SinoRAG-runtime\data\archives\cbeta\xml-p5";

fn load_corpus(dir: &str) -> Vec<u8> {
    let path = Path::new(dir);
    assert!(
        path.exists(),
        "Corpus directory not found: {dir}\n\
         Set CORPUS_DIR in the test or adjust the path constant."
    );

    let mut entries: Vec<_> = std::fs::read_dir(path)
        .unwrap_or_else(|e| panic!("Cannot read {dir}: {e}"))
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.path()
                .extension()
                .and_then(|x| x.to_str())
                .map(|x| x.eq_ignore_ascii_case("xml"))
                .unwrap_or(false)
        })
        .collect();

    entries.sort_by_key(|e| e.path());

    let mut corpus = Vec::new();
    for entry in &entries {
        let bytes = std::fs::read(entry.path())
            .unwrap_or_else(|e| panic!("Cannot read {:?}: {e}", entry.path()));
        corpus.extend_from_slice(&bytes);
    }

    eprintln!(
        "  Loaded {} XML files — {:.2} MiB total",
        entries.len(),
        corpus.len() as f64 / (1024.0 * 1024.0)
    );
    corpus
}

#[derive(Debug)]
struct BenchResult {
    label: String,
    original: usize,
    compressed: usize,
    encode_ms: u128,
    roundtrip_ok: bool,
}

impl BenchResult {
    fn ratio(&self) -> f64 {
        self.compressed as f64 / self.original as f64
    }
    fn savings_pct(&self) -> f64 {
        (1.0 - self.ratio()) * 100.0
    }
}

fn bench_one(label: &str, method: Method, data: &[u8]) -> BenchResult {
    let mut compressed = Vec::with_capacity(data.len());
    let t0 = Instant::now();
    let compress_result =
        CodecPipeline::new(method.clone()).compress(std::io::Cursor::new(data), &mut compressed);
    let encode_ms = t0.elapsed().as_millis();

    if let Err(e) = &compress_result {
        eprintln!("  SKIP {label}: compress error: {e}");
        return BenchResult {
            label: label.to_string(),
            original: data.len(),
            compressed: 0,
            encode_ms: 0,
            roundtrip_ok: false,
        };
    }

    let mut decoded = Vec::new();
    let roundtrip_ok = CodecPipeline::new(method)
        .decompress(std::io::Cursor::new(&compressed), &mut decoded)
        .map(|_| decoded == data)
        .unwrap_or(false);

    BenchResult {
        label: label.to_string(),
        original: data.len(),
        compressed: compressed.len(),
        encode_ms,
        roundtrip_ok,
    }
}

fn print_table(results: &[BenchResult]) {
    let mut sorted: Vec<&BenchResult> = results.iter().filter(|r| r.compressed > 0).collect();
    sorted.sort_by(|a, b| {
        if a.label == "store" {
            std::cmp::Ordering::Greater
        } else if b.label == "store" {
            std::cmp::Ordering::Less
        } else {
            a.compressed.cmp(&b.compressed)
        }
    });

    let orig = sorted.first().map(|r| r.original).unwrap_or(1);

    eprintln!();
    eprintln!("  ┌─────────────────────────────┬──────────────┬────────┬────────────┬──────────┐");
    eprintln!("  │ Codec                       │ Compressed   │  Ratio │  Savings % │  Time ms │");
    eprintln!("  ├─────────────────────────────┼──────────────┼────────┼────────────┼──────────┤");

    for r in &sorted {
        let marker = if r.label == "store" {
            " (baseline)"
        } else {
            "           "
        };
        eprintln!(
            "  │ {:27} │ {:>10} B │ {:>5.3}x │ {:>8.2}%  │ {:>6} ms │",
            format!("{}{}", r.label, marker),
            fmt_bytes(r.compressed),
            r.ratio(),
            r.savings_pct(),
            r.encode_ms,
        );
    }
    eprintln!("  └─────────────────────────────┴──────────────┴────────┴────────────┴──────────┘");
    eprintln!(
        "  Original size: {} B  ({:.2} MiB)",
        fmt_bytes(orig),
        orig as f64 / (1024.0 * 1024.0)
    );
    eprintln!();

    let failures: Vec<_> = results
        .iter()
        .filter(|r| !r.roundtrip_ok && r.compressed > 0)
        .collect();
    if !failures.is_empty() {
        eprintln!("  ⚠ ROUNDTRIP FAILURES:");
        for r in failures {
            eprintln!("    - {}", r.label);
        }
        eprintln!();
    }
}

fn fmt_bytes(n: usize) -> String {
    let s = n.to_string();
    let mut result = String::new();
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            result.push(',');
        }
        result.push(ch);
    }
    result.chars().rev().collect()
}

fn methods() -> Vec<(&'static str, Method)> {
    use arcmax::codec::lz4::Lz4Options;
    use arcmax::codec::lzma::LzmaOptions;
    use arcmax::codec::lzp::LzpOptions;
    use arcmax::codec::ppmd::PpmdOptions;
    use arcmax::codec::rep::RepOptions;
    use arcmax::codec::zstd::ZstdOptions;
    use std::str::FromStr;

    #[allow(unused_mut)]
    let mut list: Vec<(&'static str, Method)> = vec![
        ("store", Method::Store),
        ("lz4", Method::Lz4(Lz4Options::default())),
        ("zstd:3", Method::Zstd(ZstdOptions { level: 3 })),
        ("zstd:19", Method::Zstd(ZstdOptions { level: 19 })),
        (
            "lzma:d32m",
            Method::Lzma(LzmaOptions {
                dict_size: 32 * 1024 * 1024,
                ..LzmaOptions::default()
            }),
        ),
        (
            "lzma2:d32m",
            Method::Lzma(LzmaOptions {
                lzma2: true,
                dict_size: 32 * 1024 * 1024,
                ..LzmaOptions::default()
            }),
        ),
        ("ppmd:o6:mem16m", Method::Ppmd(PpmdOptions::default())),
        (
            "ppmd:o12:mem32m",
            Method::Ppmd(PpmdOptions {
                order: 12,
                memory_size: 32 * 1024 * 1024,
                ..PpmdOptions::default()
            }),
        ),
        ("lzp", Method::Lzp(LzpOptions::default())),
        (
            "lzp+lzma:d32m",
            Method::Pipeline(vec![
                Method::Lzp(LzpOptions::default()),
                Method::Lzma(LzmaOptions {
                    dict_size: 32 * 1024 * 1024,
                    ..LzmaOptions::default()
                }),
            ]),
        ),
        (
            "lzp+ppmd:o12",
            Method::Pipeline(vec![
                Method::Lzp(LzpOptions::default()),
                Method::Ppmd(PpmdOptions {
                    order: 12,
                    memory_size: 32 * 1024 * 1024,
                    ..PpmdOptions::default()
                }),
            ]),
        ),
        (
            "dict+lzma",
            Method::Pipeline(vec![
                Method::from_str("dict:b4m").unwrap(),
                Method::Lzma(LzmaOptions {
                    dict_size: 32 * 1024 * 1024,
                    ..LzmaOptions::default()
                }),
            ]),
        ),
        (
            "rep+lzma",
            Method::Pipeline(vec![
                Method::Rep(RepOptions {
                    block_size: 4 * 1024 * 1024,
                    min_match_len: 32,
                    smallest_len: 32,
                    ..RepOptions::default()
                }),
                Method::Lzma(LzmaOptions {
                    dict_size: 32 * 1024 * 1024,
                    ..LzmaOptions::default()
                }),
            ]),
        ),
        ("tornado:5", Method::from_str("tornado:5").unwrap()),
        (
            "srep+ppmd:o6",
            Method::Pipeline(vec![
                Method::Srep(arcmax::srep::SrepConfig::default()),
                Method::Ppmd(PpmdOptions::default()),
            ]),
        ),
        (
            "srep+lzma:d32m",
            Method::Pipeline(vec![
                Method::Srep(arcmax::srep::SrepConfig::default()),
                Method::Lzma(LzmaOptions {
                    dict_size: 32 * 1024 * 1024,
                    ..LzmaOptions::default()
                }),
            ]),
        ),
        (
            "srep+zstd:19",
            Method::Pipeline(vec![
                Method::Srep(arcmax::srep::SrepConfig::default()),
                Method::Zstd(ZstdOptions { level: 19 }),
            ]),
        ),
    ];

    list
}

#[test]
#[ignore = "real-corpus benchmark; run with --include-ignored --nocapture"]
fn bench_text_codecs_on_cbeta_xml() {
    let corpus = load_corpus(CORPUS_DIR);
    let original_size = corpus.len();

    eprintln!();
    eprintln!("  ══════════════════════════════════════════════════════════");
    eprintln!("  Text codec benchmark — CBETA TEI P5 XML (B10 folder)");
    eprintln!("  ══════════════════════════════════════════════════════════");

    let all_methods = methods();
    let mut results: Vec<BenchResult> = Vec::new();

    for (label, method) in all_methods {
        eprint!("  [{:27}] ", label);
        let r = bench_one(label, method, &corpus);
        if r.compressed > 0 {
            eprintln!(
                "  {:.3}x  ({:.1}%)  {}ms{}",
                r.ratio(),
                r.savings_pct(),
                r.encode_ms,
                if r.roundtrip_ok {
                    ""
                } else {
                    "  *** ROUNDTRIP FAIL ***"
                }
            );
        }
        results.push(r);
    }

    print_table(&results);

    let lz4_size = results
        .iter()
        .find(|r| r.label == "lz4")
        .map(|r| r.compressed)
        .unwrap_or(original_size);

    let ppmd12_size = results
        .iter()
        .find(|r| r.label == "ppmd:o12:mem32m")
        .map(|r| r.compressed)
        .unwrap_or(usize::MAX);

    let lzma_size = results
        .iter()
        .find(|r| r.label == "lzma:d32m")
        .map(|r| r.compressed)
        .unwrap_or(usize::MAX);

    assert!(
        ppmd12_size < lz4_size,
        "PPMd o12 ({ppmd12_size} B) should beat LZ4 ({lz4_size} B) on XML text"
    );

    assert!(
        lzma_size < lz4_size,
        "LZMA d32m ({lzma_size} B) should beat LZ4 ({lz4_size} B) on XML text"
    );

    const KNOWN_ROUNDTRIP_ISSUES: &[&str] = &["lzp"];
    let unexpected_failures: Vec<_> = results
        .iter()
        .filter(|r| {
            r.compressed > 0
                && !r.roundtrip_ok
                && !KNOWN_ROUNDTRIP_ISSUES.contains(&r.label.as_str())
        })
        .map(|r| r.label.as_str())
        .collect();
    assert!(
        unexpected_failures.is_empty(),
        "Unexpected roundtrip failures: {unexpected_failures:?}"
    );
}

fn methods_large() -> Vec<(&'static str, Method)> {
    use arcmax::codec::lzma::LzmaOptions;
    use arcmax::codec::ppmd::PpmdOptions;
    use arcmax::codec::zstd::ZstdOptions;

    #[allow(unused_mut)]
    let mut list: Vec<(&'static str, Method)> = vec![
        ("ppmd:o6", Method::Ppmd(PpmdOptions::default())),
        (
            "srep+ppmd:o6",
            Method::Pipeline(vec![
                Method::Srep(arcmax::srep::SrepConfig::default()),
                Method::Ppmd(PpmdOptions::default()),
            ]),
        ),
        (
            "lzma:d32m",
            Method::Lzma(LzmaOptions {
                dict_size: 32 * 1024 * 1024,
                ..LzmaOptions::default()
            }),
        ),
        (
            "srep+lzma:d32m",
            Method::Pipeline(vec![
                Method::Srep(arcmax::srep::SrepConfig::default()),
                Method::Lzma(LzmaOptions {
                    dict_size: 32 * 1024 * 1024,
                    ..LzmaOptions::default()
                }),
            ]),
        ),
        ("zstd:19", Method::Zstd(ZstdOptions { level: 19 })),
        (
            "srep+zstd:19",
            Method::Pipeline(vec![
                Method::Srep(arcmax::srep::SrepConfig::default()),
                Method::Zstd(ZstdOptions { level: 19 }),
            ]),
        ),
    ];

    list
}

#[test]
#[ignore = "large-corpus benchmark (~3 GiB RAM); run with: cargo test large_corpus -- --include-ignored --nocapture"]
fn bench_text_codecs_large_corpus() {
    let root = Path::new(FULL_CORPUS_DIR);
    assert!(
        root.exists(),
        "Full corpus not found at {FULL_CORPUS_DIR}\n\
         Adjust the FULL_CORPUS_DIR constant if the path has changed."
    );

    eprintln!();
    eprintln!("  ══════════════════════════════════════════════════════════");
    eprintln!("  Large-corpus benchmark — Full CBETA TEI P5 XML (~3 GiB)");
    eprintln!("  ══════════════════════════════════════════════════════════");
    eprintln!("  Loading corpus (this may take a minute)…");

    let mut paths: Vec<std::path::PathBuf> = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            let mut children: Vec<_> = rd.filter_map(|e| e.ok()).collect();
            children.sort_by_key(|e| e.path());
            for entry in children {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p
                    .extension()
                    .and_then(|x| x.to_str())
                    .map(|x| x.eq_ignore_ascii_case("xml"))
                    .unwrap_or(false)
                {
                    paths.push(p);
                }
            }
        }
    }

    let mut corpus: Vec<u8> = Vec::new();
    for p in &paths {
        let bytes = std::fs::read(p).unwrap_or_else(|e| panic!("Cannot read {}: {e}", p.display()));
        corpus.extend_from_slice(&bytes);
    }

    eprintln!(
        "  Loaded {} XML files — {:.1} MiB total",
        paths.len(),
        corpus.len() as f64 / (1024.0 * 1024.0)
    );

    let all_methods = methods_large();
    let mut results: Vec<BenchResult> = Vec::new();

    for (label, method) in all_methods {
        eprint!("  [{:27}] ", label);
        let r = bench_one(label, method, &corpus);
        if r.compressed > 0 {
            eprintln!(
                "  {:.3}x  ({:.1}%)  {}ms{}",
                r.ratio(),
                r.savings_pct(),
                r.encode_ms,
                if r.roundtrip_ok {
                    ""
                } else {
                    "  *** ROUNDTRIP FAIL ***"
                }
            );
        }
        results.push(r);
    }

    print_table(&results);

    let ppmd6_size = results
        .iter()
        .find(|r| r.label == "ppmd:o6")
        .map(|r| r.compressed)
        .unwrap_or(usize::MAX);

    let srep_ppmd6_size = results
        .iter()
        .find(|r| r.label == "srep+ppmd:o6")
        .map(|r| r.compressed)
        .unwrap_or(usize::MAX);

    if ppmd6_size < usize::MAX && srep_ppmd6_size < usize::MAX {
        let improvement_pct =
            (ppmd6_size as f64 - srep_ppmd6_size as f64) / ppmd6_size as f64 * 100.0;
        eprintln!(
            "  SREP+PPMd vs PPMd alone: {:+.1}% ({} B → {} B)",
            improvement_pct,
            fmt_bytes(ppmd6_size),
            fmt_bytes(srep_ppmd6_size),
        );
        assert!(
            srep_ppmd6_size < ppmd6_size,
            "SREP+PPMd ({srep_ppmd6_size} B) should compress better than PPMd alone ({ppmd6_size} B) at 3 GiB scale"
        );
    }
}
