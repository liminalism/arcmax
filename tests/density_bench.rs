use std::path::PathBuf;
use std::str::FromStr;
use std::time::Instant;

use arcmax::method::{pipeline::CodecPipeline, Method};

fn measure(method: &str, data: &[u8]) -> String {
    let parsed = Method::from_str(method).unwrap();
    let mut packed = Vec::new();
    let started = Instant::now();
    CodecPipeline::new(parsed.clone())
        .compress(data, &mut packed)
        .unwrap();
    let encode = started.elapsed().as_secs_f64();
    let mut restored = Vec::with_capacity(data.len());
    let started = Instant::now();
    CodecPipeline::new(parsed)
        .decompress(&packed[..], &mut restored)
        .unwrap();
    let decode = started.elapsed().as_secs_f64();
    assert!(restored == data, "{method} did not roundtrip");
    let mib = data.len() as f64 / (1 << 20) as f64;
    format!(
        "{:>10} {:6.2}% enc {:7.1} dec {:7.1} MiB/s  {method}",
        packed.len(),
        packed.len() as f64 * 100.0 / data.len() as f64,
        mib / encode,
        mib / decode,
    )
}

#[test]
#[ignore = "needs ARCMAX_BENCH_FILES and ARCMAX_BENCH_METHODS, separated by ;"]
fn density() {
    let files = std::env::var("ARCMAX_BENCH_FILES").unwrap();
    let methods = std::env::var("ARCMAX_BENCH_METHODS").unwrap();
    for file in files.split(';').map(PathBuf::from) {
        let data = std::fs::read(&file).unwrap();
        println!("{} ({} bytes)", file.display(), data.len());
        let rows: Vec<String> = std::thread::scope(|scope| {
            let jobs: Vec<_> = methods
                .split(';')
                .map(|method| scope.spawn(|| measure(method, &data)))
                .collect();
            jobs.into_iter().map(|job| job.join().unwrap()).collect()
        });
        rows.iter().for_each(|row| println!("{row}"));
    }
}
