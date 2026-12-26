#![cfg(feature = "fot-encode")]
#[path = "fot/corpus.rs"]
mod corpus;
#[path = "fot/train.rs"]
mod train;
use arcmax::method::{CodecPipeline, Method};
use std::time::Instant;

fn measure(label: &str, input: &[u8], method: &str) {
    let mut pipeline = CodecPipeline::new(method.parse().unwrap()).with_block_size(32 << 20);
    let mut packed = Vec::new();
    let mib = input.len() as f64 / 1048576.;
    let start = Instant::now();
    pipeline.compress(input, &mut packed).unwrap();
    let encode = mib / start.elapsed().as_secs_f64();
    let mut decoded = Vec::with_capacity(input.len());
    let start = Instant::now();
    CodecPipeline::new(Method::Store)
        .decompress(&packed[..], &mut decoded)
        .unwrap();
    let decode = mib / start.elapsed().as_secs_f64();
    assert!(decoded == input, "{label} {method} mismatch");
    println!(
        "{label} {} {method} {} {encode:.2} {decode:.2}",
        input.len(),
        packed.len()
    );
}

#[test]
#[ignore = "requires enwik8 and the pinned crates.io registry sources"]
fn held_out() {
    assert_eq!(rayon::current_num_threads(), 1, "set RAYON_NUM_THREADS=1");
    let wiki = corpus::wiki(false);
    let crates = corpus::crates(false);
    measure("warmup", &wiki[..4096], "fot");
    println!("corpus bytes method packed_bytes encode_MiB/s decode_MiB/s");
    for (name, data) in [("wiki", wiki), ("crates", crates)] {
        println!("{name} BLAKE3 {}", blake3::hash(&data));
        for n in [100_000, 1_000_000, 10_000_000] {
            for method in [
                "zstd:3",
                "fot:fast+zstd:3",
                "fot+zstd:3",
                "zstd:19",
                "fot+zstd:19",
                "lzma2:9:d64m:fb273",
                "fot+lzma2:9:d64m:fb273",
                "ppmd:o12:mem64m",
                "fot:case+ppmd:o12:mem64m",
                "dict+ppmd:o12:mem64m",
                "fot:case+dict+ppmd:o12:mem64m",
            ] {
                measure(name, &data[..n], method);
            }
        }
    }
}
