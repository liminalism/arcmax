use arcmax::codec::tornado::{decode::decompress, encode::compress_slice, TornadoOptions};
use std::{env, fs, path::PathBuf, time::Instant};

#[test]
#[ignore]
fn tornado_bench() {
    let folder = PathBuf::from(env::var_os("ARCMAX_TORNADO_BENCH").unwrap());
    let levels = env::var("TORNADO_LEVELS")
        .unwrap_or_else(|_| "0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16".into());
    let sets = env::var("TORNADO_SETS").unwrap_or_else(|_| "wiki code exe table".into());
    println!("set level bytes encode_MiBs decode_MiBs");
    for name in sets.split_whitespace() {
        let data = fs::read(folder.join(format!("{name}.in"))).unwrap();
        let mib = data.len() as f64 / 1048576.0;
        for level in levels.split_whitespace() {
            let opts = TornadoOptions::preset(level.parse().unwrap()).unwrap();
            let mut packed = Vec::with_capacity(data.len() * 2);
            let t = Instant::now();
            let n = compress_slice(&data, &mut packed, &opts).unwrap();
            let encode_time = t.elapsed();
            assert_eq!(n, packed.len() as u64);
            let mut decoded = Vec::with_capacity(data.len());
            let t = Instant::now();
            decompress(&mut packed.as_slice(), &mut decoded).unwrap();
            let decode_time = t.elapsed();
            let diff = data.iter().zip(&decoded).position(|(a, b)| a != b);
            assert_eq!(diff, None, "{name} at level {level}");
            assert_eq!(data.len(), decoded.len());
            println!(
                "{name} {level} {n} {:.2} {:.2}",
                mib / encode_time.as_secs_f64(),
                mib / decode_time.as_secs_f64()
            );
        }
    }
}
