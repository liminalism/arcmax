use arcmax::srep::{compress, decompress, Method, SrepConfig};
use std::{
    env, fs,
    io::Cursor,
    path::PathBuf,
    time::{Duration, Instant},
};

fn generate_binary() -> Vec<u8> {
    let mut data = vec![0; 36_087_872];
    let mut x = 1234u32;
    for chunk in data.chunks_mut(4) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    for (i, section) in data.as_chunks_mut::<16384>().0.iter_mut().enumerate() {
        section[..8].copy_from_slice(b"\x48\x89\x5c\x24\x08\x57\x48\x83");
        if i % 5 == 0 {
            section[15360..].fill(0);
        }
    }
    for i in 0..850 {
        let source = (i * 71237 + 17) % 10_000_000;
        let dest = 11_000_000 + i * 29311;
        let len = 512 + (i * 631) % 2048;
        data.copy_within(source..source + len, dest);
    }
    data
}

fn generate_dup(wiki: &[u8], binary: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(48_993_766);
    data.extend_from_slice(&wiki[..12_000_000]);
    data.extend_from_slice(&binary[..5_300_000]);
    for i in 1.. {
        let pos = (i * 972_017) % 17_000_000;
        let n = (9_712 + i * 65537 % 105_000).min(48_993_766 - data.len());
        data.extend_from_within(pos..pos + n);
        if data.len() == 48_993_766 {
            break;
        }
        data.push(i as u8);
    }
    data
}

fn rate(bytes: usize, times: &mut [Duration]) -> f64 {
    times.sort_unstable();
    bytes as f64 / 1048576.0 / times[times.len() / 2].as_secs_f64()
}

fn measure(name: &str, data: &[u8]) {
    let mut coded = Cursor::new(Vec::with_capacity(data.len() + 4096));
    let mut decoded = Cursor::new(Vec::with_capacity(data.len()));
    let methods = [
        Method::M0,
        Method::M1,
        Method::M2,
        Method::M3,
        Method::M4,
        Method::M5,
    ];
    const ROUNDS: usize = 7;
    let mut enc = [[Duration::ZERO; ROUNDS]; 6];
    let mut dec = enc;
    let mut stats = [(0, 0); 6];
    for round in 0..ROUNDS {
        for (i, method) in methods.into_iter().enumerate() {
            let config = SrepConfig {
                method,
                ..Default::default()
            };
            coded.set_position(0);
            coded.get_mut().clear();
            let t = Instant::now();
            let report = compress(Cursor::new(data), &mut coded, config).unwrap();
            enc[i][round] = t.elapsed();
            stats[i] = (coded.get_ref().len(), report.matches_written);
            decoded.set_position(0);
            decoded.get_mut().clear();
            coded.set_position(0);
            let t = Instant::now();
            decompress(&mut coded, &mut decoded).unwrap();
            dec[i][round] = t.elapsed();
            assert!(decoded.get_ref() == data);
        }
    }
    for (i, method) in methods.into_iter().enumerate() {
        let (size, count) = stats[i];
        eprintln!(
            "{name} {method:?} {size} bytes {count} matches {:.1} encode {:.1} decode MiB/s",
            rate(data.len(), &mut enc[i]),
            rate(data.len(), &mut dec[i])
        );
    }
}

#[test]
#[ignore]
fn compare() {
    let path = PathBuf::from(env::var_os("ARCMAX_SREP_BENCH").unwrap());
    let wiki = fs::read(path.join("wiki40.in"))
        .or_else(|_| fs::read(path.join("wiki.in")))
        .unwrap();
    measure("wiki", &wiki);
    let binary = fs::read(path.join("exe.in")).unwrap_or_else(|_| generate_binary());
    let dup = fs::read(path.join("dup.in")).unwrap_or_else(|_| generate_dup(&wiki, &binary));
    measure("dup", &dup);
    measure("exe", &binary);
}
