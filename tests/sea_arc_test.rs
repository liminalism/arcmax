use arcmax::archive::crc16_arc;
use arcmax::archive::SeaArcReader;
use std::io::Cursor;

const GENERATED: [&[u8]; 9] = [
    include_bytes!("fixtures/sea_arc/gen.m1.arc"),
    include_bytes!("fixtures/sea_arc/gen.m2.arc"),
    include_bytes!("fixtures/sea_arc/gen.m3.arc"),
    include_bytes!("fixtures/sea_arc/gen.m4.arc"),
    include_bytes!("fixtures/sea_arc/gen.m5.arc"),
    include_bytes!("fixtures/sea_arc/gen.m6.arc"),
    include_bytes!("fixtures/sea_arc/gen.m7.arc"),
    include_bytes!("fixtures/sea_arc/gen.m8.arc"),
    include_bytes!("fixtures/sea_arc/gen.m9.arc"),
];

const INPUTS: [(&str, &[u8]); 5] = [
    ("AAAA.IN", include_bytes!("fixtures/sea_arc/aaaa.in")),
    ("EMPTY.IN", include_bytes!("fixtures/sea_arc/empty.in")),
    ("ONE.IN", include_bytes!("fixtures/sea_arc/one.in")),
    ("RUNS.IN", include_bytes!("fixtures/sea_arc/runs.in")),
    ("TEXT.IN", include_bytes!("fixtures/sea_arc/text.in")),
];

#[test]
fn all_generated_methods() {
    assert_eq!(crc16_arc(b"123456789"), 0xbb3d);
    for (method, bytes) in (1..=9).zip(GENERATED) {
        let mut source = Cursor::new(bytes);
        assert!(SeaArcReader::probe(&mut source));
        assert_eq!(source.position(), 0);
        let mut archive = SeaArcReader::open(source).unwrap();
        assert_eq!(archive.entries().len(), INPUTS.len());
        for (entry, (name, raw)) in archive.entries().iter().zip(INPUTS) {
            assert_eq!(entry.method, method);
            assert_ne!(entry.method_name(), "unknown");
            assert_eq!(entry.name, name);
            assert_eq!(entry.original_size as usize, raw.len());
        }
        let mut done = 0;
        archive
            .extract_all_with_callback(|progress, data| {
                let (name, raw) = INPUTS[progress.file_index];
                assert_eq!(progress.path, name);
                assert!(data == raw, "method {method}, file {name}");
                done += raw.len() as u64;
                assert_eq!(progress.total_files, 5);
                assert_eq!(progress.total_bytes_done, done);
                assert_eq!(progress.total_bytes, 83005);
                Ok(())
            })
            .unwrap();
        assert_eq!(done, 83005);
        assert_eq!(archive.verify_all().unwrap(), (5, done));
    }
}

#[test]
#[ignore = "requires the original 1985 samples in vectors/sea_arc/real"]
fn genuine_method6() {
    for (name, size, crc) in [
        ("bbs2.inc.m6.arc", 13411, 0x5470),
        ("machdep.inc.m6.arc", 8338, 0xf2e2),
        ("master.bbs.m6.arc", 256, 0xa45c),
    ] {
        let path = std::path::Path::new("vectors/sea_arc/real").join(name);
        let mut archive = SeaArcReader::open(std::fs::File::open(path).unwrap()).unwrap();
        assert_eq!(archive.entries()[0].method, 6);
        assert_eq!(archive.entries()[0].crc16, crc);
        assert_eq!(archive.verify_all().unwrap(), (1, size));
    }
}

#[test]
#[ignore = "manual throughput measurement"]
fn throughput() {
    for (method, bytes) in (1..=9).zip(GENERATED) {
        let mut archive = SeaArcReader::open(Cursor::new(bytes)).unwrap();
        let (_, size) = archive.verify_all().unwrap();
        let mut samples = [0.0; 5];
        for sample in &mut samples {
            let start = std::time::Instant::now();
            for _ in 0..100 {
                std::hint::black_box(archive.verify_all().unwrap());
            }
            *sample = size as f64 * 100.0 / start.elapsed().as_secs_f64() / 1e6;
        }
        samples.sort_by(f64::total_cmp);
        println!(
            "method {method}: {} bytes, {:.1} MB/s",
            bytes.len(),
            samples[2]
        );
    }
}

#[test]
fn spark_extensions_on_each_header_and_end_marker() {
    for (method, original) in (1..=9).zip(GENERATED) {
        let header = if method == 1 { 25 } else { 29 };
        let mut spark = Vec::new();
        let mut next = 0;
        for _ in INPUTS {
            let len =
                u32::from_le_bytes(original[next + 15..next + 19].try_into().unwrap()) as usize;
            spark.extend([0x1a, method | 0x80]);
            spark.extend(&original[next + 2..next + header]);
            spark.extend([0xe7; 12]);
            next += header;
            spark.extend(&original[next..next + len]);
            next += len;
        }
        spark.extend([0x1a, 0x80, 0xff, 0xff]);
        assert!(SeaArcReader::probe(&mut Cursor::new(&spark)));
        let mut archive = SeaArcReader::open(Cursor::new(&spark)).unwrap();
        assert_eq!(archive.entries()[0].data_offset, header as u64 + 12);
        assert_eq!(archive.verify_all().unwrap(), (5, 83005));
        let first_end = archive.entries()[1].data_offset as usize - header - 12;
        let truncated = &spark[..first_end - 1];
        assert!(!SeaArcReader::probe(&mut Cursor::new(truncated)));
        assert!(SeaArcReader::open(Cursor::new(truncated)).is_err());
    }
}
