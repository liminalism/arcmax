use super::{compress_tta_native, TtaOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

pub struct Bytewise<'a>(pub &'a [u8]);

impl Read for Bytewise<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = out.len().min(1);
        self.0.read(&mut out[..n])
    }
}

pub fn original(name: &str) -> Vec<u8> {
    let common = Path::new("tests/fixtures/mm").join(format!("{name}.in"));
    if common.is_file() {
        return std::fs::read(common).unwrap();
    }
    let compressed = std::fs::File::open(format!("tests/fixtures/tta/{name}.in.gz")).unwrap();
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(compressed)
        .read_to_end(&mut data)
        .unwrap();
    data
}

pub fn checksum(bytes: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    crc.sum()
}

pub fn good_vectors(mut check: impl FnMut(&str, &[u8], &[u8])) {
    let cases = [
        ("clicks16m.m1", 1, 0, 1, 16, 0, 0x478c1a3d),
        ("clicks16m.m2", 2, 0, 1, 16, 0, 0x19e64c47),
        ("clicks16m.m3", 3, 0, 1, 16, 0, 0xe0408095),
        ("clicks16m", 0, 0, 0, 0, 0, 0x35f99c00),
        ("floatmix.m1", 1, 1, 1, 32, 0, 0x27b9c441),
        ("floatmix.m2", 2, 1, 1, 32, 0, 0x67c9335e),
        ("floatmix.m3", 3, 1, 1, 32, 0, 0xbaa58047),
        ("floatmix", 0, 0, 0, 0, 0, 0x61e05250),
        ("floatspecial.m1", 1, 1, 2, 32, 0, 0x45e91745),
        ("floatspecial.m2", 2, 1, 2, 32, 0, 0xf1d99fca),
        ("floatspecial.m3", 3, 1, 2, 32, 0, 0x2b191a70),
        ("floatspecial", 0, 0, 0, 0, 0, 0x8f36b1d7),
        ("loud16s.m1", 1, 0, 2, 16, 0, 0xe8e8a4ac),
        ("loud16s.m2", 2, 0, 2, 16, 0, 0x660e374e),
        ("loud16s.m3", 3, 0, 2, 16, 0, 0xaa83442f),
        ("loud16s", 0, 0, 0, 0, 0, 0x934b1b41),
        ("noise", 0, 0, 0, 0, 0, 0x5c5ce6fb),
        ("noise24.1_24_r1", 3, 2, 1, 24, 0, 0xfd050c16),
        ("noise24.m1", 1, 0, 1, 24, 0, 0x766f2584),
        ("noise24.m2", 2, 0, 1, 24, 0, 0xa22627b8),
        ("noise24.m3", 3, 0, 1, 24, 0, 0xee1ed9ac),
        ("noise24", 0, 0, 0, 0, 0, 0xd2c3d6e8),
        ("one.2_16", 3, 0, 2, 16, 0, 0x5f5652e5),
        ("one.2_16_r1", 3, 2, 2, 16, 0, 0x004bc428),
        ("one", 0, 0, 0, 0, 0, 0xda4e967f),
        ("pcm16s_odd.1_32", 0, 0, 0, 0, 0, 0x3123d569),
        ("pcm16s_odd.3_24", 3, 0, 3, 24, 0, 0xb52b5826),
        ("pcm16s_odd.c2", 3, 0, 2, 1, 0, 0xe22dfa11),
        ("pcm16s_odd.m1", 1, 0, 2, 16, 1, 0xb0cd0a64),
        ("pcm16s_odd.m2", 2, 0, 2, 16, 1, 0xc0e46f14),
        ("pcm16s_odd", 3, 0, 2, 16, 1, 0x8e15e944),
        ("pcm16s_odd.w12", 3, 0, 1, 12, 0, 0x022eb2ba),
        ("pcm24loud.m1", 1, 0, 1, 24, 0, 0xc193ee36),
        ("pcm24loud.m2", 2, 0, 1, 24, 0, 0x09a4806a),
        ("pcm24loud.m3", 3, 0, 1, 24, 0, 0x642e773c),
        ("pcm24loud", 0, 0, 0, 0, 0, 0xf0c5316f),
        ("rgb.m1", 1, 0, 3, 8, 0, 0x61c059c4),
        ("rgb.m2", 2, 0, 3, 8, 0, 0x59e5d4d1),
        ("rgb.m3", 3, 0, 3, 8, 0, 0x562f03a5),
        ("rgb", 3, 0, 1, 8, 0, 0x5064b9bd),
        ("rgbs.3_8_r1", 3, 2, 3, 8, 0, 0x942e789d),
        ("silence16s.m1", 1, 0, 2, 16, 0, 0xb165c572),
        ("silence16s.m2", 2, 0, 2, 16, 0, 0x5e15c92e),
        ("silence16s.m3", 3, 0, 2, 16, 0, 0x04c5cd1a),
        ("silence16s", 0, 0, 0, 0, 0, 0x764c55fb),
        ("silence8.m1", 1, 0, 1, 8, 0, 0xf66cdf8a),
        ("silence8.m2", 2, 0, 1, 8, 0, 0xc2468840),
        ("silence8.m3", 3, 0, 1, 8, 0, 0x67704739),
        ("silence8", 0, 0, 0, 0, 0, 0x5db62f97),
        ("steps16s.m1", 1, 0, 2, 16, 0, 0x2f8d379b),
        ("steps16s.m2", 2, 0, 2, 16, 0, 0xa50b150e),
        ("steps16s.m3", 3, 0, 2, 16, 0, 0xa41166b2),
        ("steps16s", 0, 0, 0, 0, 0, 0x7cf2ffab),
        ("text", 0, 0, 0, 0, 0, 0x81afac8d),
        ("wav16s.2_16_o44_r1", 3, 2, 2, 16, 44, 0x3219dc23),
        ("wav16s.m1", 1, 0, 2, 16, 44, 0x89b1bb3c),
        ("wav16s.m2", 2, 0, 2, 16, 44, 0x6b2f9254),
        ("wav16s", 3, 0, 2, 16, 44, 0xf38d34eb),
        ("wav16s_list", 3, 0, 2, 16, 78, 0x0dbcec51),
        ("wav16x6.m1", 1, 0, 6, 16, 68, 0x76fe8668),
        ("wav16x6.m2", 2, 0, 6, 16, 68, 0xd3017a7f),
        ("wav16x6", 3, 0, 6, 16, 68, 0x41e17b0e),
        ("wav24s.m1", 1, 0, 2, 24, 44, 0xd65cc296),
        ("wav24s.m2", 2, 0, 2, 24, 44, 0xab3eee9a),
        ("wav24s", 3, 0, 2, 24, 44, 0xd52d05cc),
        ("wav32m", 0, 0, 0, 0, 0, 0xaba0f458),
        ("wav8m.m1", 1, 0, 1, 8, 44, 0x95cb97a0),
        ("wav8m.m2", 2, 0, 1, 8, 44, 0x250b9584),
        ("wav8m", 3, 0, 1, 8, 44, 0xc35da351),
        ("wavf32s.2_32f_o44_r1", 3, 3, 2, 32, 44, 0x171dc055),
        ("wavf32s.m1", 1, 1, 2, 32, 44, 0xdc823e01),
        ("wavf32s.m2", 2, 1, 2, 32, 44, 0x1e751650),
        ("wavf32s", 3, 1, 2, 32, 44, 0x8ae0d7ef),
    ];
    let dir = std::env::var_os("ARCMAX_TTA_VECTORS").map(PathBuf::from);
    for (name, level, flags, num_chan, word_size, offset, crc) in cases {
        let input = original(name.split('.').next().unwrap());
        let opts = TtaOptions {
            level,
            num_chan,
            word_size,
            offset,
            raw_data: flags >> 1,
            is_float: flags & 1 != 0,
            skip_header: false,
        };
        let mut packed = Vec::new();
        compress_tta_native(&mut Bytewise(&input), &mut packed, &opts).unwrap();
        assert_eq!(checksum(&packed), crc, "{name}");
        let path = dir
            .as_deref()
            .unwrap_or(Path::new("tests/fixtures/tta"))
            .join(format!("arcexe.{name}.tta"));
        if dir.is_some() || path.is_file() {
            let golden = std::fs::read(path).unwrap();
            assert_eq!(packed, golden, "{name}");
        }
        check(name, &packed, &input);
    }
}
